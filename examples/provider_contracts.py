"""Check one synthetic V5 page per post-reading stage and configured provider."""

import argparse
import asyncio
import json
import logging
import os
from collections.abc import Iterator
from copy import deepcopy
from time import monotonic

import httpx2
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from codesec import catalog, tool_provider
from codesec.domain import (
    DEEPSEEK_FLASH,
    OPENAI_SOL,
    ProjectRequest,
    ProviderTarget,
    Repository,
    ScanConfig,
)
from codesec.projects import CombinedPlan, ProjectJob, ProviderFailure
from codesec.reader import span_for
from codesec.review import (
    Origin,
    OutputRule,
    RejectedOutput,
    RepositoryCoverage,
    ReviewInput,
    check_json_keys,
    project_scope,
)
from codesec.reviewer_v5.assessment import Assess, Edit, Review, Support
from codesec.reviewer_v5.context import Context
from codesec.reviewer_v5.evidence import Open, Window
from codesec.reviewer_v5.journal import Journal
from codesec.reviewer_v5.reporting import Reporting
from codesec.reviewer_v5.session import Handoff
from codesec.scripted import DRAFT, SOURCE, propose
from codesec.snapshot import Pin

# The opt-in Sol contract is independent of the first-install catalog.
SOL = catalog.Provider(
    name="OpenAI",
    endpoint="https://api.openai.com/v1",
    token_env="LLM_API_KEY_OPENAI",
    flavour="openai",
    source="static",
    models=(catalog.Model(id="gpt-6.2-sol"),),
)
CHECKS = {
    "openai": (OPENAI_SOL, SOL.target),
    "deepseek": (
        DEEPSEEK_FLASH,
        ProviderTarget(
            endpoint="https://api.deepseek.com", token_env="LLM_API_KEY_DEEPSEEK"
        ),
    ),
}


def pages(request: ProjectRequest) -> Iterator[Journal]:
    """Build every page from the same two synthetic receipts, never a live reply."""
    pin = Pin(
        repository=Repository(name="example/exports", commit="a" * 40),
        repository_id=1,
        tree="b" * 40,
    )
    scope = project_scope(SOURCE.scan, request, pin, "scan")
    evidence = []
    for i, item in enumerate(SOURCE.evidence, 1):
        span = span_for(
            scope, i, item.path, item.line, item.line, item.excerpt.encode()
        )
        evidence.append(
            item.model_copy(update={"origin": Origin.from_span(pin, "scan", span)})
        )
    ids = tuple(e.id for e in evidence)
    source = ReviewInput(
        scan=SOURCE.scan,
        request=request,
        schema_version=2,
        evidence=tuple(evidence),
        missing=SOURCE.missing,
        knowledge_base="disabled",
        prompt_revision=SOURCE.prompt_revision,
        coverage=(
            RepositoryCoverage(
                repository_id=1,
                repository=pin.repository.name,
                mode="scan",
                pin=pin,
                excluded=(),
                gaps=SOURCE.missing,
                supplied=ids,
            ),
        ),
    )
    journal = Journal(
        source,
        Handoff(
            summary="Check the export policy.",
            limitations=source.missing[0],
            evidence_ids=list(ids),
        ),
    )
    rows = journal.work.rows()
    journal.accept(0, rows, len(rows), Assess(next=Open(ids=ids)))
    yield deepcopy(journal)

    (concern,) = DRAFT.concerns
    edits = (
        Edit(
            kind="concern",
            statement=concern.concern,
            chapters=tuple(
                Support(chapter=s.chapter, supporting=s.evidence_ids)
                for s in concern.support
            ),
        ),
        Edit(
            kind="limitation",
            statement=source.missing[0],
            chapters=tuple(Support(chapter=gap.chapter) for gap in DRAFT.limitations),
        ),
    )
    for slot, edit in enumerate(
        (Assess(next=None, edits=edits), Review(decision="finish", reconsidered=True)),
        1,
    ):
        rows = journal.work.rows()
        journal.accept(slot, rows, len(rows), edit)
    book = journal.book
    assert book.result
    consolidated = propose(book.result).consolidated
    classified = consolidated.classified
    for previous in (book.result, classified.observations, classified, consolidated):
        journal.work = Reporting(book, previous, None)
        yield deepcopy(journal)


class ContractTransport(httpx2.AsyncBaseTransport):
    """Check the SDK's actual schema and raw reply before Pydantic can coerce it."""

    def __init__(self, provider: str, backend: httpx2.AsyncBaseTransport) -> None:
        self.provider = provider
        self.backend = backend
        self.status: int | None = None
        self.schema = "not-checked"

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.schema = "invalid-request"
        body = json.loads(request.content)
        (tool,) = body["tools"]
        function = tool.get("function", tool)
        if tool["type"] != "function" or body["parallel_tool_calls"] is not False:
            raise ProviderFailure()
        schema = function["parameters"]
        Draft202012Validator.check_schema(schema)
        self.schema = "not-checked"
        response = await self.backend.handle_async_request(request)
        self.status = response.status_code
        if self.status == 200:
            self.schema = "failed"
            await response.aread()
            reply = response.json()
            if self.provider == "openai":
                (call,) = [
                    item for item in reply["output"] if item["type"] == "function_call"
                ]
            else:
                (choice,) = reply["choices"]
                (result,) = choice["message"]["tool_calls"]
                call = result["function"]
            text = call["arguments"]
            check_json_keys(text)
            if call["name"] == function["name"] and Draft202012Validator(
                schema
            ).is_valid(json.loads(text)):
                self.schema = "passed"
        return response

    async def aclose(self) -> None:
        await self.backend.aclose()


async def check_stage(
    job: ProjectJob, journal: Journal, wire: ContractTransport
) -> bool:
    stage = journal.work.stage
    window = Window(job.plan.context, wire.provider == "openai")
    started = monotonic()
    application = "passed"
    rule = None
    usage = None
    try:
        async with (
            asyncio.timeout(90),
            tool_provider.connection(
                job, wire, preflight=window.preflight, single_output=journal.work.output
            ) as conn,
        ):
            conn.model.http.retry = False
            conn.settings["max_tokens"] = 4096
            try:
                await journal.propose(0, conn, window, None)
            finally:
                usage = conn.usage
    except RejectedOutput as exc:
        rule = exc.rule
    except ValidationError as exc:
        errors = exc.errors(include_input=False)
        error = errors[0].get("ctx", {}).get("error")
        if len(errors) == 1 and isinstance(error, RejectedOutput):
            rule = error.rule
        else:
            application = "validation-error"
    except TimeoutError:
        application = "timeout"
    except ProviderFailure:
        application = "provider-error"

    if rule:
        application = rule.value
    warning = rule is not None and rule != OutputRule.SCHEMA
    passed = (
        wire.schema == "passed"
        and usage is not None
        and (application == "passed" or warning)
    )
    status = "FAIL" if not passed else "::warning::" if warning else "PASS"
    tokens = (
        f"input={usage.prompt_tokens} output={usage.completion_tokens}"
        if usage
        else "usage=unknown"
    )
    print(
        f"{status} {wire.provider} {stage} http={wire.status or '-'} "
        f"schema={wire.schema} application={application} {tokens} seconds={monotonic() - started:.3f}",
        flush=True,
    )
    return passed


async def run(
    provider: str | None = None, *, transport: httpx2.AsyncBaseTransport | None = None
) -> bool:
    providers = {p.name.lower(): p for p in catalog.load_defaults()}
    providers["openai"] = SOL
    passed = True
    for name in (provider,) if provider else CHECKS:
        selection, target = CHECKS[name]
        config = providers.get(name)
        # This paid CLI check exercises the original vendor contract, not user settings.
        if not config or config.problem or config.target != target:
            print(f"FAIL {name}: missing or untrusted catalog configuration")
            passed = False
            continue
        # The seed may also list other models (e.g. Pro). Never switch by list order.
        if selection.model not in [m.id for m in config.models]:
            print(f"FAIL {name}: expected model missing from catalog")
            passed = False
            continue
        if not os.getenv(config.token_env, "").strip():
            print(f"::notice::SKIP {name}: {config.token_env} unavailable")
            continue

        request = ProjectRequest(
            version=2,
            project="exports",
            project_id="a" * 24,
            project_revision=1,
            plan_digest="b" * 64,
            config=ScanConfig(scope="full", provider=name, model=selection.model),
        )
        job = ProjectJob(
            plan=CombinedPlan(
                request=request,
                selection=selection,
                target=target,
                context=Context(
                    source="published", window=36_096, max_input=32_000, max_output=4096
                ),
            )
        )
        for journal in pages(request):
            wire = ContractTransport(
                name, transport or httpx2.AsyncHTTPTransport(trust_env=False)
            )
            if not await check_stage(job, journal, wire):
                passed = False
                break
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=CHECKS, help="Default: both providers")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    try:
        success = asyncio.run(run(args.provider))
    except Exception:  # noqa: BLE001 - do not print secrets or model output in CI
        raise SystemExit("FAIL provider contract check: unexpected error") from None
    raise SystemExit(0 if success else 1)
