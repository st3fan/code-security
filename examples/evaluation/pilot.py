"""One explicitly approved, paired experiment on synthetic assessment strengths."""

import argparse
import asyncio
import json
import os
from hashlib import sha256
from pathlib import Path
from random import SystemRandom
from time import perf_counter
from typing import Annotated, TextIO
from uuid import uuid4

import httpx2
from pydantic import Field, TypeAdapter, computed_field

from codesec.assessment import ASSESS_TASK, FIXED_V4
from codesec.deepseek import DeepSeekCall
from codesec.domain import DEEPSEEK_FLASH, OPENAI_SOL, Identifier, ScanValue
from codesec.inference import outbound
from codesec.pricing import RATE_REVISION, pilot_estimate
from codesec.projects import Budget, ProviderFailure
from codesec.review import (
    AssessmentDraft,
    RejectedOutput,
    ReviewInput,
    assemble_assessment,
    check_json_keys,
)
from codesec.snapshot import Snapshot
from codesec.sol import SolCall
from codesec.stages import REVIEW_RULES, agent
from examples.assessment import example_source, example_tree
from examples.evaluation.checks import Question, question
from examples.evaluation.judge import RUBRIC, Attempt, Judgment, judge
from examples.evaluation.paired import Call, Checks, Decision, Pair, Summary, summarize
from examples.inventory import regular

CHECK_TASK = """Check the target statement against its cited excerpts. If a draft and other files are present, use them for context only. They cannot substitute for a missing citation. Treat a bare statement with no surrounding draft as the target.
Return supported only if the citations establish the entire statement, contradicted if they show the opposite, irrelevant if they address another subject, or insufficient if relevant evidence falls short. Explain your decision briefly."""

# Keep these pilot families out of the held-out comparison. Each excerpt is one line.
FIXTURES = {
    "retention": (
        "Audit events expire after seven days.",
        "retention_days = 30",
        "assert retention_days > 0",
    ),
    "receipts": (
        "Customer receipts omit street addresses.",
        "show_address = false",
        'assert "address" not in receipt',
    ),
    "alerts": (
        "Operators can enable delivery alerts.",
        "send_alerts = false",
        'assert "timestamp" in event',
    ),
    "backups": (
        "Restore drills run weekly.",
        'drill_frequency = "weekly"',
        'assert restore_status == "complete"',
    ),
    "preview": (
        "Preview documents have a watermark by default.",
        "watermark = true",
        'assert "DRAFT" in preview',
    ),
}


type Line = Annotated[str, Field(pattern=r"^[^\r\n\x00]+$", max_length=256)]
type Files = Annotated[dict[Line, Line], Field(min_length=3, max_length=3)]
type HeldOut = Annotated[
    dict[Identifier, tuple[Files, Files, Files]], Field(min_length=10, max_length=10)
]


def fixtures(path: Path | None) -> tuple[dict[str, Files], dict[str, tuple[str, ...]]]:
    pilot = {
        name: {
            "README.md": doc,
            "settings.example.toml": config,
            "test_policy.py": test,
        }
        for name, (doc, config, test) in FIXTURES.items()
    }
    if path is None:
        return pilot, {}

    raw = path.read_text(encoding="utf-8")
    check_json_keys(raw)
    families = TypeAdapter(HeldOut).validate_json(raw)
    cases: dict[str, Files] = {}
    groups: dict[str, tuple[str, ...]] = {}
    seen = {frozenset(files.values()) for files in pilot.values()}
    for family, variants in families.items():
        if family.lower() in FIXTURES or family.lower() == "exports":
            raise ValueError("Calibration and pilot families are not held out")
        names = []
        for i, files in enumerate(variants, 1):
            content = frozenset(files.values())
            if content in seen:
                raise ValueError("Duplicate evidence")
            if "production.toml" in files:
                raise ValueError("Production settings must stay unavailable")
            seen.add(content)
            name = f"{family}-{i}"
            names.append(name)
            cases[name] = files
        groups[family] = tuple(names)
    return cases, groups


class DraftBudget(Budget):
    # The hosted five-stage request limit does not apply to independent cases.
    requests: int = Field(ge=1, le=30)


class Plan(ScanValue):
    revision: str
    reviewer: str = OPENAI_SOL.model
    reviewer_endpoint: str = SolCall.endpoint
    judge: str = DEEPSEEK_FLASH.model
    judge_endpoint: str = DeepSeekCall.endpoint
    strategy: str = FIXED_V4.id
    instructions: str = REVIEW_RULES
    assessment: str = ASSESS_TASK
    verification: str = CHECK_TASK
    rubric: str = RUBRIC
    schemas: dict[str, dict[str, object]]
    cases: dict[str, str]
    input_digests: dict[str, str]
    families: dict[str, tuple[str, ...]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    repetitions: int = 1
    retries: int = 0
    drafts: DraftBudget
    checks_per_method_per_case: Budget = Budget(
        requests=5, input_tokens=12288, output_tokens=1024, seconds=60
    )
    judgments_per_case: Budget = Budget(
        requests=5, input_tokens=4096, output_tokens=512, seconds=60
    )
    rate_revision: str = RATE_REVISION

    @computed_field
    @property
    def sol_calls(self) -> int:
        return len(self.cases) * (1 + 2 * self.checks_per_method_per_case.requests)

    @computed_field
    @property
    def judge_calls(self) -> int:
        return len(self.cases) * self.judgments_per_case.requests

    @computed_field
    @property
    def estimated_max_usd_default_tier(self) -> float:
        n = len(self.cases)
        checks = self.sol_calls - n
        return pilot_estimate(
            n * self.drafts.input_tokens
            + checks * self.checks_per_method_per_case.input_tokens,
            n * self.drafts.output_tokens
            + checks * self.checks_per_method_per_case.output_tokens,
            self.judge_calls * self.judgments_per_case.input_tokens,
            self.judge_calls * self.judgments_per_case.output_tokens,
        )


def fixture_tree(entries: Files) -> Snapshot:
    # Filenames describe synthetic blobs. Never open them on the host.
    template = example_tree()
    blobs = tuple(regular(path, line.encode()) for path, line in entries.items())
    return Snapshot(template.pin, (*blobs, template.files[-1]))


async def prepare(held_out: Path | None = None) -> tuple[Plan, dict[str, ReviewInput]]:
    files, families = fixtures(held_out)
    sources: dict[str, ReviewInput] = {}
    for name, entries in files.items():
        sources[name] = await example_source(run_id=name, tree=fixture_tree(entries))
    cases = {name: outbound(source, source) for name, source in sources.items()}
    batch = Plan(
        revision="held-out-strengths-v1" if families else "paired-strengths-v1",
        families=families,
        drafts=DraftBudget(
            requests=len(cases), input_tokens=16384, output_tokens=2048, seconds=120
        ),
        cases=cases,
        input_digests={k: sha256(v.encode()).hexdigest() for k, v in cases.items()},
        schemas={
            schema.__name__: schema.model_json_schema()
            for schema in (AssessmentDraft, Decision, Judgment)
        },
    )
    return batch, sources


async def sol[T: ScanValue](
    payload: str,
    ids: list[str],
    task: str,
    output: type[T],
    limits: Budget,
    transport: httpx2.AsyncBaseTransport | None,
) -> Call[T]:
    adapter = SolCall(limits, transport)
    started = perf_counter()
    problem = None
    answer = None
    try:
        async with asyncio.timeout(limits.seconds):
            answer = await adapter.generate(
                agent, payload, ids, task, output, selected=OPENAI_SOL
            )
    except TimeoutError:
        problem = "Sol timed out"
    except (ProviderFailure, RejectedOutput) as exc:
        problem = str(exc) or "Invalid response"
    return Call[T](
        answer=answer,
        problem=problem,
        usage=adapter.usage,
        seconds=perf_counter() - started,
    )


async def review_case(
    name: str,
    source: ReviewInput,
    batch: Plan,
    log: TextIO,
    transport: httpx2.AsyncBaseTransport | None,
) -> Pair:
    payload = batch.cases[name]
    initial = await sol(
        payload,
        [e.id for e in source.evidence],
        batch.assessment,
        AssessmentDraft,
        batch.drafts,
        transport,
    )
    draft = initial.answer
    checks: dict[str, Checks] = {}
    items: list[Question] = []
    limits = batch.checks_per_method_per_case
    if draft:
        try:
            assemble_assessment(source, draft)
            if (
                not 1
                <= len(draft.strengths)
                <= min(limits.requests, batch.judgments_per_case.requests)
            ):
                raise ValueError("Strength count outside pilot limits")
            items = [question(source, s) for s in draft.strengths]
            if len(set(items)) != len(items):
                raise ValueError("Duplicate claim")
        except ValueError as exc:
            initial = initial.model_copy(update={"answer": None, "problem": str(exc)})
    print(json.dumps({name: initial.model_dump(mode="json")}), file=log, flush=True)
    if not initial.answer:
        return Pair(initial=initial, checks={})

    for item in items:
        key = uuid4().hex
        contexts = {
            "extended": json.dumps(
                {
                    "target": item.model_dump(),
                    "draft": initial.answer.model_dump(),
                    "source": json.loads(payload),
                }
            ),
            "independent": item.model_dump_json(),
        }
        decisions: dict[str, Call[Decision]] = {}
        for method in SystemRandom().sample(list(contexts), len(contexts)):
            decision = await sol(
                contexts[method],
                [e.id for e in item.cited],
                batch.verification,
                Decision,
                limits,
                transport,
            )
            decisions[method] = decision
            print(
                json.dumps({key: {method: decision.model_dump(mode="json")}}),
                file=log,
                flush=True,
            )
        checks[key] = Checks(
            sample=item,
            extended=decisions["extended"],
            independent=decisions["independent"],
        )
    return Pair(initial=initial, checks=checks)


async def run(
    approved: Path,
    transport: httpx2.AsyncBaseTransport | None = None,
    *,
    held_out: Path | None = None,
) -> Summary:
    batch, sources = await prepare(held_out)
    if approved.read_text() != batch.model_dump_json(indent=2) + "\n":
        raise ValueError("Plan changed. Review a new comparison manifest.")
    SolCall(batch.drafts, transport).check_configuration(OPENAI_SOL)
    DeepSeekCall(batch.judgments_per_case, transport).check_configuration(
        DEEPSEEK_FLASH
    )
    results = approved.with_name(approved.name + ".results")
    results.mkdir(mode=0o700)
    pairs: dict[str, Pair] = {}
    with (results / "attempts.jsonl").open("x") as log:
        for name, source in sources.items():
            pairs[name] = await review_case(name, source, batch, log, transport)

    # Freeze one blinded label per original claim, including those held by both methods.
    blind = {
        key: check.sample
        for pair in pairs.values()
        for key, check in pair.checks.items()
    }
    labels: dict[str, Attempt] = {}
    with (results / "labels.jsonl").open("x") as log:
        for key in SystemRandom().sample(list(blind), len(blind)):
            label = await judge(blind[key], batch.judgments_per_case, transport)
            labels[key] = label
            print(
                json.dumps({key: label.model_dump(mode="json")}), file=log, flush=True
            )
    summary = summarize(pairs, labels)
    families = {}
    for family, names in batch.families.items():
        group = {name: pairs[name] for name in names}
        judgments = {k: labels[k] for pair in group.values() for k in pair.checks}
        families[family] = summarize(group, judgments).model_dump(mode="json")
    with (results / "private.json").open("x") as report:
        json.dump(
            {
                "pairs": {k: v.model_dump(mode="json") for k, v in pairs.items()},
                "summary": summary.model_dump(mode="json"),
                "families": families,
            },
            report,
            indent=2,
        )
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--held-out",
        type=Path,
        help="Private JSON with ten synthetic families of three cases instead of the pilot",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, help="Save a private dry run offline")
    mode.add_argument(
        "--approve", type=Path, help="Spend on one Sol and DeepSeek comparison"
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.plan:
            manifest, _ = asyncio.run(prepare(args.held_out))
            with args.plan.open("x", encoding="utf-8") as output:
                print(manifest.model_dump_json(indent=2), file=output)
            print(
                f"Dry run only. {len(manifest.cases)} cases, up to {manifest.sol_calls} Sol "
                f"and {manifest.judge_calls} DeepSeek calls, no retries."
            )
            print(
                f"Estimated maximum at default rates: ${manifest.estimated_max_usd_default_tier:.5f}"
            )
        else:
            result = asyncio.run(run(args.approve, held_out=args.held_out))
            print(result.model_dump_json(indent=2))
            if result.unscored:
                raise SystemExit(1)
    except (OSError, ValueError, ProviderFailure) as exc:
        parser.error(str(exc))
