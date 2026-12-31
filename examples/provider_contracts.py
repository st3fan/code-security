"""Make one paid request per fixed V4 stage for each configured provider."""

import argparse
import asyncio
import json
import logging
import os
from time import monotonic

import httpx2
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from codesec import catalog
from codesec.deepseek import DeepSeekCall
from codesec.domain import LEGACY_TARGETS, ScanValue, supported_model
from codesec.inference import outbound, stage_ids
from codesec.projects import Budget, ProviderFailure, Stage
from codesec.provider import ProviderCall
from codesec.review import OutputRule, RejectedOutput, check_json_keys
from codesec.scripted import SOURCE
from codesec.sol import SolCall
from codesec.stages import FIXED_ENGINE, agent, scripted_inference

CHECKS: dict[str, type[ProviderCall]] = {"openai": SolCall, "deepseek": DeepSeekCall}
# The opt-in Sol contract is independent of the first-install catalog.
SOL = catalog.Provider(
    name="OpenAI",
    endpoint="https://api.openai.com/v1",
    token_env="LLM_API_KEY_OPENAI",
    flavour="openai",
    source="static",
    models=(catalog.Model(id="gpt-6.2-sol"),),
)
LIMITS = Budget(requests=5, input_tokens=32_000, output_tokens=4096, seconds=90)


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
        if self.provider == "openai":
            fmt = body["text"]["format"]
            if fmt["type"] != "json_schema" or fmt["strict"] is not True:
                raise ProviderFailure()
            schema = fmt["schema"]
        else:
            (tool,) = body["tools"]
            function = tool["function"]
            if (
                tool["type"] != "function"
                or function["strict"] is not True
                or body["tool_choice"]
                != {"type": "function", "function": {"name": function["name"]}}
            ):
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
                (message,) = [
                    item for item in reply["output"] if item["type"] == "message"
                ]
                (part,) = message["content"]
                text = part["text"]
            else:
                (choice,) = reply["choices"]
                (call,) = choice["message"]["tool_calls"]
                text = call["function"]["arguments"]
            check_json_keys(text)
            if Draft202012Validator(schema).is_valid(json.loads(text)):
                self.schema = "passed"
        return response

    async def aclose(self) -> None:
        await self.backend.aclose()


async def check_stage(
    stage: Stage, previous: ScanValue, adapter: ProviderCall, wire: ContractTransport
) -> bool:
    async def infer[T: ScanValue](inputs: ScanValue, task: str, output: type[T]) -> T:
        return await adapter.generate(
            agent,
            outbound(inputs, SOURCE),
            stage_ids(inputs),
            task,
            output,
            selected=adapter.selection,
        )

    started = monotonic()
    application = "passed"
    rule = None
    try:
        async with asyncio.timeout(LIMITS.seconds):
            await FIXED_ENGINE.advance(stage, previous, infer)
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

    usage = adapter.usage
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
        f"{status} {adapter.selection.provider} {stage} http={wire.status or '-'} "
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
        adapter_type = CHECKS[name]
        config = providers.get(name)
        # This paid CLI check exercises the original vendor contract, not user settings.
        if not config or config.problem or config.target != LEGACY_TARGETS[name]:
            print(f"FAIL {name}: missing or untrusted catalog configuration")
            passed = False
            continue
        # The seed may also list other models (e.g. Pro). Never switch by list order.
        selection = adapter_type.default_selection
        if not selection or selection not in [
            supported_model(name, m.id) for m in config.models
        ]:
            print(f"FAIL {name}: expected model missing from catalog")
            passed = False
            continue
        if not os.getenv(config.token_env, "").strip():
            print(f"::notice::SKIP {name}: {config.token_env} unavailable")
            continue

        previous: ScanValue = SOURCE
        for stage in FIXED_ENGINE.stages:
            wire = ContractTransport(
                name, transport or httpx2.AsyncHTTPTransport(trust_env=False)
            )
            adapter = adapter_type(
                LIMITS, wire, selection=selection, target=config.target
            )
            if not await check_stage(stage, previous, adapter, wire):
                passed = False
                break
            # Never use a live reply to construct another request.
            if stage != "report":
                previous = await FIXED_ENGINE.advance(
                    stage, previous, scripted_inference(stage)
                )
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
