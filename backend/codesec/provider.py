"""One SDK dispatch per reserved attempt, with provider-specific wire checks."""

import os
from abc import ABC, abstractmethod
from copy import deepcopy

import httpx2
from pydantic_ai import Agent, NativeOutput, ToolOutput, UsageLimits
from pydantic_ai.exceptions import (
    ModelRequestTimeout,
    ModelTimeoutError,
    OutputRetriesExceeded,
)
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ObjectJsonSchema

from codesec.debug import Capture, Part, capture, development
from codesec.domain import ModelSelection, ScanValue
from codesec.projects import ProviderFailure, ReviewBudget, Usage
from codesec.review import OutputRule, RejectedOutput


def stage_schema(schema: ObjectJsonSchema, ids: list[str]) -> ObjectJsonSchema:
    schema = deepcopy(schema)
    slots = {"ratings": "RatingDraft", "recommendations": "ActionDraft"}
    for field, definition in slots.items():
        if field not in schema["properties"]:
            continue
        schema["properties"][field] = {
            "type": "object",
            "properties": {key: {"$ref": f"#/$defs/{definition}"} for key in ids},
            "required": ids,
            "additionalProperties": False,
        }
    if "Identifier" in schema["$defs"] and ids:
        schema["$defs"]["Identifier"] = {"type": "string", "enum": ids}
    elif not ids:
        for prop in schema["properties"].values():
            if prop.get("type") == "array":
                prop["maxItems"] = 0
    return schema


class ProviderCall(ABC):
    selection: ModelSelection
    endpoint: str
    base_url: str
    read_timeout: float = 60

    def __init__(
        self, budget: ReviewBudget, transport: httpx2.AsyncBaseTransport | None
    ) -> None:
        self.budget = budget
        self.transport = transport
        self.usage: Usage | None = None
        self.captures: dict[Part, Capture] = {}

    @abstractmethod
    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[Model, ModelSettings, ToolOutput[T] | NativeOutput[T]]: ...

    @abstractmethod
    def check_response(self, response: httpx2.Response, name: str) -> str | None: ...

    def check_configuration(self, selected: ModelSelection) -> None:
        suffix = self.selection.provider.upper()
        if (
            selected != self.selection
            or os.getenv(f"LLM_BASE_URL_{suffix}") != self.base_url
            or os.getenv(f"LLM_MODEL_{suffix}") != self.selection.model
        ):
            raise ProviderFailure("Hosted model configuration mismatch")
        key = os.getenv(f"LLM_API_KEY_{suffix}", "")
        if not key.strip() or self._secrets().count(key) != 1:
            raise ProviderFailure("Missing or unsafe provider credential")

    @staticmethod
    def _secrets() -> tuple[str, ...]:
        return tuple(
            value
            for field in (
                "LLM_API_KEY_DEEPSEEK",
                "LLM_API_KEY_OPENAI",
                "CODESEC_GITHUB_TOKEN",
            )
            if (value := os.getenv(field)) and value.strip()
        )

    async def generate[T: ScanValue](
        self,
        agent: Agent[None, str],
        data: str,
        ids: list[str],
        task: str,
        output: type[T],
        *,
        selected: ModelSelection,
    ) -> T:
        self.check_configuration(selected)
        key = os.environ[f"LLM_API_KEY_{self.selection.provider.upper()}"]
        secrets = self._secrets()
        if any(s in data for s in secrets):
            raise ProviderFailure("Missing or unsafe provider credential")
        budget = self.budget
        limits = UsageLimits(request_limit=1)
        failure = "Provider request failed or returned invalid output"
        sent = False

        async def before(request: httpx2.Request) -> None:
            nonlocal sent, failure
            if sent or str(request.url) != self.endpoint or request.method != "POST":
                raise ProviderFailure()
            # Both SDKs can read ambient OpenAI account metadata.
            request.headers.pop("OpenAI-Organization", None)
            request.headers.pop("OpenAI-Project", None)
            if request.headers.get("authorization") != f"Bearer {key}" or any(
                s.encode() in request.content
                or (s != key and any(s in v for v in request.headers.values()))
                for s in secrets
            ):
                raise ProviderFailure()
            # Include the output schema and headroom for provider framing.
            if (
                budget != "development"
                and len(request.content) + 1024 > budget.input_tokens
            ):
                failure = "Provider input budget exceeded"
                raise ProviderFailure()
            if development():
                self.captures["prompt"] = capture(request.content, secrets)
            sent = True

        async def after(response: httpx2.Response) -> None:
            nonlocal failure
            if response.status_code != 200:
                failure = f"Provider returned HTTP {response.status_code}"
                if response.status_code == 400:
                    await response.aread()
                    error = response.json().get("error") or {}
                    if error.get("code") == "context_length_exceeded":
                        failure = "Provider context window exceeded (HTTP 400)"
                    elif error.get("code") in (
                        "invalid_json_schema",
                        "invalid_function_parameters",
                    ) or str(error.get("param")).startswith(("tools", "text.format")):
                        kind = (
                            "tool"
                            if self.selection.protocol == "beta-strict"
                            else "output"
                        )
                        failure = f"Provider rejected the {kind} schema (HTTP 400)"
                raise ProviderFailure()
            raw = await response.aread()
            if any(s.encode() in raw for s in secrets):
                raise ProviderFailure()
            if development():
                self.captures["response"] = capture(raw, secrets)
            problem = self.check_response(response, output.__name__)
            if problem:
                failure = problem
            elif self.usage is None:
                failure = "Provider did not complete the response"
            elif budget != "development" and (
                self.usage.prompt_tokens > budget.input_tokens
                or self.usage.completion_tokens > budget.output_tokens
            ):
                failure = "Provider token limit reached"
            else:
                return
            raise ProviderFailure()

        try:
            async with httpx2.AsyncClient(
                transport=self.transport,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx2.Timeout(60, read=self.read_timeout),
                event_hooks={"request": [before], "response": [after]},
            ) as http:
                model, settings, result_type = self.configure(http, key, ids, output)
                if budget != "development":
                    settings["max_tokens"] = budget.output_tokens
                    limits.input_tokens_limit = budget.input_tokens
                    limits.output_tokens_limit = budget.output_tokens
                result = await agent.run(
                    data,
                    model=model,
                    instructions=task,
                    output_type=result_type,
                    model_settings=settings,
                    usage_limits=limits,
                )
                encoded = result.output.model_dump_json()
                if self.usage is None or any(s in encoded for s in secrets):
                    raise ProviderFailure()
                return result.output
        except RejectedOutput:
            raise
        except ModelRequestTimeout, ModelTimeoutError:
            raise ProviderFailure("Provider request timed out") from None
        except OutputRetriesExceeded as exc:
            if self.usage is not None and exc.last_cause == "validation_error":
                raise RejectedOutput(OutputRule.SCHEMA) from None
            raise ProviderFailure(
                "Provider returned no usable structured output"
            ) from None
        except Exception:  # noqa: BLE001 - never propagate SDK headers or response bodies
            raise ProviderFailure(failure) from None
