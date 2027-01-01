"""Strict structured responses for private assumptions and repair checks."""

import json
import logging
import os
from abc import ABC, abstractmethod
from collections.abc import AsyncIterable
from copy import deepcopy
from dataclasses import replace
from typing import TYPE_CHECKING

import httpx2
from pydantic_ai import (
    Agent,
    AgentStreamEvent,
    NativeOutput,
    RunContext,
    ToolOutput,
    UsageLimits,
)
from pydantic_ai.capabilities import Hooks, RawOutput
from pydantic_ai.exceptions import (
    ModelRequestTimeout,
    ModelTimeoutError,
    OutputRetriesExceeded,
)
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModelSettings
from pydantic_ai.output import OutputContext
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ObjectJsonSchema

from codesec.domain import (
    HostedProtocol,
    ModelSelection,
    ProviderTarget,
    ReasoningEffort,
    ScanValue,
    supported_model,
)
from codesec.projects import ProviderFailure, Usage
from codesec.provider_http import ProviderHTTP
from codesec.review import OutputRule, RejectedOutput, check_json_keys
from codesec.reviewer_v5 import REVIEW_RULES
from codesec.reviewer_v5.context import Context, estimate, schema_problem

if TYPE_CHECKING:
    from codesec.homelab import HomelabStream


async def _check_keys(
    ctx: RunContext[None], *, output_context: OutputContext, output: RawOutput
) -> RawOutput:
    # JSON decoders otherwise silently keep the last value for a repeated ID.
    if isinstance(output, str):
        check_json_keys(output)
    return output


_agent = Agent[None, str](
    name="review_checks",
    instructions=REVIEW_RULES,
    retries=0,
    capabilities=[Hooks(before_output_validate=_check_keys)],
)


def with_reasoning_effort(
    settings: ModelSettings, effort: ReasoningEffort
) -> ModelSettings:
    # Both Responses and Chat accept the exact provider-specific setting. The
    # generic thinking option can map a requested effort to a different level.
    if effort is None:
        return settings
    return OpenAIChatModelSettings(**settings, openai_reasoning_effort=effort)


async def _drain(
    ctx: RunContext[None], events: AsyncIterable[AgentStreamEvent]
) -> None:
    # Request streaming from Pydantic AI without publishing intermediate output.
    async for _ in events:
        pass


def secrets() -> tuple[str, ...]:
    return tuple(
        value
        for field, value in os.environ.items()
        if (
            field.startswith("LLM_API_KEY_")
            or field in ("CODESEC_GITHUB_TOKEN", "CWE_MCP_BEARER_TOKEN")
        )
        and value.strip()
    )


def credential(token_env: str) -> str:
    # Never resolve an arbitrary catalog field, even for a discovery request.
    key = os.getenv(token_env, "") if token_env.startswith("LLM_API_KEY_") else ""
    if (
        not key
        or not key.isascii()
        or not key.isprintable()
        or " " in key
        or secrets().count(key) != 1
    ):
        raise ProviderFailure("Missing or unsafe provider credential")
    return key


def stage_schema(schema: ObjectJsonSchema, ids: list[str]) -> ObjectJsonSchema:
    schema = deepcopy(schema)
    if "Identifier" in schema.get("$defs", {}) and ids:
        schema["$defs"]["Identifier"] = {"type": "string", "enum": ids}
    return schema


def native_schema(
    params: ModelRequestParameters, ids: list[str]
) -> ModelRequestParameters:
    output = params.output_object
    if (
        not output
        or not output.strict
        or params.output_tools
        or params.function_tools
        or params.native_tools
    ):
        raise ProviderFailure("Expected a strict output schema without tools")
    schema = stage_schema(output.json_schema, ids)
    return replace(params, output_object=replace(output, json_schema=schema))


class ProviderCall(ABC):
    protocol: HostedProtocol
    path: str

    @property
    def read_timeout(self) -> float:
        return 60

    def __init__(
        self,
        transport: httpx2.AsyncBaseTransport | None,
        *,
        selection: ModelSelection,
        target: ProviderTarget,
        context: Context,
        reasoning_effort: ReasoningEffort = None,
    ) -> None:
        if selection.protocol != self.protocol or selection != supported_model(
            selection.provider, selection.model
        ):
            raise ProviderFailure("Unsupported hosted model selection")
        self.selection = selection
        self.reasoning_effort = reasoning_effort
        self.target = target
        self.context = context
        self.stream: HomelabStream | None = None
        self.usage: Usage | None = None
        self.http = ProviderHTTP(
            transport,
            provider=selection.provider,
            retry=True,
            secrets=secrets(),
        )

    @abstractmethod
    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[Model, ModelSettings, ToolOutput[T] | NativeOutput[T]]: ...

    @abstractmethod
    def check_response(
        self, response: httpx2.Response, output: type[ScanValue]
    ) -> str | None: ...

    def usage_problem(self) -> str | None:
        if self.usage is None:
            return "Provider did not complete the response"
        return None

    async def generate[T: ScanValue](
        self,
        data: str,
        ids: list[str],
        task: str,
        output: type[T],
        *,
        output_limit: int | None = None,
    ) -> T:
        if logging.getLogger("openai._base_client").isEnabledFor(logging.DEBUG):
            raise ProviderFailure(
                "Disable provider SDK debug logging before sharing private context"
            )
        key = credential(self.target.token_env)
        sensitive = secrets()
        if any(s in data or s in task or s in self.selection.model for s in sensitive):
            raise ProviderFailure("Missing or unsafe provider credential")
        limits = UsageLimits(request_limit=1)
        failure = "Provider request failed or returned invalid output"
        sent = False

        async def before(request: httpx2.Request) -> None:
            nonlocal sent, failure
            if (
                sent
                or str(request.url) != self.target.endpoint + self.path
                or request.method != "POST"
                or json.loads(request.content).get("model") != self.selection.model
            ):
                raise ProviderFailure()
            # Both SDKs can read ambient OpenAI account metadata.
            request.headers.pop("OpenAI-Organization", None)
            request.headers.pop("OpenAI-Project", None)
            if self.stream:
                request.headers["Accept-Encoding"] = "identity"
            if request.headers.get("authorization") != f"Bearer {key}" or any(
                s.encode() in request.content
                or (s != key and any(s in v for v in request.headers.values()))
                for s in sensitive
            ):
                raise ProviderFailure()
            # Include the output schema and headroom for provider framing.
            if self.selection.provider == "openai":
                schema = json.loads(request.content)["text"]["format"]["schema"]
                if problem := schema_problem(schema):
                    failure = problem
                    raise ProviderFailure()
            room = self.context.room(
                estimate(request.content.decode()), self.context.stage_output
            )
            if room is not None and room < 0:
                failure = "Estimated stage input and response exceed the context limit"
                raise ProviderFailure()
            sent = True

        async def after(response: httpx2.Response) -> None:
            nonlocal failure
            if response.status_code != 200:
                failure = self.http.status_problem(response.status_code)
                if response.status_code in (400, 422):
                    await response.aread()
                    error = response.json().get("error") or {}
                    if error.get("code") == "context_length_exceeded":
                        failure = f"Provider context window exceeded (HTTP {response.status_code})"
                    elif error.get("code") in (
                        "invalid_json_schema",
                        "invalid_function_parameters",
                        "unsupported_response_format",
                    ) or str(error.get("param")).startswith(
                        ("tools", "text.format", "response_format")
                    ):
                        kind = (
                            "tool"
                            if self.selection.protocol == "beta-strict"
                            else "output"
                        )
                        failure = f"Provider rejected the {kind} schema (HTTP {response.status_code})"
                raise ProviderFailure()
            if self.stream:
                failure = "Provider stream interrupted or invalid"
                media = response.headers.get("content-type", "").partition(";")[0]
                if (
                    media.strip().lower() != "text/event-stream"
                    or response.headers.get("content-encoding", "identity")
                    != "identity"
                ):
                    raise ProviderFailure()
                return
            raw = await response.aread()
            if any(s.encode() in raw for s in sensitive):
                raise ProviderFailure()
            problem = self.check_response(response, output) or self.usage_problem()
            if problem:
                failure = problem
                raise ProviderFailure()

        try:
            async with httpx2.AsyncClient(
                transport=self.http,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx2.Timeout(60, read=self.read_timeout),
                event_hooks={"request": [before], "response": [after]},
            ) as http:
                model, settings, result_type = self.configure(http, key, ids, output)
                if output_limit is not None:
                    settings["max_tokens"] = output_limit
                    limits.output_tokens_limit = output_limit
                result = await _agent.run(
                    data,
                    model=model,
                    instructions=task,
                    output_type=result_type,
                    model_settings=with_reasoning_effort(
                        settings, self.reasoning_effort
                    ),
                    usage_limits=limits,
                    event_stream_handler=_drain if self.stream else None,
                )
                encoded = result.output.model_dump_json()
                if self.usage is None or any(
                    s in encoded or json.dumps(s, ensure_ascii=False)[1:-1] in encoded
                    for s in sensitive
                ):
                    raise ProviderFailure()
                if self.stream and not self.stream.complete:
                    raise ProviderFailure()
                return result.output
        except RejectedOutput:
            raise
        except (ModelRequestTimeout, ModelTimeoutError) as exc:
            problem = "Provider request timed out"
            if self.stream:
                problem = self.stream.timeout_problem(
                    deadline=isinstance(exc, ModelRequestTimeout)
                )
            raise ProviderFailure(problem) from None
        except OutputRetriesExceeded as exc:
            if (
                self.usage is not None
                and exc.last_cause == "validation_error"
                and (not self.stream or self.stream.complete)
            ):
                raise RejectedOutput(OutputRule.SCHEMA) from None
            raise ProviderFailure(
                "Provider returned no usable structured output"
            ) from None
        except Exception:  # noqa: BLE001 - never propagate SDK headers or response bodies
            # The SDK wraps exceptions from HTTP response hooks.
            if self.stream and self.stream.problem:
                failure = self.stream.problem
            raise ProviderFailure(failure) from None
