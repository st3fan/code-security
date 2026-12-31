"""One SDK dispatch per reserved attempt, with provider-specific wire checks."""

import json
import logging
import os
from abc import ABC, abstractmethod
from collections.abc import AsyncIterable, Mapping
from copy import deepcopy
from dataclasses import replace
from typing import TYPE_CHECKING

import httpx2
from pydantic import ValidationError
from pydantic_ai import (
    Agent,
    AgentStreamEvent,
    NativeOutput,
    RunContext,
    ToolOutput,
    UsageLimits,
)
from pydantic_ai.exceptions import (
    ModelRequestTimeout,
    ModelTimeoutError,
    OutputRetriesExceeded,
)
from pydantic_ai.messages import ModelResponse
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModelSettings
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ObjectJsonSchema

from codesec.debug import Capture, Part, capture, development
from codesec.domain import (
    TRUSTED_TARGETS,
    HostedProtocol,
    ModelSelection,
    ProviderTarget,
    ReasoningEffort,
    ScanValue,
    supported_model,
)
from codesec.projects import ProviderFailure, ReviewBudget, Usage
from codesec.provider_http import ProviderHTTP
from codesec.review import OutputRule, RejectedOutput
from codesec.reviewer_v1.reading import Move, ReadingIssue, reading_issue
from codesec.reviewer_v4.context import Context, estimate, schema_problem

if TYPE_CHECKING:
    from codesec.homelab import HomelabStream

_TOKEN_NAMES = frozenset(target.token_env for target in TRUSTED_TARGETS.values())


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
        for field in (*_TOKEN_NAMES, "CODESEC_GITHUB_TOKEN", "CWE_MCP_BEARER_TOKEN")
        if (value := os.getenv(field)) and value.strip()
    )


def credential(token_env: str) -> str:
    # Never resolve an arbitrary catalog field, even for a discovery request.
    key = os.getenv(token_env, "") if token_env in _TOKEN_NAMES else ""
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
    properties = schema["properties"]
    no_pairs = "assignments" in properties and len(ids) < 2
    for field in ("ratings", "assignments", "recommendations"):
        if field not in properties:
            continue
        item = (
            {"type": "null"} if no_pairs else properties[field]["additionalProperties"]
        )
        properties[field] = {
            "type": "object",
            # SDK schema transforms consume nested keys such as anyOf in place.
            "properties": {key: deepcopy(item) for key in ids},
            "required": ids,
            "additionalProperties": False,
        }
    if "Identifier" in schema.get("$defs", {}) and ids:
        schema["$defs"]["Identifier"] = {"type": "string", "enum": ids}
    if not ids or no_pairs:
        for name, prop in properties.items():
            # The reader can open a question before it has any evidence.
            if name != "edits" and prop.get("type") == "array":
                prop["maxItems"] = 0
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
    # Close the dynamic maps before the SDK enforces strict object schemas.
    schema = stage_schema(output.json_schema, ids)
    return replace(params, output_object=replace(output, json_schema=schema))


class ProviderCall(ABC):
    default_selection: ModelSelection | None = None
    context: Context | None = None
    protocol: HostedProtocol
    path: str
    output_instructions: Mapping[type[ScanValue], str] = {}

    @property
    def read_timeout(self) -> float:
        return 60

    def __init__(
        self,
        budget: ReviewBudget,
        transport: httpx2.AsyncBaseTransport | None,
        *,
        selection: ModelSelection | None = None,
        target: ProviderTarget | None = None,
        reasoning_effort: ReasoningEffort = None,
    ) -> None:
        selection = selection or self.default_selection
        if (
            selection is None
            or selection.protocol != self.protocol
            or selection != supported_model(selection.provider, selection.model)
            or (target is None and selection != self.default_selection)
        ):
            raise ProviderFailure("Unsupported hosted model selection")
        self.selection = selection
        self.reasoning_effort = reasoning_effort
        self.target = TRUSTED_TARGETS[selection.provider]
        self.legacy = target is None
        if target is not None and target != self.target:
            raise ProviderFailure("Hosted model configuration mismatch")
        self.budget = budget
        self.stream: HomelabStream | None = None
        self.usage: Usage | None = None
        self.reading_issue: ReadingIssue | None = None
        self.captures: dict[Part, Capture] = {}
        self.http = ProviderHTTP(
            transport,
            provider=selection.provider,
            retry=budget == "development",
            secrets=secrets(),
        )

    @abstractmethod
    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[Model, ModelSettings, ToolOutput[T] | NativeOutput[T]]: ...

    @abstractmethod
    def check_response(
        self, response: httpx2.Response, output: type[ScanValue]
    ) -> str | ReadingIssue | None: ...

    def usage_problem(self) -> str | None:
        if self.usage is None:
            return "Provider did not complete the response"
        if self.budget != "development" and (
            self.usage.prompt_tokens > self.budget.input_tokens
            or self.usage.completion_tokens > self.budget.output_tokens
        ):
            return "Provider token limit reached"
        return None

    def check_configuration(self, selected: ModelSelection) -> str:
        suffix = self.selection.provider.upper()
        if selected != self.selection or (
            self.legacy
            and (
                os.getenv(f"LLM_BASE_URL_{suffix}") != self.target.endpoint
                or os.getenv(f"LLM_MODEL_{suffix}") != self.selection.model
            )
        ):
            raise ProviderFailure("Hosted model configuration mismatch")
        return credential(self.target.token_env)

    async def generate[T: ScanValue](
        self,
        agent: Agent[None, str],
        data: str,
        ids: list[str],
        task: str,
        output: type[T],
        *,
        selected: ModelSelection,
        private: bool = False,
        output_limit: int | None = None,
    ) -> T:
        if private and logging.getLogger("openai._base_client").isEnabledFor(
            logging.DEBUG
        ):
            raise ProviderFailure(
                "Disable provider SDK debug logging before sharing private context"
            )
        record = not private and development()
        key = self.check_configuration(selected)
        sensitive = secrets()
        if instruction := self.output_instructions.get(output):
            task += " " + instruction
        if any(s in data or s in task or s in self.selection.model for s in sensitive):
            raise ProviderFailure("Missing or unsafe provider credential")
        budget = self.budget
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
            if (
                budget != "development"
                and len(request.content) + 1024 > budget.input_tokens
            ):
                failure = "Provider input budget exceeded"
                raise ProviderFailure()
            if self.context:
                if selected.provider == "openai":
                    schema = json.loads(request.content)["text"]["format"]["schema"]
                    if problem := schema_problem(schema):
                        failure = problem
                        raise ProviderFailure()
                room = self.context.room(
                    estimate(request.content.decode()), self.context.stage_output
                )
                if room is not None and room < 0:
                    failure = (
                        "Estimated stage input and response exceed the context limit"
                    )
                    raise ProviderFailure()
            if record:
                self.captures["prompt"] = capture(request.content, sensitive)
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
            if record:
                self.captures["response"] = capture(raw, sensitive)
            problem = self.check_response(response, output)
            if problem is None or isinstance(problem, ReadingIssue):
                problem = self.usage_problem() or problem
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
                if budget != "development":
                    settings["max_tokens"] = budget.output_tokens
                    limits.input_tokens_limit = budget.input_tokens
                    limits.output_tokens_limit = budget.output_tokens
                elif output_limit is not None:
                    settings["max_tokens"] = output_limit
                    limits.output_tokens_limit = output_limit
                result = await agent.run(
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
                if self.stream:
                    if not self.stream.complete:
                        raise ProviderFailure()
                    if record:
                        self.captures["response"] = capture(encoded.encode(), sensitive)
                return result.output
        except RejectedOutput as exc:
            if issubclass(output, Move) and exc.rule == OutputRule.SCHEMA:
                self.reading_issue = ReadingIssue.JSON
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
                if record and self.stream and exc.conversation:
                    # The SDK separates assistant text from thinking and SSE metadata.
                    response = exc.conversation.messages[-1]
                    if (
                        isinstance(response, ModelResponse)
                        and response.state == "complete"
                        and response.text
                    ):
                        self.captures["response"] = capture(
                            response.text.encode(), sensitive
                        )
                if issubclass(output, Move):
                    cause = exc.__cause__
                    while cause is not None and not isinstance(cause, ValidationError):
                        cause = cause.__cause__
                    self.reading_issue = (
                        reading_issue(cause)
                        if cause is not None
                        else ReadingIssue.SCHEMA
                    )
                raise RejectedOutput(OutputRule.SCHEMA) from None
            raise ProviderFailure(
                "Provider returned no usable structured output"
            ) from None
        except Exception:  # noqa: BLE001 - never propagate SDK headers or response bodies
            # The SDK wraps exceptions from HTTP response hooks.
            if isinstance(failure, ReadingIssue):
                self.reading_issue = failure
                raise RejectedOutput(OutputRule.SCHEMA) from None
            if self.stream and self.stream.problem:
                failure = self.stream.problem
            raise ProviderFailure(failure) from None
