"""One checked HTTP dispatch per tool Agent model node, never a stage or DEBUG capture."""

import json
import logging
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx2
from openai._streaming import ServerSentEvent
from pydantic_ai.exceptions import ModelRequestTimeout, ModelTimeoutError
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.deepseek import DeepSeekChatModel
from pydantic_ai.models.openai import (
    OpenAIChatModel,
    OpenAIResponsesModel,
    OpenAIResponsesModelSettings,
)
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.profiles.openai import OpenAIModelProfile
from pydantic_ai.providers.deepseek import DeepSeekModelProfile, DeepSeekProvider
from pydantic_ai.providers.openai import OpenAIProvider
from pydantic_ai.settings import ModelSettings

from codesec.chat import HOMELAB_REQUEST_TIMEOUT, _KimiSchema
from codesec.domain import ScanValue
from codesec.homelab import HomelabClient, HomelabStream
from codesec.pricing import chat_usage, deepseek_usage, sol_usage
from codesec.projects import ProjectJob, ProviderFailure, Usage
from codesec.provider import credential, secrets, with_reasoning_effort
from codesec.provider_http import ProviderHTTP, provider_json
from codesec.review import OutputRule, RejectedOutput

type _Calls = list[tuple[str, str, str]]
type Preflight = Callable[[str, dict[str, object], int | None], tuple[int, str | None]]


def _object(raw: str) -> dict[str, object]:
    # Check decoded strings as well as bytes, including the nested arguments JSON.
    sensitive = secrets()
    body = provider_json(raw)
    decoded = json.dumps(body, ensure_ascii=False, allow_nan=False)
    if not isinstance(body, dict) or any(
        s in raw or json.dumps(s, ensure_ascii=False)[1:-1] in decoded
        for s in sensitive
    ):
        raise ProviderFailure()
    return body


def _responses_calls(body: dict[str, object]) -> _Calls | str:
    if body.get("status") != "completed" or body.get("incomplete_details"):
        return "Provider did not complete the response"
    output = body.get("output")
    if not isinstance(output, list):
        return "Provider returned no output list"
    calls: _Calls = []
    for item in output:
        match item:
            case {"type": "reasoning"}:
                continue
            case {
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": list(parts),
            } if parts:
                for part in parts:
                    match part:
                        case {"type": "output_text", "text": str()}:
                            continue
                        case {"type": "refusal"}:
                            return "Provider refused the tool request"
                        case _:
                            return "Provider returned malformed assistant content"
            case {
                "type": "function_call",
                "status": "completed",
                "call_id": str(call_id),
                "name": str(name),
                "arguments": str(arguments),
            }:
                calls.append((call_id, name, arguments))
            case _:
                return "Expected completed function calls in provider output"
    return calls


def _chat_finish(finish: object, *, has_calls: bool) -> str | None:
    # Only counts and known protocol values may reach the saved failure message.
    if finish not in (
        "tool_calls",
        "stop",
        "length",
        "content_filter",
        "function_call",
    ):
        finish = "unknown"
    if not has_calls:
        return f"Provider returned 0 tool calls (finish_reason={finish})"
    if finish != "tool_calls":
        return f"Expected finish_reason=tool_calls, received finish_reason={finish}"
    return None


def _chat_calls(body: dict[str, object]) -> _Calls | str:
    match body.get("choices"):
        case [{"message": {"role": "assistant"} as message} as choice]:
            finish = choice.get("finish_reason")
        case _:
            return "Expected one assistant choice"
    if message.get("refusal"):
        return "Provider refused the tool request"
    if message.get("server_tool_calls") or message.get("function_call"):
        return "Provider returned an unsupported tool call format"
    calls = message.get("tool_calls")
    if calls is None:
        calls = []
    if not isinstance(calls, list):
        return "Provider returned a malformed tool_calls list"
    if problem := _chat_finish(finish, has_calls=bool(calls)):
        return problem
    if not isinstance(message.get("content"), str | None):
        return "Provider returned malformed assistant content"
    parsed: _Calls = []
    for call in calls:
        match call:
            case {
                "type": "function",
                "id": str(call_id),
                "function": {"name": str(name), "arguments": str(arguments)},
            }:
                parsed.append((call_id, name, arguments))
            case _:
                return "Provider returned a malformed function call"
    return parsed


def _context_error(body: object) -> bool:
    match body:
        case {"error": {"code": "context_length_exceeded" | "context_window_exceeded"}}:
            return True
        case {"error": {"message": str(message)}}:
            return "maximum context length" in message.lower()
        case _:
            return False


class _ToolStream(HomelabStream):
    """Check the wire identity of each call before the SDK can invent missing IDs."""

    def __init__(self, model: _ToolModel) -> None:
        super().__init__(model)
        self.ids: list[str] = []
        self._response_id: str | None = None

    def _check(self, event: ServerSentEvent) -> None:
        body = _object(event.data)
        if _context_error(body):
            self.problem = "Provider context window exceeded"
        choice = self._choice(body)
        response_id = body.get("id")
        if (
            not isinstance(response_id, str)
            or not response_id
            or self._response_id not in (None, response_id)
            or body.get("object") != "chat.completion.chunk"
            or "model" not in body
        ):
            raise ProviderFailure()
        self._response_id = response_id
        if choice is None or self.problem:
            return
        delta, reason = choice
        if delta.get("refusal"):
            self.problem = "Provider refused the tool request"
        elif delta.get("server_tool_calls") or delta.get("function_call") is not None:
            self.problem = "Provider returned an unsupported tool call format"
        elif not isinstance(delta.get("content"), str | None):
            self.problem = "Provider returned malformed assistant content"
        elif (calls := delta.get("tool_calls")) is not None:
            if not isinstance(calls, list):
                self.problem = "Provider returned a malformed tool_calls list"
            elif not all(self._fragment(call) for call in calls):
                self.problem = "Provider returned a malformed function call"
        self._content = bool(self.ids)
        if reason is not None and not self.problem:
            self.problem = _chat_finish(reason, has_calls=self._content)

    def _fragment(self, call: object) -> bool:
        match call:
            case {"index": index, "function": dict() as function} if type(
                index
            ) is int and 0 <= index <= len(self.ids):
                pass
            case _:
                return False
        if not isinstance(function.get("arguments"), str | None):
            return False
        if index == len(self.ids):
            call_id = call.get("id")
            if (
                not isinstance(call_id, str)
                or not call_id
                or call.get("type") != "function"
                or not isinstance(function.get("name"), str)
            ):
                return False
            self.ids.append(call_id)
            return True
        # Continuations can interleave, but cannot replace or rename a call.
        return (
            call.get("id") in (None, self.ids[index])
            and call.get("type") in (None, "function")
            and function.get("name") is None
            and isinstance(function.get("arguments"), str)
        )


class _ToolModel(WrapperModel):
    """One complete turn per reservation, even when the wire response streams."""

    def __init__(
        self,
        wrapped: Model,
        job: ProjectJob,
        url: str,
        http: ProviderHTTP,
        preflight: Preflight,
        single_output: type[ScanValue] | None,
        homelab: HomelabClient | None,
    ) -> None:
        super().__init__(wrapped)
        self.plan = job.plan
        self.selection = self.plan.selection
        self._homelab = homelab
        self.url = url
        self.http = http
        self._preflight = preflight
        self._single_output = single_output
        self.estimated_input: int | None = None
        self._last_prompt: int | None = None
        self.usage: Usage | None = None
        self._pending = False
        self._failure: str | OutputRule = ""
        self._names: set[str] = set()
        self._handoff = ""

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self.usage = None
        self.http.attempts.clear()
        params = model_request_parameters
        if params.native_tools or len(params.output_tools) != 1:
            raise ProviderFailure("Expected one output tool and no native tools")
        if self._single_output is not None and params.function_tools:
            raise ProviderFailure("Expected only the stage output tool")
        if logging.getLogger("openai._base_client").isEnabledFor(logging.DEBUG):
            raise ProviderFailure("Disable provider SDK debug logging for reviews")
        self._names = set(params.declared_tool_defs)
        self._handoff = params.output_tools[0].name
        self._pending = True
        self._failure = "Could not prepare the provider request"
        decoder = None
        try:
            if self._homelab is None:
                result = await self.wrapped.request(messages, model_settings, params)
            else:
                decoder = self._homelab.decoder = _ToolStream(self)
                # Never publish partial arguments to the Agent, even for parallel reads.
                async with self.wrapped.request_stream(
                    messages, model_settings, params
                ) as stream:
                    async for _ in stream:
                        pass
                    result = stream.get()
                if not decoder.complete or decoder.ids != [
                    c.tool_call_id for c in result.tool_calls
                ]:
                    raise ProviderFailure()
                for text in (result.text, result.thinking):
                    if text and any(secret in text for secret in self.http.secrets):
                        raise ProviderFailure()
                calls: _Calls = []
                for call in result.tool_calls:
                    if not isinstance(call.args, str):
                        raise ProviderFailure()
                    calls.append((call.tool_call_id, call.tool_name, call.args))
                self._check_calls(calls)
            if self.usage is not None and result.state == "complete":
                # The next reservation clears usage before the SDK runs.
                self._last_prompt = self.usage.prompt_tokens
                return result
        except Exception as exc:  # noqa: BLE001 - do not chain SDK headers or bodies
            if isinstance(exc, (ModelRequestTimeout, ModelTimeoutError)):
                self._failure = "Provider request timed out"
            elif decoder and decoder.problem:
                self._failure = decoder.problem
        finally:
            self._pending = False
        # The SDK wraps exceptions from the HTTP response hook.
        if isinstance(self._failure, OutputRule):
            raise RejectedOutput(self._failure)
        raise ProviderFailure(self._failure)

    async def before(self, request: httpx2.Request) -> None:
        self._failure = "Provider request failed local safety checks"
        self.plan.check_selection()
        key = credential(self.plan.target.token_env)
        sensitive = secrets()
        request.headers.pop("OpenAI-Organization", None)
        request.headers.pop("OpenAI-Project", None)
        request.headers.pop("Cookie", None)
        streaming = self._homelab is not None
        if streaming:
            request.headers["Accept-Encoding"] = "identity"
        if (
            not self._pending
            or request.method != "POST"
            or str(request.url) != self.url
            or request.headers.get("authorization") != f"Bearer {key}"
            or any(
                secret in value
                for name, value in request.headers.items()
                for secret in sensitive
                if name != "authorization" or secret != key
            )
        ):
            raise ProviderFailure()
        raw = request.content.decode()
        body = _object(raw)
        selection = self.plan.selection
        parallel = self._single_output is None
        if (
            body.get("model") != selection.model
            or body.get("stream", False) is not streaming
            or (streaming and body.get("stream_options") != {"include_usage": True})
            or body.get("previous_response_id")
            or body.get("conversation")
            or body.get("store", selection.provider == "openai") is not False
            or body.get("parallel_tool_calls") is not parallel
        ):
            raise ProviderFailure()
        previous, self._last_prompt = self._last_prompt, None
        self.estimated_input, problem = self._preflight(raw, body, previous)
        if problem:
            self._failure = problem
            raise ProviderFailure()
        self._pending = False
        self._failure = "Provider request failed before receiving a response"

    async def after(self, response: httpx2.Response) -> None:
        if response.status_code != 200:
            self._failure = self.http.status_problem(response.status_code)
            if response.status_code in (400, 422):
                await response.aread()
                if _context_error(response.json()):
                    self._failure = f"Provider context window exceeded (HTTP {response.status_code})"
            raise ProviderFailure()
        if self._homelab is not None:
            self._failure = "Provider stream interrupted or invalid"
            HomelabStream.check_headers(response)
            return
        self._failure = "Could not read the provider response"
        raw = await response.aread()
        self._failure = "Provider returned invalid or unsafe JSON"
        body = _object(raw.decode())
        selection = self.plan.selection
        matched = body.get("model") == selection.model
        context_error = _context_error(body)
        self._failure = (
            "Provider context window exceeded"
            if context_error
            else "Provider returned missing or invalid token usage"
        )
        usage = body.get("usage")
        if not isinstance(usage, dict):
            raise ProviderFailure()
        # Retain billable usage even when the response cannot be acted on.
        if selection.provider == "openai":
            self.usage = sol_usage(usage, body.get("service_tier") if matched else None)
        elif selection.provider == "deepseek":
            self.usage = deepseek_usage(
                usage, body.get("created") if matched else None, selection
            )
        else:
            default_ttl = (
                response.headers.get("Msh-Usage-Cache-Write-Tokens-1h", "0") == "0"
            )
            self.usage = chat_usage(
                usage, selection if matched and default_ttl else None
            )
        if context_error:
            raise ProviderFailure()
        if not matched:
            self._failure = "Unexpected provider model"
            raise ProviderFailure()
        if body.get("error"):
            self._failure = "Provider returned an error in an HTTP 200 response"
            raise ProviderFailure()
        calls = (
            _responses_calls(body)
            if selection.provider == "openai"
            else _chat_calls(body)
        )
        if isinstance(calls, str):
            self._failure = calls
            raise ProviderFailure()
        self._check_calls(calls)

    def _check_calls(self, calls: _Calls) -> None:
        if not calls:
            self._failure = "Provider returned 0 tool calls"
            raise ProviderFailure()
        # Validate the entire envelope before Pydantic AI dispatches any tool.
        ids: set[str] = set()
        remaining = 128 * 1024
        for call_id, name, arguments in calls:
            if not call_id.strip() or call_id in ids:
                self._failure = "Provider returned an empty or duplicate tool call ID"
                raise ProviderFailure()
            ids.add(call_id)
            if name not in self._names:
                self._failure = "Provider requested an unknown tool"
                raise ProviderFailure()
            if (
                self._single_output is None
                and name == self._handoff
                and len(calls) != 1
            ):
                self._failure = "The final handoff must be the only call in its turn"
                raise ProviderFailure()
            self._failure = "Tool arguments are not a safe, valid JSON object"
            remaining -= len(arguments.encode())
            if remaining < 0:
                self._failure = "Combined tool arguments exceed 128 KiB"
                raise ProviderFailure()
            _object(arguments)
        if self._single_output is not None and len(calls) > 1:
            # Only the count may be wrong. Never let the Agent pick a winner.
            self._failure = "Tool arguments do not match the output schema"
            for _, _, arguments in calls:
                self._single_output.model_validate_json(
                    arguments, strict=True, by_name=False
                )
            self._failure = OutputRule.MULTIPLE_CALLS
            raise ProviderFailure()
        self._failure = "Provider SDK could not process the validated tool response"


@dataclass(frozen=True)
class Connection:
    model: _ToolModel
    settings: ModelSettings

    @property
    def usage(self) -> Usage | None:
        return self.model.usage


@asynccontextmanager
async def connection(
    job: ProjectJob,
    transport: httpx2.AsyncBaseTransport | None,
    *,
    preflight: Preflight,
    single_output: type[ScanValue] | None = None,
) -> AsyncGenerator[Connection]:
    job.plan.check_selection()
    selection = job.plan.selection
    target = job.plan.target
    key = credential(target.token_env)
    if any(secret in selection.model for secret in secrets()):
        raise ProviderFailure("Missing or unsafe provider credential")
    timeout = 60 if selection.provider == "deepseek" else 300
    if selection.provider == "kimi" and selection.model in (
        "kimi-k3.1-pro",
        "kimi-k3.2-flash",
    ):
        timeout = 900
    settings: ModelSettings = {
        "parallel_tool_calls": single_output is None,
        "request_timeout": HOMELAB_REQUEST_TIMEOUT
        if selection.provider == "homelab"
        else timeout,
    }
    # A per-request override makes the SDK copy the client without its decoder.
    # HomelabClient already disables SDK retries at construction.
    if selection.provider != "homelab":
        settings["max_retries"] = 0
    checked = ProviderHTTP(
        transport, provider=selection.provider, retry=True, secrets=secrets()
    )
    async with httpx2.AsyncClient(
        transport=checked,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx2.Timeout(60, read=timeout),
    ) as http:
        homelab = None
        path = "/chat/completions"
        if selection.protocol == "beta-strict":
            path = "/beta/chat/completions"
            deepseek = DeepSeekProvider(
                api_key=key, base_url=target.endpoint + "/beta", http_client=http
            )
            deepseek.client.max_retries = 0
            settings["thinking"] = False
            wrapped = DeepSeekChatModel(
                selection.model,
                provider=deepseek,
                profile=DeepSeekModelProfile(
                    openai_chat_thinking_false_body={"thinking": {"type": "disabled"}}
                ),
            )
        else:
            if selection.provider == "homelab":
                homelab = HomelabClient(http, key, target.endpoint)
                provider = OpenAIProvider(openai_client=homelab)
            else:
                provider = OpenAIProvider(
                    api_key=key, base_url=target.endpoint, http_client=http
                )
                provider.client.max_retries = 0
            if selection.protocol == "responses-strict":
                path = "/responses"
                settings = OpenAIResponsesModelSettings(**settings, openai_store=False)
                wrapped = OpenAIResponsesModel(selection.model, provider=provider)
            else:
                wrapped = OpenAIChatModel(
                    selection.model,
                    provider=provider,
                    profile=OpenAIModelProfile(
                        json_schema_transformer=_KimiSchema
                        if selection.provider == "kimi"
                        else None,
                    ),
                )
        model = _ToolModel(
            wrapped,
            job,
            target.endpoint + path,
            checked,
            preflight,
            single_output,
            homelab,
        )
        http.event_hooks["request"].append(model.before)
        http.event_hooks["response"].append(model.after)
        yield Connection(
            model,
            with_reasoning_effort(settings, job.plan.request.config.reasoning_effort),
        )
