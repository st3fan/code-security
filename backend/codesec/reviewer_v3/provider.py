"""One checked HTTP dispatch per V3 Agent model node, never a stage or DEBUG capture."""

import json
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx2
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
from codesec.pricing import chat_usage, deepseek_usage, sol_usage
from codesec.projects import ProjectJob, ProviderFailure, Usage
from codesec.provider import credential, secrets
from codesec.reviewer_v3.session import ROUTE


def _object(raw: str) -> dict[str, object]:
    # Check decoded strings as well as bytes, including the nested arguments JSON.
    sensitive = secrets()

    def distinct(pairs: list[tuple[str, object]]) -> dict[str, object]:
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ProviderFailure()
        return fields

    body = json.loads(raw, object_pairs_hook=distinct)
    decoded = json.dumps(body, ensure_ascii=False, allow_nan=False)
    if not isinstance(body, dict) or any(
        s in raw or json.dumps(s, ensure_ascii=False)[1:-1] in decoded
        for s in sensitive
    ):
        raise ProviderFailure()
    return body


def _responses_call(body: dict[str, object]) -> tuple[str, str, str]:
    if body.get("status") != "completed" or body.get("incomplete_details"):
        raise ProviderFailure()
    output = body.get("output")
    if not isinstance(output, list):
        raise ProviderFailure()
    calls = [item for item in output if item["type"] != "reasoning"]
    match calls:
        case [
            {
                "type": "function_call",
                "status": "completed",
                "call_id": str(call_id),
                "name": str(name),
                "arguments": str(arguments),
            }
        ]:
            return call_id, name, arguments
    raise ProviderFailure()


def _chat_call(body: dict[str, object]) -> tuple[str, str, str]:
    match body.get("choices"):
        case [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "type": "function",
                            "id": str(call_id),
                            "function": {
                                "name": str(name),
                                "arguments": str(arguments),
                            },
                        }
                    ],
                } as message,
            }
        ] if (
            message.get("content") in (None, "")
            and not message.get("refusal")
            and not message.get("server_tool_calls")
            and not message.get("function_call")
        ):
            return call_id, name, arguments
    raise ProviderFailure()


class _ToolModel(WrapperModel):
    """Only request() opens the gate. Streaming and hidden resends have no reservation."""

    def __init__(self, wrapped: Model, job: ProjectJob, url: str) -> None:
        super().__init__(wrapped)
        self.plan = job.plan
        self.url = url
        self.usage: Usage | None = None
        self._pending = False
        self._failure = ""
        self._names: set[str] = set()

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self.usage = None
        params = model_request_parameters
        if params.native_tools or len(params.output_tools) != 1:
            raise ProviderFailure("V3 requires one output tool and no native tools")
        if logging.getLogger("openai._base_client").isEnabledFor(logging.DEBUG):
            raise ProviderFailure("Disable provider SDK debug logging for V3")
        self._names = set(params.tool_defs)
        self._pending = True
        self._failure = "Provider request failed or returned invalid tool output"
        try:
            result = await self.wrapped.request(messages, model_settings, params)
            if self.usage is not None and result.state == "complete":
                return result
        except Exception as exc:  # noqa: BLE001 - do not chain SDK headers or bodies
            if isinstance(exc, (ModelRequestTimeout, ModelTimeoutError)):
                self._failure = "Provider request timed out"
        finally:
            self._pending = False
        raise ProviderFailure(self._failure)

    async def before(self, request: httpx2.Request) -> None:
        self.plan.check_selection()
        key = credential(self.plan.target.token_env)
        sensitive = secrets()
        request.headers.pop("OpenAI-Organization", None)
        request.headers.pop("OpenAI-Project", None)
        request.headers.pop("Cookie", None)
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
        body = _object(request.content.decode())
        selection = self.plan.selection
        if (
            body.get("model") != selection.model
            or body.get("stream")
            or body.get("previous_response_id")
            or body.get("conversation")
            or body.get("store", selection.provider == "openai") is not False
            or body.get("parallel_tool_calls") is not False
        ):
            raise ProviderFailure()
        self._pending = False

    async def after(self, response: httpx2.Response) -> None:
        if response.status_code != 200:
            self._failure = f"Provider returned HTTP {response.status_code}"
            raise ProviderFailure()
        body = _object((await response.aread()).decode())
        selection = self.plan.selection
        matched = body.get("model") == selection.model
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
        if not matched:
            self._failure = "Unexpected provider model"
            raise ProviderFailure()
        if body.get("error"):
            raise ProviderFailure()
        call_id, name, arguments = (
            _responses_call(body)
            if selection.provider == "openai"
            else _chat_call(body)
        )
        if (
            not call_id.strip()
            or name not in self._names
            or len(arguments.encode()) > 128 * 1024
        ):
            raise ProviderFailure()
        _object(arguments)  # Typed validation and corrections belong to the Agent.


@dataclass(frozen=True)
class Connection:
    model: _ToolModel
    settings: ModelSettings

    @property
    def usage(self) -> Usage | None:
        return self.model.usage


@asynccontextmanager
async def connection(
    job: ProjectJob, transport: httpx2.AsyncBaseTransport | None
) -> AsyncGenerator[Connection]:
    if (
        not isinstance(job, ProjectJob)
        or job.plan.budget != "development"
        or job.plan.engine != ROUTE
    ):
        raise ProviderFailure("V3 requires a development project approval")
    job.plan.check_selection()
    selection = job.plan.selection
    target = job.plan.target
    key = credential(target.token_env)
    if any(secret in selection.model for secret in secrets()):
        raise ProviderFailure("Missing or unsafe provider credential")
    timeout = 60 if selection.provider == "deepseek" else 300
    if selection.provider == "kimi" and selection.model == "kimi-k3.1-pro":
        timeout = 900
    settings: ModelSettings = {
        "parallel_tool_calls": False,
        "max_retries": 0,
        "request_timeout": HOMELAB_REQUEST_TIMEOUT
        if selection.provider == "homelab"
        else timeout,
    }
    async with httpx2.AsyncClient(
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx2.Timeout(60, read=timeout),
    ) as http:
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
            provider = OpenAIProvider(
                api_key=key, base_url=target.endpoint, http_client=http
            )
            provider.client.max_retries = 0
            if selection.protocol == "responses-strict":
                path = "/responses"
                settings = OpenAIResponsesModelSettings(**settings, openai_store=False)
                wrapped = OpenAIResponsesModel(selection.model, provider=provider)
            else:
                # V3 consumes complete function calls, not Homelab's stage text stream.
                wrapped = OpenAIChatModel(
                    selection.model,
                    provider=provider,
                    profile=OpenAIModelProfile(
                        json_schema_transformer=_KimiSchema
                        if selection.provider == "kimi"
                        else None,
                    ),
                )
        model = _ToolModel(wrapped, job, target.endpoint + path)
        http.event_hooks["request"].append(model.before)
        http.event_hooks["response"].append(model.after)
        yield Connection(model, settings)
