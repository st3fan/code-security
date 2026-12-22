"""One strict output tool call. No client, credential or raw error leaves here."""

import os
from dataclasses import replace

import httpx2
from pydantic_ai import Agent, ToolOutput, UsageLimits
from pydantic_ai.exceptions import OutputRetriesExceeded
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.deepseek import DeepSeekChatModel
from pydantic_ai.providers.deepseek import DeepSeekModelProfile, DeepSeekProvider
from pydantic_ai.settings import ModelSettings, ToolOrOutput

from codesec.domain import DEEPSEEK_FLASH, ScanValue
from codesec.inference import ProviderFailure, stage_schema
from codesec.projects import ReviewBudget, Usage
from codesec.review import OutputRule, RejectedOutput

ENDPOINT = "https://api.deepseek.com"
BETA = ENDPOINT + "/beta"


class _StageModel(DeepSeekChatModel):
    def __init__(self, provider: DeepSeekProvider, ids: list[str]) -> None:
        profile = DeepSeekModelProfile(
            openai_chat_thinking_false_body={"thinking": {"type": "disabled"}}
        )
        super().__init__(DEEPSEEK_FLASH.model, provider=provider, profile=profile)
        self.ids = ids

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        params = super().customize_request_parameters(model_request_parameters)
        if (
            len(params.output_tools) != 1
            or params.function_tools
            or params.native_tools
        ):
            raise ProviderFailure("Expected exactly one output tool")
        output = params.output_tools[0]
        schema = stage_schema(output.parameters_json_schema, self.ids)
        return replace(
            params, output_tools=[replace(output, parameters_json_schema=schema)]
        )


class DeepSeekCall:
    def __init__(
        self, budget: ReviewBudget, transport: httpx2.AsyncBaseTransport | None
    ) -> None:
        self.budget = budget
        self.transport = transport
        self.usage: Usage | None = None

    async def generate[T: ScanValue](
        self,
        agent: Agent[None, str],
        data: str,
        ids: list[str],
        task: str,
        output: type[T],
    ) -> T:
        if (
            os.getenv("LLM_BASE_URL") != ENDPOINT
            or os.getenv("LLM_PROVIDER") != DEEPSEEK_FLASH.provider
            or os.getenv("LLM_MODEL") != DEEPSEEK_FLASH.model
        ):
            raise ProviderFailure("Hosted model configuration mismatch")
        key = os.getenv("LLM_API_KEY")
        if not key or not key.strip() or key in data:
            raise ProviderFailure("Missing or unsafe provider credential")
        budget = self.budget
        name = output.__name__
        settings: ModelSettings = {
            "thinking": False,
            # A list of all tool names becomes the generic choice "required".
            # Output-only selection forces this specific name on the wire.
            "tool_choice": ToolOrOutput(function_tools=[]),
            "parallel_tool_calls": False,
        }
        # Each durable attempt owns exactly one SDK dispatch in either mode.
        limits = UsageLimits(request_limit=1)
        if budget != "development":
            settings["max_tokens"] = budget.output_tokens
            limits.input_tokens_limit = budget.input_tokens
            limits.output_tokens_limit = budget.output_tokens
        failure = "Provider request failed or returned invalid output"
        sent = False

        async def before(request: httpx2.Request) -> None:
            nonlocal sent, failure
            if sent or str(request.url) != BETA + "/chat/completions":
                raise ProviderFailure()
            # The OpenAI client also reads ambient account metadata. It does
            # not belong on a request to a different provider.
            request.headers.pop("OpenAI-Organization", None)
            request.headers.pop("OpenAI-Project", None)
            if key.encode() in request.content:
                raise ProviderFailure()
            # Count the serialized input AND output schema conservatively, with
            # headroom for provider framing. Check reported usage as well.
            if (
                budget != "development"
                and len(request.content) + 1024 > budget.input_tokens
            ):
                failure = "Provider input budget exceeded"
                raise ProviderFailure()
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
                    ) or str(error.get("param")).startswith("tools"):
                        failure = "Provider rejected the tool schema (HTTP 400)"
                raise ProviderFailure()
            raw = await response.aread()
            if key.encode() in raw:
                raise ProviderFailure()
            body = response.json()
            if body.get("usage") is not None:
                self.usage = Usage.model_validate(body["usage"], strict=True)
            if body["model"] != DEEPSEEK_FLASH.model:
                failure = "Unexpected provider model"
                raise ProviderFailure()
            if body.get("error") or len(body["choices"]) != 1:
                failure = "Expected one provider choice"
                raise ProviderFailure()
            choice = body["choices"][0]
            reason = choice["finish_reason"]
            message = choice.get("message") or {}
            if reason == "content_filter" or message.get("refusal"):
                failure = "Provider refused the request"
                raise ProviderFailure()
            if reason == "length" or (
                budget != "development"
                and self.usage is not None
                and (
                    self.usage.prompt_tokens > budget.input_tokens
                    or self.usage.completion_tokens > budget.output_tokens
                )
            ):
                failure = "Provider token limit reached"
                raise ProviderFailure()
            if reason != "tool_calls" or self.usage is None:
                failure = "Provider did not complete the response"
                raise ProviderFailure()
            match message.get("tool_calls"):
                case [
                    {
                        "type": "function",
                        "id": str(call_id),
                        "function": {"name": tool_name, "arguments": str()},
                    }
                ] if (
                    call_id.strip()
                    and tool_name == name
                    and message.get("role") == "assistant"
                    and message.get("content") in (None, "")
                    and not message.get("server_tool_calls")
                    and not message.get("function_call")
                ):
                    return
            failure = "Expected one named output tool call"
            raise ProviderFailure()

        try:
            async with httpx2.AsyncClient(
                transport=self.transport,
                trust_env=False,
                follow_redirects=False,
                timeout=60,
                event_hooks={"request": [before], "response": [after]},
            ) as http:
                provider = DeepSeekProvider(
                    api_key=key, base_url=BETA, http_client=http
                )
                provider.client.max_retries = 0
                result = await agent.run(
                    data,
                    model=_StageModel(provider, ids),
                    instructions=task,
                    output_type=ToolOutput(output, name=name, strict=True),
                    model_settings=settings,
                    usage_limits=limits,
                )
                if self.usage is None or key in result.output.model_dump_json():
                    raise ProviderFailure()
                return result.output
        except RejectedOutput:
            raise
        except OutputRetriesExceeded as exc:
            if self.usage is not None and exc.last_cause == "validation_error":
                raise RejectedOutput(OutputRule.SCHEMA) from None
            raise ProviderFailure(
                "Provider returned no usable structured output"
            ) from None
        except Exception:  # noqa: BLE001 - never propagate SDK headers or response bodies
            raise ProviderFailure(failure) from None
