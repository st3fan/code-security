"""DeepSeek Flash and V4 Pro with one named strict output tool."""

from dataclasses import replace

import httpx2
from pydantic_ai import ToolOutput
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.deepseek import DeepSeekChatModel
from pydantic_ai.providers.deepseek import DeepSeekModelProfile, DeepSeekProvider
from pydantic_ai.settings import ModelSettings, ToolOrOutput

from codesec.domain import DEEPSEEK_FLASH, TRUSTED_TARGETS, ScanValue
from codesec.pricing import deepseek_usage
from codesec.projects import ProviderFailure
from codesec.provider import ProviderCall, stage_schema


class _StageModel(DeepSeekChatModel):
    def __init__(self, model: str, provider: DeepSeekProvider, ids: list[str]) -> None:
        profile = DeepSeekModelProfile(
            openai_chat_thinking_false_body={"thinking": {"type": "disabled"}}
        )
        super().__init__(model, provider=provider, profile=profile)
        self.ids = ids

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        # Strict mode replaces the rating map's value schema with false.
        # Bind the approved IDs while the original $ref is still available.
        params = model_request_parameters
        if (
            len(params.output_tools) != 1
            or params.function_tools
            or params.native_tools
        ):
            raise ProviderFailure("Expected exactly one output tool")
        output = params.output_tools[0]
        schema = stage_schema(output.parameters_json_schema, self.ids)
        return super().customize_request_parameters(
            replace(
                params, output_tools=[replace(output, parameters_json_schema=schema)]
            )
        )


class DeepSeekCall(ProviderCall):
    default_selection = DEEPSEEK_FLASH
    protocol = DEEPSEEK_FLASH.protocol
    path = "/beta/chat/completions"
    base_url = TRUSTED_TARGETS[DEEPSEEK_FLASH.provider].endpoint
    endpoint = base_url + path

    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[DeepSeekChatModel, ModelSettings, ToolOutput[T]]:
        provider = DeepSeekProvider(
            api_key=key, base_url=self.target.endpoint + "/beta", http_client=http
        )
        provider.client.max_retries = 0
        settings: ModelSettings = {
            "thinking": False,
            # Output-only selection forces this specific name on the wire.
            "tool_choice": ToolOrOutput(function_tools=[]),
            "parallel_tool_calls": False,
        }
        return (
            _StageModel(self.selection.model, provider, ids),
            settings,
            ToolOutput(output, name=output.__name__, strict=True),
        )

    def check_response(self, response: httpx2.Response, name: str) -> str | None:
        body = response.json()
        if body.get("usage") is not None:
            created = (
                body.get("created")
                if body.get("model") == self.selection.model
                else None
            )
            self.usage = deepseek_usage(body["usage"], created, self.selection)
        if body["model"] != self.selection.model:
            return "Unexpected provider model"
        if body.get("error") or len(body["choices"]) != 1:
            return "Expected one provider choice"
        choice = body["choices"][0]
        reason = choice["finish_reason"]
        message = choice.get("message") or {}
        if reason == "content_filter" or message.get("refusal"):
            return "Provider refused the request"
        if reason == "length":
            return "Provider token limit reached"
        if reason != "tool_calls":
            return "Provider did not complete the response"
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
                return None
        return "Expected one named output tool call"
