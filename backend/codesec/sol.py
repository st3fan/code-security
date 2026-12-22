"""OpenAI Sol via stateless Responses with a strict native JSON schema."""

from dataclasses import replace

import httpx2
from pydantic_ai import NativeOutput
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIResponsesModel, OpenAIResponsesModelSettings
from pydantic_ai.providers.openai import OpenAIProvider

from codesec.domain import OPENAI_SOL, ScanValue
from codesec.projects import ProviderFailure, Usage
from codesec.provider import ProviderCall, stage_schema

ORIGIN = "https://api.openai.com/v1"


class _StageModel(OpenAIResponsesModel):
    def __init__(self, provider: OpenAIProvider, ids: list[str]) -> None:
        super().__init__(OPENAI_SOL.model, provider=provider)
        self.ids = ids

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        params = model_request_parameters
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
        schema = stage_schema(output.json_schema, self.ids)
        return super().customize_request_parameters(
            replace(params, output_object=replace(output, json_schema=schema))
        )


class SolCall(ProviderCall):
    selection = OPENAI_SOL
    endpoint = ORIGIN + "/responses"
    base_url = ORIGIN
    read_timeout = 300

    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[OpenAIResponsesModel, OpenAIResponsesModelSettings, NativeOutput[T]]:
        provider = OpenAIProvider(api_key=key, base_url=ORIGIN, http_client=http)
        provider.client.max_retries = 0
        return (
            _StageModel(provider, ids),
            {"openai_store": False, "request_timeout": self.read_timeout},
            NativeOutput(output, name=output.__name__, strict=True),
        )

    def check_response(self, response: httpx2.Response, name: str) -> str | None:
        body = response.json()
        if (usage := body.get("usage")) is not None:
            # Responses includes reasoning tokens in output_tokens already.
            self.usage = Usage.model_validate(
                {
                    "prompt_tokens": usage["input_tokens"],
                    "completion_tokens": usage["output_tokens"],
                },
                strict=True,
            )
        if body["model"] != self.selection.model:
            return "Unexpected provider model"
        reason = (body.get("incomplete_details") or {}).get("reason")
        if reason == "max_output_tokens":
            return "Provider token limit reached"
        if reason == "content_filter":
            return "Provider refused the request"
        if (
            body["status"] != "completed"
            or body.get("error")
            or body.get("incomplete_details")
        ):
            return "Provider did not complete the response"
        items = [item for item in body["output"] if item["type"] != "reasoning"]
        match items:
            case [
                {
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": str(text)}],
                }
            ] if text.strip():
                return None
            case [{"type": "message", "content": [{"type": "refusal"}]}]:
                return "Provider refused the request"
        return "Expected one structured response"
