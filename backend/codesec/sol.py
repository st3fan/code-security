"""OpenAI Sol via stateless Responses with a strict native JSON schema."""

import httpx2
from pydantic_ai import NativeOutput
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIResponsesModel, OpenAIResponsesModelSettings
from pydantic_ai.providers.openai import OpenAIProvider

from codesec.domain import OPENAI_SOL, TRUSTED_TARGETS, ScanValue
from codesec.pricing import sol_usage
from codesec.provider import ProviderCall, native_schema


class _StageModel(OpenAIResponsesModel):
    def __init__(self, provider: OpenAIProvider, ids: list[str]) -> None:
        super().__init__(OPENAI_SOL.model, provider=provider)
        self.ids = ids

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        return super().customize_request_parameters(
            native_schema(model_request_parameters, self.ids)
        )


class SolCall(ProviderCall):
    default_selection = OPENAI_SOL
    protocol = OPENAI_SOL.protocol
    path = "/responses"
    base_url = TRUSTED_TARGETS[OPENAI_SOL.provider].endpoint
    endpoint = base_url + path
    read_timeout = 300

    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[OpenAIResponsesModel, OpenAIResponsesModelSettings, NativeOutput[T]]:
        provider = OpenAIProvider(
            api_key=key, base_url=self.target.endpoint, http_client=http
        )
        provider.client.max_retries = 0
        return (
            _StageModel(provider, ids),
            {"openai_store": False, "request_timeout": self.read_timeout},
            NativeOutput(output, name=output.__name__, strict=True),
        )

    def check_response(
        self, response: httpx2.Response, output: type[ScanValue]
    ) -> str | None:
        body = response.json()
        if (usage := body.get("usage")) is not None:
            tier = (
                body.get("service_tier")
                if body.get("model") == self.selection.model
                else None
            )
            self.usage = sol_usage(usage, tier)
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
