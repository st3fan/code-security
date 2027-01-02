"""Strict native JSON over Chat Completions for Kimi, XAI and Homelab."""

import httpx2
from pydantic_ai import NativeOutput
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.profiles import JsonSchemaTransformer
from pydantic_ai.profiles.openai import OpenAIModelProfile
from pydantic_ai.providers.openai import OpenAIProvider
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ObjectJsonSchema

from codesec.domain import ScanValue
from codesec.homelab import HomelabClient, HomelabStream
from codesec.pricing import chat_usage
from codesec.projects import ProviderFailure
from codesec.provider import ProviderCall, native_schema

# A stream can keep producing events well past the HTTP inactivity limit.
HOMELAB_REQUEST_TIMEOUT = 900.0


class _KimiSchema(JsonSchemaTransformer):
    """MFJS on the wire; Pydantic still enforces the complete local contract."""

    def transform(self, schema: ObjectJsonSchema) -> ObjectJsonSchema:
        # https://github.com/MoonshotAI/walle/blob/main/docs/mfjs-spec.md
        schema.pop("title", None)
        if "const" in schema:
            schema["enum"] = [schema.pop("const")]
        notes = []
        for key in (
            "minLength",
            "maxLength",
            "pattern",
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "minItems",
            "maxItems",
        ):
            if key in schema:
                notes.append(f"{key}={schema.pop(key)}")
        if notes:
            schema["description"] = " ".join(
                filter(
                    None,
                    (schema.get("description"), "Constraints: " + ", ".join(notes)),
                )
            )
        if schema.keys() - {
            "$defs",
            "$ref",
            "type",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "anyOf",
            "enum",
            "description",
            "default",
        }:
            raise ProviderFailure("Unsupported Kimi output schema")
        return schema


class _StageModel(OpenAIChatModel):
    def __init__(
        self, model: str, provider: OpenAIProvider, ids: list[str], *, kimi: bool
    ) -> None:
        # Keep message.content intact: the SDK otherwise strips <think> tags,
        # even inside JSON strings. Raw control characters cannot occur in JSON.
        profile = OpenAIModelProfile(
            thinking_tags=("\x00", "\x01"),
            json_schema_transformer=_KimiSchema if kimi else None,
        )
        super().__init__(model, provider=provider, profile=profile)
        self.ids = ids

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        return super().customize_request_parameters(
            native_schema(model_request_parameters, self.ids)
        )


class ChatCall(ProviderCall):
    protocol = "chat-strict"
    path = "/chat/completions"

    @property
    def read_timeout(self) -> float:
        # Pro and Flash can take more than five minutes on a non-streamed assessment.
        if self.selection.provider == "kimi" and self.selection.model in (
            "kimi-k3.1-pro",
            "kimi-k3.2-flash",
        ):
            return 900
        return 300

    def configure[T: ScanValue](
        self, http: httpx2.AsyncClient, key: str, ids: list[str], output: type[T]
    ) -> tuple[OpenAIChatModel, ModelSettings, NativeOutput[T]]:
        if self.selection.provider == "homelab":
            client = HomelabClient(http, key, self.target.endpoint)
            self.stream = client.decoder = HomelabStream(self)
            provider = OpenAIProvider(openai_client=client)
        else:
            provider = OpenAIProvider(
                api_key=key, base_url=self.target.endpoint, http_client=http
            )
            provider.client.max_retries = 0
        return (
            _StageModel(
                self.selection.model,
                provider,
                ids,
                kimi=self.selection.provider == "kimi",
            ),
            {
                "request_timeout": HOMELAB_REQUEST_TIMEOUT
                if self.stream
                else self.read_timeout
            },
            NativeOutput(output, name=output.__name__, strict=True),
        )

    def check_response(
        self, response: httpx2.Response, output: type[ScanValue]
    ) -> str | None:
        body = response.json()
        matched = body.get("model") == self.selection.model
        if (usage := body.get("usage")) is not None:
            # Only price the requested default TTL, never an unexpected 1h write.
            default_ttl = (
                response.headers.get("Msh-Usage-Cache-Write-Tokens-1h", "0") == "0"
            )
            self.usage = chat_usage(
                usage, self.selection if matched and default_ttl else None
            )
        if not matched:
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
        # Never accept reasoning_content, a tool call or an incomplete answer
        # in place of the final JSON validated by NativeOutput.
        content = message.get("content")
        if (
            reason != "stop"
            or message.get("role") != "assistant"
            or not isinstance(content, str)
            or not content.strip()
            or message.get("tool_calls")
            or message.get("function_call")
            or message.get("server_tool_calls")
        ):
            return "Expected one structured response in the final message content"
        return None
