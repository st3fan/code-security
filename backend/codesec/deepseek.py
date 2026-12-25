"""DeepSeek Flash and V4 Pro with one named strict output tool."""

from collections.abc import Mapping
from dataclasses import replace

import httpx2
from pydantic_ai import ToolOutput
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.deepseek import DeepSeekChatModel
from pydantic_ai.providers.deepseek import DeepSeekModelProfile, DeepSeekProvider
from pydantic_ai.settings import ModelSettings, ToolOrOutput

from codesec.cwe import Decision
from codesec.domain import DEEPSEEK_FLASH, TRUSTED_TARGETS, ScanValue
from codesec.pricing import deepseek_usage
from codesec.projects import ProviderFailure
from codesec.provider import ProviderCall, stage_schema
from codesec.reading import Move, ProjectMove, ReadingIssue
from codesec.review import ConsolidationDraft, ObservationDraft, check_json_keys

_ONE_ACTION = (
    "Make exactly one output tool call per turn. Choose one action even when several "
    "files or repositories look useful. Wait for the result before choosing another."
)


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
    output_instructions: Mapping[type[ScanValue], str] = {
        Move: _ONE_ACTION,
        ProjectMove: (
            f"{_ONE_ACTION} Sample source lines from each scan repository while turns "
            "permit. Reserve the last turn for finish."
        ),
        ObservationDraft: (
            "Write the decisions first. Put only the remaining register IDs in exclusions, "
            "once each. If every register ID appears in a decision, return exclusions: []."
        ),
        ConsolidationDraft: (
            "Use equivalents only for exact duplicates, in disjoint sets. Treat each "
            "set as a single ID for links and groups. Use relationships for secondary "
            "connections. Groups are optional and strictly non-overlapping. Form a few "
            "broad groups. Each observation ID may appear ONCE across the entire groups "
            "array. When adding a group, omit all IDs used by earlier groups. Skip the "
            "group if fewer than two unused IDs remain."
        ),
        Decision: "Keep the CWE rationale brief: one sentence of at most 500 characters.",
    }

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

    def check_response(
        self, response: httpx2.Response, output: type[ScanValue]
    ) -> str | ReadingIssue | None:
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
        invalid = "Expected one named output tool call"
        calls = message.get("tool_calls")
        if (
            message.get("role") != "assistant"
            or message.get("content") not in (None, "")
            or message.get("server_tool_calls")
            or message.get("function_call")
            or not isinstance(calls, list)
            or not calls
        ):
            return invalid
        seen: set[str] = set()
        for call in calls:
            match call:
                case {
                    "type": "function",
                    "id": str(call_id),
                    "function": {"name": name, "arguments": str(arguments)},
                } if (
                    call_id.strip() and call_id not in seen and name == output.__name__
                ):
                    seen.add(call_id)
                case _:
                    return invalid
            if len(calls) == 1:
                return None
            # Never let the SDK pick a winner. Only a set of well-formed reader
            # proposals can use the host's bounded correction path.
            if not issubclass(output, Move):
                return invalid
            try:
                check_json_keys(arguments)
                output.model_validate_json(arguments, strict=True, by_name=False)
            except ValueError:
                return invalid
        return ReadingIssue.MULTIPLE
