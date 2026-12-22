"""One bounded Responses API call. No client, credential or raw error leaves here."""

import json
import os
from copy import deepcopy
from dataclasses import replace

import httpx2
from pydantic_ai import Agent, NativeOutput, UsageLimits
from pydantic_ai.exceptions import OutputRetriesExceeded
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.deepseek import DeepSeekResponsesModel
from pydantic_ai.providers.deepseek import DeepSeekProvider
from pydantic_ai.settings import ModelSettings

from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanValue
from codesec.projects import HostedPlan, Usage
from codesec.review import (
    Assessment,
    CanonicalSet,
    Citation,
    Classified,
    Observations,
    OutputRule,
    RejectedOutput,
    ReviewInput,
)

ENDPOINT = "https://api.deepseek.com"


class ProviderFailure(Exception):
    pass


class _StageModel(DeepSeekResponsesModel):
    def __init__(
        self, model: str, provider: DeepSeekProvider, inputs: ScanValue
    ) -> None:
        super().__init__(model, provider=provider)
        # Each draft refers to one set of IDs, as values or required object keys.
        if isinstance(inputs, Classified):
            inputs = inputs.observations
        if isinstance(inputs, ReviewInput):
            self.ids: list[str] = [e.id for e in inputs.evidence]
        elif isinstance(inputs, Assessment):
            self.ids = [entry.id for entry in inputs.register_entries]
        elif isinstance(inputs, Observations | CanonicalSet):
            self.ids = [item.id for item in inputs.items]
        else:
            raise TypeError("Unknown hosted stage input")

    def customize_request_parameters(
        self, model_request_parameters: ModelRequestParameters
    ) -> ModelRequestParameters:
        params = super().customize_request_parameters(model_request_parameters)
        output = params.output_object
        if output is None:
            raise ProviderFailure("Expected native structured output")
        schema = deepcopy(output.json_schema)
        slots = {"ratings": "RatingDraft", "recommendations": "ActionDraft"}
        for field, definition in slots.items():
            if field not in schema["properties"]:
                continue
            schema["properties"][field] = {
                "type": "object",
                "properties": {
                    key: {"$ref": f"#/$defs/{definition}"} for key in self.ids
                },
                "required": self.ids,
                "additionalProperties": False,
            }
        if "Identifier" in schema["$defs"] and self.ids:
            schema["$defs"]["Identifier"] = {"type": "string", "enum": self.ids}
        elif not self.ids:
            for prop in schema["properties"].values():
                if prop.get("type") == "array":
                    prop["maxItems"] = 0
        return replace(params, output_object=replace(output, json_schema=schema))


def _outbound(inputs: ScanValue, source: ReviewInput) -> str:
    # The five stage inputs wrap the same source at different depths. Keep the
    # inventory, unapproved filenames, run identifiers and read log local.
    data = inputs.model_dump(mode="json")
    record = data
    for field in ("observations", "assessment", "source"):
        if field in record:
            record = record[field]
    if record != source.model_dump(mode="json"):
        raise ValueError("Stage input differs from approved evidence")
    record.clear()
    record.update(
        evidence=[e.model_dump() for e in source.evidence],
        coverageGaps=len(source.missing),
        knowledgeBase=source.knowledge_base,
    )
    # Classification and grouping use decisions and their cited register entries.
    # Reporting needs the chapters again for the summary, even with no decisions.
    if isinstance(inputs, (Observations, Classified)):
        decisions = data["observations"] if isinstance(inputs, Classified) else data
        del decisions["assessment"]["sections"]
    if isinstance(inputs, (Classified, CanonicalSet)):
        for rating in data["ratings"]:
            del rating["rationale"]
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


class DeepSeekCall:
    def __init__(
        self,
        plan: HostedPlan,
        context: ReadContext,
        transport: httpx2.AsyncBaseTransport | None = None,
        *,
        correction: OutputRule | None = None,
    ) -> None:
        spans = context.log.spans
        if context.expected.pin != plan.pin or any(
            (part.path, part.start, part.end) != (span.path, span.start, span.end)
            for part, span in zip(plan.excerpts, spans, strict=True)
        ):
            raise ValueError("Read outside the approved excerpts")
        refs = tuple(
            Citation(
                id=f"E{i}",
                span_id=s.id,
                extent="file" if plan.whole_repository_digest is not None else "lines",
            )
            for i, s in enumerate(spans, 1)
        )
        self.plan = plan
        self.source = verify_citations(context, plan.request, refs)
        self.transport = transport
        self.correction = correction
        self.usage: Usage | None = None

    async def generate[T: ScanValue](
        self, agent: Agent[None, str], inputs: ScanValue, task: str, output: type[T]
    ) -> T:
        plan = self.plan
        if (
            os.getenv("LLM_BASE_URL") != ENDPOINT
            or os.getenv("LLM_PROVIDER") != plan.provider
            or os.getenv("LLM_MODEL") != plan.model
        ):
            raise ProviderFailure("Hosted model configuration mismatch")
        data = _outbound(inputs, self.source)
        if self.correction:
            task += (
                f" Previous proposal rejected: {self.correction.feedback}. "
                "Return a complete replacement using the supplied evidence."
            )
        key = os.getenv("LLM_API_KEY")
        if not key or not key.strip() or key in data:
            raise ProviderFailure("Missing or unsafe provider credential")
        budget = plan.budget
        settings: ModelSettings = {"thinking": False}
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
            if sent or str(request.url) != ENDPOINT + "/responses":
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
                raise ProviderFailure()
            raw = await response.aread()
            if key.encode() in raw:
                raise ProviderFailure()
            body = response.json()
            usage = body["usage"]
            self.usage = Usage(
                prompt_tokens=usage["input_tokens"],
                completion_tokens=usage["output_tokens"],
            )
            if body["model"] != plan.model:
                failure = "Unexpected provider model"
                raise ProviderFailure()
            reason = (body.get("incomplete_details") or {}).get("reason")
            if reason == "content_filter" or any(
                part["type"] == "refusal"
                for item in body["output"]
                if item["type"] == "message"
                for part in item["content"]
            ):
                failure = "Provider refused the request"
                raise ProviderFailure()
            if reason == "max_output_tokens" or (
                budget != "development"
                and (
                    self.usage.prompt_tokens > budget.input_tokens
                    or self.usage.completion_tokens > budget.output_tokens
                )
            ):
                failure = "Provider token limit reached"
                raise ProviderFailure()
            if body["status"] != "completed" or body.get("error") or reason:
                failure = "Provider did not complete the response"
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
                    api_key=key, base_url=ENDPOINT, http_client=http
                )
                provider.client.max_retries = 0
                result = await agent.run(
                    data,
                    model=_StageModel(plan.model, provider, inputs),
                    instructions=task,
                    output_type=NativeOutput(output, strict=True),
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
