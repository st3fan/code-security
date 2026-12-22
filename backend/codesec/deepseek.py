"""One bounded Chat Completions call. No client, credential or raw error leaves here."""

import json
import os

import httpx2
from pydantic_ai import Agent, UsageLimits
from pydantic_ai.exceptions import OutputRetriesExceeded
from pydantic_ai.models.deepseek import DeepSeekChatModel
from pydantic_ai.providers.deepseek import DeepSeekProvider

from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanValue
from codesec.projects import HostedPlan, Usage
from codesec.review import (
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
        refs = tuple(Citation(id=f"E{i}", span_id=s.id) for i, s in enumerate(spans, 1))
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
        failure = "Provider request failed or returned invalid output"
        sent = False

        async def before(request: httpx2.Request) -> None:
            nonlocal sent, failure
            if sent or str(request.url) != ENDPOINT + "/chat/completions":
                raise ProviderFailure()
            # The OpenAI client also reads ambient account metadata. It does
            # not belong on a request to a different provider.
            request.headers.pop("OpenAI-Organization", None)
            request.headers.pop("OpenAI-Project", None)
            if key.encode() in request.content:
                raise ProviderFailure()
            # Count the serialized messages AND tool schema conservatively, with
            # headroom for provider framing. Check reported usage as well.
            if len(request.content) + 1024 > budget.input_tokens:
                failure = "Provider input budget exceeded"
                raise ProviderFailure()
            sent = True

        async def after(response: httpx2.Response) -> None:
            nonlocal failure
            if response.status_code != 200:
                failure = f"Provider returned HTTP {response.status_code}"
                raise ProviderFailure()
            raw = await response.aread()
            if key.encode() in raw:
                raise ProviderFailure()
            body = response.json()
            self.usage = Usage.model_validate(body["usage"])
            if body["model"] != plan.model:
                failure = "Unexpected provider model"
                raise ProviderFailure()
            (choice,) = body["choices"]
            if (
                choice["message"].get("refusal")
                or choice["finish_reason"] == "content_filter"
            ):
                failure = "Provider refused the request"
                raise ProviderFailure()
            if (
                choice["finish_reason"] == "length"
                or self.usage.prompt_tokens > budget.input_tokens
                or self.usage.completion_tokens > budget.output_tokens
            ):
                failure = "Provider token limit reached"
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
                    model=DeepSeekChatModel(plan.model, provider=provider),
                    instructions=task,
                    output_type=output,
                    model_settings={
                        "thinking": False,
                        "max_tokens": budget.output_tokens,
                    },
                    usage_limits=UsageLimits(
                        request_limit=1,
                        output_tokens_limit=budget.output_tokens,
                        input_tokens_limit=budget.input_tokens,
                    ),
                )
                if self.usage is None or key in result.output.model_dump_json():
                    raise ProviderFailure()
                return result.output
        except OutputRetriesExceeded as exc:
            if self.usage is not None and exc.last_cause == "validation_error":
                raise RejectedOutput(OutputRule.SCHEMA) from None
            raise ProviderFailure(
                "Provider returned no usable structured output"
            ) from None
        except Exception:  # noqa: BLE001 - never propagate SDK headers or response bodies
            raise ProviderFailure(failure) from None
