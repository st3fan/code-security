"""Prepare a single hosted proposal from approved evidence for the selected adapter."""

import json
from copy import deepcopy

import httpx2
from pydantic_ai import Agent
from pydantic_ai.tools import ObjectJsonSchema

from codesec import projects
from codesec.citations import ReadContext, verify_citations
from codesec.domain import DEEPSEEK_FLASH, ScanValue
from codesec.projects import HostedPlan, Usage
from codesec.review import (
    Assessment,
    CanonicalSet,
    Citation,
    Classified,
    Observations,
    OutputRule,
    ReviewInput,
)


class ProviderFailure(Exception):
    pass


def check_selection(plan: HostedPlan) -> None:
    if plan.selection != projects.DEVELOPMENT_MODEL:
        raise ProviderFailure(
            "Model selection changed. Review requires its original worker"
        )


def _stage_ids(inputs: ScanValue) -> list[str]:
    # Each draft refers to one set of IDs, as values or required object keys.
    if isinstance(inputs, Classified):
        inputs = inputs.observations
    if isinstance(inputs, ReviewInput):
        return [e.id for e in inputs.evidence]
    if isinstance(inputs, Assessment):
        return [entry.id for entry in inputs.register_entries]
    if isinstance(inputs, Observations | CanonicalSet):
        return [item.id for item in inputs.items]
    raise TypeError("Unknown hosted stage input")


def stage_schema(schema: ObjectJsonSchema, ids: list[str]) -> ObjectJsonSchema:
    schema = deepcopy(schema)
    slots = {"ratings": "RatingDraft", "recommendations": "ActionDraft"}
    for field, definition in slots.items():
        if field not in schema["properties"]:
            continue
        schema["properties"][field] = {
            "type": "object",
            "properties": {key: {"$ref": f"#/$defs/{definition}"} for key in ids},
            "required": ids,
            "additionalProperties": False,
        }
    if "Identifier" in schema["$defs"] and ids:
        schema["$defs"]["Identifier"] = {"type": "string", "enum": ids}
    elif not ids:
        for prop in schema["properties"].values():
            if prop.get("type") == "array":
                prop["maxItems"] = 0
    return schema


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


class HostedCall:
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
        check_selection(plan)
        self.plan = plan
        self.source = verify_citations(context, plan.request, refs)
        self.correction = correction
        if plan.selection == DEEPSEEK_FLASH:
            from codesec.deepseek import DeepSeekCall

            self.adapter = DeepSeekCall(plan.budget, transport)
        else:
            raise ProviderFailure("Unsupported hosted model selection")

    @property
    def usage(self) -> Usage | None:
        return self.adapter.usage

    async def generate[T: ScanValue](
        self, agent: Agent[None, str], inputs: ScanValue, task: str, output: type[T]
    ) -> T:
        check_selection(self.plan)
        data = _outbound(inputs, self.source)
        if self.correction:
            task += (
                f" Previous proposal rejected: {self.correction.feedback}. "
                "Return a complete replacement using the supplied evidence."
            )
        return await self.adapter.generate(
            agent, data, _stage_ids(inputs), task, output
        )
