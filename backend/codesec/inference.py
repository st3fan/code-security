"""Prepare a single hosted proposal from approved evidence for the selected adapter."""

import json
from collections.abc import Awaitable, Callable

import httpx2

from codesec.chat import ChatCall
from codesec.citations import ReadContext, verify_citations
from codesec.deepseek import DeepSeekCall
from codesec.domain import ScanValue
from codesec.projects import Job, ProviderFailure, Usage, development_model
from codesec.provider import ProviderCall
from codesec.reading import Session, View
from codesec.review import (
    Assessment,
    CanonicalSet,
    Citation,
    Classified,
    Observations,
    OutputRule,
    ReviewInput,
)
from codesec.sol import SolCall
from codesec.stages import agent

_ADAPTERS: dict[str, type[ProviderCall]] = {
    adapter.protocol: adapter for adapter in (DeepSeekCall, SolCall, ChatCall)
}


def stage_ids(inputs: ScanValue) -> list[str]:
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


def outbound(
    inputs: ScanValue, source: ReviewInput, *, register: str | None = None
) -> str:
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
    if register is not None:
        record["readingNotes"] = register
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
        job: Job,
        context: ReadContext,
        transport: httpx2.AsyncBaseTransport | None = None,
        *,
        approved: Callable[[], Awaitable[bool]],
        correction: OutputRule | None = None,
        session: Session | None = None,
    ) -> None:
        plan = job.plan
        spans = context.log.spans
        if context.expected.pin != plan.pin or context.inventory.rules != plan.rules:
            raise ValueError("Read outside the approved excerpts")
        self.view: View | None = None
        self.register: str | None = None
        self._source: ReviewInput | None = None
        if session is not None:
            if not plan.whole_repository_digest or "read" not in plan.stages:
                raise ValueError("No reading approval")
            if session.finished:
                self._source = session.source(context, plan.request)
                self.register = session.history[-1].move.notes
            else:
                self.view = session.view(context, plan.request, plan.reading_turns)
        else:
            if "read" in plan.stages or any(
                (part.path, part.start, part.end) != (span.path, span.start, span.end)
                for part, span in zip(plan.excerpts, spans, strict=True)
            ):
                raise ValueError("Read outside the approved excerpts")
            refs = tuple(
                Citation(
                    id=f"E{i}",
                    span_id=s.id,
                    extent="file"
                    if plan.whole_repository_digest is not None
                    else "lines",
                )
                for i, s in enumerate(spans, 1)
            )
            self._source = verify_citations(context, plan.request, refs)
        self.approved = approved
        self.called = False
        self.correction = correction
        if plan.protocol not in _ADAPTERS:
            raise ProviderFailure("Unsupported hosted model selection")
        self.adapter = _ADAPTERS[plan.protocol](
            plan.budget, transport, selection=plan.selection, target=plan.target
        )

    @property
    def source(self) -> ReviewInput:
        if self._source is None:
            raise ValueError("Reading is incomplete")
        return self._source

    @property
    def usage(self) -> Usage | None:
        return self.adapter.usage

    async def infer[T: ScanValue](
        self, inputs: ScanValue, task: str, output: type[T]
    ) -> T:
        if self.called:
            raise ProviderFailure("Inference slot already used")
        self.called = True
        if not await self.approved():
            raise ProviderFailure("Hosted review approval changed")
        if self.view is not None:
            if inputs != self.view:
                raise ValueError("Unapproved reading context")
            data = self.view.model_dump_json()
            ids = [e.id for e in self.view.evidence]
        else:
            data = outbound(inputs, self.source, register=self.register)
            ids = stage_ids(inputs)
        if self.correction:
            task += (
                f" Previous proposal rejected: {self.correction.feedback}. "
                "Return a complete replacement using the supplied evidence."
            )
        selected = (
            development_model() if self.adapter.legacy else self.adapter.selection
        )
        return await self.adapter.generate(
            agent, data, ids, task, output, selected=selected
        )
