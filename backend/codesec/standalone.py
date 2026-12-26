"""In-memory host. The engine never receives the snapshot or a filesystem handle."""

import json
from collections.abc import Callable
from dataclasses import dataclass

from pydantic import Field, SerializeAsAny

from codesec import assessment_v2
from codesec.citations import ReadContext
from codesec.conversation_v2 import ROUTE, Move, Recall, policy_for
from codesec.domain import ScanRequest, ScanValue
from codesec.inference import outbound
from codesec.reader_v2 import Reader
from codesec.reading import explore
from codesec.report import ReportDocument, reconcile
from codesec.review import Assessment, ReportProposal, ReviewInput
from codesec.review_contract import Infer, ReviewEngine, Stage


@dataclass(frozen=True)
class ReadingInput:
    context: ReadContext
    request: ScanRequest


class Handoff(ScanValue):
    reading_notes: str | None = Field(default=None, exclude_if=lambda v: v is None)
    proposal_input: SerializeAsAny[ScanValue] | dict[str, object]


async def proposals(
    engine: ReviewEngine,
    source: ReviewInput | ReadingInput,
    inference: Callable[[Stage], Infer],
) -> tuple[Assessment, ReportProposal]:
    if ("read" in engine.stages) != isinstance(source, ReadingInput):
        raise ValueError(
            "Supply a fresh reader for interactive engines and verified evidence otherwise"
        )
    notes = None
    policy = None
    original = None
    if engine.pin.id == ROUTE.pin.id:
        if engine.route != ROUTE or not isinstance(source, ReadingInput):
            raise ValueError("Incompatible V2 route")
        policy = policy_for(source.request.config)
        reader = Reader(source.context, source.request, policy)
        while not reader.session.finished:
            calls = len(reader.session.history)
            move = await engine.advance("read", reader.view(calls), inference("read"))
            assert isinstance(move, Move)
            await reader.answer(move, calls)
        while True:
            calls = len(reader.session.assessment)
            request = assessment_v2.assessment_round(reader, calls)
            original = await engine.advance("assess", request, inference("assess"))
            recall = original.evidence_id if isinstance(original, Recall) else None
            assessment_v2.record_delivery(reader, request, calls, recall)
            if recall is None:
                break
        source = request.source
    elif isinstance(source, ReadingInput):
        session, source = await explore(
            engine, source.context, source.request, inference("read")
        )
        notes = session.history[-1].move.notes

    def bind(stage: Stage) -> Infer:
        call = inference(stage)

        async def infer[T: ScanValue](
            inputs: ScanValue, task: str, output: type[T]
        ) -> T:
            if policy:
                inputs = Handoff(
                    proposal_input=json.loads(outbound(inputs, source, policy=policy))
                )
            elif notes:
                inputs = Handoff(reading_notes=notes, proposal_input=inputs)
            return await call(inputs, task, output)

        return infer

    if original is None:
        original = await engine.advance("assess", source, bind("assess"))
    assert isinstance(original, Assessment)
    return original, await engine.finish(original, bind)


async def review(
    engine: ReviewEngine,
    source: ReviewInput | ReadingInput,
    inference: Callable[[Stage], Infer],
) -> tuple[ReportDocument, ...]:
    return reconcile(*await proposals(engine, source, inference))
