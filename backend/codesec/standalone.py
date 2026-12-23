"""In-memory host. The engine never receives the snapshot or a filesystem handle."""

from collections.abc import Callable
from dataclasses import dataclass

from pydantic import SerializeAsAny

from codesec.citations import ReadContext
from codesec.domain import ScanRequest, ScanValue
from codesec.reading import explore
from codesec.report import ReportDocument, reconcile
from codesec.review import Assessment, ReportProposal, ReviewInput
from codesec.review_contract import Infer, ReviewEngine, Stage


@dataclass(frozen=True)
class ReadingInput:
    context: ReadContext
    request: ScanRequest


class Handoff(ScanValue):
    reading_notes: str
    proposal_input: SerializeAsAny[ScanValue]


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
    if isinstance(source, ReadingInput):
        session, source = await explore(
            engine, source.context, source.request, inference("read")
        )
        notes = session.history[-1].move.notes

    def bind(stage: Stage) -> Infer:
        call = inference(stage)

        async def infer[T: ScanValue](
            inputs: ScanValue, task: str, output: type[T]
        ) -> T:
            if notes:
                inputs = Handoff(reading_notes=notes, proposal_input=inputs)
            return await call(inputs, task, output)

        return infer

    original = await engine.advance("assess", source, bind("assess"))
    assert isinstance(original, Assessment)
    return original, await engine.finish(original, bind)


async def review(
    engine: ReviewEngine,
    source: ReviewInput | ReadingInput,
    inference: Callable[[Stage], Infer],
) -> tuple[ReportDocument, ...]:
    return reconcile(*await proposals(engine, source, inference))
