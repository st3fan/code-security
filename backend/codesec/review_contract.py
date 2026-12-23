"""Trusted full-review implementations propose work. The host owns all effects."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import PositiveInt

from codesec.domain import Identifier, ScanValue
from codesec.report import ReportDocument, reconcile
from codesec.review import Assessment, ReportProposal, ReviewInput

type Stage = Literal["assess", "observe", "classify", "consolidate", "report"]


class EnginePin(ScanValue):
    id: Identifier
    build: Identifier
    contract: PositiveInt


class EngineRoute(ScanValue):
    pin: EnginePin
    stages: tuple[Stage, ...]


class Infer(Protocol):
    async def __call__[T: ScanValue](
        self, inputs: ScanValue, task: str, output: type[T], /
    ) -> T: ...


@dataclass(frozen=True)
class ReviewStep:
    stage: Stage
    run: Callable[[object, Infer], Awaitable[ScanValue]]


def step[T: ScanValue](
    stage: Stage, request: type[T], propose: Callable[[T, Infer], Awaitable[ScanValue]]
) -> ReviewStep:
    """Restore a saved handoff with the same contract as an in-memory request."""

    async def run(previous: object, infer: Infer) -> ScanValue:
        return await propose(request.model_validate(previous), infer)

    return ReviewStep(stage, run)


@dataclass(frozen=True)
class ReviewEngine:
    pin: EnginePin
    steps: tuple[ReviewStep, ...]

    def __post_init__(self) -> None:
        names = self.stages
        if (
            not names
            or names[0] != "assess"
            or names[-1] != "report"
            or len(set(names)) != len(names)
        ):
            raise ValueError("Expected distinct steps from assessment to report")

    @property
    def stages(self) -> tuple[Stage, ...]:
        return tuple(s.stage for s in self.steps)

    @property
    def route(self) -> EngineRoute:
        return EngineRoute(pin=self.pin, stages=self.stages)

    async def advance(self, stage: Stage, previous: object, infer: Infer) -> ScanValue:
        result = await self.steps[self.stages.index(stage)].run(previous, infer)
        if stage == "assess":
            if not isinstance(result, Assessment) or result.source != previous:
                raise ValueError("Assessment differs from the supplied source")
        elif stage == "report" and not isinstance(result, ReportProposal):
            raise ValueError("Expected a complete report proposal")
        return result

    async def finish(
        self, original: Assessment, inference: Callable[[Stage], Infer]
    ) -> ReportProposal:
        previous: ScanValue = original
        for stage in self.stages[1:]:
            previous = await self.advance(stage, previous, inference(stage))
        assert isinstance(previous, ReportProposal)
        return previous


async def review(
    engine: ReviewEngine, source: ReviewInput, inference: Callable[[Stage], Infer]
) -> tuple[ReportDocument, ...]:
    """Standalone host: keep the original assessment independent of later drafts."""
    original = await engine.advance("assess", source, inference("assess"))
    assert isinstance(original, Assessment)
    return reconcile(original, await engine.finish(original, inference))
