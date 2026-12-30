"""Trusted full-review implementations propose work. The host owns all effects."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal, Protocol

from pydantic import PositiveInt

from codesec.domain import Identifier, ScanValue
from codesec.review import Assessment, ReportProposal, ReviewInput

type Stage = Literal["read", "assess", "observe", "classify", "consolidate", "report"]
type ReadingFocus = Literal[
    "authentication and sessions",
    "access controls",
    "input validation",
    "data handling",
    "dependencies",
    "build and release workflows",
    "deployment settings",
    "tests",
    "documentation",
    "other controls",
]


class EnginePin(ScanValue):
    id: Identifier
    build: Identifier
    contract: PositiveInt


class EngineRoute(ScanValue):
    pin: EnginePin
    stages: tuple[Stage, ...]

    def model_post_init(self, context: object) -> None:
        names = self.stages
        start = ("read", "assess") if "read" in names else ("assess",)
        if (
            names[: len(start)] != start
            or names[-1:] != ("report",)
            or len(set(names)) != len(names)
        ):
            raise ValueError("Invalid engine route")


class AssessmentRound(ScanValue):
    """An interactive assessment still binds its result to the complete source."""

    source: ReviewInput


class Recall(ScanValue):
    kind: Literal["recall"]
    evidence_id: str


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
    route: EngineRoute = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "route", EngineRoute(pin=self.pin, stages=self.stages))

    @property
    def stages(self) -> tuple[Stage, ...]:
        return tuple(s.stage for s in self.steps)

    async def advance(self, stage: Stage, previous: object, infer: Infer) -> ScanValue:
        result = await self.steps[self.stages.index(stage)].run(previous, infer)
        if stage == "assess":
            if isinstance(previous, AssessmentRound):
                if isinstance(result, Recall):
                    return result
                previous = previous.source
            if not isinstance(result, Assessment) or result.source != previous:
                raise ValueError("Assessment differs from the supplied source")
        elif stage == "report" and not isinstance(result, ReportProposal):
            raise ValueError("Expected a complete report proposal")
        return result

    async def finish(
        self, original: Assessment, inference: Callable[[Stage], Infer]
    ) -> ReportProposal:
        previous: ScanValue = original
        for stage in self.stages[self.stages.index("assess") + 1 :]:
            previous = await self.advance(stage, previous, inference(stage))
        assert isinstance(previous, ReportProposal)
        return previous
