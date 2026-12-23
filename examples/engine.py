"""A two-step contract fixture, never registered for live reviews."""

import asyncio

from codesec.report import Summary
from codesec.review import (
    Assessment,
    Classified,
    Consolidated,
    ConsolidationProposal,
    Exclusion,
    Observations,
    ReportDraft,
    ReportProposal,
)
from codesec.review_contract import EnginePin, Infer, ReviewEngine, Stage, step
from codesec.scripted import scripted
from codesec.stages import FIXED_ENGINE, report, scripted_inference
from codesec.standalone import review
from examples.assessment import example_source


async def defer(assessment: Assessment, infer: Infer) -> ReportProposal:
    # Exercise the no-actions path without dropping the original concerns.
    observations = Observations(
        assessment=assessment,
        items=(),
        exclusions=tuple(
            Exclusion(
                register_id=entry.id,
                disposition="insufficient-evidence",
                rationale="The fixture has no runtime results.",
                follow_up="Request the corresponding export test results.",
            )
            for entry in assessment.register_entries
        ),
    )
    grouped = Consolidated(
        classified=Classified(observations=observations, ratings=()),
        proposal=ConsolidationProposal(groups=(), relationships=()),
    )
    return await report(grouped, infer)


STAND_IN = ReviewEngine(
    EnginePin(id="defer-fixture", build="1", contract=1),
    (FIXED_ENGINE.steps[0], step("report", Assessment, defer)),
)
DEFERRED = ReportDraft(summary="Awaiting test results.", recommendations={})


def responses(stage: Stage) -> Infer:
    return scripted_inference(
        stage, model=scripted(DEFERRED) if stage == "report" else None
    )


async def main() -> None:
    source = await example_source()
    for engine, infer in ((FIXED_ENGINE, scripted_inference), (STAND_IN, responses)):
        docs = await review(engine, source, infer)
        summary = next(d.content for d in docs if isinstance(d.content, Summary))
        print(engine.pin.id, engine.stages, len(docs), summary.observations)


if __name__ == "__main__":
    asyncio.run(main())
