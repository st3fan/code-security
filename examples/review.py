"""Run only the assessment stage with synthetic evidence and a scripted response."""

import asyncio

from pydantic_ai.models.test import TestModel

from codesec.domain import ScanRef
from codesec.fixtures import REQUEST
from codesec.review import (
    AssessmentDraft,
    Chapter,
    Concern,
    Evidence,
    ReviewInput,
    Section,
)
from codesec.stages import assess

SOURCE = ReviewInput(
    scan=ScanRef(run_id="example"),
    request=REQUEST,
    prompt_revision="498377af4798a6e926aa5fb108fd5bed5c2db2e1",
    knowledge_base="disabled",
    evidence=(
        Evidence(
            id="E1", path="policy.txt", line=4, excerpt="Exports omit email addresses."
        ),
        Evidence(
            id="E2",
            path="checks.txt",
            line=8,
            excerpt="Export checks: column order only.",
        ),
    ),
    missing=("No deployment or test results supplied.",),
)


def unassessed(chapter: Chapter, reason: str) -> Section:
    return Section(
        chapter=chapter, evidence_ids=(), strengths=(), limitations=(reason,)
    )


DRAFT = AssessmentDraft(
    sections=(
        unassessed(
            "01-project-overview", "Only the export policy and checklist are available."
        ),
        unassessed("02-source-inventory", "No source tree supplied."),
        unassessed(
            "03-security-architecture", "The excerpts do not describe data flows."
        ),
        Section(
            chapter="04-security-controls",
            evidence_ids=("E1",),
            strengths=("The export policy explicitly excludes email addresses.",),
            limitations=("The policy alone does not verify runtime behaviour.",),
        ),
        unassessed("05-dependencies", "No manifests supplied."),
        unassessed("06-deployment", "No deployment information supplied."),
        Section(
            chapter="07-test-coverage",
            evidence_ids=("E2",),
            strengths=("The checklist covers column order.",),
            limitations=("No check for omitted email addresses is listed.",),
        ),
    ),
    concerns=(
        Concern(
            chapters=("04-security-controls", "07-test-coverage"),
            concern="How will maintainers notice a regression in export policy?",
            evidence_ids=("E1", "E2"),
            limitation="Other test suites were not supplied.",
        ),
    ),
)


async def main() -> None:
    model = TestModel(custom_output_args=DRAFT.model_dump(mode="json"))
    assessment = await assess(SOURCE, model)
    print(assessment.model_dump_json(indent=2))


if __name__ == "__main__":
    asyncio.run(main())
