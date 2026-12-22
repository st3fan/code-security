"""Synthetic evidence and fixed stage responses shared by both runners."""

from pydantic_ai.models.test import TestModel

from codesec.domain import ScanRef, ScanRequest, ScanValue
from codesec.fixtures import REQUEST
from codesec.review import (
    AssessmentDraft,
    Chapter,
    ClassificationDraft,
    Concern,
    ConsolidationDraft,
    Decision,
    Evidence,
    ObservationDraft,
    RatingDraft,
    Recommendation,
    ReportDraft,
    ReviewInput,
    Section,
)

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


def source_for(ref: ScanRef, request: ScanRequest) -> ReviewInput:
    return ReviewInput.model_validate(
        {**SOURCE.model_dump(), "scan": ref, "request": request}
    )


CHECK = Decision(
    register_ids=("REG-001",),
    title="Check the export columns",
    expected="Email addresses are omitted.",
    current="Only column order is listed.",
    mitigations=("The policy documents the rule.",),
    applicability="Exports covered by the policy.",
    deployment_dependent=False,
    limitations=("No test results available.",),
    recommendation="Add an omission check.",
    verification="The checklist explicitly checks for absence of email.",
)
RATING = RatingDraft(
    type="test-coverage-gap",
    area="Exports",
    severity="informational",
    confidence="high",
    engineering_value="high",
    effort="small",
    rationale="One extra check guards the policy. No failure was observed.",
)
ACTION = Recommendation(
    observation_id="OBS-001",
    next_step="Extend the checklist.",
    benefit="Make the policy check repeatable.",
    priority_reason="Local change with no prerequisites.",
)


def scripted(draft: ScanValue) -> TestModel:
    return TestModel(custom_output_args=draft.model_dump(mode="json"))


MODELS = {
    "assess": scripted(DRAFT),
    "observe": scripted(ObservationDraft(decisions=(CHECK,), exclusions=())),
    "classify": scripted(ClassificationDraft(ratings={"OBS-001": RATING})),
    "consolidate": scripted(
        ConsolidationDraft(equivalents=(), relationships=(), groups=())
    ),
    "report": scripted(
        ReportDraft(
            summary="Synthetic review: the policy excludes email, but the checklist only covers column order. Add an omission check. Deployment and test results remain unknown.",
            recommendations=(ACTION,),
        )
    ),
}
