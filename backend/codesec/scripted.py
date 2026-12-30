"""Synthetic evidence and fixed stage responses shared by both runners."""

from pydantic_ai.models.test import TestModel

from codesec.domain import ScanRef, ScanRequest, ScanValue
from codesec.fixtures import REQUEST
from codesec.review import (
    ActionDraft,
    AssessmentDraft,
    ChapterSupport,
    ClassificationDraft,
    ConcernDraft,
    ConsolidationDraft,
    Decision,
    Evidence,
    Limitation,
    ObservationDraft,
    RatingDraft,
    ReportDraft,
    ReviewInput,
    Strength,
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


DRAFT = AssessmentDraft(
    strengths=(
        Strength(
            chapter="04-security-controls",
            evidence_ids=("E1",),
            statement="The export policy explicitly excludes email addresses.",
        ),
        Strength(
            chapter="07-test-coverage",
            evidence_ids=("E2",),
            statement="The checklist covers column order.",
        ),
    ),
    limitations=(
        Limitation(
            chapter="01-project-overview",
            reason="Only the export policy and checklist are available.",
        ),
        Limitation(chapter="02-source-inventory", reason="No source tree supplied."),
        Limitation(
            chapter="03-security-architecture",
            reason="The excerpts do not describe data flows.",
        ),
        Limitation(
            chapter="04-security-controls",
            reason="The policy alone does not verify runtime behaviour.",
        ),
        Limitation(chapter="05-dependencies", reason="No manifests supplied."),
        Limitation(
            chapter="06-deployment", reason="No deployment information supplied."
        ),
        Limitation(
            chapter="07-test-coverage",
            reason="No check for omitted email addresses is listed.",
        ),
    ),
    concerns=(
        ConcernDraft(
            support=(
                ChapterSupport(chapter="04-security-controls", evidence_ids=("E1",)),
                ChapterSupport(chapter="07-test-coverage", evidence_ids=("E2",)),
            ),
            concern="How will maintainers notice a regression in export policy?",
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
    tags=("test-coverage",),
)
ACTION = ActionDraft(
    priority=1,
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
        ConsolidationDraft(
            equivalents=(),
            group_goals=(),
            assignments={"OBS-001": None},
            relationships=(),
        )
    ),
    "report": scripted(
        ReportDraft(
            summary="Synthetic review: the policy excludes email, but the checklist only covers column order. Add an omission check. Deployment and test results remain unknown.",
            recommendations={"OBS-001": ACTION},
        )
    ),
}
