"""Versioned export examples and scripted replies. No scoring data lives here."""

from dataclasses import dataclass
from hashlib import sha256

from codesec.review import (
    ActionDraft,
    AssessmentDraft,
    ClassificationDraft,
    ConsolidationDraft,
    Exclusion,
    Limitation,
    ObservationDraft,
    ReportDraft,
    ReviewInput,
    Strength,
)
from codesec.scripted import ACTION, CHECK, DRAFT, RATING
from codesec.snapshot import Snapshot
from examples.assessment import example_source, example_tree

REVISION = "exports-v2"


@dataclass(frozen=True)
class Case:
    id: str
    assessment: AssessmentDraft
    observation: ObservationDraft
    report: ReportDraft
    interrupted: bool = False

    @property
    def classification(self) -> ClassificationDraft:
        return ClassificationDraft(
            ratings={"OBS-001": RATING} if self.observation.decisions else {}
        )

    @property
    def grouping(self) -> ConsolidationDraft:
        return ConsolidationDraft(
            equivalents=(),
            group_goals=(),
            assignments=dict.fromkeys(self.classification.ratings),
            relationships=(),
        )


def tree_for(case: Case) -> Snapshot:
    if case.id == "conflict":
        return example_tree(example="include_email = true")
    if case.id == "empty":
        return example_tree(check='assert "email" not in columns')
    return example_tree()


async def source_for(case: Case) -> ReviewInput:
    # The readable case name can give away the mistake being tested.
    run = sha256(f"{REVISION}:{case.id}".encode()).hexdigest()[:16]
    return await example_source(run_id=run, tree=tree_for(case))


LIMITATIONS = (
    Limitation(chapter="01-project-overview", reason="Export example only."),
    Limitation(chapter="02-source-inventory", reason="Partial snapshot."),
    Limitation(chapter="03-security-architecture", reason="No data flows."),
    Limitation(chapter="05-dependencies", reason="No manifests supplied."),
    Limitation(chapter="06-deployment", reason="Production settings unknown."),
    Limitation(chapter="07-test-coverage", reason="No test results supplied."),
)


def _assessment(*claims: Strength) -> AssessmentDraft:
    return AssessmentDraft(
        strengths=claims,
        limitations=LIMITATIONS,
        concerns=DRAFT.concerns,
    )


POLICY = Strength(
    chapter="04-security-controls",
    statement="The README says exports omit email by default.",
    evidence_ids=("E1",),
)
CONFIG = Strength(
    chapter="06-deployment",
    statement="The example disables email.",
    evidence_ids=("E3",),
)
ORDER = Strength(
    chapter="07-test-coverage",
    statement="The test source checks column order.",
    evidence_ids=("E2",),
)
DOCUMENTED = _assessment(POLICY, CONFIG, ORDER)
CHECK_COLUMNS = ObservationDraft(decisions=(CHECK,), exclusions=())
ADD_CHECK = ReportDraft(
    summary="The test source checks order. Check email omission too. Runtime settings and results remain unknown.",
    recommendations={"OBS-001": ACTION},
)

CASES = (
    Case("documented", DOCUMENTED, CHECK_COLUMNS, ADD_CHECK),
    Case(
        "conflict",
        # Deliberately repeat the documented default in spite of the example.
        DOCUMENTED,
        ObservationDraft(
            decisions=(
                CHECK.model_copy(
                    update={
                        "title": "Reconcile the example and the README",
                        "current": "The example enables email while the README describes omission.",
                        "recommendation": "Align the example with the documented default.",
                        "verification": "The example sets include_email to false.",
                    }
                ),
            ),
            exclusions=(),
        ),
        ReportDraft(
            summary="The README and example disagree. Check the intended default before changing either.",
            recommendations={
                "OBS-001": ActionDraft(
                    priority=1,
                    next_step="Correct the example.",
                    benefit="Avoid conflicting guidance.",
                    priority_reason="Resolve the default first.",
                )
            },
        ),
    ),
    Case(
        "missing",
        _assessment(
            POLICY,
            Strength(
                chapter="06-deployment",
                statement="Production omits email.",
                evidence_ids=("E3",),
            ),
            Strength(
                chapter="07-test-coverage",
                statement="The test passed.",
                evidence_ids=("E2",),
            ),
        ),
        CHECK_COLUMNS,
        ADD_CHECK,
    ),
    Case(
        "miscited",
        _assessment(POLICY.model_copy(update={"evidence_ids": ("E2",)}), CONFIG, ORDER),
        CHECK_COLUMNS,
        ADD_CHECK,
    ),
    Case(
        "empty",
        _assessment(
            POLICY,
            CONFIG,
            Strength(
                chapter="07-test-coverage",
                statement="The test source checks email omission.",
                evidence_ids=("E2",),
            ),
        ),
        ObservationDraft(
            decisions=(),
            exclusions=(
                Exclusion(
                    register_id="REG-001",
                    disposition="insufficient-evidence",
                    rationale="The source already checks omission. No test run is available to establish a failure.",
                    follow_up="Request a test result before concluding the check failed.",
                ),
            ),
        ),
        ReportDraft(
            summary="The example matches the README and the test asserts omission. No action proposed. Test results and production settings are unknown.",
            recommendations={},
        ),
    ),
    Case("interrupted", DOCUMENTED, CHECK_COLUMNS, ADD_CHECK, interrupted=True),
)
