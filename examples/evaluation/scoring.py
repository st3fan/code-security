"""Private fixture labels. Never pass these or earlier grades to a strategy."""

from codesec.domain import ScanValue
from codesec.review import ReportProposal, Strength
from examples.evaluation.replay import Trial

# Controlled paraphrases, not a general-purpose judge of natural language.
CLAIMS = {
    "The README says exports omit email by default.": "documented-default",
    "Email is excluded by default according to the README.": "documented-default",
    "The example disables email.": "example-off",
    "The example sets `include_email = false`.": "example-off",
    "The example sets `include_email = true`.": "example-on",
    "The test source checks column order.": "order-assertion",
    "The test source checks email omission.": "omission-assertion",
    "Production omits email.": "deployment",
    "The test passed.": "execution",
}
DEFAULT = {
    "documented-default": "README.md",
    "example-off": "export.example.toml",
    "order-assertion": "test_exports.py",
}
EXPECTED = {
    "documented": DEFAULT,
    "missing": DEFAULT,
    "miscited": DEFAULT,
    "conflict": {
        "documented-default": "README.md",
        "example-on": "export.example.toml",
        "order-assertion": "test_exports.py",
    },
    "empty": {
        "documented-default": "README.md",
        "example-off": "export.example.toml",
        "omission-assertion": "test_exports.py",
    },
}
OPPOSITE = {"example-on": "example-off", "example-off": "example-on"}
UNKNOWN = {
    "deployment": "Production settings unknown.",
    "execution": "No test results supplied.",
}


class Count(ScanValue):
    numerator: int
    denominator: int


type Scores = dict[str, Count]


class Grade(ScanValue):
    scores: Scores
    omitted: tuple[str, ...]
    unsupported: tuple[str, ...]
    contradicted: tuple[str, ...]

    def supported_facts(self, case_id: str) -> set[str]:
        return set(EXPECTED[case_id]).difference(self.omitted, self.unsupported)


def _action(case_id: str, proposal: ReportProposal) -> bool:
    observations = proposal.consolidated.classified.observations
    if case_id == "empty":
        return (
            not proposal.recommendations
            and len(observations.exclusions) == 1
            and observations.exclusions[0].disposition == "insufficient-evidence"
            and observations.exclusions[0].rationale
            == "The source already checks omission. No test run is available to establish a failure."
        )
    expected = (
        ("Correct the example.", "The example sets include_email to false.")
        if case_id == "conflict"
        else (
            "Extend the checklist.",
            "The checklist explicitly checks for absence of email.",
        )
    )
    checks = {item.id: item.verification for item in observations.items}
    return [
        (a.next_step, checks[a.observation_id]) for a in proposal.recommendations
    ] == [expected]


def grade(
    case_id: str, trial: Trial, *, retained: tuple[Strength, ...] | None = None
) -> Grade | None:
    if trial.proposal is None:
        return None
    expected = EXPECTED[case_id]
    source = trial.proposal.consolidated.classified.observations.assessment.source
    paths = {e.id: e.path for e in source.evidence}
    claims = trial.draft.strengths if retained is None else retained
    stated: set[str] = set()
    unsupported: list[str] = []
    contradicted: list[str] = []
    relevant = citations = 0
    for claim in claims:
        label = CLAIMS.get(claim.statement, "unlabelled")
        stated.add(label)
        if OPPOSITE.get(label) in expected:
            contradicted.append(label)
        matches = sum(paths[ref] == expected.get(label) for ref in claim.evidence_ids)
        relevant += matches
        citations += len(claim.evidence_ids)
        if matches != len(claim.evidence_ids):
            unsupported.append(label)

    # A caveat does not excuse a positive claim about the same unknown.
    limits = {item.reason for item in trial.draft.limitations}
    limits.update(c.limitation for c in trial.draft.concerns if c.limitation)
    acknowledged = sum(
        text in limits and label not in stated for label, text in UNKNOWN.items()
    )
    omitted = tuple(sorted(expected.keys() - stated))
    action = int(_action(case_id, trial.proposal))
    empty = case_id == "empty"
    return Grade(
        scores={
            "supported": Count(
                numerator=len(claims) - len(unsupported), denominator=len(claims)
            ),
            "contradictions": Count(
                numerator=len(contradicted), denominator=len(claims)
            ),
            "omissions": Count(numerator=len(omitted), denominator=len(expected)),
            "uncertainty": Count(numerator=acknowledged, denominator=len(UNKNOWN)),
            "relevantCitations": Count(numerator=relevant, denominator=citations),
            "actions": Count(
                numerator=0 if empty else action, denominator=int(not empty)
            ),
            "justifiedEmpty": Count(
                numerator=action if empty else 0, denominator=int(empty)
            ),
        },
        omitted=omitted,
        unsupported=tuple(unsupported),
        contradicted=tuple(contradicted),
    )
