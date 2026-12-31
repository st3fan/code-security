"""Check frozen concerns against fresh, host-validated observations locally."""

from typing import Literal

from codesec.domain import Identifier, ScanValue
from codesec.findings import Finding, VerifiedResolution
from codesec.project_plan import ProjectPlan
from codesec.review import Omission, ReviewInput
from codesec.review_inputs import InputRef


class Inconclusive(ScanValue):
    outcome: Literal["inconclusive"] = "inconclusive"
    blocker: Literal[
        "superseded",
        "stale-version",
        "ambiguous-match",
        "missing-plan",
        "changed-scope",
        "coverage-gap",
        "missing-evidence",
        "unverified-behavior",
    ]


class StillPresent(ScanValue):
    outcome: Literal["still_present"] = "still_present"
    observation_id: Identifier
    evidence_ids: tuple[Identifier, ...]


class Confirmation(ScanValue):
    outcome: Literal["fix_confirmed"] = "fix_confirmed"
    proof: VerifiedResolution
    source: InputRef
    prior_plan: str
    current_plan: str


def check(
    items: tuple[Finding, ...],
    source: ReviewInput,
    omissions: tuple[Omission, ...],
    plans: dict[str, ProjectPlan],
    prior_runs: dict[str, str | None],
) -> dict[str, StillPresent | Inconclusive]:
    """Index the run once. A stale target has no comparable prior run."""
    repositories = {
        run: {r.source.repository_id: r for r in plan.repositories}
        for run, plan in plans.items()
    }
    run_id = source.scan.run_id
    after = repositories.get(run_id)
    ambiguous = {
        key
        for item in items
        if item.history[0].run_id == run_id
        for key in item.possible_matches
    }
    gaps = {r.repository_id for r in source.coverage if r.gaps}
    gaps.update(skip.repository_id for skip in omissions)
    if source.provenance:
        pin = source.provenance.reads.scope.pin
        paths = {(pin.repository_id, "scan", e.path) for e in source.evidence}
        if source.missing:
            gaps.add(pin.repository_id)
    else:
        paths = {
            (e.origin.pin.repository_id, e.origin.mode, e.path)
            for e in source.evidence
            if e.origin
        }

    updated = {item.id: item for item in items}

    def evaluate(finding_id: str, prior: str | None) -> StillPresent | Inconclusive:
        if prior is None:
            return Inconclusive(blocker="stale-version")
        if finding_id in ambiguous:
            return Inconclusive(blocker="ambiguous-match")
        before = repositories.get(prior)
        if not before or not after:
            return Inconclusive(blocker="missing-plan")
        if source.request.config.scope != "full":
            return Inconclusive(blocker="changed-scope")
        finding = updated[finding_id]
        for anchor in finding.match.anchors:
            key = anchor.repository_id
            old, new = before.get(key), after.get(key)
            if (
                not old
                or not new
                or old.source.mode != anchor.mode
                or new.source.mode != anchor.mode
                or old.source.rules != new.source.rules
                or not new.source.rules.selects(anchor.path)
            ):
                return Inconclusive(blocker="changed-scope")
            if old.problem or new.problem or key in gaps:
                return Inconclusive(blocker="coverage-gap")
            if old.branch != new.branch:
                return Inconclusive(blocker="changed-scope")
            if (key, anchor.mode, anchor.path) not in paths:
                return Inconclusive(blocker="missing-evidence")

        # Only the one-to-one matcher can establish a fresh sighting. Even a fully
        # read file cannot establish a repair just because discovery was silent.
        seen = finding.last_seen
        if seen.run_id != run_id:
            return Inconclusive(blocker="unverified-behavior")
        return StillPresent(
            observation_id=seen.observation_id, evidence_ids=seen.evidence_ids
        )

    return {key: evaluate(key, prior) for key, prior in prior_runs.items()}
