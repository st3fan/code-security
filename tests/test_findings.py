from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest

from codesec.domain import (
    ProjectRequest,
    Repository,
    Scan,
    ScanConfig,
    ScanRef,
    ScanRequest,
)
from codesec.findings import ProjectFindings, Resolution, VerifiedResolution
from codesec.reader import ReadLog, Scope, span_for
from codesec.report import ReportDocument, reconcile
from codesec.review import (
    Assessment,
    Citation,
    ClassificationDraft,
    Consolidated,
    ConsolidationProposal,
    Evidence,
    Observation,
    Observations,
    Omission,
    Origin,
    Provenance,
    RegisterEntry,
    ReportDraft,
    RepositoryCoverage,
    ReviewInput,
    assemble_assessment,
    project_scope,
)
from codesec.scripted import ACTION, CHECK, DRAFT, RATING, SOURCE
from codesec.snapshot import Pin


def review(
    day: int,
    *observed: str,
    project: str = "a" * 24,
    repository: int = 12,
    gaps: tuple[str, ...] = (),
    skipped: tuple[str, ...] = (),
    single: bool = False,
) -> tuple[Scan, tuple[ReportDocument, ...]]:
    """Publish canonical observations in the given order, moving every line daily."""
    ref = ScanRef(run_id=f"run-{day}")
    request = ProjectRequest(
        version=2,
        project_id=project,
        project="orders",
        project_revision=1,
        plan_digest="a" * 64,
        config=ScanConfig(scope="full", provider="deepseek", model="deepseek-flash"),
    )
    pin = Pin(
        repository_id=repository,
        tree="f" * 40,
        repository=Repository(name="demo/orders", commit=f"{day:040x}"),
    )
    scope = (
        Scope(scan=ref, reader="assessment", pin=pin)
        if single
        else project_scope(ref, request, pin, "scan")
    )
    evidence = []
    spans = []
    for i, name in enumerate(("A", "B", "C"), 1):
        excerpt = f"Check {name}: {'pending' if name in observed else 'complete'}"
        span = span_for(scope, i, f"{name}.txt", day, day, excerpt.encode())
        spans.append(span)
        evidence.append(
            Evidence(
                id=f"E{i}",
                path=span.path,
                line=day,
                excerpt=excerpt,
                origin=None if single else Origin.from_span(pin, "scan", span),
            )
        )
    coverage = RepositoryCoverage(
        repository_id=repository,
        repository=pin.repository.name,
        pin=pin,
        mode="scan",
        supplied=("E1", "E2", "E3"),
        excluded=(),
        gaps=gaps,
    )
    source = ReviewInput(
        scan=ref,
        request=ScanRequest(repository=pin.repository, config=request.config)
        if single
        else request,
        schema_version=1 if single else 2,
        evidence=tuple(evidence),
        coverage=() if single else (coverage,),
        provenance=Provenance(
            reads=ReadLog(scope=scope, spans=tuple(spans)),
            citations=tuple(
                Citation(id=e.id, span_id=s.id)
                for e, s in zip(evidence, spans, strict=True)
            ),
            assumptions=(),
        )
        if single
        else None,
        missing=gaps,
        knowledge_base="disabled",
        prompt_revision=SOURCE.prompt_revision,
    )
    sections = tuple(
        s.model_copy(
            update={
                "evidence_ids": tuple(e for e in coverage.supplied if e not in skipped)
            }
        )
        for s in assemble_assessment(SOURCE, DRAFT).sections
    )
    entries = tuple(
        RegisterEntry(
            id=f"REG-{i:03}",
            chapters=("07-test-coverage",),
            concern=name,
            evidence_ids=(f"E{'ABC'.index(name) + 1}",),
            limitation=None,
        )
        for i, name in enumerate(observed, 1)
    )
    assessment = Assessment(
        source=source,
        sections=sections,
        register_entries=entries,
        omissions=(
            Omission(
                repository_id=repository,
                evidence_ids=skipped,
                reason="Deferred.",
                limitation="Repair unknown.",
            ),
        )
        if skipped
        else (),
    )
    items = tuple(
        Observation(
            id=f"OBS-{i:03}",
            **CHECK.model_dump(exclude={"title", "register_ids"}),
            title=f"{entry.concern} on day {day}",
            register_ids=(entry.id,),
        )
        for i, entry in enumerate(entries, 1)
    )
    observations = Observations(assessment=assessment, items=items, exclusions=())
    ratings = ClassificationDraft(
        ratings={
            item.id: RATING.model_copy(
                update={"severity": "high" if day == 1 else "low"}
            )
            for item in items
        }
    )
    stage = Consolidated(
        classified=ratings.bind(observations),
        proposal=ConsolidationProposal(groups=(), relationships=()),
    )
    draft = ReportDraft(
        summary="Review complete",
        recommendations={
            item.id: ACTION.model_copy(update={"priority": i})
            for i, item in enumerate(items, 1)
        },
    )
    docs = reconcile(assessment, draft.bind(stage))
    start = datetime(2026, 12, day, tzinfo=UTC)
    scan = Scan(
        run_id=ref.run_id,
        request=source.request,
        state="complete",
        requested_at=start,
        started_at=start,
        finished_at=start + timedelta(minutes=8),
        documents=tuple(d.ref for d in docs),
    )
    return scan, docs


def test_switching_readers_keeps_the_same_project_identity() -> None:
    owner = "a" * 24
    scan, report = review(1, "B", single=True)
    with pytest.raises(ValueError, match="project scan"):
        ProjectFindings.reconcile(None, scan, report)
    first = ProjectFindings.reconcile(None, scan, report, project_id=owner)
    second = ProjectFindings.reconcile(first, *review(2, "B"))
    third = ProjectFindings.reconcile(
        second, *review(3, "B", single=True), project_id=owner
    )
    (finding,) = third.items
    assert finding.id == first.items[0].id
    assert [e.run_id for e in finding.history] == ["run-1", "run-2", "run-3"]


def test_new_repeated_and_unchecked_findings_across_scans() -> None:
    first = ProjectFindings.reconcile(None, *review(1, "A", "B"))
    scan, report = review(2, "C", "A", gaps=("Incomplete review",))
    second = ProjectFindings.reconcile(first, scan, report)
    a, b, c = second.items
    assert a.id == first.items[0].id
    assert [
        (s.run_id, s.observation_id) for s in a.history if not isinstance(s, Resolution)
    ] == [("run-1", "OBS-001"), ("run-2", "OBS-002")]
    assert a.last_seen.at == scan.finished_at
    assert b == first.items[1] and b.last_seen.run_id != second.run_id
    assert c.id not in {a.id, b.id} and c.last_seen.evidence_ids == ("E3",)
    assert second.open_counts == {"high": 1, "low": 2}
    assert first.open_counts == {"high": 2}
    assert ProjectFindings.reconcile(second, scan, report) == second
    with pytest.raises(ValueError, match="completed project scan"):
        ProjectFindings.reconcile(
            first, scan.model_copy(update={"state": "failed"}), report
        )
    with pytest.raises(ValueError, match="newer"):
        ProjectFindings.reconcile(second, *review(1, "A"))


@pytest.mark.parametrize("reason", ["fixed", "no-longer-present"])
def test_verified_resolution_and_recurrence_keep_dated_history(
    reason: Literal["fixed", "no-longer-present"],
) -> None:
    yesterday = ProjectFindings.reconcile(None, *review(1, "A"))
    (original,) = yesterday.items
    scan, report = review(2)
    assert ProjectFindings.reconcile(yesterday, scan, report).open_counts == {"high": 1}
    proof = VerifiedResolution(
        finding_id=original.id,
        last_seen_run_id="run-1",
        run_id="run-2",
        reason=reason,
        explanation="A is complete.",
        evidence_ids=("E1",),
    )
    today = ProjectFindings.reconcile(yesterday, scan, report, verified=(proof,))
    (resolved,) = today.items
    assert resolved.resolved and not today.open_counts
    assert resolved.last_seen == original.last_seen
    assert resolved.last_seen.at == datetime(2026, 12, 1, 0, 8, tzinfo=UTC)
    event = resolved.history[-1]
    assert isinstance(event, Resolution) and event.reason == reason
    assert event.at == scan.finished_at and event.run_id == scan.run_id
    assert ProjectFindings.reconcile(today, scan, report, verified=(proof,)) == today
    skipped = ProjectFindings.reconcile(today, *review(3, gaps=("Not rechecked",)))
    assert skipped.items == today.items
    later = ProjectFindings.reconcile(skipped, *review(4, "A"))
    (reopened,) = later.items
    assert reopened.id == original.id and reopened.history[:-1] == resolved.history
    assert reopened.last_seen.run_id == "run-4" and later.open_counts == {"low": 1}
    assert ProjectFindings.model_validate_json(later.model_dump_json()) == later


def test_resolution_needs_current_uncontested_evidence() -> None:
    first = ProjectFindings.reconcile(None, *review(1, "A"))
    proof = VerifiedResolution(
        finding_id=first.items[0].id,
        last_seen_run_id="run-1",
        run_id="run-2",
        reason="fixed",
        explanation="Checked A.",
        evidence_ids=("E1",),
    )
    for result in (
        review(2, gaps=("A unread",)),
        review(2, skipped=("E1",)),
        review(2, repository=99),
    ):
        with pytest.raises(ValueError, match="current evidence"):
            ProjectFindings.reconcile(first, *result, verified=(proof,))
    for ids in (("E2",), ("E1", "unknown")):
        unrelated = proof.model_copy(update={"evidence_ids": ids})
        with pytest.raises(ValueError, match="current evidence"):
            ProjectFindings.reconcile(first, *review(2), verified=(unrelated,))
    for result in (review(2, "A"), review(2, "A", "A"), review(3)):
        with pytest.raises(ValueError, match="conflicting resolution"):
            ProjectFindings.reconcile(first, *result, verified=(proof,))


def test_never_choose_a_match_by_report_order_or_path_alone() -> None:
    first = ProjectFindings.reconcile(None, *review(1, "A"))
    (original,) = first.items
    ambiguous = ProjectFindings.reconcile(first, *review(2, "A", "A"))
    old, left, right = ambiguous.items
    assert old == original and left.id != right.id
    assert left.possible_matches == right.possible_matches == (original.id,)
    other = ProjectFindings.reconcile(first, *review(2, "A", repository=99))
    old, new = other.items
    assert old == original and new.possible_matches == ()
    with pytest.raises(ValueError, match="different project"):
        ProjectFindings.reconcile(first, *review(2, "A", project="b" * 24))
