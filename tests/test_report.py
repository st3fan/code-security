import pytest
from pydantic import ValidationError

from codesec.cwe_result import CweResult
from codesec.report import (
    Backlog,
    Index,
    Progress,
    Reconciliation,
    ReportDocument,
    Summary,
    Validation,
    reconcile,
    validate_documents,
)
from codesec.review import (
    Assessment,
    Classified,
    Consolidated,
    ConsolidationProposal,
    Exclusion,
    Observations,
    Relationship,
    ReportProposal,
    Section,
)
from codesec.scripted import SOURCE, assess, propose


def empty(
    assessment: Assessment, *, exclusions: tuple[Exclusion, ...] = ()
) -> ReportProposal:
    observations = Observations(assessment=assessment, items=(), exclusions=exclusions)
    return ReportProposal(
        consolidated=Consolidated(
            classified=Classified(observations=observations, ratings=()),
            proposal=ConsolidationProposal(groups=(), relationships=()),
        ),
        summary="No actions proposed.",
        recommendations=(),
    )


def test_deferred_concern_preserves_the_assessment_and_follow_up() -> None:
    assessment = assess(SOURCE)
    exclusion = Exclusion(
        register_id="REG-001",
        disposition="insufficient-evidence",
        rationale="Only one checklist supplied.",
        follow_up="Request the remaining checks.",
    )
    with_action = reconcile(assessment, propose(assessment))
    deferred = reconcile(assessment, empty(assessment, exclusions=(exclusion,)))
    assert [d.ref for d in with_action] == [d.ref for d in deferred]
    assert with_action[:8] == deferred[:8]
    assert len(deferred) == 15
    docs = {d.ref.key: d.content for d in deferred}
    links = docs["12-reconciliation"]
    assert isinstance(links, Reconciliation)
    assert links.rows[0].disposition == "insufficient-evidence"
    assert links.rows[0].follow_up == exclusion.follow_up
    assert docs["08-recommendations"] == Backlog(recommendations=())
    summary = docs["09-executive-summary"]
    assert isinstance(summary, Summary) and summary.observations == 0
    progress = docs["00-progress"]
    assert isinstance(progress, Progress) and progress.missing == SOURCE.missing


def test_lead_links_survive_reconciliation_without_deciding_the_register() -> None:
    original = assess(SOURCE)
    assert "leadDecisions" not in original.model_dump()
    link = {"kind": "accepted", "registerId": "REG-001"}
    lead = {
        "id": "L1",
        "question": "Is the policy checked?",
        "evidenceIds": ["E2"],
        "outcome": link,
    }
    draft = {**original.model_dump(), "leadDecisions": [lead]}
    for invalid in (
        {**lead, "id": "L2"},
        {**lead, "evidenceIds": ["E3"]},
        {**lead, "outcome": {**link, "registerId": "REG-009"}},
    ):
        with pytest.raises(ValidationError):
            Assessment.model_validate({**draft, "leadDecisions": [invalid]})
    assessment = Assessment.model_validate(draft)
    with pytest.raises(ValidationError, match="register entry"):
        empty(assessment)
    with pytest.raises(ValueError, match="Assessment changed"):
        reconcile(assessment, propose(original))
    exclusion = Exclusion(
        register_id="REG-001",
        disposition="insufficient-evidence",
        rationale="Only one checklist.",
        follow_up="Ask for the full set.",
    )
    for proposal, count in (
        (propose(assessment), 1),
        (empty(assessment, exclusions=(exclusion,)), 0),
    ):
        docs = reconcile(assessment, proposal)
        assert len(docs) == 15
        by_key = {doc.ref.key: doc.content.model_dump(mode="json") for doc in docs}
        assert by_key["observation-register"]["leadDecisions"] == [lead]
        assert by_key["09-executive-summary"]["observations"] == count
        assert len(by_key["12-reconciliation"]["rows"]) == 1
        validate_documents(assessment, docs[:-1]).require_pass()


@pytest.mark.parametrize(
    ("assessed", "missing", "outcome"),
    [
        (7, (), "complete"),
        (7, (".gitignore: unread",), "complete"),
        (7, ("src/app.py: unread",), "complete"),
        (6, (".gitignore: unread", "LICENSE: unread"), "complete"),
        (1, (), "complete"),
        (0, (), "failed"),
    ],
)
def test_empty_actions_do_not_decide_coverage(
    assessed: int, missing: tuple[str, ...], outcome: str
) -> None:
    source = SOURCE.model_copy(update={"missing": missing})
    sections = tuple(
        Section(
            chapter=s.chapter,
            evidence_ids=("E1",) if i < assessed else (),
            strengths=(),
            limitations=() if i < assessed else ("No input supplied.",),
        )
        for i, s in enumerate(assess(source).sections)
    )
    assessment = Assessment(source=source, sections=sections, register_entries=())
    proposal = ReportProposal.model_validate_json(empty(assessment).model_dump_json())
    docs = reconcile(assessment, proposal)
    assert len(docs) == len({d.ref.key for d in docs}) == 15
    by_key = {d.ref.key: d.content for d in docs}
    assert by_key["08-recommendations"] == Backlog(recommendations=())
    assert by_key["11-observation-index"] == Index(items=(), relationships=())
    assert by_key["12-reconciliation"] == Reconciliation(rows=())
    summary = by_key["09-executive-summary"]
    assert isinstance(summary, Summary) and summary.observations == 0
    progress = by_key["00-progress"]
    assert isinstance(progress, Progress) and progress.outcome == outcome
    assert progress.missing == missing
    assert progress.unassessed == tuple(s.chapter for s in sections[assessed:])
    assert bool(progress.next_step) == (assessed < 7 or bool(missing))

    wrong = progress.model_copy(
        update={"outcome": "failed" if assessed else "complete"}
    )
    changed = docs[-2].model_copy(update={"content": wrong})
    with pytest.raises(ValueError, match="completeness"):
        validate_documents(assessment, (*docs[:-2], changed)).require_pass()


def test_recheck_saved_proposal_against_independent_register() -> None:
    original = assess(SOURCE)
    omitted = Assessment(source=SOURCE, sections=original.sections, register_entries=())
    with pytest.raises(ValueError, match="REG-001"):
        reconcile(original, empty(omitted))
    proposal = propose(original)
    docs = reconcile(original, proposal)
    assert (
        reconcile(
            Assessment.model_validate_json(original.model_dump_json()),
            ReportProposal.model_validate_json(proposal.model_dump_json()),
        )
        == docs
    )
    checks = validate_documents(original, docs[:-1])
    assert docs[-1].content == checks
    checks.require_pass()
    incomplete = validate_documents(original, docs[1:-1])
    assert [check.result for check in incomplete.checks] == [
        "fail",
        "unchecked",
        "unchecked",
    ]
    with pytest.raises(ValueError, match="Missing"):
        Validation(checks=checks.checks[:-1]).require_pass()
    with pytest.raises(ValueError, match="unchecked"):
        Validation(checks=(checks.checks[0], *incomplete.checks[1:])).require_pass()


def test_critical_severity_is_counted_in_the_executive_summary() -> None:
    assessment = assess(SOURCE)
    raw = propose(assessment).model_dump()
    raw["consolidated"]["classified"]["ratings"][0]["severity"] = "critical"
    docs = reconcile(assessment, ReportProposal.model_validate(raw))
    summary = next(d.content for d in docs if isinstance(d.content, Summary))
    assert {
        b.label: b.count for b in summary.breakdown if b.dimension == "severity"
    } == {"critical": 1}


@pytest.mark.parametrize("defect", ["total", "breakdown", "link", "row", "gap"])
def test_well_formed_records_can_still_fail_validation(defect: str) -> None:
    assessment = assess(SOURCE)
    docs = reconcile(assessment, propose(assessment))
    values = {d.ref.key: d.model_dump(mode="json") for d in docs[:-1]}
    if defect == "total":
        values["09-executive-summary"]["content"]["observations"] = 2
    elif defect == "breakdown":
        values["09-executive-summary"]["content"]["breakdown"][0]["count"] = 2
    elif defect == "link":
        values["11-observation-index"]["content"]["items"][0]["dependsOn"] = ["OBS-404"]
    elif defect == "row":
        values["12-reconciliation"]["content"]["rows"] = []
    else:
        values["00-progress"]["content"]["missing"] = []
    changed = tuple(ReportDocument.model_validate(v) for v in values.values())
    checks = validate_documents(assessment, changed)
    expected = "completeness" if defect in ("row", "gap") else "integrity"
    assert [c.category for c in checks.checks if c.result == "fail"] == [expected]
    with pytest.raises(ValueError, match=expected):
        checks.require_pass()


MATCH = CweResult(
    status="matched",
    id=862,
    name="Missing Authorization",
    rationale="The operation has no authorization check.",
    version="4.20",
)


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "unknown"},
        {"id": None},
        {"id": 0},
        {"id": -1},
        {"id": True},
        {"id": "862"},
        {"name": None},
        {"name": " "},
        {"rationale": "\n"},
        {"version": ""},
        {"status": "unavailable"},
        {"extra": "not allowed"},
    ],
)
def test_cwe_result_rejects_malformed_structure(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CweResult.model_validate({**MATCH.model_dump(), **changes})


@pytest.mark.parametrize(
    "status", ["no-candidates", "insufficient-evidence", "unavailable"]
)
def test_cwe_nonmatches_are_explicit_and_require_null_identity(status: str) -> None:
    value = {**MATCH.model_dump(), "status": status, "id": None, "name": None}
    result = CweResult.model_validate(value)
    assert CweResult.model_validate_json(result.model_dump_json()) == result
    for field, content in (("id", 862), ("name", "Missing Authorization")):
        with pytest.raises(ValueError):
            CweResult.model_validate({**value, field: content})


def two_observations(*, duplicate: bool = False) -> ReportProposal:
    proposal = propose(assess(SOURCE)).model_dump()
    stage = proposal["consolidated"]
    classified = stage["classified"]
    first = classified["observations"]["items"][0]
    classified["observations"]["items"] += ({**first, "id": "OBS-002"},)
    classified["ratings"] += ({**classified["ratings"][0], "observationId": "OBS-002"},)
    if duplicate:
        stage["proposal"]["relationships"] = (
            Relationship(
                kind="duplicate-of",
                source="OBS-002",
                target="OBS-001",
                rationale="The same underlying concern.",
            ).model_dump(),
        )
    else:
        proposal["recommendations"] += (
            {**proposal["recommendations"][0], "observationId": "OBS-002"},
        )
    return ReportProposal.model_validate(proposal)


def test_cwe_catalog_independent_round_trip() -> None:
    assessment = assess(SOURCE)
    proposal = propose(assessment)
    unmapped = reconcile(assessment, proposal)
    index = next(d.content for d in unmapped if isinstance(d.content, Index))
    assert index.items[0].cwe is None
    assert (
        tuple(ReportDocument.model_validate_json(d.model_dump_json()) for d in unmapped)
        == unmapped
    )
    # The mapping is part of the report; reading it needs no catalog lookup.
    snapshot = CweResult.model_validate(
        {**MATCH.model_dump(), "id": 999999, "version": "fixture-snapshot"}
    )
    mapped = reconcile(assessment, proposal, cwe={"OBS-001": snapshot})
    rebuilt = tuple(
        ReportDocument.model_validate_json(d.model_dump_json()) for d in mapped
    )
    assert rebuilt == mapped
    validate_documents(assessment, rebuilt[:-1]).require_pass()
    for old, new in zip(unmapped, mapped, strict=True):
        if isinstance(new.content, Index):
            assert new.content.items[0].cwe == snapshot
            assert (
                new.content.items[0].model_copy(update={"cwe": None}) == index.items[0]
            )
            assert new.content.relationships == index.relationships
        else:
            assert new == old


def test_cwe_requires_exact_canonical_ids_and_one_version() -> None:
    proposal = two_observations(duplicate=True)
    assessment = proposal.consolidated.classified.observations.assessment
    docs = reconcile(assessment, proposal, cwe={"OBS-001": MATCH})
    index = next(d.content for d in docs if isinstance(d.content, Index))
    assert len(index.items) == 1 and index.items[0].cwe == MATCH
    for mapping in ({}, {"OBS-002": MATCH}, {"OBS-001": MATCH, "OBS-002": MATCH}):
        with pytest.raises(ValueError, match="canonical"):
            reconcile(assessment, proposal, cwe=mapping)
    independent = two_observations()
    with pytest.raises(ValueError, match="version"):
        reconcile(
            assessment,
            independent,
            cwe={
                "OBS-001": MATCH,
                "OBS-002": MATCH.model_copy(update={"version": "other"}),
            },
        )
    no_findings = Assessment(
        source=assessment.source, sections=assessment.sections, register_entries=()
    )
    assert reconcile(no_findings, empty(no_findings), cwe={}) == reconcile(
        no_findings, empty(no_findings)
    )
    with pytest.raises(ValueError, match="canonical"):
        reconcile(no_findings, empty(no_findings), cwe={"OBS-001": MATCH})


@pytest.mark.parametrize("defect", ["missing", "version"])
def test_saved_cwe_requires_complete_consistent_mapping(defect: str) -> None:
    proposal = two_observations()
    assessment = proposal.consolidated.classified.observations.assessment
    docs = reconcile(assessment, proposal, cwe={"OBS-001": MATCH, "OBS-002": MATCH})
    values = [doc.model_dump() for doc in docs[:-1]]
    index = next(
        v["content"] for v in values if v["ref"]["key"] == "11-observation-index"
    )
    if defect == "missing":
        del index["items"][1]["cwe"]
    else:
        index["items"][1]["cwe"]["version"] = "other"
    rebuilt = tuple(ReportDocument.model_validate(value) for value in values)
    with pytest.raises(ValueError, match="CWE"):
        validate_documents(assessment, rebuilt).require_pass()
