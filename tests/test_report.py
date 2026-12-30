from hashlib import sha256

import pytest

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
    Observations,
    Relationship,
    ReportProposal,
    ReviewInput,
    Section,
    assemble_assessment,
)
from codesec.scripted import DRAFT, MODELS, SOURCE
from codesec.stages import FIXED_ENGINE, assess, propose, scripted_inference
from codesec.standalone import review
from examples.assessment import example_source
from examples.engine import STAND_IN, responses


@pytest.mark.asyncio
async def test_full_engine_swap_preserves_assessment_and_reconciles_deferred_work() -> (
    None
):
    source = await example_source()
    fixed = await review(FIXED_ENGINE, source, scripted_inference)
    deferred = await review(STAND_IN, source, responses)
    assert STAND_IN.stages == ("assess", "report")
    assert [d.ref for d in fixed] == [d.ref for d in deferred]
    assert fixed[:8] == deferred[:8]
    assert len(deferred) == 15
    docs = {d.ref.key: d.content for d in deferred}
    links = docs["12-reconciliation"]
    assert isinstance(links, Reconciliation)
    assert links.rows[0].disposition == "insufficient-evidence"
    summary = docs["09-executive-summary"]
    assert isinstance(summary, Summary) and summary.observations == 0
    progress = docs["00-progress"]
    assert isinstance(progress, Progress) and progress.missing == (
        "production.toml: unavailable",
    )


def empty(assessment: Assessment) -> ReportProposal:
    observations = Observations(assessment=assessment, items=(), exclusions=())
    return ReportProposal(
        consolidated=Consolidated(
            classified=Classified(observations=observations, ratings=()),
            proposal=ConsolidationProposal(groups=(), relationships=()),
        ),
        summary="No actions proposed.",
        recommendations=(),
    )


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
    sections = assemble_assessment(SOURCE, DRAFT).sections
    sections = tuple(
        Section(
            chapter=s.chapter,
            evidence_ids=("E1",) if i < assessed else (),
            strengths=(),
            limitations=() if i < assessed else ("No input supplied.",),
        )
        for i, s in enumerate(sections)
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

    # The historical outcome was valid only with usable evidence and a coverage gap.
    old_progress = progress.model_copy(update={"outcome": "partial"})
    old_doc = docs[-2].model_copy(update={"content": old_progress})
    checks = validate_documents(assessment, (*docs[:-2], old_doc))
    if assessed and (assessed < 7 or missing):
        checks.require_pass()
    else:
        with pytest.raises(ValueError, match="completeness"):
            checks.require_pass()


@pytest.mark.asyncio
async def test_recheck_saved_proposal_against_independent_register() -> None:
    original = await assess(SOURCE, MODELS["assess"])
    omitted = Assessment(source=SOURCE, sections=original.sections, register_entries=())
    with pytest.raises(ValueError, match="REG-001"):
        reconcile(original, empty(omitted))
    proposal = await propose(original)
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


@pytest.mark.asyncio
async def test_unmarked_review_rejects_critical_even_when_counts_agree() -> None:
    raw = SOURCE.model_dump()
    raw["request"]["config"].pop("severityScale")
    source = ReviewInput.model_validate(raw)
    assert source.model_dump() == raw
    assessment = await assess(source, MODELS["assess"])
    proposal = await propose(assessment)
    checkpoint = proposal.consolidated.classified.model_dump()
    checkpoint["ratings"][0]["severity"] = "critical"
    with pytest.raises(ValueError, match="outside the approved severity scale"):
        Classified.model_validate(checkpoint)

    docs = reconcile(assessment, proposal)
    records = {d.ref.key: d.model_dump(mode="json") for d in docs[:-1]}
    records["11-observation-index"]["content"]["items"][0]["rating"]["severity"] = (
        "critical"
    )
    for bucket in records["09-executive-summary"]["content"]["breakdown"]:
        if bucket["dimension"] == "severity":
            bucket["label"] = "critical"
    changed = tuple(ReportDocument.model_validate(v) for v in records.values())
    with pytest.raises(ValueError, match="outside the approved severity scale"):
        validate_documents(assessment, changed).require_pass()


@pytest.mark.asyncio
@pytest.mark.parametrize("defect", ["total", "breakdown", "link", "row", "gap"])
async def test_well_formed_records_can_still_fail_validation(defect: str) -> None:
    assessment = await assess(SOURCE, MODELS["assess"])
    docs = await review(FIXED_ENGINE, SOURCE, scripted_inference)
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
    "status", ["not-applicable", "insufficient-evidence", "unavailable"]
)
def test_cwe_nonmatches_are_explicit_and_require_null_identity(status: str) -> None:
    value = {**MATCH.model_dump(), "status": status, "id": None, "name": None}
    result = CweResult.model_validate(value)
    assert CweResult.model_validate_json(result.model_dump_json()) == result
    for field, content in (("id", 862), ("name", "Missing Authorization")):
        with pytest.raises(ValueError):
            CweResult.model_validate({**value, field: content})


async def two_observations(*, duplicate: bool = False) -> ReportProposal:
    assessment = await assess(SOURCE, MODELS["assess"])
    proposal = (await propose(assessment)).model_dump()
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


@pytest.mark.asyncio
async def test_cwe_legacy_bytes_and_catalog_independent_round_trip() -> None:
    assessment = await assess(SOURCE, MODELS["assess"])
    raw = (await propose(assessment)).model_dump()
    rating = raw["consolidated"]["classified"]["ratings"][0]
    del rating["tags"]
    proposal = ReportProposal.model_validate(raw)
    legacy = reconcile(assessment, proposal)
    old_index = next(d for d in legacy if isinstance(d.content, Index))
    assert isinstance(old_index.content, Index)
    assert "cwe" not in old_index.content.items[0].model_dump()
    # Captured from the scripted fixture using the pre-CWE report implementation.
    assert sha256(old_index.model_dump_json().encode()).hexdigest() == (
        "b05fd8ae188a4036b87518faf54fe14b90f03a0b94853bac2ab59ca273f09497"
    )
    assert (
        tuple(ReportDocument.model_validate_json(d.model_dump_json()) for d in legacy)
        == legacy
    )
    # Historical names, versions and even IDs are read without consulting a catalog.
    historical = CweResult.model_validate(
        {**MATCH.model_dump(), "id": 999999, "version": "historical-snapshot"}
    )
    mapped = reconcile(assessment, proposal, cwe={"OBS-001": historical})
    rebuilt = tuple(
        ReportDocument.model_validate_json(d.model_dump_json()) for d in mapped
    )
    assert rebuilt == mapped
    validate_documents(assessment, rebuilt[:-1]).require_pass()
    for old, new in zip(legacy, mapped, strict=True):
        if isinstance(new.content, Index):
            assert new.content.items[0].cwe == historical
            assert new.content.model_dump(exclude={"items": {0: {"cwe"}}}) == (
                old.content.model_dump()
            )
        else:
            assert new == old


@pytest.mark.asyncio
async def test_cwe_requires_exact_canonical_ids_and_one_version() -> None:
    proposal = await two_observations(duplicate=True)
    assessment = proposal.consolidated.classified.observations.assessment
    docs = reconcile(assessment, proposal, cwe={"OBS-001": MATCH})
    index = next(d.content for d in docs if isinstance(d.content, Index))
    assert len(index.items) == 1 and index.items[0].cwe == MATCH
    for mapping in ({}, {"OBS-002": MATCH}, {"OBS-001": MATCH, "OBS-002": MATCH}):
        with pytest.raises(ValueError, match="canonical"):
            reconcile(assessment, proposal, cwe=mapping)
    independent = await two_observations()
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


@pytest.mark.asyncio
@pytest.mark.parametrize("defect", ["missing", "version"])
async def test_saved_cwe_requires_complete_consistent_mapping(defect: str) -> None:
    proposal = await two_observations()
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
