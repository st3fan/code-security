import pytest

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
