import pytest
from pydantic import ValidationError
from pydantic_ai.models import override_allow_model_requests

from codesec.assessment import FIXED_V4, AssessmentStrategy, InferAssessment
from codesec.domain import OPENAI_SOL, ScanConfig, ScanRequest
from codesec.report import Progress, Reconciliation, Register, Validation, reconcile
from codesec.review import AssessmentDraft, ReviewInput, Section, Strength
from codesec.scripted import MODELS
from codesec.stages import assess, propose
from examples.assessment import STAND_IN, example_source, run

pytestmark = pytest.mark.asyncio


async def test_fixed_assessment_handoff() -> None:
    source = await example_source()
    assessment = await assess(source, MODELS["assess"])
    assert [s.evidence_ids for s in assessment.sections] == [
        (),
        (),
        (),
        ("E1",),
        (),
        (),
        ("E2",),
    ]
    (entry,) = assessment.register_entries
    assert entry.id == "REG-001"
    assert entry.chapters == ("04-security-controls", "07-test-coverage")
    assert entry.evidence_ids == ("E1", "E2")

    docs = reconcile(assessment, await propose(assessment))
    assert len(docs) == 15
    by_key = {doc.ref.key: doc.content for doc in docs}
    links = by_key["12-reconciliation"]
    assert isinstance(links, Reconciliation)
    (row,) = links.rows
    assert row.register_id == entry.id and row.observation_ids == ("OBS-001",)
    progress = by_key["00-progress"]
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.missing == ("production.toml: unavailable",)
    checks = by_key["13-validation"]
    assert isinstance(checks, Validation)
    checks.require_pass()


async def test_swap_changes_the_draft_but_not_the_source_or_report_contract() -> None:
    source = await example_source()
    with override_allow_model_requests(False):
        baseline = await run(source, FIXED_V4)
        candidate = await run(source, STAND_IN)
    assert baseline.strategy != candidate.strategy
    assert (
        baseline.prompt_revision == candidate.prompt_revision == source.prompt_revision
    )
    assert [d.ref for d in candidate.documents] == [d.ref for d in baseline.documents]
    original = {d.ref.key: d.content for d in baseline.documents}
    docs = {d.ref.key: d.content for d in candidate.documents}
    register = docs["observation-register"]
    assert isinstance(register, Register) and register.source == source
    assert register.entries[0].evidence_ids == ("E1", "E3", "E2")
    deployment = docs["06-deployment"]
    assert isinstance(deployment, Section) and deployment.evidence_ids == ("E3",)
    previous = original["00-progress"]
    assert isinstance(previous, Progress) and "06-deployment" in previous.unassessed
    progress = docs["00-progress"]
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.missing == previous.missing == ("production.toml: unavailable",)
    assert "06-deployment" not in progress.unassessed
    assert docs["12-reconciliation"] == original["12-reconciliation"]


async def test_strategy_citations_require_a_read_but_not_a_true_claim() -> None:
    source = await example_source()

    async def miscite(inputs: ReviewInput, infer: InferAssessment) -> AssessmentDraft:
        draft = await STAND_IN.propose(inputs, infer)
        claim = Strength(
            chapter="06-deployment",
            statement="Production exports omit email addresses.",
            evidence_ids=(citation,),
        )
        return draft.model_copy(update={"strengths": (claim,)})

    strategy = AssessmentStrategy("miscited-v1", miscite)
    citation = "E4"
    with pytest.raises(ValidationError, match="only supplied evidence"):
        await assess(source, MODELS["assess"], strategy=strategy)

    # A real column-order assertion cannot establish production settings.
    citation = "E2"
    result = await assess(source, MODELS["assess"], strategy=strategy)
    assert result.sections[5].evidence_ids == ("E2",)
    assert result.source.evidence[1].excerpt == 'assert columns[0] == "order_id"'
    assert result.source.provenance
    assert result.source.provenance.relevance == "requires-human-review"


async def test_hosted_assessment_does_not_trust_a_strategy_name() -> None:
    source = await example_source()
    assert isinstance(source.request, ScanRequest)
    request = ScanRequest(
        repository=source.request.repository,
        config=ScanConfig(
            scope="full", provider=OPENAI_SOL.provider, model=OPENAI_SOL.model
        ),
    )
    hosted = ReviewInput.model_validate({**source.model_dump(), "request": request})
    impostor = AssessmentStrategy(FIXED_V4.id, STAND_IN.propose)
    with pytest.raises(ValueError, match="fixed V4"):
        await assess(hosted, MODELS["assess"], strategy=impostor)
