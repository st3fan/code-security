"""Run against the Compose replica set, never the application database."""

import asyncio
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import OperationFailure

from codesec.citations import verify_citations
from codesec.cwe_result import CweResult
from codesec.domain import (
    Outcome,
    Repository,
    Scan,
    ScanDocument,
    ScanRef,
    ScanRequest,
)
from codesec.fixtures import REQUEST, inventory, register
from codesec.publication import load_report, publish_review, run_direct, save_assessment
from codesec.report import Progress, Register, ReportDocument
from codesec.review import Citation, ReportProposal
from codesec.scripted import MODELS, source_for
from codesec.stages import assess, propose
from codesec.storage import (
    Database,
    create_scan,
    load_document,
    load_scan,
    store_document,
    transition_scan,
)
from examples.citations import read_example

pytestmark = pytest.mark.asyncio

REF = ScanRef(run_id="R-1")
FILES = inventory(REF.run_id, "D-1", ("orders.py",))
START = datetime(2026, 12, 20, 3, tzinfo=UTC)
END = START + timedelta(seconds=10)


async def start(db: Database, ref: ScanRef = REF) -> None:
    await create_scan(db, ref, REQUEST, START)
    await transition_scan(db, ref, "running", START)


async def test_check_citations_before_save_and_publish(db: Database) -> None:
    await start(db)
    ctx = await read_example(REF)
    policy, checklist = ctx.log.spans
    source = verify_citations(
        ctx,
        REQUEST,
        (
            Citation(id="E1", span_id=policy.id),
            Citation(id="E2", span_id=checklist.id),
        ),
    )
    assessment = await assess(source, MODELS["assess"])
    assert assessment.register_entries[0].evidence_ids == ("E1", "E2")
    proposal = await propose(assessment)
    altered = proposal.model_dump()
    saved_input = altered["consolidated"]["classified"]["observations"]["assessment"][
        "source"
    ]
    saved_input["evidence"][0]["excerpt"] = "This did not appear in the read."
    forged = ReportProposal.model_validate(altered)
    with pytest.raises(ValueError, match="verified source"):
        await save_assessment(
            db, REF, forged.consolidated.classified.observations.assessment, context=ctx
        )
    assert not (await load_scan(db, REF)).documents
    links = await save_assessment(db, REF, assessment, context=ctx)
    with pytest.raises(ValueError, match="host read context"):
        await publish_review(db, REF, proposal)
    with pytest.raises(ValueError, match="verified source"):
        await publish_review(db, REF, forged, context=ctx)
    saved_input["evidence"][0]["excerpt"] = source.evidence[0].excerpt
    saved_input["missing"] = ()
    with pytest.raises(ValueError, match="verified source"):
        await publish_review(
            db, REF, ReportProposal.model_validate(altered), context=ctx
        )
    assert (await load_scan(db, REF)).documents == links
    assert await db.project_reviews.count_documents({}) == 0
    assert await publish_review(db, REF, proposal, context=ctx) == REF
    docs = await load_report(db, REF)
    register_doc = docs[7].content
    progress = docs[-2].content
    assert isinstance(register_doc, Register) and register_doc.source == source
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.missing == source.missing


async def test_publication_rollback_retry_and_conflict(db: Database) -> None:
    await start(db)
    assessment = await assess(source_for(REF, REQUEST), MODELS["assess"])
    proposal = await propose(assessment)
    links = await save_assessment(db, REF, assessment)
    await db.command("collMod", "runs", validator={"state": "running"})
    with pytest.raises(OperationFailure) as error:
        await publish_review(db, REF, proposal)
    assert error.value.code == 121
    assert (await load_scan(db, REF)).documents == links
    assert await db.report_entries.count_documents({}) == 1
    assert await db.project_reviews.count_documents({}) == 0
    await db.command("collMod", "runs", validator={})
    assert await publish_review(db, REF, proposal) == REF
    published = await load_scan(db, REF)
    assert published.state == "complete" and len(published.documents) == 15
    assert await publish_review(db, REF, proposal) == REF
    with pytest.raises(ValueError, match="Conflicting"):
        await publish_review(
            db, REF, proposal.model_copy(update={"summary": "Different"})
        )
    assert await load_scan(db, REF) == published
    assert await db.project_reviews.count_documents({}) == 1


async def test_cwe_is_part_of_the_sealed_report(db: Database) -> None:
    await start(db)
    assessment = await assess(source_for(REF, REQUEST), MODELS["assess"])
    await save_assessment(db, REF, assessment)
    proposal = await propose(assessment)
    result = CweResult(
        status="not-applicable",
        id=None,
        name=None,
        version="5.0",
        rationale="The gap is limited to the checklist.",
    )
    for _ in range(2):
        await publish_review(db, REF, proposal, cwe={"OBS-001": result})
    with pytest.raises(ValueError, match="Conflicting"):
        await publish_review(db, REF, proposal)
    await load_report(db, REF)
    changed = await db.report_entries.update_one(
        {"ref.key": "11-observation-index"},
        {"$set": {"content.items.0.cwe.rationale": "Changed"}},
    )
    assert changed.modified_count == 1
    with pytest.raises(ValueError, match="manifest"):
        await load_report(db, REF)


async def test_fresh_reader_and_repeat_need_no_inference(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    await run_direct(db, REF, REQUEST)
    docs = await load_report(db, REF)
    with monkeypatch.context() as patch:
        for key in tuple(MODELS):
            patch.delitem(MODELS, key)
        assert await run_direct(db, REF, REQUEST) == REF
    output = await asyncio.to_thread(
        subprocess.check_output,
        [
            sys.executable,
            "-m",
            "examples.mongo_scan",
            "--database",
            db.name,
            "--review",
            "--read",
            REF.run_id,
        ],
        timeout=20,
    )
    assert (
        tuple(ReportDocument.model_validate_json(line) for line in output.splitlines())
        == docs
    )
    await db.report_entries.update_one(
        {"ref.key": "09-executive-summary"}, {"$set": {"content.summary": "Altered"}}
    )
    with pytest.raises(ValueError, match="manifest"):
        await load_report(db, REF)
    await db.report_entries.delete_one({"ref.key": "10-groups"})
    with pytest.raises(LookupError, match="Missing"):
        await load_report(db, REF)


async def test_follow_links_in_fresh_process(db: Database) -> None:
    command = [sys.executable, "-m", "examples.mongo_scan", "--database", db.name]
    result = await asyncio.to_thread(subprocess.check_output, command, timeout=15)
    ref = ScanRef.model_validate_json(result)
    output = await asyncio.to_thread(
        subprocess.check_output, [*command, "--read", ref.run_id], timeout=15
    )
    lines = output.splitlines()
    scan = Scan.model_validate_json(lines[0])
    assert scan.ref == ref and scan.state == "complete"
    documents = [ScanDocument.model_validate_json(line) for line in lines[1:]]
    assert documents == [
        inventory(ref.run_id, "D-1", ("README.md", "orders.py")),
        register(ref.run_id, "D-2", ()),
    ]
    assert scan.documents == tuple(doc.ref for doc in documents)
    record = await db.runs.find_one({"_id": ref.run_id})
    assert record is not None
    assert record["documents"] == [doc.ref.model_dump() for doc in documents]
    assert isinstance(record["startedAt"], datetime)


async def test_resume_preserves_inputs_and_timestamps(db: Database) -> None:
    requested = datetime(2026, 12, 20, 4, 59, 59, 123456, timezone(timedelta(hours=2)))
    assert await create_scan(db, REF, REQUEST, requested) == REF
    queued = await load_scan(db, REF)
    assert queued.state == "queued" and not queued.documents
    assert queued.requested_at == datetime(2026, 12, 20, 2, 59, 59, 123000, UTC)
    await transition_scan(db, REF, "running", START)
    await create_scan(db, REF, REQUEST, END)
    await transition_scan(db, REF, "running", END)
    other = ScanRequest(
        repository=Repository(name="demo/other", commit="b" * 40), config=REQUEST.config
    )
    with pytest.raises(ValueError, match="Conflicting scan request"):
        await create_scan(db, REF, other, END)
    scan = await load_scan(db, REF)
    assert scan.request == REQUEST and scan.requested_at == queued.requested_at
    assert scan.started_at == START and await db.runs.count_documents({}) == 1


async def test_rollback_and_lost_acknowledgment(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    await start(db)
    # Fail the second write at the server after MongoDB has accepted the insert.
    await db.command("collMod", "runs", validator={"documents": {"$size": 0}})
    with pytest.raises(OperationFailure) as failure:
        await store_document(db, REF, FILES)
    assert failure.value.code == 121  # DocumentValidationFailure
    assert not (await load_scan(db, REF)).documents
    assert await db.scan_documents.count_documents({}) == 0
    await db.command("collMod", "runs", validator={})

    commit = AsyncClientSession.commit_transaction

    async def lose_reply(session: AsyncClientSession) -> None:
        await commit(session)
        raise ConnectionError("lost reply")

    with monkeypatch.context() as patch:
        patch.setattr(AsyncClientSession, "commit_transaction", lose_reply)
        with pytest.raises(ConnectionError, match="lost reply"):
            await store_document(db, REF, FILES)
    assert await load_document(db, FILES.ref) == FILES
    assert (await load_scan(db, REF)).documents == (FILES.ref,)
    assert await store_document(db, REF, FILES) == FILES.ref
    assert await store_document(db, REF, FILES) == FILES.ref
    assert await db.scan_documents.count_documents({}) == 1
    assert (await load_scan(db, REF)).documents == (FILES.ref,)


async def test_ownership_and_conflicts(db: Database) -> None:
    other = ScanRef(run_id="R-2")
    await start(db)
    await start(db, other)
    await store_document(db, REF, FILES)
    with pytest.raises(ValueError, match="another scan"):
        await store_document(db, other, FILES)
    assert not (await load_scan(db, other)).documents
    empty = inventory(other.run_id, "D-1", ())
    with pytest.raises(LookupError):
        await load_document(db, empty.ref)
    await store_document(db, other, empty)
    assert await load_document(db, empty.ref) == empty
    for conflict in (
        inventory(REF.run_id, "D-1", ()),
        inventory(REF.run_id, "D-2", ()),
        register(REF.run_id, "D-1", ()),
    ):
        with pytest.raises(ValueError, match="Conflicting"):
            await store_document(db, REF, conflict)
    assert await load_document(db, FILES.ref) == FILES
    assert await db.scan_documents.count_documents({}) == 2


async def test_concurrent_writers_keep_both_links_once(db: Database) -> None:
    await start(db)
    empty = register(REF.run_id, "D-2", ())
    outputs = (FILES, empty, FILES, empty)
    refs = await asyncio.gather(*(store_document(db, REF, doc) for doc in outputs))
    assert refs == [doc.ref for doc in outputs]
    assert set((await load_scan(db, REF)).documents) == {FILES.ref, empty.ref}
    assert await db.scan_documents.count_documents({}) == 2


@pytest.mark.parametrize("outcome", ["complete", "failed"])
async def test_finalization_is_immutable(db: Database, outcome: Outcome) -> None:
    await start(db)
    await store_document(db, REF, FILES)
    assert await transition_scan(db, REF, outcome, END) == REF
    await transition_scan(db, REF, outcome, END + timedelta(seconds=1))
    assert await store_document(db, REF, FILES) == FILES.ref
    with pytest.raises(ValueError, match="Cannot transition"):
        await transition_scan(db, REF, "running", END)
    with pytest.raises(ValueError, match="Only a running scan"):
        await store_document(db, REF, register(REF.run_id, "D-2", ()))
    with pytest.raises(ValueError, match="Conflicting"):
        await store_document(db, REF, inventory(REF.run_id, "D-1", ()))
    final = await load_scan(db, REF)
    assert final.state == outcome and final.finished_at == END
    assert final.documents == (FILES.ref,)
    assert await load_document(db, FILES.ref) == FILES
    assert await db.scan_documents.count_documents({}) == 1


async def test_reject_inconsistent_records(db: Database) -> None:
    await start(db)
    await store_document(db, REF, FILES)
    await transition_scan(db, REF, "complete", END)
    await db.scan_documents.update_one({}, {"$set": {"ref.runId": "R-2"}})
    with pytest.raises(ValueError, match="does not match"):
        await load_document(db, FILES.ref)
    await db.scan_documents.delete_one({})
    with pytest.raises(LookupError):
        await store_document(db, REF, FILES)
    assert await db.scan_documents.count_documents({}) == 0
    await db.runs.update_one({}, {"$set": {"storageVersion": "future"}})
    with pytest.raises(ValueError, match="Unknown storage version"):
        await load_scan(db, REF)
