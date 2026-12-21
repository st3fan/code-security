"""Run against the Compose replica set, never the application database."""

import asyncio
import subprocess
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
import pytest_asyncio
from pymongo import AsyncMongoClient
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import OperationFailure

from codesec.domain import (
    Outcome,
    Repository,
    Scan,
    ScanConfig,
    ScanDocument,
    ScanRef,
    ScanRequest,
)
from codesec.storage import (
    Database,
    Record,
    create_scan,
    load_document,
    load_scan,
    store_document,
    transition_scan,
)
from examples.mongo_scan import MONGO_URI
from examples.scan import inventory, register

pytestmark = pytest.mark.asyncio

REQUEST = ScanRequest(
    repository=Repository(name="demo/orders", commit="a" * 40),
    config=ScanConfig(scope="full", provider="fixture", model="scripted"),
)
REF = ScanRef(run_id="R-1")
FILES = inventory(REF.run_id, "D-1", ("orders.py",))
START = datetime(2026, 12, 20, 3, tzinfo=UTC)
END = START + timedelta(seconds=10)


@pytest_asyncio.fixture
async def db() -> AsyncIterator[Database]:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as client:
        database = client[f"codesec_test_{uuid4().hex}"]
        try:
            yield database
        finally:
            await client.drop_database(database.name)


async def start(db: Database, ref: ScanRef = REF) -> None:
    await create_scan(db, ref, REQUEST, START)
    await transition_scan(db, ref, "running", START)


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


@pytest.mark.parametrize("outcome", ["complete", "partial", "failed"])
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
