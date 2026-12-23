"""Async MongoDB operations for scans and their immutable outputs."""

import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal

from bson.codec_options import CodecOptions
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from codesec.domain import (
    DocumentRef,
    Outcome,
    Scan,
    ScanDocument,
    ScanRef,
    ScanRequest,
    interrupt,
    link_document,
    transition,
)

type Record = dict[str, object]
type Database = AsyncDatabase[Record]

MONGO_URI = os.getenv(
    "CODESEC_MONGO_URI",
    "mongodb://127.0.0.1:27017/?replicaSet=rs0&directConnection=true",
)
_UTC: CodecOptions[Record] = CodecOptions(tz_aware=True, tzinfo=UTC)
_VERSION = "1"


def _scan_record(scan: Scan) -> Record:
    return {
        "_id": scan.run_id,
        "storageVersion": _VERSION,
        **scan.model_dump(exclude={"run_id"}),
    }


def _document_key(ref: DocumentRef) -> dict[str, str]:
    return {"runId": ref.run_id, "key": ref.key}


def _payload(record: Record | None) -> Record:
    if record is None:
        raise LookupError("Missing scan or output document")
    if record.pop("storageVersion", None) != _VERSION:
        raise ValueError("Unknown storage version")
    record.pop("_id")
    return record


def _parse_scan(record: Record) -> Scan:
    run_id = record["_id"]
    scan = Scan.model_validate({**_payload(record), "runId": run_id})
    if scan.model_fields_set != Scan.model_fields.keys():
        raise ValueError("Incomplete scan record")
    return scan


async def load_scan(
    db: Database, ref: ScanRef, *, session: AsyncClientSession | None = None
) -> Scan:
    runs = db.get_collection("runs", codec_options=_UTC)
    record = await runs.find_one({"_id": ref.run_id}, session=session)
    if record is None:
        raise LookupError("Missing scan")
    return _parse_scan(record)


async def list_scans(db: Database, repository: str) -> list[Scan]:
    runs = db.get_collection("runs", codec_options=_UTC)
    cursor = runs.find({"kind": "scan", "request.repository.name": repository}).sort(
        [("requestedAt", -1), ("_id", -1)]
    )
    return [_parse_scan(record) async for record in cursor]


async def load_document(db: Database, ref: DocumentRef) -> ScanDocument:
    record = await db.scan_documents.find_one({"_id": _document_key(ref)})
    document = ScanDocument.model_validate(_payload(record))
    if document.ref != ref:
        raise ValueError("Document does not match its reference")
    return document


async def create_scan(
    db: Database, ref: ScanRef, request: ScanRequest, at: datetime
) -> ScanRef:
    """Queue once. A retry must use the same request and preserves the first time."""
    scan = Scan(run_id=ref.run_id, request=request, requested_at=at)
    try:
        await db.runs.insert_one(_scan_record(scan))
    except DuplicateKeyError:
        if (await load_scan(db, ref)).request != request:
            raise ValueError("Conflicting scan request") from None
    return ref


async def _update_scan(
    db: Database, ref: ScanRef, change: Callable[[Scan], Scan]
) -> ScanRef:
    async def apply(session: AsyncClientSession) -> None:
        scan = await load_scan(db, ref, session=session)
        updated = change(scan)
        if updated != scan:
            await db.runs.replace_one(
                {"_id": ref.run_id}, _scan_record(updated), session=session
            )

    async with db.client.start_session() as session:
        await session.with_transaction(apply)
    return ref


async def transition_scan(
    db: Database, ref: ScanRef, state: Literal["running"] | Outcome, at: datetime
) -> ScanRef:
    """Apply a transition once, retaining the committed timestamp on redelivery."""
    return await _update_scan(
        db,
        ref,
        lambda scan: scan if scan.state == state else transition(scan, state, at),
    )


async def interrupt_scan(
    db: Database, ref: ScanRef, request: ScanRequest, at: datetime
) -> None:
    """Do not close another request if creation failed on a conflicting ID."""
    try:
        await _update_scan(
            db,
            ref,
            lambda scan: interrupt(scan, at) if scan.request == request else scan,
        )
    except LookupError:
        # Cancellation may have prevented the initial insert.
        return


async def store_document(
    db: Database, ref: ScanRef, document: ScanDocument
) -> DocumentRef:
    """Commit a document and its link together, or verify an identical replay."""

    async def store(session: AsyncClientSession) -> bool:
        scan = await load_scan(db, ref, session=session)
        linked = link_document(scan, document.ref)
        if linked == scan:
            return False
        await db.scan_documents.insert_one(
            {
                "_id": _document_key(document.ref),
                "storageVersion": _VERSION,
                **document.model_dump(),
            },
            session=session,
        )
        await db.runs.replace_one(
            {"_id": ref.run_id}, _scan_record(linked), session=session
        )
        return True

    try:
        async with db.client.start_session() as session:
            inserted = await session.with_transaction(store)
    except DuplicateKeyError:
        # A concurrent writer may have committed since our transaction's first read.
        scan = await load_scan(db, ref)
        if document.ref not in scan.documents:
            raise ValueError("Conflicting document or missing link") from None
        inserted = False
    if not inserted and await load_document(db, document.ref) != document:
        raise ValueError("Conflicting document contents")
    return document.ref
