"""Temporal adapters for the standalone scan steps."""

from datetime import UTC, datetime

from temporalio import activity

from codesec.domain import DocumentRef, ScanRef, ScanRequest
from codesec.fixtures import Step, fixture_document
from codesec.storage import (
    Database,
    create_scan,
    interrupt_scan,
    store_document,
    transition_scan,
)


class ScanActivities:
    def __init__(self, db: Database) -> None:
        self.db = db

    @activity.defn
    async def begin_scan(self, ref: ScanRef, request: ScanRequest) -> ScanRef:
        await create_scan(self.db, ref, request, datetime.now(UTC))
        return await transition_scan(self.db, ref, "running", datetime.now(UTC))

    @activity.defn
    async def save_fixture(self, ref: ScanRef, step: Step) -> DocumentRef:
        return await store_document(self.db, ref, fixture_document(ref, step))

    @activity.defn
    async def complete_scan(self, ref: ScanRef) -> ScanRef:
        return await transition_scan(self.db, ref, "complete", datetime.now(UTC))

    @activity.defn
    async def record_interruption(self, ref: ScanRef, request: ScanRequest) -> None:
        await interrupt_scan(self.db, ref, request, datetime.now(UTC))
