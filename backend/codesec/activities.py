"""Temporal storage activities for the synthetic scan example."""

from datetime import UTC, datetime

from temporalio import activity

from codesec.domain import DocumentRef, ScanRef, ScanRequest
from codesec.publication import publish_review, save_assessment
from codesec.review import Assessment, ReportProposal
from codesec.storage import (
    Database,
    create_scan,
    interrupt_scan,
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
    async def save_assessment(
        self, ref: ScanRef, assessment: Assessment
    ) -> tuple[DocumentRef, ...]:
        return await save_assessment(self.db, ref, assessment)

    @activity.defn
    async def publish_review(self, ref: ScanRef, proposal: ReportProposal) -> ScanRef:
        return await publish_review(self.db, ref, proposal)

    @activity.defn
    async def record_interruption(self, ref: ScanRef, request: ScanRequest) -> None:
        await interrupt_scan(self.db, ref, request, datetime.now(UTC))
