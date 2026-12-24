"""Scripted scans on the Compose services, using a unique task queue per test."""

import asyncio
import json
import sys
from datetime import timedelta

import pytest
import pytest_asyncio
from pydantic_ai.durable_exec.temporal import PydanticAIPlugin
from temporalio import activity
from temporalio.client import Client, WorkflowExecutionStatus, WorkflowFailureError
from temporalio.exceptions import ApplicationError

from codesec.activities import ScanActivities
from codesec.domain import (
    DocumentRef,
    Repository,
    Scan,
    ScanConfig,
    ScanRef,
    ScanRequest,
)
from codesec.fixtures import REQUEST
from codesec.publication import load_report, read_record, run_direct
from codesec.report import Register, ReportDocument
from codesec.review import Assessment, ReportProposal
from codesec.storage import Database, load_scan
from examples.temporal_scan import submit, worker

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def client() -> Client:
    return await Client.connect("127.0.0.1:7233", plugins=[PydanticAIPlugin()])


def comparable(docs: tuple[ReportDocument, ...]) -> list[dict[str, object]]:
    result = []
    for doc in docs:
        data = doc.model_dump(mode="json")
        run_id = data["ref"].pop("runId")
        if isinstance(doc.content, Register):
            assert data["content"]["source"].pop("scan") == {"runId": run_id}
        result.append(data)
    return result


async def test_replace_worker_after_commit(db: Database, client: Client) -> None:
    request = ScanRequest(
        repository=Repository(name="demo/other", commit="b" * 40),
        config=ScanConfig(scope="changed", provider="fixture", model="scripted"),
    )
    handle = await submit(client, request, db.name)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "integration.paused_worker",
        db.name,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        assert process.stdout is not None
        async with asyncio.timeout(20):
            before = Scan.model_validate_json(await process.stdout.readline())
            assert before.state == "running" and not before.documents
            saved = Scan.model_validate_json(await process.stdout.readline())
            during = await load_scan(db, before.ref)
            assert (
                during.state == "running"
                and during == saved
                and len(saved.documents) == 8
            )
            with pytest.raises(LookupError, match="No published"):
                await load_report(db, before.ref)
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()

    async with asyncio.timeout(90), worker(client, ScanActivities(db), db.name):
        result = await handle.result()
    assert result == before.ref and result.model_dump() == {"runId": before.run_id}
    assert handle.id == f"review:{result.run_id}"
    final = await load_scan(db, result)
    assert final.request == request
    assert final.state == "complete" and final.started_at == before.started_at
    assert final.documents[:8] == saved.documents and len(final.documents) == 15
    assert await db.runs.count_documents({}) == 1
    assert await db.report_sections.count_documents({}) == 7
    assert await db.report_entries.count_documents({}) == 8
    assert await db.project_reviews.count_documents({}) == 1
    direct = await run_direct(db, ScanRef(run_id="direct"), request)
    assert comparable(await load_report(db, result)) == comparable(
        await load_report(db, direct)
    )
    history = await handle.fetch_history()
    attempts = [
        event.activity_task_started_event_attributes.attempt
        for event in history.events
        if event.HasField("activity_task_started_event_attributes")
    ]
    names = [
        event.activity_task_scheduled_event_attributes.activity_type.name
        for event in history.events
        if event.HasField("activity_task_scheduled_event_attributes")
    ]
    assert names.count("agent__v4_review__model_request") == 5
    assert attempts == [1, 1, 2, 1, 1, 1, 1, 1]
    assert names[2] == "save_assessment"
    results = [
        json.loads(
            event.activity_task_completed_event_attributes.result.payloads[0].data
        )
        for event in history.events
        if event.HasField("activity_task_completed_event_attributes")
    ]
    assert results[0] == results[-1] == result.model_dump()
    assert results[2] == [ref.model_dump() for ref in saved.documents]


async def test_direct_and_durable_outputs_match(db: Database, client: Client) -> None:
    direct = await load_scan(
        db, await run_direct(db, ScanRef(run_id="direct"), REQUEST)
    )
    async with asyncio.timeout(20), worker(client, ScanActivities(db), db.name):
        first = await (await submit(client, REQUEST, db.name)).result()
        second = await (await submit(client, REQUEST, db.name)).result()
    assert len({first, second, direct.ref}) == 3
    for ref in (first, second):
        scan = await load_scan(db, ref)
        assert (
            scan.request == direct.request and scan.state == direct.state == "complete"
        )
        assert comparable(await load_report(db, ref)) == comparable(
            await load_report(db, direct.ref)
        )


async def test_reject_invalid_input_without_creating_scan(
    db: Database, client: Client
) -> None:
    request = ScanRequest(
        repository=REQUEST.repository,
        config=ScanConfig(scope="full", provider="local", model="other"),
    )
    async with asyncio.timeout(20), worker(client, ScanActivities(db), db.name):
        handle = await submit(client, request, db.name)
        with pytest.raises(WorkflowFailureError):
            await handle.result()
        # Bypass the typed client to exercise validation in the worker.
        malformed = await client.start_workflow(
            "FixtureScan",
            {
                "repository": {"name": "demo/orders", "commit": "main"},
                "config": REQUEST.config,
            },
            id=f"review:{db.name}",
            task_queue=db.name,
        )
        with pytest.raises(WorkflowFailureError) as error:
            await malformed.result()
        assert isinstance(error.value.cause, ApplicationError)
        assert error.value.cause.type == "ValidationError"
    assert await db.runs.count_documents({}) == 0


@pytest.mark.parametrize("failure", ["invalid", "exhaust", "cancel"])
async def test_stop_preserves_committed_work(
    db: Database, client: Client, failure: str
) -> None:
    attempts: list[str] = []
    saved = asyncio.Event()

    class Interrupted(ScanActivities):
        @activity.defn
        async def save_assessment(
            self, ref: ScanRef, assessment: Assessment
        ) -> tuple[DocumentRef, ...]:
            attempts.append("assessment")
            if failure == "invalid":
                raise ValueError("invalid fixture")
            result = await super().save_assessment(ref, assessment)
            if failure == "cancel":
                # Leave the write unacknowledged until its timeout races cancellation.
                saved.set()
                activity.raise_complete_async()
            return result

        @activity.defn
        async def publish_review(
            self, ref: ScanRef, proposal: ReportProposal
        ) -> ScanRef:
            attempts.append("publish")
            raise ApplicationError(
                "transient failure", next_retry_delay=timedelta(milliseconds=100)
            )

    async with asyncio.timeout(30), worker(client, Interrupted(db), db.name):
        handle = await submit(client, REQUEST, db.name)
        if failure == "cancel":
            await saved.wait()
            await handle.cancel()
        with pytest.raises(WorkflowFailureError):
            await handle.result()
    description = await handle.describe()
    if failure == "cancel":
        assert description.status == WorkflowExecutionStatus.CANCELED
    else:
        assert description.status == WorkflowExecutionStatus.FAILED
    scan = await load_scan(db, ScanRef(run_id=handle.id.removeprefix("review:")))
    assert attempts == ["assessment"] + (
        ["publish"] * 4 if failure == "exhaust" else []
    )
    assert await db.project_reviews.count_documents({}) == 0
    if failure == "invalid":
        assert scan.state == "failed" and not scan.documents
    else:
        assert scan.state == "failed" and len(scan.documents) == 8
        assert isinstance((await read_record(db, scan.documents[-1])).content, Register)
