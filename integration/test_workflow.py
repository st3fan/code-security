"""Scripted scans on the Compose services, using a unique task queue per test."""

import asyncio
import json
import sys
from datetime import timedelta

import pytest
import pytest_asyncio
from temporalio import activity
from temporalio.client import Client, WorkflowExecutionStatus, WorkflowFailureError
from temporalio.contrib.pydantic import pydantic_data_converter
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
from codesec.fixtures import REQUEST, Step
from codesec.storage import Database, load_document, load_scan
from examples.mongo_scan import write_example
from examples.temporal_scan import submit, worker

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def client() -> Client:
    return await Client.connect(
        "127.0.0.1:7233", data_converter=pydantic_data_converter
    )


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
            saved = DocumentRef.model_validate_json(await process.stdout.readline())
            during = await load_scan(db, before.ref)
            assert during.state == "running" and during.documents == (saved,)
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
    assert final.documents[0] == saved and len(final.documents) == 2
    assert await db.runs.count_documents({}) == 1
    assert await db.scan_documents.count_documents({}) == 2
    history = await handle.fetch_history()
    attempts = [
        event.activity_task_started_event_attributes.attempt
        for event in history.events
        if event.HasField("activity_task_started_event_attributes")
    ]
    assert attempts == [1, 2, 1, 1]
    results = [
        json.loads(
            event.activity_task_completed_event_attributes.result.payloads[0].data
        )
        for event in history.events
        if event.HasField("activity_task_completed_event_attributes")
    ]
    assert results == [
        result.model_dump(),
        *(ref.model_dump() for ref in final.documents),
        result.model_dump(),
    ]


async def test_direct_and_durable_outputs_match(db: Database, client: Client) -> None:
    direct = await load_scan(db, await write_example(db))
    async with asyncio.timeout(20), worker(client, ScanActivities(db), db.name):
        first = await (await submit(client, REQUEST, db.name)).result()
        second = await (await submit(client, REQUEST, db.name)).result()
    assert len({first, second, direct.ref}) == 3
    for ref in (first, second):
        scan = await load_scan(db, ref)
        assert (
            scan.request == direct.request and scan.state == direct.state == "complete"
        )
        for actual, expected in zip(scan.documents, direct.documents, strict=True):
            assert actual.run_id == ref.run_id
            assert (actual.key, actual.document_id) == (
                expected.key,
                expected.document_id,
            )
            assert (await load_document(db, actual)).entries == (
                await load_document(db, expected)
            ).entries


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
    attempts: list[Step] = []
    saved = asyncio.Event()

    class Interrupted(ScanActivities):
        @activity.defn
        async def save_fixture(self, ref: ScanRef, step: Step) -> DocumentRef:
            attempts.append(step)
            if failure == "invalid":
                raise ValueError("invalid fixture")
            if step == "register":
                raise ApplicationError(
                    "transient failure", next_retry_delay=timedelta(milliseconds=100)
                )
            result = await super().save_fixture(ref, step)
            if failure == "cancel":
                # Leave the write unacknowledged until its timeout races cancellation.
                saved.set()
                activity.raise_complete_async()
            return result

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
    assert attempts == ["inventory"] + (
        ["register"] * 4 if failure == "exhaust" else []
    )
    if failure == "invalid":
        assert scan.state == "failed" and not scan.documents
    else:
        assert scan.state == "partial" and len(scan.documents) == 1
        assert (await load_document(db, scan.documents[0])).entries == (
            "README.md",
            "orders.py",
        )
