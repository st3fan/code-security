"""Explicitly run an operator-approved plan. No project is enabled by default."""

import argparse
import asyncio
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pydantic import TypeAdapter
from pydantic_ai.durable_exec.temporal import PydanticAIPlugin
from pymongo import AsyncMongoClient
from pymongo.errors import ConnectionFailure
from temporalio.client import Client, WorkflowHandle
from temporalio.common import WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError
from temporalio.service import RPCError
from temporalio.worker import Worker

from codesec import project_catalog
from codesec.discovery import TEMPORAL_ADDRESS, DiscoveryActivity, manual_queue
from codesec.domain import DEEPSEEK_FLASH, ScanRef
from codesec.hosted import HostedSteps
from codesec.hosted_workflow import HostedActivities, HostedScan, MapCwe
from codesec.manual import approved
from codesec.projects import HOSTED, Job, ProjectJob, development_model
from codesec.publication import initialize_findings
from codesec.storage import MONGO_URI, Database, Record, interrupt_scan, load_scan


def hosted_queue() -> str:
    if development_model() == DEEPSEEK_FLASH:
        return "codesec-hosted-v4-strict"
    return "codesec-hosted-v4-sol"


def worker(client: Client, steps: HostedSteps, queue: str | None = None) -> Worker:
    activities = HostedActivities(steps)
    discovery = DiscoveryActivity(steps.db, steps.provider)
    return Worker(
        client,
        task_queue=queue or hosted_queue(),
        workflows=[HostedScan, MapCwe],
        activities=[
            activities.hosted_stage,
            activities.cwe_ids,
            activities.cwe_turn,
            activities.interrupt_hosted,
            discovery.discover,
            discovery.cwe_configuration,
            discovery.cwe_matches,
        ],
    )


async def submit(
    client: Client,
    job: Job | ProjectJob,
    queue: str | None = None,
    *,
    run_id: str | None = None,
) -> WorkflowHandle[HostedScan, ScanRef]:
    job.plan.check_selection()
    return await client.start_workflow(
        HostedScan.run,
        job,
        id=f"review:{run_id or uuid4().hex}",
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
        task_queue=queue or hosted_queue(),
    )


_JOB = TypeAdapter(Job | ProjectJob)


async def dispatch(client: Client, db: Database, queue: str) -> None:
    # Revisit pending stops even after a lost RPC reply or worker restart. An
    # accepted cancel is not a stopped workflow: normally its cleanup closes the scan.
    pending = {"state": "running", "cancelRequestedAt": {"$exists": True}}
    async for row in db.runs.find(pending, {"_id": 1}):
        ref = ScanRef.model_validate({"runId": row["_id"]})
        workflow_id = f"review:{ref.run_id}"
        try:
            async with asyncio.timeout(10):
                info = await client.get_workflow_handle(workflow_id).describe()
                if info.task_queue != queue or info.workflow_type != "HostedScan":
                    continue
                if info.close_time:
                    # The workflow closed but its final MongoDB write did not commit.
                    scan = await load_scan(db, ref)
                    await interrupt_scan(db, ref, scan.request, datetime.now(UTC))
                else:
                    await client.get_workflow_handle(
                        workflow_id, run_id=info.run_id
                    ).cancel(reason="Cancelled from Scan queue")
        except RPCError, TimeoutError:
            logging.getLogger(__name__).warning(
                "Could not confirm scan stop. Retrying."
            )

    async for item in db.manual_queue.find({"dispatched": False}):
        job = _JOB.validate_python(item["job"])
        ref = ScanRef.model_validate({"runId": item["runId"]})
        if job.plan.target is None and job.plan.selection != development_model():
            continue
        if not await approved(db, ref, job):
            continue
        scan = await load_scan(db, ref)
        if scan.state == "queued" and scan.request == job.plan.request:
            try:
                async with asyncio.timeout(10):
                    await submit(client, job, queue, run_id=ref.run_id)
            except WorkflowAlreadyStartedError:
                # A previous start succeeded but its acknowledgement was lost.
                pass
        await db.manual_queue.update_one(
            {"_id": item["_id"], "runId": ref.run_id}, {"$set": {"dispatched": True}}
        )


async def manual_worker(client: Client, steps: HostedSteps) -> None:
    queue = manual_queue(steps.db)
    ready_file = os.getenv("CODESEC_WORKER_READY_FILE")
    async with worker(client, steps, queue):
        while True:
            try:
                await dispatch(client, steps.db, queue)
                if ready_file:
                    Path(ready_file).touch()
            except ConnectionFailure, RPCError, TimeoutError:
                logging.getLogger(__name__).warning(
                    "Manual dispatch unavailable. Retrying queued runs."
                )
            await asyncio.sleep(5)


async def main(command: str, project: str | None) -> None:
    if command not in ("worker", "manual-worker") and project not in HOSTED:
        raise SystemExit("Select a project with an approved hosted plan")
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as mongo:
        steps = HostedSteps(
            mongo[os.environ.get("CODESEC_DATABASE", "codesec_example")]
        )
        await project_catalog.initialize(steps.db)
        if command in ("worker", "manual-worker"):
            await initialize_findings(steps.db)
            client = await Client.connect(
                TEMPORAL_ADDRESS, plugins=[PydanticAIPlugin()]
            )
            if command == "manual-worker":
                await manual_worker(client, steps)
            else:
                await worker(client, steps).run()
            return
        assert project is not None
        job = Job(project=project, plan=HOSTED[project])
        if command == "direct":
            result = await steps.run(ScanRef(run_id=uuid4().hex), job)
        else:
            client = await Client.connect(
                TEMPORAL_ADDRESS, plugins=[PydanticAIPlugin()]
            )
            result = await (await submit(client, job)).result()
        print(result.model_dump_json())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=["direct", "submit", "worker", "manual-worker"]
    )
    parser.add_argument("project", nargs="?")
    args = parser.parse_args()
    asyncio.run(main(args.command, args.project))
