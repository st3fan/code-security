"""Dispatch queued V5 reviews and run the worker for this database."""

import argparse
import asyncio
import logging
import os
from datetime import UTC, datetime
from pathlib import Path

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
from codesec.domain import ScanRef
from codesec.hosted import HostedSteps
from codesec.hosted_workflow import HostedActivities, HostedScan, MapCwe
from codesec.manual import approved
from codesec.projects import ProjectJob
from codesec.publication import initialize_findings
from codesec.storage import MONGO_URI, Database, Record, interrupt_scan, load_scan


def worker(client: Client, steps: HostedSteps, queue: str) -> Worker:
    activities = HostedActivities(steps)
    discovery = DiscoveryActivity(steps.db, steps.provider)
    return Worker(
        client,
        task_queue=queue,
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
    job: ProjectJob,
    queue: str,
    *,
    run_id: str,
) -> WorkflowHandle[HostedScan, ScanRef]:
    job.plan.check_selection()
    return await client.start_workflow(
        HostedScan.run,
        job,
        id=f"review:{run_id}",
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
        task_queue=queue,
    )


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
        job = ProjectJob.model_validate(item["job"])
        ref = ScanRef.model_validate({"runId": item["runId"]})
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


async def main() -> None:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as mongo:
        steps = HostedSteps(
            mongo[os.environ.get("CODESEC_DATABASE", "codesec_example")]
        )
        await project_catalog.initialize(steps.db)
        await initialize_findings(steps.db)
        client = await Client.connect(TEMPORAL_ADDRESS, plugins=[PydanticAIPlugin()])
        await manual_worker(client, steps)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["manual-worker"])
    parser.parse_args()
    asyncio.run(main())
