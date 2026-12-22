"""Explicitly run an operator-approved plan. No project is enabled by default."""

import argparse
import asyncio
from uuid import uuid4

from pydantic_ai.durable_exec.temporal import PydanticAIPlugin
from pymongo import AsyncMongoClient
from temporalio.client import Client, WorkflowHandle
from temporalio.common import WorkflowIDReusePolicy
from temporalio.worker import Worker

from codesec.domain import DEEPSEEK_FLASH, ScanRef
from codesec.hosted import HostedSteps
from codesec.hosted_workflow import HostedActivities, HostedScan
from codesec.projects import HOSTED, Job, development_model
from codesec.storage import MONGO_URI, Record


def hosted_queue() -> str:
    if development_model() == DEEPSEEK_FLASH:
        return "codesec-hosted-v4-strict"
    return "codesec-hosted-v4-sol"


def worker(client: Client, steps: HostedSteps, queue: str | None = None) -> Worker:
    activities = HostedActivities(steps)
    return Worker(
        client,
        task_queue=queue or hosted_queue(),
        workflows=[HostedScan],
        activities=[activities.hosted_stage, activities.interrupt_hosted],
    )


async def submit(
    client: Client, job: Job, queue: str | None = None
) -> WorkflowHandle[HostedScan, ScanRef]:
    job.plan.check_selection()
    return await client.start_workflow(
        HostedScan.run,
        job,
        id=f"review:{uuid4().hex}",
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
        task_queue=queue or hosted_queue(),
    )


async def main(command: str, project: str | None) -> None:
    if command != "worker" and project not in HOSTED:
        raise SystemExit("Select a project with an approved hosted plan")
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as mongo:
        steps = HostedSteps(mongo.codesec_example)
        if command == "worker":
            client = await Client.connect(
                "127.0.0.1:7233", plugins=[PydanticAIPlugin()]
            )
            await worker(client, steps).run()
            return
        assert project is not None
        job = Job(project=project, plan=HOSTED[project])
        if command == "direct":
            result = await steps.run(ScanRef(run_id=uuid4().hex), job)
        else:
            client = await Client.connect(
                "127.0.0.1:7233", plugins=[PydanticAIPlugin()]
            )
            result = await (await submit(client, job)).result()
        print(result.model_dump_json())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["direct", "submit", "worker"])
    parser.add_argument("project", nargs="?")
    args = parser.parse_args()
    asyncio.run(main(args.command, args.project))
