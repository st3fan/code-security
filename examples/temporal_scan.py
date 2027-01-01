"""Run the local fixture worker or submit a synthetic scan."""

import argparse
import asyncio
import sys
from uuid import uuid4

from pymongo import AsyncMongoClient
from temporalio.client import Client, WorkflowHandle
from temporalio.common import WorkflowIDReusePolicy
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker

from codesec.activities import ScanActivities
from codesec.domain import ScanRef, ScanRequest
from codesec.fixtures import REQUEST
from codesec.storage import MONGO_URI, Record
from codesec.workflow import FixtureScan

QUEUE = "codesec-fixture"


async def connect() -> Client:
    return await Client.connect(
        "127.0.0.1:7233", data_converter=pydantic_data_converter
    )


async def submit(
    client: Client, request: ScanRequest, queue: str = QUEUE
) -> WorkflowHandle[FixtureScan, ScanRef]:
    return await client.start_workflow(
        FixtureScan.run,
        request,
        id=f"review:{uuid4().hex}",
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
        task_queue=queue,
    )


def worker(client: Client, activities: ScanActivities, queue: str = QUEUE) -> Worker:
    return Worker(
        client,
        task_queue=queue,
        workflows=[FixtureScan],
        activities=[
            activities.begin_scan,
            activities.save_assessment,
            activities.publish_review,
            activities.record_interruption,
        ],
    )


async def main(command: str) -> None:
    client = await connect()
    if command == "submit":
        handle = await submit(client, REQUEST)
        print(f"Synthetic workflow: {handle.id}", file=sys.stderr)
        print((await handle.result()).model_dump_json())
        return

    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as mongo:
        await worker(client, ScanActivities(mongo.codesec_example)).run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["worker", "submit"])
    asyncio.run(main(parser.parse_args().command))
