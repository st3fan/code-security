"""Test worker that pauses after a real commit, before Temporal sees the result."""

import asyncio
import sys

from pymongo import AsyncMongoClient
from temporalio import activity
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from codesec.activities import ScanActivities
from codesec.domain import DocumentRef, ScanRef
from codesec.fixtures import Step
from codesec.storage import Record, load_scan
from examples.mongo_scan import MONGO_URI
from examples.temporal_scan import worker


class PausedWorker(ScanActivities):
    @activity.defn
    async def save_fixture(self, ref: ScanRef, step: Step) -> DocumentRef:
        print((await load_scan(self.db, ref)).model_dump_json(), flush=True)
        result = await super().save_fixture(ref, step)
        print(result.model_dump_json(), flush=True)
        await asyncio.Event().wait()
        return result


async def main(name: str) -> None:
    client = await Client.connect(
        "127.0.0.1:7233", data_converter=pydantic_data_converter
    )
    async with AsyncMongoClient[Record](MONGO_URI) as mongo:
        await worker(client, PausedWorker(mongo[name]), name).run()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
