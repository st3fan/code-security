"""Test worker that pauses after a real commit, before Temporal sees the result."""

import asyncio
import sys

from pydantic_ai.durable_exec.temporal import PydanticAIPlugin
from pymongo import AsyncMongoClient
from temporalio import activity
from temporalio.client import Client

from codesec.activities import ScanActivities
from codesec.domain import DocumentRef, ScanRef
from codesec.review import Assessment
from codesec.storage import Record, load_scan
from examples.mongo_scan import MONGO_URI
from examples.temporal_scan import worker


class PausedWorker(ScanActivities):
    @activity.defn
    async def save_assessment(
        self, ref: ScanRef, assessment: Assessment
    ) -> tuple[DocumentRef, ...]:
        print((await load_scan(self.db, ref)).model_dump_json(), flush=True)
        result = await super().save_assessment(ref, assessment)
        print((await load_scan(self.db, ref)).model_dump_json(), flush=True)
        await asyncio.Event().wait()
        return result


async def main(name: str) -> None:
    client = await Client.connect("127.0.0.1:7233", plugins=[PydanticAIPlugin()])
    async with AsyncMongoClient[Record](MONGO_URI) as mongo:
        await worker(client, PausedWorker(mongo[name]), name).run()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
