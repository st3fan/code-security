"""Write a synthetic scan, or follow its links from a separate process."""

import argparse
import asyncio
from datetime import UTC, datetime
from uuid import uuid4

from pymongo import AsyncMongoClient

from codesec.domain import Repository, ScanConfig, ScanRef, ScanRequest
from codesec.storage import (
    Database,
    Record,
    create_scan,
    load_document,
    load_scan,
    store_document,
    transition_scan,
)
from examples.scan import inventory, register

MONGO_URI = "mongodb://127.0.0.1:27017/?replicaSet=rs0&directConnection=true"


async def write_example(db: Database) -> ScanRef:
    request = ScanRequest(
        repository=Repository(name="demo/orders", commit="a" * 40),
        config=ScanConfig(scope="full", provider="fixture", model="scripted"),
    )
    ref = ScanRef(run_id=uuid4().hex)
    await create_scan(db, ref, request, datetime.now(UTC))
    await transition_scan(db, ref, "running", datetime.now(UTC))
    files = inventory(ref.run_id, "D-1", ("orders.py", "README.md"))
    await store_document(db, ref, files)
    await store_document(db, ref, register(ref.run_id, "D-2", ()))
    return await transition_scan(db, ref, "complete", datetime.now(UTC))


async def main(database: str, read: str | None) -> None:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as client:
        db = client[database]
        if read is None:
            print((await write_example(db)).model_dump_json())
            return

        scan = await load_scan(db, ScanRef(run_id=read))
        print(scan.model_dump_json())
        for ref in scan.documents:
            print((await load_document(db, ref)).model_dump_json())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="codesec_example")
    parser.add_argument("--read", metavar="RUN_ID")
    args = parser.parse_args()
    asyncio.run(main(args.database, args.read))
