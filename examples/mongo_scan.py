"""Write a synthetic scan, or follow its links from a separate process."""

import argparse
import asyncio
from datetime import UTC, datetime
from uuid import uuid4

from pymongo import AsyncMongoClient

from codesec.domain import ScanRef
from codesec.fixtures import REQUEST, STEPS, fixture_document
from codesec.storage import (
    Database,
    Record,
    create_scan,
    load_document,
    load_scan,
    store_document,
    transition_scan,
)

MONGO_URI = "mongodb://127.0.0.1:27017/?replicaSet=rs0&directConnection=true"


async def write_example(db: Database) -> ScanRef:
    ref = ScanRef(run_id=uuid4().hex)
    await create_scan(db, ref, REQUEST, datetime.now(UTC))
    await transition_scan(db, ref, "running", datetime.now(UTC))
    for step in STEPS:
        await store_document(db, ref, fixture_document(ref, step))
    return await transition_scan(db, ref, "complete", datetime.now(UTC))


async def main(database: str, read: str | None, review: bool) -> None:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as client:
        db = client[database]
        if review:
            from codesec.publication import load_report, run_direct

            if read is None:
                ref = await run_direct(db, ScanRef(run_id=uuid4().hex), REQUEST)
                print(ref.model_dump_json())
            else:
                for doc in await load_report(db, ScanRef(run_id=read)):
                    print(doc.model_dump_json())
            return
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
    parser.add_argument("--review", action="store_true")
    args = parser.parse_args()
    asyncio.run(main(args.database, args.read, args.review))
