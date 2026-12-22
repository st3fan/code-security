from collections.abc import AsyncIterator
from uuid import uuid4

import pytest_asyncio
from pymongo import AsyncMongoClient

from codesec.storage import Database, Record
from examples.mongo_scan import MONGO_URI


@pytest_asyncio.fixture
async def db() -> AsyncIterator[Database]:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=5000
    ) as client:
        database = client[f"codesec_test_{uuid4().hex}"]
        try:
            yield database
        finally:
            await client.drop_database(database.name)
