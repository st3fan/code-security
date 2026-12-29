from collections.abc import AsyncIterator
from uuid import uuid4

import pytest
import pytest_asyncio
from pymongo import AsyncMongoClient

from codesec import cwe_mcp, manual
from codesec.storage import MONGO_URI, Database, Record


@pytest.fixture(autouse=True)
def offline_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    async def configuration(db: Database) -> cwe_mcp.Configuration:
        return cwe_mcp.Configuration()

    monkeypatch.setattr(manual, "worker_configuration", configuration)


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
