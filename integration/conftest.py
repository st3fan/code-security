from collections.abc import AsyncIterator
from uuid import uuid4

import pytest
import pytest_asyncio
from pymongo import AsyncMongoClient
from starlette.datastructures import State

from codesec.api import app
from codesec.storage import MONGO_URI, Database, Record


@pytest.fixture(autouse=True)
def local_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    # ASGITransport does not run Uvicorn's startup lifespan.
    monkeypatch.setattr(app, "state", State({"access": "development"}))
    monkeypatch.setenv("CODESEC_ACCESS_MODE", "development")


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
