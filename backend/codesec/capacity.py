"""One FIFO of waiting runs and bounded in-flight requests per trusted provider."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from pydantic import AwareDatetime, TypeAdapter
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError

from codesec import catalog
from codesec.domain import HostedProvider, ScanRef, ScanValue
from codesec.storage import _UTC, Database

POLL_SECONDS = 5
# Outlast the longest model timeout (15 minutes), even on the direct runner.
_REQUEST_SECONDS = 930


class CapacityWait(Exception):
    """Yield before reserving an attempt. The workflow resumes from its checkpoint."""


class Ticket(ScanValue):
    run_id: str
    expires: AwareDatetime
    owner: str | None = None


_tickets = TypeAdapter(list[Ticket])


async def check_wait(
    db: Database, ref: ScanRef, provider: HostedProvider, owner: str | None = None
) -> None:
    queue = db.provider_capacity.with_options(codec_options=_UTC)
    key = {"_id": provider}
    while True:
        row = await queue.find_one(key)
        original = row["tickets"] if row else []
        now = datetime.now(UTC)
        tickets = [t for t in _tickets.validate_python(original) if t.expires > now]
        waiting = [t.run_id for t in tickets if not t.owner]
        if ref.run_id not in waiting:
            if owner is None:
                return
            waiting.append(ref.run_id)

        settings = await db.providers.find_one(
            {"name": provider}, collation=Collation("en", strength=2)
        )
        limit = catalog.saved(settings).max_concurrent_requests if settings else 1
        active = sum(t.owner is not None for t in tickets)
        ready = active + waiting.index(ref.run_id) < limit
        # A preflight refreshes a queued run without holding capacity during
        # source acquisition. Only the check immediately before dispatch admits it.
        admitted = owner if ready else None
        ticket = Ticket(
            run_id=ref.run_id,
            expires=now + timedelta(seconds=_REQUEST_SECONDS + 30 if admitted else 120),
            owner=admitted,
        )
        for index, prior in enumerate(tickets):
            if prior.run_id == ref.run_id and not prior.owner:
                tickets[index] = ticket
                break
        else:
            tickets.append(ticket)

        # Compare the entire small queue, including releases. Racing workers
        # must re-read both the queue and the live limit before trying again.
        try:
            updated = await queue.update_one(
                {**key, "tickets": original},
                {"$set": {"tickets": [t.model_dump() for t in tickets]}},
                upsert=row is None,
            )
        except DuplicateKeyError:
            continue
        if updated.matched_count or updated.upserted_id is not None:
            if not ready:
                raise CapacityWait
            return


async def waiting_runs(db: Database, ids: set[str]) -> dict[str, HostedProvider]:
    if not ids:
        return {}
    now = datetime.now(UTC)
    queue = db.provider_capacity.with_options(codec_options=_UTC)
    waiting: dict[str, HostedProvider] = {}
    async for row in queue.find({"tickets.runId": {"$in": list(ids)}}):
        provider = TypeAdapter(HostedProvider).validate_python(row["_id"])
        for ticket in _tickets.validate_python(row["tickets"]):
            if ticket.run_id in ids and ticket.owner is None and ticket.expires > now:
                waiting[ticket.run_id] = provider
    return waiting


async def waiting_for(db: Database, ref: ScanRef) -> HostedProvider | None:
    return (await waiting_runs(db, {ref.run_id})).get(ref.run_id)


@asynccontextmanager
async def request_slot(
    db: Database, ref: ScanRef, provider: HostedProvider
) -> AsyncGenerator[None]:
    owner = uuid4().hex
    await check_wait(db, ref, provider, owner)
    try:
        async with asyncio.timeout(_REQUEST_SECONDS):
            yield
    finally:
        # Never release a replacement worker's slot, even for the same run.
        await db.provider_capacity.update_one(
            {"_id": provider}, {"$pull": {"tickets": {"owner": owner}}}
        )


async def leave_queue(db: Database, ref: ScanRef) -> None:
    await db.provider_capacity.update_many(
        {"tickets.runId": ref.run_id},
        {"$pull": {"tickets": {"runId": ref.run_id, "owner": None}}},
    )
