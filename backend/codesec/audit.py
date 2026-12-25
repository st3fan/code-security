"""Commit attribution alongside a human change, never inside a report or job."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from pymongo.asynchronous.client_session import AsyncClientSession

from codesec.storage import Database

if TYPE_CHECKING:
    from codesec.access import Actor


async def record(
    db: Database, session: AsyncClientSession, user: Actor, action: str, target: str
) -> None:
    await db.access_events.insert_one(
        {
            "storageVersion": "1",
            "issuer": user.issuer,
            "subject": user.subject,
            "action": action,
            "target": target,
            "at": datetime.now(UTC),
        },
        session=session,
    )


async def commit(
    db: Database,
    user: Actor,
    action: str,
    target: str,
    write: Callable[[AsyncClientSession], Awaitable[None]],
) -> None:
    async def apply(session: AsyncClientSession) -> None:
        await write(session)
        await record(db, session, user, action, target)

    async with db.client.start_session() as session:
        await session.with_transaction(apply)
