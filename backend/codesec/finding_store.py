"""Versioned project state and append-only events in the publication transaction."""

from bson import ObjectId
from pydantic import AwareDatetime, NonNegativeInt, PositiveInt
from pymongo.asynchronous.client_session import AsyncClientSession

from codesec.domain import Identifier, Scan, ScanValue
from codesec.findings import (
    Finding,
    Match,
    ProjectFindings,
    Resolution,
    Sighting,
    VerifiedResolution,
)
from codesec.report import ReportDocument
from codesec.storage import _UTC, _VERSION, Database, Record, _payload


class Tracking(ScanValue):
    start_run_id: Identifier
    run_id: Identifier
    requested_at: AwareDatetime
    size: NonNegativeInt


class Head(ScanValue):
    version: PositiveInt
    match: Match
    possible_matches: tuple[Identifier, ...]
    first_seen: Sighting
    last_seen: Sighting
    resolution: Resolution | None


async def tracking(
    db: Database, owner: ObjectId, session: AsyncClientSession
) -> Tracking | None:
    row = await db.get_collection("finding_tracking", codec_options=_UTC).find_one(
        {"_id": owner}, session=session
    )
    return Tracking.model_validate(_payload(row)) if row else None


async def advance(
    db: Database,
    owner: ObjectId,
    marker: Tracking | None,
    scan: Scan,
    docs: tuple[ReportDocument, ...],
    verified: tuple[VerifiedResolution, ...],
    session: AsyncClientSession,
) -> None:
    # An older request finishing late still gets its own sealed report.
    if marker and (scan.requested_at, scan.run_id) <= (
        marker.requested_at,
        marker.run_id,
    ):
        return

    # Matching only needs the latest sighting and any active resolution. Never
    # read every historical event or reconstruct past reports on each scan.
    heads: dict[str, Head] = {}
    items: list[Finding] = []
    rows = db.get_collection("findings", codec_options=_UTC).find(
        {"projectId": owner}, session=session
    )
    async for row in rows:
        key = row["_id"]
        if not isinstance(key, str):
            raise TypeError("Invalid finding identity")
        row.pop("projectId")
        head = Head.model_validate(_payload(row))
        heads[key] = head
        items.append(
            Finding(
                id=key,
                match=head.match,
                possible_matches=head.possible_matches,
                history=(head.last_seen, head.resolution)
                if head.resolution
                else (head.last_seen,),
            )
        )
    if len(heads) != (marker.size if marker else 0):
        raise ValueError("Incomplete project findings")
    previous = None
    if marker:
        previous = ProjectFindings(
            project_id=str(owner),
            run_id=marker.run_id,
            requested_at=marker.requested_at,
            items=tuple(items),
        )
    state = ProjectFindings.reconcile(
        previous, scan, docs, project_id=str(owner), verified=verified
    )
    await save(db, owner, marker, heads, state, session)


async def save(
    db: Database,
    owner: ObjectId,
    previous: Tracking | None,
    heads: dict[str, Head],
    state: ProjectFindings,
    session: AsyncClientSession,
) -> Tracking:
    marker = Tracking(
        start_run_id=previous.start_run_id if previous else state.run_id,
        run_id=state.run_id,
        requested_at=state.requested_at,
        size=len(state.items),
    )
    # Even an empty scan writes this common document. Concurrent transactions
    # must reconcile again against the winner before advancing the project.
    header: Record = {"_id": owner, "storageVersion": _VERSION, **marker.model_dump()}
    if previous:
        await db.finding_tracking.replace_one({"_id": owner}, header, session=session)
    else:
        await db.finding_tracking.insert_one(header, session=session)

    for item in state.items:
        event = item.history[-1]
        if event.run_id != state.run_id:
            continue
        old = heads.get(item.id)
        head = Head(
            version=old.version + 1 if old else 1,
            match=item.match,
            possible_matches=item.possible_matches,
            first_seen=old.first_seen if old else item.last_seen,
            last_seen=item.last_seen,
            resolution=event if isinstance(event, Resolution) else None,
        )
        fields = head.model_dump()
        if old:
            result = await db.findings.update_one(
                {"_id": item.id, "projectId": owner, "version": old.version},
                {"$set": fields},
                session=session,
            )
            if not result.matched_count:
                raise ValueError("Stale finding version")
        else:
            await db.findings.insert_one(
                {
                    "_id": item.id,
                    "projectId": owner,
                    "storageVersion": _VERSION,
                    **fields,
                },
                session=session,
            )
        await db.finding_events.insert_one(
            {
                "_id": {"findingId": item.id, "runId": state.run_id},
                "storageVersion": _VERSION,
                "projectId": owner,
                "version": head.version,
                "event": event.model_dump(),
            },
            session=session,
        )
    return marker
