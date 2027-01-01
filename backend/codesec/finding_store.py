"""Versioned project state and append-only events in the publication transaction."""

from hashlib import sha256
from typing import Self

from bson import ObjectId
from pydantic import AwareDatetime, Field, NonNegativeInt, PositiveInt
from pymongo import UpdateOne
from pymongo.asynchronous.client_session import AsyncClientSession

from codesec.domain import Identifier, Scan, ScanRef, ScanValue
from codesec.findings import (
    Finding,
    Match,
    ProjectFindings,
    Resolution,
    Sighting,
    VerifiedResolution,
)
from codesec.project_plan import ProjectPlan
from codesec.rechecks import Confirmation, Inconclusive, check
from codesec.report import Register, ReportDocument
from codesec.review_inputs import InputRef
from codesec.storage import _UTC, _VERSION, Database, Record, _payload


class Tracking(ScanValue):
    start_run_id: Identifier
    run_id: Identifier
    requested_at: AwareDatetime
    size: NonNegativeInt


class Head(ScanValue):
    # Assigned once on insert or backfill. Keep it out of both updates and
    # Target.capture so numbering cannot invalidate an in-flight recheck.
    number: PositiveInt | None = Field(default=None, exclude=True)
    version: PositiveInt
    match: Match
    possible_matches: tuple[Identifier, ...]
    first_seen: Sighting
    last_seen: Sighting
    resolution: Resolution | None

    def finding(self, key: str) -> Finding:
        return Finding(
            id=key,
            match=self.match,
            possible_matches=self.possible_matches,
            history=(self.last_seen, self.resolution)
            if self.resolution
            else (self.last_seen,),
        )


class Target(ScanValue):
    finding_id: Identifier
    version: PositiveInt
    last_seen_run_id: Identifier
    input_digest: str

    @classmethod
    def capture(cls, key: str, head: Head) -> Self:
        return cls(
            finding_id=key,
            version=head.version,
            last_seen_run_id=head.last_seen.run_id,
            input_digest=sha256(head.model_dump_json().encode()).hexdigest(),
        )


async def tracking(
    db: Database, owner: ObjectId, session: AsyncClientSession | None = None
) -> Tracking | None:
    row = await db.get_collection("finding_tracking", codec_options=_UTC).find_one(
        {"_id": owner}, session=session
    )
    return Tracking.model_validate(_payload(row)) if row else None


async def heads_for(
    db: Database,
    owner: ObjectId,
    marker: Tracking | None,
    session: AsyncClientSession | None = None,
) -> dict[str, Head]:
    heads: dict[str, Head] = {}
    rows = db.get_collection("findings", codec_options=_UTC).find(
        {"projectId": owner}, session=session
    )
    async for row in rows:
        key = row["_id"]
        if not isinstance(key, str):
            raise TypeError("Invalid finding identity")
        row.pop("projectId")
        heads[key] = Head.model_validate(_payload(row))
    if len(heads) != (marker.size if marker else 0):
        raise ValueError("Incomplete project findings")
    return heads


async def number_existing(
    db: Database, owner: ObjectId, marker: Tracking, session: AsyncClientSession
) -> None:
    if not await db.findings.find_one(
        {"projectId": owner, "number": {"$exists": False}}, {"_id": 1}, session=session
    ):
        return
    heads = await heads_for(db, owner, marker, session)
    number = max((h.number or 0 for h in heads.values()), default=0)
    for key in sorted(heads, key=lambda k: (heads[k].first_seen.at, k)):
        if heads[key].number is None:
            number += 1
            await db.findings.update_one(
                {"projectId": owner, "_id": key},
                {"$set": {"number": number}},
                session=session,
            )


async def freeze(
    db: Database,
    owner: ObjectId,
    marker: Tracking,
    ref: ScanRef,
    session: AsyncClientSession,
) -> None:
    heads = await heads_for(db, owner, marker, session)
    targets: list[Record] = [
        {
            "_id": {"runId": ref.run_id, "findingId": key},
            "projectId": owner,
            "storageVersion": _VERSION,
            **Target.capture(key, head).model_dump(),
        }
        for key, head in heads.items()
        if not head.resolution
    ]
    if targets:
        await db.fix_verifications.insert_many(targets, session=session)


async def targets_for(
    db: Database,
    owner: ObjectId,
    run_id: str,
    heads: dict[str, Head],
    session: AsyncClientSession | None = None,
) -> tuple[dict[str, str | None], dict[str, ProjectPlan]]:
    pending: Record = {
        "_id.runId": run_id,
        "projectId": owner,
        "result": {"$exists": False},
    }
    prior_runs: dict[str, str | None] = {}
    async for row in db.fix_verifications.find(pending, session=session):
        identity = row["_id"]
        row.pop("projectId")
        target = Target.model_validate(_payload(row))
        key = target.finding_id
        if identity != {"runId": run_id, "findingId": key}:
            raise ValueError("Mismatched finding recheck")
        head = heads.get(key)
        prior_runs[key] = (
            target.last_seen_run_id
            if head and Target.capture(key, head) == target
            else None
        )
    plans: dict[str, ProjectPlan] = {}
    if prior_runs:
        runs = {run_id, *(run for run in prior_runs.values() if run)}
        async for row in db.project_plans.find(
            {"projectId": owner, "_id": {"$in": list(runs)}}, session=session
        ):
            run = str(row["_id"])
            try:
                plans[run] = ProjectPlan.model_validate(_payload(row))
            except ValueError:
                # Unusable historical scope cannot invalidate fresh discovery.
                if run == run_id:
                    raise
    return prior_runs, plans


async def advance(
    db: Database,
    owner: ObjectId,
    marker: Tracking | None,
    scan: Scan,
    docs: tuple[ReportDocument, ...],
    verified: tuple[VerifiedResolution, ...],
    session: AsyncClientSession,
) -> None:
    pending: Record = {
        "_id.runId": scan.run_id,
        "projectId": owner,
        "result": {"$exists": False},
    }
    # An older request finishing late still gets its own sealed report.
    if marker and (scan.requested_at, scan.run_id) <= (
        marker.requested_at,
        marker.run_id,
    ):
        await db.fix_verifications.update_many(
            pending,
            {"$set": {"result": Inconclusive(blocker="superseded").model_dump()}},
            session=session,
        )
        return

    # Matching only needs the latest sighting and any active resolution. Never
    # read every historical event or reconstruct past reports on each scan.
    heads = await heads_for(db, owner, marker, session)
    previous = None
    if marker:
        previous = ProjectFindings(
            project_id=str(owner),
            run_id=marker.run_id,
            requested_at=marker.requested_at,
            items=tuple(head.finding(key) for key, head in heads.items()),
        )
    state = ProjectFindings.reconcile(
        previous, scan, docs, project_id=str(owner), verified=verified
    )
    prior_runs, plans = await targets_for(db, owner, scan.run_id, heads, session)
    if prior_runs:
        if any(proof.finding_id in prior_runs for proof in verified):
            raise ValueError("Local rechecks cannot verify a resolution")
        [register] = [d.content for d in docs if isinstance(d.content, Register)]
        source = register.source
        results = check(state.items, source, register.omissions, plans, prior_runs)
        saved = await db.hosted_runs.find_one(
            {"_id": scan.run_id, "verification": {"$exists": True}},
            {"verification": 1},
            session=session,
        )
        confirmed: dict[str, Confirmation] = {}
        if saved and isinstance(saved["verification"], list):
            link = InputRef.for_source(source)
            for record in saved["verification"]:
                try:
                    confirmation = Confirmation.model_validate(record)
                except ValueError:
                    continue
                proof = confirmation.proof
                key = proof.finding_id
                # Recheck against the transaction snapshot. Discovery, a new
                # version or a changed scope always beats an earlier proposal.
                if (
                    results.get(key) == Inconclusive(blocker="unverified-behavior")
                    and prior_runs[key] == proof.last_seen_run_id
                    and confirmation.source == link
                    and proof.run_id == scan.run_id
                    and confirmation.prior_plan
                    == plans[proof.last_seen_run_id]
                    .combined_job()
                    .plan.request.plan_digest
                    and confirmation.current_plan
                    == plans[scan.run_id].combined_job().plan.request.plan_digest
                ):
                    confirmed[key] = confirmation
        if confirmed:
            state = ProjectFindings.reconcile(
                previous,
                scan,
                docs,
                project_id=str(owner),
                verified=(*verified, *(c.proof for c in confirmed.values())),
            )
        await db.fix_verifications.bulk_write(
            [
                UpdateOne(
                    {"_id": {"runId": scan.run_id, "findingId": key}},
                    {"$set": {"result": confirmed.get(key, result).model_dump()}},
                )
                for key, result in results.items()
            ],
            session=session,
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

    # Resolved findings stay in the project. The marker write above serializes
    # concurrent allocations, including after a transaction retry.
    number = max((h.number or 0 for h in heads.values()), default=0)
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
            number += 1
            await db.findings.insert_one(
                {
                    "_id": item.id,
                    "projectId": owner,
                    "number": number,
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
