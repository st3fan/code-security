"""Accept a development run once and leave dispatch to the local worker."""

import os
from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx2
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec.domain import Scan, ScanRef
from codesec.projects import CATALOG, Job, whole_repository_plan
from codesec.snapshot import DefaultBranch, snapshot
from codesec.storage import Database, _scan_record, load_scan


class PreparationError(Exception):
    pass


def manual_projects() -> set[str]:
    return {
        p.strip() for p in os.getenv("CODESEC_MANUAL_PROJECTS", "").split(",")
    } & CATALOG.keys()


async def approved(db: Database, ref: ScanRef, job: Job) -> bool:
    if job.project not in manual_projects():
        return False
    catalog = CATALOG[job.project]
    plan = job.plan
    if (
        plan.pin.repository.name != catalog.repository.name
        or plan.pin.repository_id != catalog.repository_id
        or plan.budget != "development"
        or plan.whole_repository_digest is None
    ):
        return False
    record = await db.manual_queue.find_one({"_id": job.project, "runId": ref.run_id})
    return record is not None and Job.model_validate(record["job"]) == job


async def enqueue(db: Database, project: str, key: UUID) -> Scan:
    """Concurrent confirmations share one run, including after a lost response."""
    catalog = CATALOG[project]
    receipt = {"_id": f"{project}:{key.hex}"}
    existing = await db.manual_requests.find_one(receipt, {"_id": 0})
    if existing:
        return await load_scan(db, ScanRef.model_validate(existing))

    slot = {"_id": project}
    projection = {"_id": 0, "runId": 1}
    previous = await db.manual_queue.find_one(slot, projection)
    active = {
        "request.repository.name": catalog.repository.name,
        "state": {"$in": ["queued", "running"]},
    }
    running = await db.runs.find_one(active, {"_id": 1})
    job = None
    if not running:
        try:
            tree = await snapshot(
                catalog.repository.name,
                DefaultBranch(repository_id=catalog.repository_id),
            )
            job = Job(project=project, plan=whole_repository_plan(tree, "development"))
        except httpx2.HTTPError, TimeoutError, ValueError:
            raise PreparationError from None

    async def accept(session: AsyncClientSession) -> ScanRef:
        saved = await db.manual_requests.find_one(receipt, {"_id": 0}, session=session)
        if saved:
            return ScanRef.model_validate(saved)
        # Recheck after GitHub I/O. A faster tab may even have finished by now.
        current = await db.manual_queue.find_one(slot, projection, session=session)
        other = running or await db.runs.find_one(active, {"_id": 1}, session=session)
        if other:
            ref = ScanRef.model_validate({"runId": other["_id"]})
        elif current and current != previous:
            ref = ScanRef.model_validate(current)
        else:
            assert job is not None
            scan = Scan(
                run_id=f"{project}-{uuid4().hex}",
                request=job.plan.request,
                requested_at=datetime.now(UTC),
            )
            ref = scan.ref
            # One writable slot per project serializes concurrent transactions.
            await db.manual_queue.replace_one(
                slot,
                {
                    **slot,
                    **ref.model_dump(),
                    "job": job.model_dump(),
                    "dispatched": False,
                },
                upsert=True,
                session=session,
            )
            await db.runs.insert_one(_scan_record(scan), session=session)
        await db.manual_requests.insert_one(
            {**receipt, **ref.model_dump()}, session=session
        )
        return ref

    async with db.client.start_session() as session:
        try:
            ref = await session.with_transaction(accept)
        except DuplicateKeyError:
            # A competing first insert won the slot or receipt.
            ref = await session.with_transaction(accept)
    return await load_scan(db, ref)
