"""Accept a development run once and leave dispatch to the local worker."""

import os
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

import httpx2
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec import catalog
from codesec.discovery import discover
from codesec.domain import Scan, ScanRef, supported_model
from codesec.projects import CATALOG, Job, ProviderFailure, whole_repository_plan
from codesec.reading import AGENT_ENGINE
from codesec.snapshot import DefaultBranch, snapshot
from codesec.stages import FIXED_ENGINE
from codesec.storage import Database, Record, _scan_record, load_scan

type ManualEngine = Literal["fixed-v4", "conversation-v4"]
ENGINES = {engine.pin.id: engine.route for engine in (FIXED_ENGINE, AGENT_ENGINE)}


class PreparationError(Exception):
    pass


class EngineConflict(Exception):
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


async def enqueue(
    db: Database,
    project: str,
    key: UUID,
    engine: ManualEngine,
    provider_id: str,
    revision: str,
    model: str,
) -> Scan:
    """Concurrent confirmations share one run, including after a lost response."""
    choice = {
        "engine": engine,
        "providerId": provider_id,
        "revision": revision,
        "model": model,
    }

    def matching_run(record: Record) -> ScanRef:
        if any(record.get(field) != value for field, value in choice.items()):
            raise EngineConflict
        return ScanRef.model_validate({"runId": record["runId"]})

    project_pin = CATALOG[project]
    receipt = {"_id": f"{project}:{key.hex}"}
    existing = await db.manual_requests.find_one(receipt, {"_id": 0})
    if existing:
        return await load_scan(db, matching_run(existing))

    provider = await catalog.current(db, provider_id, revision)
    if provider.problem:
        raise ProviderFailure(provider.problem)
    selection = supported_model(provider.name.lower(), model)
    if not selection:
        raise catalog.CatalogChanged
    models = (
        provider.models if provider.source == "static" else await discover(db, provider)
    )
    if not any(entry.id == model for entry in models):
        raise catalog.CatalogChanged

    slot = {"_id": project}
    projection = {"_id": 0, "runId": 1, **dict.fromkeys(choice, 1)}
    previous = await db.manual_queue.find_one(slot, projection)
    active = {
        "request.repository.name": project_pin.repository.name,
        "state": {"$in": ["queued", "running"]},
    }
    running = await db.runs.find_one(active, {"_id": 1})
    job = None
    if not running:
        try:
            tree = await snapshot(
                project_pin.repository.name,
                DefaultBranch(repository_id=project_pin.repository_id),
            )
            plan = whole_repository_plan(
                tree,
                "development",
                engine=ENGINES[engine],
                selection=selection,
                target=provider.target,
            )
            job = Job(project=project, plan=plan)
        except httpx2.HTTPError, TimeoutError, ValueError:
            raise PreparationError from None

    async def accept(session: AsyncClientSession) -> ScanRef:
        saved = await db.manual_requests.find_one(receipt, {"_id": 0}, session=session)
        if saved:
            return matching_run(saved)
        # Recheck after GitHub I/O. A faster tab may even have finished by now.
        if not await db.providers.find_one(
            {"_id": provider_id, "revision": revision}, {"_id": 1}, session=session
        ):
            raise catalog.CatalogChanged
        current = await db.manual_queue.find_one(slot, projection, session=session)
        other = running or await db.runs.find_one(active, {"_id": 1}, session=session)
        if other:
            if not current or current["runId"] != other["_id"]:
                raise EngineConflict
            ref = matching_run(current)
        elif current and current != previous:
            ref = matching_run(current)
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
                    **choice,
                    "job": job.model_dump(),
                    "dispatched": False,
                },
                upsert=True,
                session=session,
            )
            await db.runs.insert_one(_scan_record(scan), session=session)
        await db.manual_requests.insert_one(
            {**receipt, **ref.model_dump(), **choice}, session=session
        )
        return ref

    async with db.client.start_session() as session:
        try:
            ref = await session.with_transaction(accept)
        except DuplicateKeyError:
            # A competing first insert won the slot or receipt.
            ref = await session.with_transaction(accept)
    return await load_scan(db, ref)
