"""Accept a development run once and leave dispatch to the local worker."""

import os
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec import catalog, project_catalog
from codesec.discovery import discover
from codesec.domain import Scan, ScanRef, supported_model
from codesec.project_catalog import ProjectRepository
from codesec.project_plan import ProjectChanged, load_plan, prepare, save_plan
from codesec.projects import CATALOG, Job, ProviderFailure
from codesec.reading import AGENT_ENGINE
from codesec.stages import FIXED_ENGINE
from codesec.storage import Database, Record, _scan_record

type ManualEngine = Literal["fixed-v4", "conversation-v4"]
ENGINES = {engine.pin.id: engine.route for engine in (FIXED_ENGINE, AGENT_ENGINE)}


class PreparationError(Exception):
    def __init__(
        self, reason: str = "Could not prepare the latest commit from GitHub"
    ) -> None:
        super().__init__(f"{reason}. No run started.")


class EngineConflict(Exception):
    pass


def original_scope(slug: str) -> tuple[ProjectRepository, ...]:
    pin = CATALOG.get(slug)
    if not pin:
        return ()
    return (
        ProjectRepository(
            repository=pin.repository.name, repository_id=pin.repository_id
        ),
    )


def supported_scope(project: project_catalog.SavedProject) -> bool:
    return not project.archived and project.repositories == original_scope(project.slug)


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
    owner = await project_catalog.identity(db, job.project)
    slots = [job.project] if owner is None else [job.project, owner]
    record = await db.manual_queue.find_one(
        {"_id": {"$in": slots}, "runId": ref.run_id}
    )
    if not record or not record.get("job") or Job.model_validate(record["job"]) != job:
        return False
    if "projectRevision" not in record:
        return True  # Original single-repository queue format.
    try:
        frozen = await load_plan(db, ref)
    except LookupError, ValueError:
        return False
    return (
        frozen.project_id == owner
        and frozen.project_revision == record["projectRevision"]
        and frozen.provider_id == record["providerId"]
        and frozen.provider_revision == record["revision"]
        and frozen.matches(job)
        and (frozen.repositories[0].source,) == original_scope(job.project)
    )


async def enqueue(
    db: Database,
    project: str,
    key: UUID,
    engine: ManualEngine,
    provider_id: str,
    revision: str,
    model: str,
    project_revision: int,
    *,
    allowed: tuple[ProjectRepository, ...] | None = None,
) -> ScanRef:
    """Concurrent confirmations share one run, including after a lost response."""
    # Only trusted callers can supply a different scope. The HTTP route cannot.
    original = original_scope(project)
    if allowed is None:
        allowed = original
    held = allowed != original
    choice = {
        "engine": engine,
        "providerId": provider_id,
        "revision": revision,
        "model": model,
    }

    settings = await project_catalog.find(db, project)
    if not settings or project not in manual_projects():
        raise ProjectChanged

    def matching_run(record: Record) -> ScanRef:
        if (
            record.get("projectId", settings.id) != settings.id
            or record.get("held", False) != held
            or record.get("projectRevision", 1) != project_revision
        ):
            raise ProjectChanged
        if any(record.get(field) != value for field, value in choice.items()):
            raise EngineConflict
        return ScanRef.model_validate({"runId": record["runId"]})

    receipt = {"_id": f"{project}:{key.hex}"}
    existing = await db.manual_requests.find_one(receipt, {"_id": 0})
    if existing:
        return matching_run(existing)
    if (
        settings.archived
        or settings.revision != project_revision
        or set(settings.repositories) != set(allowed)
    ):
        raise ProjectChanged

    provider = await catalog.current(db, provider_id, revision)
    if provider.problem:
        raise ProviderFailure(provider.problem)
    if not supported_model(provider.name.lower(), model):
        raise catalog.CatalogChanged
    models = (
        provider.models if provider.source == "static" else await discover(db, provider)
    )
    if not any(entry.id == model for entry in models):
        raise catalog.CatalogChanged

    slot = {"_id": settings.id}
    projection = {
        "_id": 0,
        "runId": 1,
        "projectRevision": 1,
        "held": 1,
        **dict.fromkeys(choice, 1),
    }
    previous = await db.manual_queue.find_one(slot, projection)
    active = {
        **settings.run_filter(),
        "state": {"$in": ["queued", "running"]},
    }
    running = await db.runs.find_one(active, {"_id": 1})
    prepared = None
    if not running and not (previous and previous.get("held")):
        try:
            prepared = await prepare(
                settings, allowed, ENGINES[engine], provider, model
            )
        except ValueError:
            raise PreparationError from None
        if not held and not prepared.job:
            problem = prepared.plan.repositories[0].problem
            if problem == "access-or-identity":
                raise PreparationError(
                    "Could not verify public access and repository identity on GitHub"
                )
            if problem == "no-source":
                raise PreparationError(
                    "No readable, nonblank source files were available"
                )
            raise PreparationError

    async def accept(session: AsyncClientSession) -> ScanRef:
        saved = await db.manual_requests.find_one(receipt, {"_id": 0}, session=session)
        if saved:
            return matching_run(saved)
        # Recheck after GitHub I/O. A faster tab may even have finished by now.
        if project not in manual_projects() or not await db.projects.find_one(
            {
                "_id": settings.id,
                "slug": project,
                "revision": settings.revision,
                "archived": False,
            },
            {"_id": 1},
            session=session,
        ):
            raise ProjectChanged
        if not await db.providers.find_one(
            {"_id": provider_id, "revision": revision}, {"_id": 1}, session=session
        ):
            raise catalog.CatalogChanged
        current = await db.manual_queue.find_one(slot, projection, session=session)
        other = running or await db.runs.find_one(active, {"_id": 1}, session=session)
        if other:
            if not current:
                current = await db.manual_queue.find_one(
                    {"_id": project}, projection, session=session
                )
            if not current or current["runId"] != other["_id"]:
                raise EngineConflict
            ref = matching_run(current)
        elif current and (current.get("held") or current != previous):
            ref = matching_run(current)
        else:
            assert prepared is not None
            ref = ScanRef(run_id=f"{project}-{uuid4().hex}")
            await save_plan(db, ref, prepared, settings, session)
            # Never make a partial single-repository Scan or Temporal payload
            # for a project the existing worker cannot execute in full.
            work: Record = {"held": True}
            if not held:
                assert prepared.job is not None
                scan = Scan(
                    run_id=ref.run_id,
                    request=prepared.job.plan.request,
                    requested_at=datetime.now(UTC),
                )
                await db.runs.insert_one(
                    _scan_record(scan, settings.id), session=session
                )
                work = {"job": prepared.job.model_dump(), "dispatched": False}
            # One writable slot per project serializes concurrent transactions.
            await db.manual_queue.replace_one(
                slot,
                {
                    **slot,
                    **ref.model_dump(),
                    **choice,
                    "projectRevision": project_revision,
                    **work,
                },
                upsert=True,
                session=session,
            )
        await db.manual_requests.insert_one(
            {
                **receipt,
                "projectId": settings.id,
                "projectRevision": project_revision,
                "held": held,
                **ref.model_dump(),
                **choice,
            },
            session=session,
        )
        return ref

    async with db.client.start_session() as session:
        try:
            ref = await session.with_transaction(accept)
        except DuplicateKeyError:
            # A competing first insert won the slot or receipt.
            ref = await session.with_transaction(accept)
    return ref
