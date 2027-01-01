"""Accept a development run once and leave dispatch to the local worker."""

from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from bson import ObjectId
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec import catalog, project_catalog
from codesec.discovery import discover, worker_configuration
from codesec.domain import Scan, ScanRef, supported_model, transition
from codesec.project_catalog import ProjectRepository
from codesec.project_plan import ProjectChanged, load_plan, prepare, save_plan
from codesec.projects import CATALOG, ProjectJob, ProviderFailure
from codesec.snapshot import SnapshotLimit
from codesec.storage import _UTC, Database, Record, _parse_scan, _scan_record


class PreparationError(Exception):
    def __init__(
        self, reason: str = "Could not prepare the latest commit from GitHub"
    ) -> None:
        super().__init__(f"{reason}. No run started.")


class RunConflict(Exception):
    pass


type CancelOutcome = Literal["cancelled", "cancelling", "finished", "unconfirmed"]


async def cancel_run(db: Database, project: str, ref: ScanRef) -> CancelOutcome:
    """Serialize withdrawal with the first claim and final publication of this run."""

    async def cancel(session: AsyncClientSession) -> CancelOutcome:
        owner = await db.projects.find_one(
            {"slug": project}, {"threatModel": 0}, session=session
        )
        if not owner:
            return "unconfirmed"
        settings = project_catalog.saved(owner)
        runs = db.get_collection("runs", codec_options=_UTC)
        key = {"_id": ref.run_id, "kind": "scan", **settings.run_filter()}
        row = await runs.find_one(key, session=session)
        if not row:
            return "unconfirmed"
        scan = _parse_scan(row)
        if scan.cancel_requested_at:
            return "cancelled" if scan.finished_at else "cancelling"
        if scan.finished_at:
            return "finished"

        # The slot can be replaced after completion. Never target it by project alone.
        slot = await db.manual_queue.update_one(
            {"_id": settings.id, "runId": ref.run_id},
            {"$set": {"dispatched": True, "cancelled": True}},
            session=session,
        )
        if not slot.matched_count:
            return "unconfirmed"
        now = datetime.now(UTC)
        changes: Record = {"cancelRequestedAt": now}
        if scan.state == "queued":
            stopped = transition(scan, "skipped", now)
            changes.update(state=stopped.state, finishedAt=stopped.finished_at)
        await runs.update_one(key, {"$set": changes}, session=session)
        # Compete on the same document as a V5 turn. A late reply cannot
        # commit evidence or edits after withdrawal, even during cancellation.
        await db.hosted_runs.update_one(
            {"_id": ref.run_id},
            {"$set": {"interrupted": True}},
            session=session,
        )
        return "cancelled" if scan.state == "queued" else "cancelling"

    async with db.client.start_session() as session:
        return await session.with_transaction(cancel)


def original_scope(slug: str) -> tuple[ProjectRepository, ...]:
    pin = CATALOG.get(slug)
    if not pin:
        return ()
    return (
        ProjectRepository(
            repository=pin.repository.name, repository_id=pin.repository_id
        ),
    )


def permission(
    slug: str, owner: ObjectId, sources: tuple[ProjectRepository, ...]
) -> str:
    if sources == original_scope(slug):
        return slug
    # A display name change or reordering does not change confirmed source scope.
    digest = sha256(owner.binary)
    for repo in sorted(sources, key=lambda r: r.repository_id):
        digest.update(repo.model_dump_json().encode())
    return f"{slug}@{digest.hexdigest()}"


async def checked_model(
    db: Database, provider: catalog.SavedProvider, model: str
) -> catalog.Model:
    if provider.problem:
        raise ProviderFailure(provider.problem)
    selection = supported_model(provider.name.lower(), model)
    if not selection:
        raise catalog.CatalogChanged
    models = (
        provider.models if provider.source == "static" else await discover(db, provider)
    )
    for entry in models:
        if entry.id == model:
            return entry
    raise catalog.CatalogChanged


async def approved(db: Database, ref: ScanRef, job: ProjectJob) -> bool:
    owner = await project_catalog.identity(db, job.project)
    if owner is None:
        return False
    record = await db.manual_queue.find_one(
        {"_id": owner, "runId": ref.run_id, "cancelled": {"$ne": True}}
    )
    if not record:
        return False
    try:
        if ProjectJob.model_validate(record["job"]) != job:
            return False
        frozen = await load_plan(db, ref)
        if frozen.combined_job() != job:
            return False
    except LookupError, ValueError:
        return False
    sources = tuple(r.source for r in frozen.repositories)
    scope = permission(job.project, frozen.project_id, sources)
    return (
        frozen.project_id == owner
        and frozen.project == job.project
        and frozen.project_revision == record.get("projectRevision")
        and frozen.provider_id == record.get("providerId")
        and frozen.provider_revision == record.get("revision")
        and frozen.selection.model == record.get("model")
        and frozen.cwe_mcp_endpoint == record.get("cweMcpEndpoint")
        and record.get("confirmedScope") == scope
    )


async def enqueue(
    db: Database,
    project: str,
    key: UUID,
    provider_id: str,
    revision: str,
    model: str,
    project_revision: int,
    *,
    confirmed_scope: str | None = None,
) -> ScanRef:
    """Concurrent confirmations share one run, including after a lost response."""
    scope = confirmed_scope or project
    choice = {"providerId": provider_id, "revision": revision, "model": model}

    settings = await project_catalog.find(db, project)
    if not settings:
        raise ProjectChanged

    def matching_run(record: Record) -> ScanRef:
        if (
            record.get("projectId") != settings.id
            or record.get("confirmedScope") != scope
            or record.get("projectRevision") != project_revision
        ):
            raise ProjectChanged
        if any(record.get(field) != value for field, value in choice.items()):
            raise RunConflict
        return ScanRef.model_validate({"runId": record["runId"]})

    receipt = {"_id": f"{project}:{key.hex}"}
    existing = await db.manual_requests.find_one(receipt, {"_id": 0})
    if existing:
        return matching_run(existing)
    if (
        settings.archived
        or settings.revision != project_revision
        or permission(project, settings.id, settings.repositories) != scope
    ):
        raise ProjectChanged

    provider = await catalog.current(db, provider_id, revision)
    selected_model = await checked_model(db, provider, model)

    slot = {"_id": settings.id}
    projection = {
        "_id": 0,
        "projectId": "$_id",
        "runId": 1,
        "projectRevision": 1,
        "confirmedScope": 1,
        **dict.fromkeys(choice, 1),
    }
    previous = await db.manual_queue.find_one(slot, projection)
    active = {
        **settings.run_filter(),
        "state": {"$in": ["queued", "running"]},
    }
    running = await db.runs.find_one(active, {"_id": 1})
    prepared = None
    if not running:
        try:
            prepared = await prepare(
                settings,
                settings.repositories,
                provider,
                model,
                discovered_window=selected_model.max_model_len
                if provider.source == "dynamic"
                else None,
                cwe_mcp_endpoint=(await worker_configuration(db)).endpoint,
            )
        except SnapshotLimit as exc:
            raise PreparationError(str(exc)) from None
        except ValueError:
            raise PreparationError from None
        if not any(
            r.source.mode == "scan" and not r.problem
            for r in prepared.plan.repositories
        ):
            if len(prepared.plan.repositories) > 1:
                raise PreparationError(
                    "No primary repository had readable source in the selected scope"
                )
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
        if not await db.projects.find_one(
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
            if not current or current["runId"] != other["_id"]:
                raise RunConflict
            ref = matching_run(current)
        elif current and current != previous:
            ref = matching_run(current)
        else:
            assert prepared is not None
            ref = ScanRef(run_id=f"{project}-{uuid4().hex}")
            await save_plan(db, ref, prepared, settings, session)
            job = prepared.plan.combined_job()
            scan = Scan(
                run_id=ref.run_id,
                request=job.plan.request,
                requested_at=datetime.now(UTC),
            )
            await db.runs.insert_one(_scan_record(scan, settings.id), session=session)
            # One writable slot per project serializes concurrent transactions.
            await db.manual_queue.replace_one(
                slot,
                {
                    **slot,
                    **ref.model_dump(),
                    **choice,
                    "cweMcpEndpoint": prepared.plan.cwe_mcp_endpoint,
                    "projectRevision": project_revision,
                    "confirmedScope": scope,
                    "job": job.model_dump(),
                    "dispatched": False,
                },
                upsert=True,
                session=session,
            )
        await db.manual_requests.insert_one(
            {
                **receipt,
                "projectId": settings.id,
                "projectRevision": project_revision,
                "confirmedScope": scope,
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
