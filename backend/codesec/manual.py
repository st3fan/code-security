"""Accept a development run once and leave dispatch to the local worker."""

import os
import re
from datetime import UTC, datetime
from hashlib import sha256
from typing import TYPE_CHECKING, Literal
from uuid import UUID, uuid4

from bson import ObjectId
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec import assessment_v2, audit, catalog, cwe_catalog, project_catalog
from codesec.discovery import discover
from codesec.domain import ModelSelection, Scan, ScanRef, supported_model
from codesec.project_catalog import ProjectRepository
from codesec.project_plan import ProjectChanged, load_plan, prepare, save_plan
from codesec.projects import CATALOG, CweModel, Job, ProjectJob, ProviderFailure
from codesec.reading import AGENT_ENGINE
from codesec.snapshot import SnapshotLimit
from codesec.stages import FIXED_ENGINE
from codesec.storage import Database, Record, _scan_record

if TYPE_CHECKING:
    from codesec.access import Actor

type ManualEngine = Literal["fixed-v4", "conversation-v4", "conversation-v4-v2"]
DEFAULT_ENGINE: ManualEngine = "conversation-v4-v2"
ENGINES = {
    engine.pin.id: engine.route
    for engine in (FIXED_ENGINE, AGENT_ENGINE, assessment_v2.ENGINE)
}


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


def manual_grants() -> set[str]:
    grants: set[str] = set()
    for entry in os.getenv("CODESEC_MANUAL_PROJECTS", "").split(","):
        value = entry.strip()
        if value in CATALOG or re.fullmatch(
            r"[a-z0-9]+(-[a-z0-9]+)*@[0-9a-f]{64}", value
        ):
            grants.add(value)
        elif re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9-]*/(?:\*|\.*[A-Za-z0-9_-][A-Za-z0-9_.-]*)",
            value,
        ):
            grants.add(value.lower())
    return grants


def manual_allowed(
    scope: str, sources: tuple[ProjectRepository, ...], *, local: bool
) -> bool:
    if local:
        return True
    grants = manual_grants()
    return (
        scope in grants
        or bool(sources)
        and all(
            source.repository.lower() in grants
            or f"{source.repository.partition('/')[0].lower()}/*" in grants
            for source in sources
        )
    )


def sharing_allowed(scope: str) -> bool:
    return scope in {
        s.strip() for s in os.getenv("CODESEC_SHARE_THREAT_MODELS", "").split(",")
    }


async def checked_model(
    db: Database, provider: catalog.SavedProvider, model: str
) -> ModelSelection:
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
    return selection


def separate_destination(provider_id: str, classifier: CweModel | None) -> str | None:
    if classifier and classifier.provider_id != provider_id:
        return classifier.target.endpoint
    return None


async def approved(db: Database, ref: ScanRef, job: Job | ProjectJob) -> bool:
    if isinstance(job, Job):
        original = CATALOG.get(job.project)
        plan = job.plan
        if (
            not original
            or plan.pin.repository.name != original.repository.name
            or plan.pin.repository_id != original.repository_id
            or plan.budget != "development"
            or plan.whole_repository_digest is None
        ):
            return False
    owner = await project_catalog.identity(db, job.project)
    slots = [job.project] if owner is None else [job.project, owner]
    record = await db.manual_queue.find_one(
        {"_id": {"$in": slots}, "runId": ref.run_id}
    )
    if (
        not record
        or not record.get("job")
        or type(job).model_validate(record["job"]) != job
    ):
        return False
    # A development worker must still enforce grants for queued OIDC requests.
    local = (
        os.getenv("CODESEC_ACCESS_MODE") == "development"
        and record.get("development", True) is True
    )
    if "projectRevision" not in record:
        return (
            isinstance(job, Job)
            and job.plan.cwe_version is None
            and manual_allowed(job.project, original_scope(job.project), local=local)
        )
    try:
        frozen = await load_plan(db, ref)
    except LookupError, ValueError:
        return False
    sources = tuple(r.source for r in frozen.repositories)
    scope = permission(job.project, frozen.project_id, sources)
    return (
        frozen.project_id == owner
        and frozen.project == job.project
        and frozen.project_revision == record["projectRevision"]
        and frozen.provider_id == record["providerId"]
        and frozen.provider_revision == record["revision"]
        and frozen.engine.pin.id == record["engine"]
        and frozen.selection.model == record["model"]
        and frozen.cwe_version == record.get("cweVersion")
        and (
            not frozen.cwe_model
            or frozen.cwe_model.preference_revision == record.get("cweRevision")
        )
        and separate_destination(frozen.provider_id, frozen.cwe_model)
        == record.get("cweDestination")
        and record.get("threatDestination")
        == (frozen.target.endpoint if frozen.approved_threat_digest else None)
        and record.get("confirmedScope", job.project) == scope
        and manual_allowed(scope, sources, local=local)
        and (
            frozen.matches(job)
            if isinstance(job, Job)
            else frozen.combined_job() == job
        )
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
    user: Actor | None = None,
    engine_defaulted: bool = False,
    confirmed_scope: str | None = None,
    cwe_version: str | None = None,
    cwe_revision: str | None = None,
    cwe_destination: str | None = None,
    threat_destination: str | None = None,
) -> ScanRef:
    """Concurrent confirmations share one run, including after a lost response."""
    scope = confirmed_scope or project
    choice = {
        "engine": engine,
        "providerId": provider_id,
        "revision": revision,
        "model": model,
        "cweVersion": cwe_version,
        "cweRevision": cwe_revision,
        "cweDestination": cwe_destination,
        "threatDestination": threat_destination,
    }

    settings = await project_catalog.find(db, project)
    local = user.local if user else os.getenv("CODESEC_ACCESS_MODE") == "development"
    if not settings or not manual_allowed(scope, settings.repositories, local=local):
        raise ProjectChanged

    def matching_run(record: Record, *, retry: bool = False) -> ScanRef:
        if (
            record.get("projectId", settings.id) != settings.id
            or record.get("held")
            or record.get("confirmedScope", project) != scope
            or record.get("projectRevision", 1) != project_revision
        ):
            raise ProjectChanged
        expected = choice
        if retry and engine_defaulted:
            # Only a retry of the same key uses the default in force at acceptance.
            original = record.get("defaultEngine", FIXED_ENGINE.pin.id)
            expected = {**choice, "engine": original}
        if any(record.get(field) != value for field, value in expected.items()):
            raise EngineConflict
        return ScanRef.model_validate({"runId": record["runId"]})

    receipt = {"_id": f"{project}:{key.hex}"}
    existing = await db.manual_requests.find_one(receipt, {"_id": 0})
    if existing:
        return matching_run(existing, retry=True)
    if cwe_version is not None and cwe_version != cwe_catalog.VERSION:
        raise ProjectChanged
    if (
        settings.archived
        or settings.revision != project_revision
        or permission(project, settings.id, settings.repositories) != scope
    ):
        raise ProjectChanged

    provider = await catalog.current(db, provider_id, revision)
    if threat_destination is not None and (
        not settings.threat_model
        or confirmed_scope is None
        or not sharing_allowed(scope)
        or threat_destination != provider.endpoint
    ):
        raise ProjectChanged
    await checked_model(db, provider, model)
    classifier = None
    preference = None
    if cwe_version is not None:
        preference = await catalog.model_preference(db, "cwe")
        # Readers predating model settings only confirmed the initial inherited model.
        if preference.revision != (cwe_revision or "initial"):
            raise catalog.CatalogChanged
        if selected := preference.choice:
            target = await catalog.current(
                db, selected.provider_id, selected.provider_revision
            )
            classifier = CweModel(
                preference_revision=preference.revision,
                provider_id=target.id,
                provider_revision=target.revision,
                selection=await checked_model(db, target, selected.model),
                target=target.target,
            )
    elif cwe_revision is not None:
        raise catalog.CatalogChanged
    if cwe_destination != separate_destination(provider.id, classifier):
        raise catalog.CatalogChanged

    slot = {"_id": settings.id}
    projection = {
        "_id": 0,
        "runId": 1,
        "projectRevision": 1,
        "held": 1,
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
    if not running and not (previous and previous.get("held")):
        try:
            prepared = await prepare(
                settings,
                settings.repositories,
                ENGINES[engine],
                provider,
                model,
                share_threat=threat_destination is not None,
                cwe_version=cwe_version,
                cwe_model=classifier,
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
        # Recheck repository grants after GitHub I/O, including racing retries.
        if not manual_allowed(scope, settings.repositories, local=local):
            raise ProjectChanged
        saved = await db.manual_requests.find_one(receipt, {"_id": 0}, session=session)
        if saved:
            return matching_run(saved, retry=True)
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
        if (
            preference
            and await catalog.model_preference(db, "cwe", session) != preference
        ):
            raise catalog.CatalogChanged
        if classifier and not await db.providers.find_one(
            {"_id": classifier.provider_id, "revision": classifier.provider_revision},
            {"_id": 1},
            session=session,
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
            job = (
                prepared.job
                if scope == project and prepared.job
                else prepared.plan.combined_job()
            )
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
                    "projectRevision": project_revision,
                    "confirmedScope": scope,
                    "development": local,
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
                "defaultEngine": DEFAULT_ENGINE,
                **ref.model_dump(),
                **choice,
            },
            session=session,
        )
        if user:
            await audit.record(db, session, user, "review.request", ref.run_id)
        return ref

    async with db.client.start_session() as session:
        try:
            ref = await session.with_transaction(accept)
        except DuplicateKeyError:
            # A competing first insert won the slot or receipt.
            ref = await session.with_transaction(accept)
    return ref
