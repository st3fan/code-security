"""Local review browser. No worker or model connection needed to read reports."""

import os
import re
import subprocess
import tomllib
from collections import Counter, defaultdict
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from bson import ObjectId
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, Field, InstanceOf, TypeAdapter, ValidationError
from pymongo import AsyncMongoClient
from pymongo.errors import DuplicateKeyError, PyMongoError
from starlette.middleware.base import RequestResponseEndpoint
from temporalio.service import RPCError

from codesec import capacity, catalog, cwe_mcp, discovery, manual, project_catalog
from codesec.debug import Capture, Part, capture_key
from codesec.discovery import discover
from codesec.domain import (
    HostedModel,
    HostedProvider,
    Identifier,
    Outcome,
    ProjectRequest,
    RepositoryName,
    Scan,
    ScanRef,
    ScanValue,
    SeverityScale,
)
from codesec.finding_store import Head, Tracking, heads_for, tracking
from codesec.findings import Resolution, Sighting
from codesec.manual import (
    DEFAULT_ENGINE,
    CancelOutcome,
    EngineConflict,
    ManualEngine,
    PreparationError,
    cancel_run,
    checked_model,
    enqueue,
    permission,
    sharing_allowed,
)
from codesec.project_plan import ProjectChanged, ProjectPlan, RepositoryPlan
from codesec.projects import (
    CATALOG,
    AttemptLog,
    AttemptStage,
    Execution,
    ProviderFailure,
    ReaderUpdate,
    StageTiming,
    execution,
)
from codesec.publication import _manifest, load_report, read_record
from codesec.rechecks import Inconclusive
from codesec.report import Index, Progress, ReportDocument, Summary
from codesec.review import ObservationTag
from codesec.review_contract import EngineRoute
from codesec.stages import FIXED_ENGINE
from codesec.storage import (
    _UTC,
    MONGO_URI,
    Database,
    Record,
    _document_key,
    _parse_scan,
    _payload,
    list_scans,
)
from codesec.temporal_debug import History, workflow_history
from codesec.usage import Cost, UsageSummary, cost, summarize

ORIGINS: set[str] = {"http://127.0.0.1:8080", "http://localhost:8080"}
if preview := os.environ.get("CODESEC_PREVIEW_ORIGIN"):
    ORIGINS.add(preview.rstrip("/"))


class ManualRun(ScanValue):
    enabled: bool
    threat_model: Literal["absent", "local", "optional"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    repositories: tuple[project_catalog.ProjectRepository, ...] = Field(
        default=(), exclude_if=lambda value: not value
    )
    confirmed_scope: str | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    project_revision: int | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    problem: str | None = Field(default=None, exclude_if=lambda value: value is None)


class FullReview(ScanValue):
    scope: Literal["full"]
    engine: ManualEngine = DEFAULT_ENGINE
    provider_id: Identifier
    model: HostedModel
    # Older clients could only confirm the original unedited configuration.
    project_revision: int = Field(default=1, strict=True, gt=0)
    confirmed_scope: str | None = None
    threat_destination: str | None = None


class Project(ScanValue):
    id: Identifier
    repository: str
    name: str | None = Field(default=None, exclude_if=lambda value: value is None)
    archived: bool = Field(default=False, exclude_if=lambda value: not value)
    manual: ManualRun | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


class ProjectScope(ScanValue):
    name: str
    repositories: tuple[RepositoryPlan, ...]


class SeverityCounts(ScanValue):
    critical: int | None
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0

    @classmethod
    def from_heads(cls, heads: list[Head]) -> SeverityCounts:
        counts = Counter(h.last_seen.severity for h in heads if not h.resolution)
        return cls.model_validate({"critical": 0, **counts})

    @classmethod
    def from_summary(cls, summary: Summary, scale: SeverityScale) -> SeverityCounts:
        # Publication reconciles these buckets against the canonical index, not
        # register entries, duplicates, groups or recommendations.
        counts: dict[str, int] = {}
        for bucket in summary.breakdown:
            if bucket.dimension != "severity":
                continue
            if bucket.label in counts or bucket.count <= 0:
                raise ValueError("Invalid severity bucket")
            counts[bucket.label] = bucket.count
        if sum(counts.values()) != summary.observations:
            raise ValueError("Inconsistent severity counts")
        if scale == "four-level" and "critical" in counts:
            raise ValueError("Unexpected Critical observations")
        return cls.model_validate(
            {"critical": None if scale == "four-level" else 0, **counts}
        )


class CompletedReview(ScanValue):
    run_id: Identifier
    finished_at: AwareDatetime
    counts: SeverityCounts
    scope_changed: bool
    fixture: bool


type ProjectState = Literal["queued", "running", "cancelling", "cancelled"] | Outcome


class ProjectSummary(ScanValue):
    id: project_catalog.Slug
    name: str
    repositories: tuple[RepositoryName, ...]
    archived: bool
    state: ProjectState | None
    review: CompletedReview | None
    open_counts: SeverityCounts | None = Field(
        default=None, exclude_if=lambda v: v is None
    )


class HistoryEntry(Scan):
    project_scope: ProjectScope | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    engine: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    cost: Cost | None = Field(default=None, exclude_if=lambda value: value is None)


type ThreatStatus = Literal["absent", "withheld", "authorized", "included", "uncertain"]


class ThreatContext(ScanValue):
    revision: int
    status: ThreatStatus


class ProgressUpdate(ScanValue):
    at: AwareDatetime
    message: str


class ReviewProgress(ScanValue):
    stages: list[AttemptStage]
    current: AttemptStage | None
    updates: list[ProgressUpdate]


class QueueCheckpoint(ScanValue):
    engine: EngineRoute | None = None
    completed: int = 0
    stage_timings: dict[AttemptStage, StageTiming] = Field(default_factory=dict)
    reader_updates: tuple[ReaderUpdate, ...] = Field(default=(), max_length=3)


def running_progress(details: Execution | QueueCheckpoint) -> ReviewProgress:
    messages: dict[AttemptStage, str] = {
        "read": "Reading repository files",
        "assess": "Assessing security controls against the evidence",
        "observe": "Recording observations",
        "assumptions": "Reviewing threat model assumptions",
        "classify": "Classifying observations",
        "consolidate": "Grouping related observations",
        "cwe": "Mapping observations to CWE categories",
        "report": "Writing the executive summary and recommendations",
        "recheck": "Rechecking previous findings",
    }
    engine = (
        details.job.plan.engine if isinstance(details, Execution) else details.engine
    )
    plan = (engine or FIXED_ENGINE.route).stages
    timings = details.stage_timings
    # Optional work isn't guaranteed even when configured (e.g. no findings).
    stages = [stage for stage in messages if stage in plan or stage in timings]
    current: AttemptStage | None = (
        plan[details.completed] if details.completed < len(plan) else None
    )
    if (
        current == "classify"
        and (private := timings.get("assumptions"))
        and not private.finished_at
    ):
        current = "assumptions"
    # Mapping turns share one timing. A lost last turn may never record its
    # finish, but the report can still start with unavailable mappings.
    if current == "report" and "cwe" in timings and "report" not in timings:
        current = "cwe"
    if (
        current is None
        and (recheck := timings.get("recheck"))
        and not recheck.finished_at
    ):
        current = "recheck"

    updates = []
    for item in details.reader_updates:
        noun = "excerpt" if item.excerpts == 1 else "excerpts"
        message = f"Saved {item.excerpts} evidence {noun}"
        if item.focus:
            message = f"Reviewing {item.focus} · {item.excerpts} evidence {noun} saved"
        updates.append(ProgressUpdate(at=item.at, message=message))
    for stage in reversed(stages):
        if stage not in timings or (stage == "classify" and current == "assumptions"):
            continue
        updates.append(
            ProgressUpdate(at=timings[stage].started_at, message=messages[stage])
        )
    updates.sort(key=lambda update: update.at, reverse=True)
    return ReviewProgress(stages=stages, current=current, updates=updates[:3])


class Review(ScanValue):
    scan: Scan
    progress: ReviewProgress | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    finding_ids: dict[Identifier, Identifier] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )
    waiting_for_provider: HostedProvider | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    threat_context: ThreatContext | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    project_scope: ProjectScope | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    engine: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    report: tuple[ReportDocument, ...] | None
    execution: Execution | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    usage: UsageSummary | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    async with AsyncMongoClient[Record](
        MONGO_URI, serverSelectionTimeoutMS=3000
    ) as mongo:
        app.state.database = mongo[
            os.environ.get("CODESEC_DATABASE", "codesec_example")
        ]
        await catalog.initialize(app.state.database)
        await project_catalog.initialize(app.state.database)
        yield


app = FastAPI(
    lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/v1/openapi.json"
)


def database(request: Request) -> Database:
    return request.app.state.database


DB = Annotated[Database, Depends(database)]


@app.middleware("http")
async def local_only(request: Request, call_next: RequestResponseEndpoint) -> Response:
    host = request.headers.get("host")
    origin = request.headers.get("origin")
    if not any(
        urlsplit(url).netloc == host and origin in (None, url) for url in ORIGINS
    ):
        return Response(status_code=403)
    if request.method not in ("GET", "HEAD"):
        path = request.url.path
        if path.startswith("/v1/providers/") and path.endswith("/discover"):
            allowed = request.method == "POST"
        elif path.startswith("/v1/providers"):
            allowed = request.method in ("POST", "PUT", "DELETE")
        elif path.startswith("/v1/project-settings"):
            allowed = request.method in ("POST", "PUT", "PATCH")
        elif re.fullmatch(r"/v1/runs/[^/]+/cwe/[^/]+", path):
            allowed = request.method == "PUT"
        else:
            allowed = request.method == "POST"
        if not allowed:
            return Response(status_code=405, headers={"Allow": "GET, HEAD"})
        if (
            not origin
            or request.headers.get("sec-fetch-site", "same-origin") != "same-origin"
        ):
            return Response(status_code=403)
        if (
            request.method != "DELETE"
            and request.headers.get("content-type", "").split(";")[0]
            != "application/json"
        ):
            return Response(status_code=415)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    if request.url.path.startswith("/v1/"):
        response.headers["X-Codesec-Development"] = "1"
    return response


@app.exception_handler(RequestValidationError)
async def invalid_request(
    request: Request, error: RequestValidationError
) -> JSONResponse:
    # Never echo submitted values, including credentials pasted into the wrong field.
    first = error.errors()[0]
    field = ".".join(str(item) for item in first["loc"][1:]) or "Request"
    return JSONResponse({"detail": f"{field}: {first['msg']}"}, status_code=422)


@app.exception_handler(catalog.CatalogChanged)
async def stale(request: Request, error: catalog.CatalogChanged) -> JSONResponse:
    return JSONResponse(
        {"detail": "The provider or model changed. Reload before continuing."},
        status_code=412,
    )


@app.exception_handler(DuplicateKeyError)
async def duplicate(request: Request, error: DuplicateKeyError) -> JSONResponse:
    return JSONResponse(
        {"detail": "A provider with this name already exists."}, status_code=409
    )


@app.exception_handler(PyMongoError)
async def unavailable(request: Request, error: PyMongoError) -> JSONResponse:
    return JSONResponse(
        {"detail": "MongoDB is unavailable. Check the local service."}, status_code=503
    )


@app.exception_handler(ValueError)
async def inconsistent(request: Request, error: ValueError) -> JSONResponse:
    return JSONResponse(
        {"detail": "Saved records failed validation. The review cannot be displayed."},
        status_code=409,
    )


@app.get("/v1/providers")
async def providers(db: DB) -> Record:
    entries = [catalog.saved(row) async for row in db.providers.find()]
    return {
        "editable": True,
        "discoveryEnabled": True,
        "providers": [entry.view() for entry in entries],
        "reviewPreference": (await catalog.model_preference(db, "review")).view(
            entries
        ),
    }


@app.post("/v1/providers", status_code=201)
async def add_provider(body: catalog.Provider, db: DB) -> Record:
    row = catalog.record(body)
    await db.providers.insert_one(row)
    return catalog.saved(row).view()


def revision(if_match: Annotated[str, Header()]) -> str:
    if not (if_match.startswith('"') and if_match.endswith('"')):
        raise catalog.CatalogChanged
    return if_match[1:-1]


Revision = Annotated[str, Depends(revision)]


@app.post("/v1/providers/selections")
async def edit_model_selections(
    changes: Annotated[
        dict[catalog.PreferenceKey, catalog.ModelPreference], Body(min_length=1)
    ],
    db: DB,
) -> dict[catalog.PreferenceKey, Record]:
    providers = []
    for change in changes.values():
        if choice := change.choice:
            provider = await catalog.current(
                db, choice.provider_id, choice.provider_revision
            )
            try:
                await checked_model(db, provider, choice.model)
            except ProviderFailure as exc:
                raise HTTPException(503, str(exc)) from None
            providers.append(provider)
    saved = await catalog.save_preferences(db, changes)
    return {key: value.view(providers) for key, value in saved.items()}


@app.put("/v1/providers/{key}/selection")
async def edit_model_selection(
    key: catalog.PreferenceKey, body: catalog.ModelSettings, db: DB, version: Revision
) -> Record:
    try:
        change = catalog.ModelPreference(revision=version, choice=body.choice)
    except ValidationError:
        raise catalog.CatalogChanged from None
    return (await edit_model_selections({key: change}, db))[key]


@app.put("/v1/providers/{provider_id}")
async def edit_provider(
    provider_id: Identifier, body: catalog.Provider, db: DB, version: Revision
) -> Record:
    return (await catalog.replace_provider(db, provider_id, version, body)).view()


@app.delete("/v1/providers/{provider_id}", status_code=204)
async def remove_provider(provider_id: Identifier, db: DB, version: Revision) -> None:
    result = await db.providers.delete_one({"_id": provider_id, "revision": version})
    if not result.deleted_count:
        raise catalog.CatalogChanged


@app.post("/v1/providers/{provider_id}/discover")
async def discover_models(provider_id: Identifier, db: DB, version: Revision) -> Record:
    provider = await catalog.current(db, provider_id, version)
    try:
        models = await discover(db, provider)
    except ProviderFailure as exc:
        raise HTTPException(503, str(exc)) from None
    return {"models": models, "unavailable": provider.unavailable(models)}


@app.get("/v1/project-settings")
async def project_settings(db: DB) -> Record:
    entries = []
    async for row in db.projects.find({}, {"threatModel": 0}).sort("_id"):
        item = project_catalog.saved(row)
        scope = permission(item.slug, item.id, item.repositories)
        entries.append(
            {
                **item.model_dump(exclude={"id", "threat_model"}),
                "manualPermission": scope,
                "enabled": not item.archived,
                "problem": None,
            }
        )
    return {"editable": True, "projects": entries}


async def project_by_slug(
    slug: project_catalog.Slug, db: DB
) -> project_catalog.SavedProject:
    item = await project_catalog.find(db, slug)
    if not item:
        raise HTTPException(404, "Project not found.")
    return item


@app.get("/v1/project-settings/{slug}")
async def edit_details(
    item: Annotated[project_catalog.SavedProject, Depends(project_by_slug)],
) -> Record:
    return item.model_dump(exclude={"id"})


async def resolve_project(
    body: project_catalog.Draft, previous: project_catalog.SavedProject | None = None
) -> project_catalog.Project:
    try:
        return await body.resolve(previous)
    except project_catalog.InvalidRepository as exc:
        raise HTTPException(422, str(exc)) from None
    except project_catalog.GitHubUnavailable:
        raise HTTPException(
            503, "GitHub could not verify the repositories. Try again later."
        ) from None


@app.post("/v1/project-settings", status_code=201)
async def add_project(body: project_catalog.Draft, db: DB) -> Record:
    conflict = "slug: This slug is already in use, including archived projects."
    if await db.projects.find_one({"slug": body.slug}, {"_id": 1}):
        raise HTTPException(409, conflict)
    item = await resolve_project(body)
    try:
        await db.projects.insert_one(project_catalog.record(item))
    except DuplicateKeyError:
        raise HTTPException(409, conflict) from None
    return {"slug": item.slug}


STALE_PROJECT = (
    "This project changed in another session. Copy your edits before reloading."
)


async def current_project(
    item: Annotated[project_catalog.SavedProject, Depends(project_by_slug)],
    if_match: Annotated[str, Header()],
) -> project_catalog.SavedProject:
    if if_match != f'"{item.revision}"':
        raise HTTPException(412, STALE_PROJECT)
    return item


CurrentProject = Annotated[project_catalog.SavedProject, Depends(current_project)]


async def update_project(
    db: Database, item: project_catalog.SavedProject, changes: Record
) -> None:
    result = await db.projects.update_one(
        {"_id": item.id, "revision": item.revision},
        {"$set": changes, "$inc": {"revision": 1}},
    )
    if not result.matched_count:
        raise HTTPException(412, STALE_PROJECT)


@app.put("/v1/project-settings/{slug}", status_code=204)
async def edit_project(
    body: project_catalog.Draft, db: DB, item: CurrentProject
) -> None:
    if item.slug != body.slug:
        raise HTTPException(422, "slug: A saved project's slug cannot change.")
    project = await resolve_project(body, item)
    await update_project(db, item, project.model_dump(exclude={"slug"}))


class Archive(ScanValue):
    archived: bool = Field(strict=True)


@app.patch("/v1/project-settings/{slug}", status_code=204)
async def archive_project(body: Archive, db: DB, item: CurrentProject) -> None:
    await update_project(db, item, body.model_dump())


@app.get("/v1/projects")
async def projects(db: DB) -> list[Project]:
    entries: list[Project] = []
    projection = {"threatModel": {"$ne": [{"$ifNull": ["$threatModel", ""]}, ""]}}
    async for row in await db.projects.aggregate(
        [{"$sort": {"_id": 1}}, {"$set": projection}]
    ):
        has_threat = row.pop("threatModel")
        project = project_catalog.saved(row)
        repository = project.primary.repository
        manual = None
        if not project.archived:
            scope = permission(project.slug, project.id, project.repositories)
            manual = ManualRun(
                enabled=True,
                threat_model=(
                    "absent"
                    if not has_threat
                    else "optional"
                    if sharing_allowed(scope)
                    else "local"
                ),
                project_revision=project.revision,
                repositories=project.repositories,
                confirmed_scope=scope,
            )
        entries.append(
            Project(
                id=project.slug,
                repository=repository,
                archived=project.archived,
                name=project.name if project.name != repository else None,
                manual=manual,
            )
        )
    return entries


@app.post("/v1/projects/{project}/runs", status_code=202)
async def new_run(
    project: Identifier,
    body: FullReview,
    db: DB,
    response: Response,
    idempotency_key: Annotated[UUID, Header()],
    version: Revision,
) -> Scan:
    if (
        body.confirmed_scope is not None
        and "project_revision" not in body.model_fields_set
    ):
        raise HTTPException(412, "Reload to confirm the current project revision.")
    try:
        ref = await enqueue(
            db,
            project,
            idempotency_key,
            body.engine,
            body.provider_id,
            version,
            body.model,
            body.project_revision,
            engine_defaulted="engine" not in body.model_fields_set,
            confirmed_scope=body.confirmed_scope,
            threat_destination=body.threat_destination,
        )
    except ProjectChanged:
        raise HTTPException(
            412,
            "The project changed or its scope is unavailable. Reload before continuing.",
        ) from None
    except EngineConflict:
        raise HTTPException(
            409, "Another run took precedence. Reload to check its progress."
        ) from None
    except ProviderFailure as exc:
        raise HTTPException(503, str(exc)) from None
    except PreparationError as exc:
        raise HTTPException(502, str(exc)) from None
    scan = await project_catalog.visible_scan(db, ref, project)
    response.headers["Location"] = f"/v1/runs/{scan.run_id}"
    return scan


async def requested_engines(db: Database, ids: list[str]) -> dict[str, str]:
    # A manual run can wait or stop before the worker saves its execution.
    # Receipts survive replacement of the project's queue slot.
    if not ids:
        return {}
    return {
        str(row["runId"]): str(row.get("engine", FIXED_ENGINE.pin.id))
        async for row in db.manual_requests.find(
            {"runId": {"$in": ids}}, {"runId": 1, "engine": 1}
        )
    }


def threat_context(plan: ProjectPlan, details: Execution | None) -> ThreatContext:
    status: ThreatStatus
    if not plan.approved_threat_digest:
        status = "withheld" if plan.threat_ref else "absent"
    elif details and details.assumptions is not None:
        status = "included"
    elif details and any(a.stage == "assumptions" for a in details.attempts):
        status = "uncertain"
    else:
        status = "authorized"
    return ThreatContext(revision=plan.project_revision, status=status)


async def project_scopes(db: Database, scans: list[Scan]) -> dict[str, ProjectScope]:
    requests = {
        s.run_id: s.request for s in scans if isinstance(s.request, ProjectRequest)
    }
    scopes: dict[str, ProjectScope] = {}
    if requests:
        async for row in db.project_plans.find({"_id": {"$in": list(requests)}}):
            run_id = str(row["_id"])
            plan = ProjectPlan.model_validate(_payload(row))
            if plan.combined_job().plan.request == requests[run_id]:
                scopes[run_id] = ProjectScope(
                    name=plan.name, repositories=plan.repositories
                )
    return scopes


class LatestRuns(ScanValue):
    owner: InstanceOf[ObjectId] = Field(alias="_id")
    state: ProjectState
    completed: Record | None


async def latest_runs(
    db: Database, projects: list[project_catalog.SavedProject]
) -> dict[ObjectId, LatestRuns]:
    if not projects:
        return {}
    # run_filter excludes explicit null owners (standalone). Only missing owners
    # can fall back to the original catalog, never the current repository name.
    legacy = []
    for project in projects:
        if original := CATALOG.get(project.slug):
            match = {"$eq": ["$request.repository.name", original.repository.name]}
            legacy.append({"$cond": [match, project.id, None]})
    published = {"$in": ["13-validation", "$documents.key"]}
    # As in run history, legacy partial scans are complete only when published.
    state = {
        "$switch": {
            "branches": [
                {
                    "case": "$cancelRequestedAt",
                    "then": {"$cond": ["$finishedAt", "cancelled", "cancelling"]},
                },
                {
                    "case": {"$eq": ["$state", "partial"]},
                    "then": {"$cond": [published, "complete", "failed"]},
                },
            ],
            "default": "$state",
        }
    }
    completed = {"$and": [{"$in": ["$state", ["complete", "partial"]]}, published]}
    runs = db.get_collection("runs", codec_options=_UTC)
    cursor = await runs.aggregate(
        [
            {"$match": {"kind": "scan", "$or": [p.run_filter() for p in projects]}},
            {"$set": {"completedAt": {"$cond": [completed, "$finishedAt", None]}}},
            {
                "$group": {
                    "_id": {"$ifNull": ["$projectId", *legacy, None]},
                    "state": {
                        "$top": {
                            "sortBy": {"requestedAt": -1, "_id": -1},
                            "output": state,
                        }
                    },
                    "completed": {
                        "$top": {
                            "sortBy": {"completedAt": -1, "_id": -1},
                            "output": {"$cond": ["$completedAt", "$$ROOT", None]},
                        }
                    },
                }
            },
            {"$unset": "completed.completedAt"},
        ]
    )
    result: dict[ObjectId, LatestRuns] = {}
    async for row in cursor:
        latest = LatestRuns.model_validate(row)
        result[latest.owner] = latest
    return result


async def sealed_entries(
    db: Database, scans: list[Scan], key: str
) -> dict[str, ReportDocument]:
    if not scans:
        return {}
    selected = {doc: scan for scan in scans for doc in scan.documents if doc.key == key}
    # Check only the requested entries. Opening a report verifies the full publication.
    manifests = {
        row["_id"]: row
        async for row in db.project_reviews.find(
            {"_id": {"$in": [s.run_id for s in scans]}},
            {"storageVersion": 1, "documents": {"$elemMatch": {"key": key}}},
        )
    }
    entries: dict[str, ReportDocument] = {}
    async for row in db.report_entries.find(
        {"_id": {"$in": [_document_key(ref) for ref in selected]}}
    ):
        identity = row["_id"]
        try:
            doc = ReportDocument.model_validate(_payload(row))
            scan = selected.get(doc.ref)
            if (
                not scan
                or identity != _document_key(doc.ref)
                or manifests.get(scan.run_id) != _manifest(scan.ref, (doc,))
            ):
                continue
            entries[scan.run_id] = doc
        except ValueError:
            continue
    return entries


async def review_counts(db: Database, scans: list[Scan]) -> dict[str, SeverityCounts]:
    summaries = await sealed_entries(db, scans, "09-executive-summary")
    counts: dict[str, SeverityCounts] = {}
    for scan in scans:
        doc = summaries.get(scan.run_id)
        if doc and isinstance(doc.content, Summary):
            try:
                counts[scan.run_id] = SeverityCounts.from_summary(
                    doc.content, scan.request.config.severity_scale
                )
            except ValueError:
                continue
    return counts


async def project_counts(
    db: Database, owners: list[ObjectId]
) -> dict[ObjectId, SeverityCounts]:
    # Read both collections at the same publication boundary. A missing or
    # damaged set must not become a measured zero, or hide another project.
    sizes: dict[ObjectId, int] = {}
    heads: dict[ObjectId, list[Head]] = {}
    async with db.client.start_session(snapshot=True) as session:
        markers = db.get_collection("finding_tracking", codec_options=_UTC)
        async for row in markers.find({"_id": {"$in": owners}}, session=session):
            owner = row["_id"]
            if isinstance(owner, ObjectId):
                try:
                    sizes[owner] = Tracking.model_validate(_payload(row)).size
                    heads[owner] = []
                except ValueError:
                    continue
        findings = db.get_collection("findings", codec_options=_UTC)
        async for row in findings.find(
            {"projectId": {"$in": list(sizes)}}, session=session
        ):
            owner = row.pop("projectId")
            if isinstance(owner, ObjectId) and owner in sizes:
                try:
                    heads[owner].append(Head.model_validate(_payload(row)))
                except ValueError:
                    del sizes[owner]
    return {
        owner: SeverityCounts.from_heads(heads[owner])
        for owner, size in sizes.items()
        if len(heads[owner]) == size
    }


def scope_changed(
    project: project_catalog.SavedProject, scan: Scan, scope: ProjectScope | None
) -> bool:
    if isinstance(scan.request, ProjectRequest):
        return not scope or {r.source for r in scope.repositories} != set(
            project.repositories
        )
    repo = project.primary
    return (
        len(project.repositories) != 1
        or repo.repository != scan.request.repository.name
        or repo.branch is not None
        or not repo.rules.empty()
    )


@app.get("/v1/project-summaries")
async def project_summaries(db: DB) -> list[ProjectSummary]:
    projects = [
        project_catalog.saved(row)
        async for row in db.projects.find({}, {"threatModel": 0})
    ]
    latest = await latest_runs(db, projects)
    completed = {
        owner: _parse_scan(run.completed)
        for owner, run in latest.items()
        if run.completed
    }
    scans = list(completed.values())
    scopes = await project_scopes(db, scans)
    counts = await review_counts(db, scans)
    open_counts = await project_counts(db, [p.id for p in projects])
    entries = []
    for project in projects:
        attempt = latest.get(project.id)
        scan = completed.get(project.id)
        review = None
        if scan and scan.finished_at and scan.run_id in counts:
            review = CompletedReview(
                run_id=scan.run_id,
                finished_at=scan.finished_at,
                counts=counts[scan.run_id],
                scope_changed=scope_changed(project, scan, scopes.get(scan.run_id)),
                fixture=scan.request.config.provider == "fixture",
            )
        entries.append(
            ProjectSummary(
                id=project.slug,
                name=project.name,
                repositories=tuple(r.repository for r in project.repositories),
                archived=project.archived,
                state=attempt.state if attempt else None,
                review=review,
                open_counts=open_counts.get(project.id),
            )
        )
    return sorted(entries, key=lambda p: (p.archived, p.name.casefold(), p.id))


class FindingRow(ScanValue):
    id: Identifier
    title: str | None
    tags: tuple[ObservationTag, ...]
    first_seen: Sighting
    last_seen: Sighting
    resolution: Resolution | None
    possible_matches: tuple[Identifier, ...]
    inconclusive: dict[Identifier, Inconclusive]


class FindingsView(ScanValue):
    start_run_id: Identifier
    run_id: Identifier
    scope_changed: bool
    unassessed: int | None
    gaps: int | None
    open_counts: SeverityCounts
    items: list[FindingRow]
    events: list[Sighting | Resolution]


@app.get("/v1/projects/{slug}/findings")
async def project_findings(
    project: Annotated[project_catalog.SavedProject, Depends(project_by_slug)],
    db: DB,
    finding: Identifier | None = None,
) -> FindingsView | None:
    events: list[Sighting | Resolution] = []
    inconclusive = defaultdict[str, dict[str, Inconclusive]](dict)
    async with db.client.start_session(snapshot=True) as session:
        marker = await tracking(db, project.id, session)
        heads = await heads_for(db, project.id, marker, session)
        if finding and finding not in heads:
            raise HTTPException(404, "Finding not found in this project.")
        if not marker:
            return None
        # The list needs only the last update; detail shows every attempt.
        match = (
            {"projectId": project.id, "_id.findingId": finding}
            if finding
            else {"projectId": project.id, "_id.runId": marker.run_id}
        )
        async for row in db.fix_verifications.find(
            {**match, "result.outcome": "inconclusive"}, {"result": 1}, session=session
        ):
            identity = row["_id"]
            if isinstance(identity, dict):
                inconclusive[identity["findingId"]][identity["runId"]] = (
                    Inconclusive.model_validate(row["result"])
                )
        if finding:
            history = db.get_collection("finding_events", codec_options=_UTC)
            adapter = TypeAdapter(Sighting | Resolution)
            async for row in history.find(match, session=session).sort("version"):
                identity = row["_id"]
                event = adapter.validate_python(_payload(row).get("event"))
                if (
                    identity != {"findingId": finding, "runId": event.run_id}
                    or row.get("version") != len(events) + 1
                    or (isinstance(event, Resolution) and event.finding_id != finding)
                ):
                    raise ValueError("Mismatched finding event")
                events.append(event)
            head = heads[finding]
            if (
                len(events) != head.version
                or events[0] != head.first_seen
                or events[-1] != (head.resolution or head.last_seen)
            ):
                raise ValueError("Incomplete finding history")

    # Reports are immutable. Read only the relevant, project-owned indexes
    # rather than loading every review (including source and execution logs).
    selected = {finding: heads[finding]} if finding else heads
    seen = {h.last_seen.run_id for h in selected.values()}
    runs = db.get_collection("runs", codec_options=_UTC)
    scans = {
        str(row["_id"]): _parse_scan(row)
        async for row in runs.find(
            {**project.run_filter(), "_id": {"$in": list(seen | {marker.run_id})}}
        )
    }
    scan = scans.get(marker.run_id)
    if not scan:
        raise ValueError("Missing tracking scan")
    scopes = await project_scopes(db, [scan])
    progress = (await sealed_entries(db, [scan], "00-progress")).get(scan.run_id)
    coverage = (
        progress.content
        if progress and isinstance(progress.content, Progress)
        else None
    )
    indexes = await sealed_entries(
        db, [s for key, s in scans.items() if key in seen], "11-observation-index"
    )
    observations = {
        (run, item.observation.id): item
        for run, doc in indexes.items()
        if isinstance(doc.content, Index)
        for item in doc.content.items
    }
    items = []
    for key, head in selected.items():
        last = head.last_seen
        entry = observations.get((last.run_id, last.observation_id))
        items.append(
            FindingRow(
                id=key,
                title=entry.observation.title if entry else None,
                tags=entry.rating.tags if entry else (),
                first_seen=head.first_seen,
                last_seen=last,
                resolution=head.resolution,
                possible_matches=head.possible_matches,
                inconclusive=inconclusive[key],
            )
        )
    return FindingsView(
        start_run_id=marker.start_run_id,
        run_id=marker.run_id,
        scope_changed=scope_changed(project, scan, scopes.get(scan.run_id)),
        unassessed=len(coverage.unassessed) if coverage else None,
        gaps=len(coverage.missing) + len(coverage.omissions) if coverage else None,
        open_counts=SeverityCounts.from_heads(list(heads.values())),
        items=items,
        events=events,
    )


class QueueTarget(ScanRef):
    project: project_catalog.Slug


class QueueEntry(QueueTarget):
    name: str
    state: Literal["queued", "running"]
    requested_at: AwareDatetime
    started_at: AwareDatetime | None = None
    progress: ReviewProgress | None = None
    waiting_for_provider: HostedProvider | None = None
    provider: Identifier
    model: str
    engine: Identifier | None
    cancellable: bool
    cancelling: bool


class FinishedEntry(QueueTarget):
    name: str
    state: Outcome | Literal["partial"]
    started_at: AwareDatetime | None
    finished_at: AwareDatetime
    cancel_requested_at: AwareDatetime | None
    published: bool


class CancelRequest(ScanValue):
    runs: tuple[QueueTarget, ...] = Field(min_length=1)


class CancelResult(QueueTarget):
    outcome: CancelOutcome


async def queue_scans(
    db: Database, *, finished: bool
) -> list[tuple[project_catalog.SavedProject, Scan]]:
    projects = {
        row["_id"]: project_catalog.saved(row)
        async for row in db.projects.find({}, {"threatModel": 0})
    }
    if not projects:
        return []
    legacy = {
        CATALOG[p.slug].repository.name: p
        for p in projects.values()
        if p.slug in CATALOG
    }
    query: Record = {
        "kind": "scan",
        "$or": [p.run_filter() for p in projects.values()],
    }
    runs = db.get_collection("runs", codec_options=_UTC)
    if finished:
        query["finishedAt"] = {"$type": "date"}
        rows = runs.find(query).sort([("finishedAt", -1), ("_id", -1)]).limit(10)
    else:
        query["state"] = {"$in": ["queued", "running"]}
        rows = runs.find(query).sort([("requestedAt", 1), ("_id", 1)])
    scans = []
    async for row in rows:
        owner = projects.get(row.get("projectId"))
        scan = _parse_scan(row)
        if not owner and not isinstance(scan.request, ProjectRequest):
            owner = legacy.get(scan.request.repository.name)
        if owner:
            scans.append((owner, scan))
    return scans


@app.get("/v1/queue/recent")
async def recent_scans(db: DB) -> list[FinishedEntry]:
    return [
        FinishedEntry(
            project=owner.slug,
            name=owner.name,
            run_id=scan.run_id,
            state=scan.state,
            started_at=scan.started_at,
            finished_at=scan.finished_at,
            cancel_requested_at=scan.cancel_requested_at,
            published=any(doc.key == "13-validation" for doc in scan.documents),
        )
        for owner, scan in await queue_scans(db, finished=True)
        if scan.finished_at and scan.state not in ("queued", "running")
    ]


@app.get("/v1/queue")
async def scan_queue(db: DB) -> list[QueueEntry]:
    scans = await queue_scans(db, finished=False)
    ids = [scan.run_id for _, scan in scans]
    slots = {
        slot["runId"]: slot
        async for slot in db.manual_queue.find(
            {"runId": {"$in": ids}}, {"runId": 1, "engine": 1}
        )
    }
    checkpoints = {
        row["_id"]: QueueCheckpoint.model_validate(_payload(row))
        async for row in db.hosted_runs.with_options(codec_options=_UTC).find(
            {"_id": {"$in": ids}},
            {
                "storageVersion": 1,
                "engine": "$job.plan.engine",
                "completed": 1,
                "stageTimings": 1,
                "readerUpdates": 1,
            },
        )
    }
    waits = await capacity.waiting_runs(
        db, {scan.run_id for _, scan in scans if scan.state == "running"}
    )
    entries = []
    for owner, scan in scans:
        slot = slots.get(scan.run_id)
        manual = slot is not None and slot["_id"] in (owner.id, owner.slug)
        checkpoint = checkpoints.get(scan.run_id)
        engine = (
            (checkpoint.engine or FIXED_ENGINE.route).pin.id if checkpoint else None
        )
        if slot and manual:
            engine = slot.get("engine", FIXED_ENGINE.pin.id)
        entries.append(
            QueueEntry.model_validate(
                {
                    "project": owner.slug,
                    "name": owner.name,
                    "runId": scan.run_id,
                    "state": scan.state,
                    "requestedAt": scan.requested_at,
                    "startedAt": scan.started_at,
                    "progress": running_progress(checkpoint)
                    if scan.state == "running" and checkpoint
                    else None,
                    "waitingForProvider": waits.get(scan.run_id),
                    "provider": scan.request.config.provider,
                    "model": scan.request.config.model,
                    "engine": engine,
                    "cancellable": manual and not scan.cancel_requested_at,
                    "cancelling": bool(scan.cancel_requested_at),
                }
            )
        )
    return entries


@app.post("/v1/queue/cancel")
async def cancel_scans(body: CancelRequest, db: DB) -> list[CancelResult]:
    results = []
    for target in dict.fromkeys(body.runs):
        try:
            outcome = await cancel_run(db, target.project, target)
        except PyMongoError, ValueError, LookupError:
            # An uncertain write is safe to retry by exact ID. Keep other targets independent.
            outcome = "unconfirmed"
        results.append(
            CancelResult(project=target.project, run_id=target.run_id, outcome=outcome)
        )
    return results


@app.get("/v1/projects/{project}/runs")
async def history(project: Identifier, db: DB) -> list[HistoryEntry]:
    settings = await project_catalog.find(db, project)
    if not settings:
        raise HTTPException(404, "Project not found.")
    scans = await list_scans(db, settings.run_filter())
    scopes = await project_scopes(db, scans)
    ids = [s.run_id for s in scans if s.request.config.provider != "fixture"]
    costs: dict[str, Cost] = {}
    engines: dict[str, str] = {}
    if ids:
        async for record in db.hosted_runs.find(
            {"_id": {"$in": ids}},
            {
                "storageVersion": 1,
                "simulated": 1,
                "attempts": 1,
                "engine": "$job.plan.engine.pin.id",
            },
        ):
            run_id = str(record["_id"])
            engines[run_id] = str(record.pop("engine", FIXED_ENGINE.pin.id))
            log = AttemptLog.model_validate(_payload(record))
            costs[run_id] = cost(log.attempts, log.simulated)
    engines.update(await requested_engines(db, [i for i in ids if i not in engines]))
    return [
        HistoryEntry(
            **s.model_dump(),
            engine=engines.get(s.run_id),
            cost=costs.get(s.run_id),
            project_scope=scopes.get(s.run_id),
        )
        for s in scans
    ]


async def visible_scan(ref: ScanRef, db: Database, project: str | None = None) -> Scan:
    try:
        return await project_catalog.visible_scan(db, ref, project)
    except LookupError:
        raise HTTPException(404, "Run not found.") from None


@app.get("/v1/cwe/configuration")
async def cwe_configuration(db: DB) -> cwe_mcp.Configuration:
    return await manual.worker_configuration(db)


async def cwe_matches(db: Database, query: str | int) -> discovery.CweMatches:
    result = await discovery.cwe_matches(db, query)
    if result is None:
        raise HTTPException(503, "CWE MCP lookup is unavailable.")
    return result


@app.get("/v1/cwe")
async def search_cwe(q: str, db: DB) -> tuple[cwe_mcp.Weakness, ...]:
    q = q.strip()
    if not q or len(q) > 120:
        raise HTTPException(422, "Enter a CWE ID or keyword up to 120 characters.")
    number = re.fullmatch(r"(?:CWE-)?([0-9]+)", q, re.IGNORECASE)
    return (await cwe_matches(db, int(number[1]) if number else q)).matches


class ReplaceCwe(ScanValue):
    revision: int = Field(strict=True, ge=0, lt=2**63 - 1)
    action: Literal["replace"]
    id: int = Field(strict=True, gt=0, lt=2**31)


class ResetCwe(ScanValue):
    revision: int = Field(strict=True, ge=0, lt=2**63 - 1)
    action: Literal["clear", "restore"]


class CweCorrection(ScanValue):
    revision: int = Field(strict=True, gt=0)
    action: Literal["replace", "clear", "restore"]
    id: int | None = Field(strict=True, gt=0)
    name: str | None
    version: str | None


class CweCorrections(ScanValue):
    editable: bool
    corrections: dict[Identifier, CweCorrection]


async def mapped_observations(run_id: str, db: Database) -> set[str]:
    ref = ScanRef(run_id=run_id)
    scan = await visible_scan(ref, db)
    if not any(doc.key == "13-validation" for doc in scan.documents):
        return set()
    try:
        report = await load_report(db, ref)
    except LookupError:
        raise HTTPException(
            409, "The published report is missing a required record."
        ) from None
    return {
        item.observation.id
        for doc in report
        if isinstance(doc.content, Index)
        for item in doc.content.items
        if item.cwe is not None
    }


@app.get("/v1/runs/{run_id}/cwe")
async def run_cwe(run_id: Identifier, db: DB) -> CweCorrections:
    ids = await mapped_observations(run_id, db)
    keys = {f"{run_id}:{obs}": obs for obs in ids}
    corrections = {
        keys[str(row["_id"])]: CweCorrection.model_validate(_payload(row))
        async for row in db.cwe_corrections.find({"_id": {"$in": list(keys)}})
    }
    return CweCorrections(editable=bool(ids), corrections=corrections)


@app.put("/v1/runs/{run_id}/cwe/{observation_id}")
async def correct_cwe(
    run_id: Identifier,
    observation_id: Identifier,
    body: Annotated[ReplaceCwe | ResetCwe, Body(discriminator="action")],
    db: DB,
) -> CweCorrection:
    if observation_id not in await mapped_observations(run_id, db):
        raise HTTPException(404, "Mapped observation not found.")
    weakness = None
    version = None
    if isinstance(body, ReplaceCwe):
        result = await cwe_matches(db, body.id)
        if not result.matches or result.matches[0].id != body.id or not result.version:
            raise HTTPException(422, "Select an eligible CWE.")
        weakness = result.matches[0]
        version = result.version
    correction = CweCorrection(
        revision=body.revision + 1,
        action=body.action,
        id=weakness.id if weakness else None,
        name=weakness.name if weakness else None,
        version=version,
    )
    # Restore is a new revision, not a deletion: old tabs must remain stale.
    key = f"{run_id}:{observation_id}"
    row: Record = {"_id": key, "storageVersion": "1", **correction.model_dump()}
    conflict = "The correction changed. Reload before continuing."
    if body.revision == 0:
        try:
            await db.cwe_corrections.insert_one(row)
        except DuplicateKeyError:
            raise HTTPException(409, conflict) from None
    else:
        result = await db.cwe_corrections.replace_one(
            {"_id": key, "storageVersion": "1", "revision": body.revision}, row
        )
        if not result.matched_count:
            raise HTTPException(409, conflict)
    return correction


async def debug_scan(run_id: Identifier, db: DB) -> Scan:
    return await visible_scan(ScanRef(run_id=run_id), db)


DebugScan = Annotated[Scan, Depends(debug_scan)]


@app.get("/v1/debug/{run_id}/temporal", include_in_schema=False)
async def temporal(scan: DebugScan) -> History:
    try:
        return await workflow_history(scan.run_id)
    except RPCError, RuntimeError, TimeoutError:
        raise HTTPException(
            503, "Temporal is unavailable. Check the connection and retry."
        ) from None


@app.get("/v1/debug/{run_id}/documents/{key}", include_in_schema=False)
async def raw_document(scan: DebugScan, key: Identifier, db: DB) -> ReportDocument:
    for ref in scan.documents:
        if ref.key == key and ref.run_id == scan.run_id:
            try:
                return await read_record(db, ref)
            except LookupError:
                break
    raise HTTPException(404, "No saved report document available.")


@app.get("/v1/debug/{run_id}/calls/{slot}/{part}", include_in_schema=False)
async def raw_call(scan: DebugScan, slot: int, part: Part, db: DB) -> Capture:
    ref = ScanRef(run_id=scan.run_id)
    details = await execution(db, ref)
    if (
        not details
        or details.job.plan.request != scan.request
        or not 0 <= slot < len(details.attempts)
    ):
        raise HTTPException(404, "Attempt not found.")
    record = await db.debug_captures.find_one({"_id": capture_key(ref, slot, part)})
    if not record:
        raise HTTPException(404, "No capture available for this attempt.")
    return Capture.model_validate(_payload(record))


@app.get("/v1/runs/{run_id}")
async def review(
    run_id: Identifier, db: DB, project: Identifier | None = None
) -> Review:
    ref = ScanRef(run_id=run_id)
    scan = await visible_scan(ref, db, project)
    report = None
    if any(doc.key == "13-validation" for doc in scan.documents) or (
        scan.finished_at is not None
        and await db.project_reviews.find_one({"_id": run_id}, {"_id": 1})
    ):
        try:
            report = await load_report(db, ref)
        except LookupError:
            raise HTTPException(
                409, "The published report is missing a required record."
            ) from None
    details = None
    engine = None
    if scan.request.config.provider != "fixture":
        details = await execution(db, ref)
        if details:
            engine = (details.job.plan.engine or FIXED_ENGINE.route).pin.id
        else:
            engine = (await requested_engines(db, [run_id])).get(run_id)
    context = None
    scope = None
    row = await db.project_plans.find_one({"_id": run_id})
    if row:
        plan = ProjectPlan.model_validate(_payload(row))
        if isinstance(scan.request, ProjectRequest):
            if plan.combined_job().plan.request != scan.request:
                raise ValueError("Project plan differs from the accepted request")
            scope = ProjectScope(name=plan.name, repositories=plan.repositories)
        context = threat_context(plan, details)
    finding_ids = {}
    if project and report and (owner := await project_catalog.find(db, project)):
        async for row in db.finding_events.find(
            {
                "projectId": owner.id,
                "_id.runId": run_id,
                "event.observationId": {"$exists": True},
            },
            {"finding": "$_id.findingId", "observation": "$event.observationId"},
        ):
            finding_ids[str(row["observation"])] = str(row["finding"])
    return Review(
        scan=scan,
        progress=running_progress(details)
        if scan.state == "running" and details and not report
        else None,
        finding_ids=finding_ids,
        waiting_for_provider=await capacity.waiting_for(db, ref)
        if scan.state == "running"
        else None,
        project_scope=scope,
        threat_context=context,
        engine=engine,
        report=report,
        execution=details,
        usage=summarize(details) if details else None,
    )


def build_links(root: Path) -> str:
    with (root / "pyproject.toml").open("rb") as config:
        tag = "v" + tomllib.load(config)["project"]["version"]
    revision = os.getenv("CODESEC_REVISION", "")
    if (root / ".git").exists():
        try:
            revision = subprocess.check_output(
                [
                    "git",
                    "describe",
                    "--tags",
                    "--always",
                    "--long",
                    "--abbrev=40",
                    "--match",
                    "v[0-9]*",
                ],
                cwd=root,
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).strip()
        except OSError, subprocess.SubprocessError:
            pass

    repo = "https://github.com/st3fan/code-security"
    releases = f"{repo}/releases"
    match = re.fullmatch(r"(?:v.+-\d+-g)?([0-9a-f]{40})", revision)
    if match and revision == f"{tag}-0-g{match[1]}":
        releases += f"/tag/{escape(tag)}"
    links = (
        f'<a href="{releases}" target="_blank" rel="noopener" '
        f'title="GitHub releases">{escape(tag)}</a>'
    )
    if match:
        commit = match[1]
        links += (
            f' · <a href="{repo}/commit/{commit}" target="_blank" rel="noopener" '
            f'title="View commit on GitHub">{commit[:7]}</a>'
        )
    return f'<div class="build">{links}</div>'


frontend = Path(__file__).resolve().parents[2] / "frontend"
if frontend.is_dir():
    links = build_links(frontend.parent)

    # Only browser routes serve the shell. Leave assets and /v1 errors untouched.
    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    @app.get("/queue", include_in_schema=False)
    @app.get("/configuration/projects", include_in_schema=False)
    @app.get("/configuration/providers", include_in_schema=False)
    @app.get("/configuration/models", include_in_schema=False)
    @app.get("/configuration/cwe", include_in_schema=False)
    @app.get("/configuration/oidc", include_in_schema=False)
    @app.get("/projects/{slug}", include_in_schema=False)
    @app.get("/projects/{slug}/findings/{finding}", include_in_schema=False)
    @app.get("/projects/{slug}/runs", include_in_schema=False)
    @app.get("/projects/{slug}/runs/{run_id}", include_in_schema=False)
    @app.get("/projects/{slug}/runs/{run_id}/{section:path}", include_in_schema=False)
    def browser(request: Request) -> HTMLResponse:
        params = request.path_params
        section = params.get("section")
        if (
            (
                "slug" in params
                and not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", params["slug"])
            )
            or (
                "finding" in params
                and not re.fullmatch(r"F-[0-9a-f]{64}", params["finding"])
            )
            or (
                "run_id" in params
                and not re.fullmatch(
                    r"[a-zA-Z0-9][\w.-]*|~(?:new|[0-9a-f]{32})",
                    params["run_id"],
                    re.ASCII,
                )
            )
        ):
            raise HTTPException(404)
        if section is not None and (
            params["run_id"] == "new"
            or not re.fullmatch(
                r"progress|recommendations|groups|register|reconciliation|validation"
                r"|observations(?:/[\w.-]+)?|chapters/0[1-7]-[a-z-]+"
                r"|debug(?:/temporal|/documents/[\w.-]+|/calls/[a-z]+/[0-9]+)?",
                section,
                re.ASCII,
            )
        ):
            raise HTTPException(404)
        shell = (frontend / "index.html").read_text()
        return HTMLResponse(shell.replace("<!-- build links -->", links))

    app.mount("/", StaticFiles(directory=frontend, html=True))
