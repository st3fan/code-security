"""Local review browser. No worker or model connection needed to read reports."""

import os
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from bson import ObjectId
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, Field, InstanceOf, ValidationError
from pymongo import AsyncMongoClient
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError, PyMongoError
from starlette.middleware.base import RequestResponseEndpoint
from temporalio.service import RPCError

from codesec import access, audit, catalog, cwe_catalog, project_catalog, signin
from codesec.debug import Capture, Part, capture_key, development
from codesec.discovery import discover
from codesec.domain import (
    HostedModel,
    Identifier,
    Outcome,
    ProjectRequest,
    RepositoryName,
    Scan,
    ScanRef,
    ScanValue,
    SeverityScale,
)
from codesec.manual import (
    DEFAULT_ENGINE,
    EngineConflict,
    ManualEngine,
    PreparationError,
    checked_model,
    enqueue,
    manual_allowed,
    manual_grants,
    permission,
    sharing_allowed,
)
from codesec.project_plan import ProjectChanged, ProjectPlan, RepositoryPlan
from codesec.projects import (
    CATALOG,
    AttemptLog,
    Execution,
    ProviderFailure,
    execution,
)
from codesec.publication import _manifest, load_report, read_record
from codesec.report import Index, ReportDocument, Summary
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


class ManualRun(ScanValue):
    enabled: bool
    cwe_version: str | None = Field(default=None, exclude_if=lambda v: v is None)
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
    cwe_version: str | None = None
    cwe_revision: Identifier | None = None
    cwe_destination: str | None = None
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


type ProjectState = Literal["queued", "running"] | Outcome


class ProjectSummary(ScanValue):
    id: project_catalog.Slug
    name: str
    repositories: tuple[RepositoryName, ...]
    archived: bool
    state: ProjectState | None
    review: CompletedReview | None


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


class Review(ScanValue):
    scan: Scan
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
    app.state.access = access.configured_access()
    if app.state.access == "locked":
        yield
        return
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
app.state.access = "locked"


def database(request: Request) -> Database:
    return request.app.state.database


DB = Annotated[Database, Depends(database)]


def actor(request: Request) -> access.Actor:
    return request.state.actor


User = Annotated[access.Actor, Depends(actor)]


def editable(user: access.Actor) -> bool:
    return user.local or os.getenv("CODESEC_EDIT_MODELS") == "1"


def projects_editable(user: access.Actor) -> bool:
    return user.local or os.getenv("CODESEC_EDIT_PROJECTS") == "1"


def cwe_editable(user: access.Actor) -> bool:
    return user.local or os.getenv("CODESEC_EDIT_CWE") == "1"


def discovery_enabled(user: access.Actor) -> bool:
    return editable(user) or bool(manual_grants())


def may_read(path: str, user: access.Actor) -> bool:
    if path in {"/configuration/permissions", "/v1/permissions"}:
        return True
    if path.startswith("/configuration/") or re.fullmatch(
        r"/projects/[^/]+/runs/[^/]+/debug(?:/.*)?", path
    ):
        return user.admin
    if re.fullmatch(r"/projects/[^/]+/runs/new", path):
        return user.run
    if not path.startswith("/v1/"):
        return True
    if path in {"/v1/session", "/v1/project-summaries", "/v1/projects"} or re.fullmatch(
        r"/v1/(?:projects/[^/]+/runs|runs/[^/]+(?:/cwe)?)", path
    ):
        return True
    if path == "/v1/cwe":
        return user.triage
    if path == "/v1/providers":
        return user.admin or (user.run and bool(manual_grants()))
    return user.admin


@app.middleware("http")
async def local_only(request: Request, call_next: RequestResponseEndpoint) -> Response:
    mode: access.Access = request.app.state.access
    if mode == "locked":
        return signin.locked()
    path = request.scope["path"]
    if path == "/health" and request.method == "GET":
        return Response(status_code=204)
    host = request.headers.get("host")
    origin = request.headers.get("origin")
    origins = {mode.settings.origin} if isinstance(mode, access.Sessions) else ORIGINS
    if not any(
        urlsplit(url).netloc == host and origin in (None, url) for url in origins
    ):
        return Response(status_code=403)
    user = access.DEVELOPER
    if isinstance(mode, access.Sessions):
        authenticated = await signin.authenticate(request, mode)
        if isinstance(authenticated, Response):
            return authenticated
        user = authenticated
    request.state.actor = user
    if request.method in ("GET", "HEAD"):
        if not may_read(path, user):
            return signin.denied(
                request,
                403,
                "Access denied",
                "Your role does not allow access to this page.",
            )
    else:
        if re.fullmatch(r"/v1/providers/[^/]+/discover", path):
            permitted = user.admin or (user.run and bool(manual_grants()))
            allowed = discovery_enabled(user) and request.method == "POST"
        elif re.fullmatch(r"/v1/providers(?:/[^/]+|/(?:review|cwe)/selection)?", path):
            permitted = user.admin
            allowed = editable(user) and request.method in ("POST", "PUT", "DELETE")
        elif re.fullmatch(r"/v1/project-settings(?:/[^/]+)?", path):
            permitted = user.admin
            allowed = projects_editable(user) and request.method in (
                "POST",
                "PUT",
                "PATCH",
            )
        elif re.fullmatch(r"/v1/runs/[^/]+/cwe/[^/]+", path):
            permitted = user.triage
            allowed = cwe_editable(user) and request.method == "PUT"
        elif re.fullmatch(r"/v1/projects/[^/]+/runs", path):
            permitted = user.run
            allowed = request.method == "POST" and (user.local or bool(manual_grants()))
        else:
            permitted, allowed = True, False
        if not permitted:
            return JSONResponse({"detail": "Permission denied."}, 403)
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
    if user.admin and (user.local or development()) and path.startswith("/v1/"):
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


@app.get("/v1/session")
async def session(user: User) -> Record:
    return {
        "development": user.local,
        "subject": user.subject,
        "role": user.role,
        "run": user.run,
    }


@app.get("/v1/permissions")
async def permissions(user: User) -> Record:
    # Show application grants independently of project and operator restrictions.
    def grants(actor: access.Actor) -> dict[str, bool]:
        return {
            "read": True,
            "correct": actor.triage,
            "manage": actor.admin,
            "discover": actor.admin or actor.run,
            "start": actor.run,
            "share": actor.admin and actor.run,
        }

    roles: Record = {}
    for role, group in reversed(access.GROUPS.items()):
        base = grants(access.Actor("", "", role, False))
        extended = grants(access.Actor("", "", role, True))
        roles[role] = {
            "group": group,
            "grants": {
                key: "run" if not allowed and extended[key] else allowed
                for key, allowed in base.items()
            },
        }
    return {"you": grants(user), "roles": roles, "runGroup": access.RUN_GROUP}


@app.get("/v1/oidc")
async def oidc_settings(request: Request) -> Record:
    mode: access.Access = request.app.state.access
    if not isinstance(mode, access.Sessions):
        return {"enabled": False}
    return {
        "enabled": True,
        "issuer": mode.settings.issuer,
        "clientId": mode.settings.client_id,
        "clientSecretSet": bool(mode.settings.client_secret),
        "callback": mode.settings.callback,
        "scopes": ["openid", "groups"],
        "flow": "Authorization code with PKCE (S256)",
        "groups": {**access.GROUPS, "run": access.RUN_GROUP},
    }


@app.get("/v1/providers")
async def providers(db: DB, user: User) -> Record:
    entries = [catalog.saved(row) async for row in db.providers.find()]
    views = [entry.view() for entry in entries if user.admin or not entry.problem]
    if not user.admin:
        for view in views:
            view.pop("tokenEnv")
    return {
        "editable": user.admin and editable(user),
        "discoveryEnabled": discovery_enabled(user),
        "providers": views,
        "reviewPreference": (await catalog.model_preference(db, "review")).view(
            entries
        ),
        "cwePreference": (await catalog.model_preference(db, "cwe")).view(entries),
    }


@app.post("/v1/providers", status_code=201)
async def add_provider(body: catalog.Provider, db: DB, user: User) -> Record:
    row = catalog.record(body)

    async def insert(session: AsyncClientSession) -> None:
        await db.providers.insert_one(row, session=session)

    await audit.commit(db, user, "provider.create", str(row["_id"]), insert)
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
    user: User,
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
    saved = await catalog.save_preferences(db, changes, user=user)
    return {key: value.view(providers) for key, value in saved.items()}


@app.put("/v1/providers/{key}/selection")
async def edit_model_selection(
    key: catalog.PreferenceKey,
    body: catalog.ModelSettings,
    db: DB,
    version: Revision,
    user: User,
) -> Record:
    try:
        change = catalog.ModelPreference(revision=version, choice=body.choice)
    except ValidationError:
        raise catalog.CatalogChanged from None
    return (await edit_model_selections({key: change}, db, user))[key]


@app.put("/v1/providers/{provider_id}")
async def edit_provider(
    provider_id: Identifier,
    body: catalog.Provider,
    db: DB,
    version: Revision,
    user: User,
) -> Record:
    row = catalog.record(body, provider_id)

    async def replace(session: AsyncClientSession) -> None:
        result = await db.providers.replace_one(
            {"_id": provider_id, "revision": version}, row, session=session
        )
        if not result.matched_count:
            raise catalog.CatalogChanged

    await audit.commit(db, user, "provider.edit", provider_id, replace)
    return catalog.saved(row).view()


@app.delete("/v1/providers/{provider_id}", status_code=204)
async def remove_provider(
    provider_id: Identifier, db: DB, version: Revision, user: User
) -> None:
    async def remove(session: AsyncClientSession) -> None:
        result = await db.providers.delete_one(
            {"_id": provider_id, "revision": version}, session=session
        )
        if not result.deleted_count:
            raise catalog.CatalogChanged

    await audit.commit(db, user, "provider.delete", provider_id, remove)


@app.post("/v1/providers/{provider_id}/discover")
async def discover_models(provider_id: Identifier, db: DB, version: Revision) -> Record:
    provider = await catalog.current(db, provider_id, version)
    try:
        models = await discover(db, provider)
    except ProviderFailure as exc:
        raise HTTPException(503, str(exc)) from None
    return {"models": models, "unavailable": provider.unavailable(models)}


SCOPE_PROBLEM = "This repository selection needs operator approval."


@app.get("/v1/project-settings")
async def project_settings(db: DB, user: User) -> Record:
    entries = []
    async for row in db.projects.find({}, {"threatModel": 0}).sort("_id"):
        item = project_catalog.saved(row)
        scope = permission(item.slug, item.id, item.repositories)
        allowed = manual_allowed(scope, item.repositories, local=user.local)
        entries.append(
            {
                **item.model_dump(exclude={"id", "threat_model"}),
                "manualPermission": scope,
                "enabled": not item.archived and allowed,
                "problem": None if item.archived or allowed else SCOPE_PROBLEM,
            }
        )
    return {"editable": projects_editable(user), "projects": entries}


async def project_by_slug(
    slug: project_catalog.Slug, db: DB, user: User
) -> project_catalog.SavedProject:
    if not projects_editable(user):
        raise HTTPException(403, "Project editing is disabled.")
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
async def add_project(body: project_catalog.Draft, db: DB, user: User) -> Record:
    conflict = "slug: This slug is already in use, including archived projects."
    if await db.projects.find_one({"slug": body.slug}, {"_id": 1}):
        raise HTTPException(409, conflict)
    item = await resolve_project(body)

    async def insert(session: AsyncClientSession) -> None:
        await db.projects.insert_one(project_catalog.record(item), session=session)

    try:
        await audit.commit(db, user, "project.create", item.slug, insert)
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
    db: Database,
    item: project_catalog.SavedProject,
    changes: Record,
    user: access.Actor,
    action: str,
) -> None:
    async def update(session: AsyncClientSession) -> None:
        result = await db.projects.update_one(
            {"_id": item.id, "revision": item.revision},
            {"$set": changes, "$inc": {"revision": 1}},
            session=session,
        )
        if not result.matched_count:
            raise HTTPException(412, STALE_PROJECT)

    await audit.commit(db, user, action, item.slug, update)


@app.put("/v1/project-settings/{slug}", status_code=204)
async def edit_project(
    body: project_catalog.Draft, db: DB, item: CurrentProject, user: User
) -> None:
    if item.slug != body.slug:
        raise HTTPException(422, "slug: A saved project's slug cannot change.")
    project = await resolve_project(body, item)
    await update_project(
        db, item, project.model_dump(exclude={"slug"}), user, "project.edit"
    )


class Archive(ScanValue):
    archived: bool = Field(strict=True)


@app.patch("/v1/project-settings/{slug}", status_code=204)
async def archive_project(
    body: Archive, db: DB, item: CurrentProject, user: User
) -> None:
    action = "project.archive" if body.archived else "project.restore"
    await update_project(db, item, body.model_dump(), user, action)


@app.get("/v1/projects")
async def projects(db: DB, user: User) -> list[Project]:
    enabled = user.run and (user.local or bool(manual_grants()))
    entries: list[Project] = []
    projection = {"threatModel": {"$ne": [{"$ifNull": ["$threatModel", ""]}, ""]}}
    async for row in await db.projects.aggregate(
        [{"$sort": {"_id": 1}}, {"$set": projection}]
    ):
        has_threat = row.pop("threatModel")
        project = project_catalog.saved(row)
        repository = project.primary.repository
        manual = None
        if enabled and not project.archived:
            scope = permission(project.slug, project.id, project.repositories)
            if manual_allowed(scope, project.repositories, local=user.local):
                manual = ManualRun(
                    enabled=True,
                    cwe_version=cwe_catalog.VERSION,
                    threat_model=(
                        "absent"
                        if not has_threat
                        else "optional"
                        if user.admin and sharing_allowed(scope)
                        else "local"
                    ),
                    project_revision=project.revision,
                    repositories=project.repositories,
                    confirmed_scope=scope,
                )
            elif scope != project.slug:
                manual = ManualRun(enabled=False, problem=SCOPE_PROBLEM)
            else:
                manual = ManualRun(enabled=False)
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
    user: User,
    response: Response,
    idempotency_key: Annotated[UUID, Header()],
    version: Revision,
) -> Scan:
    if body.threat_destination is not None and not user.admin:
        raise HTTPException(403, "Only administrators may share private threat models.")
    if not user.local:
        settings = await project_catalog.find(db, project)
        if not settings or not manual_allowed(
            permission(project, settings.id, settings.repositories),
            settings.repositories,
            local=user.local,
        ):
            raise HTTPException(403, "Manual runs are not enabled for this project.")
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
            user=user,
            engine_defaulted="engine" not in body.model_fields_set,
            confirmed_scope=body.confirmed_scope,
            cwe_version=body.cwe_version,
            cwe_revision=body.cwe_revision,
            cwe_destination=body.cwe_destination,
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
        "$cond": [
            {"$eq": ["$state", "partial"]},
            {"$cond": [published, "complete", "failed"]},
            "$state",
        ]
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


async def review_counts(db: Database, scans: list[Scan]) -> dict[str, SeverityCounts]:
    if not scans:
        return {}
    key = "09-executive-summary"
    selected = {doc: scan for scan in scans for doc in scan.documents if doc.key == key}
    # Verify only the selected executive summaries here. The reader checks the
    # entire publication when opened, including the underlying observation index.
    manifests = {
        row["_id"]: row
        async for row in db.project_reviews.find(
            {"_id": {"$in": [s.run_id for s in scans]}},
            {"storageVersion": 1, "documents": {"$elemMatch": {"key": key}}},
        )
    }
    counts: dict[str, SeverityCounts] = {}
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
                or not isinstance(doc.content, Summary)
                or manifests.get(scan.run_id) != _manifest(scan.ref, (doc,))
            ):
                continue
            counts[scan.run_id] = SeverityCounts.from_summary(
                doc.content, scan.request.config.severity_scale
            )
        except ValueError:
            # Never coerce an inconsistent report into a measured zero or hide
            # healthy projects because another publication is damaged.
            continue
    return counts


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
            )
        )
    return sorted(entries, key=lambda p: (p.archived, p.name.casefold(), p.id))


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


@app.get("/v1/cwe")
def search_cwe(q: str) -> tuple[cwe_catalog.Weakness, ...]:
    return cwe_catalog.search(q)


class ReplaceCwe(ScanValue):
    revision: int = Field(strict=True, ge=0, lt=2**63 - 1)
    action: Literal["replace"]
    id: int = Field(strict=True, gt=0, lt=2**63)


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
async def run_cwe(run_id: Identifier, db: DB, user: User) -> CweCorrections:
    ids = await mapped_observations(run_id, db)
    keys = {f"{run_id}:{obs}": obs for obs in ids}
    corrections = {
        keys[str(row["_id"])]: CweCorrection.model_validate(_payload(row))
        async for row in db.cwe_corrections.find({"_id": {"$in": list(keys)}})
    }
    return CweCorrections(
        editable=user.triage and cwe_editable(user) and bool(ids),
        corrections=corrections,
    )


@app.put("/v1/runs/{run_id}/cwe/{observation_id}")
async def correct_cwe(
    run_id: Identifier,
    observation_id: Identifier,
    body: Annotated[ReplaceCwe | ResetCwe, Body(discriminator="action")],
    db: DB,
    user: User,
) -> CweCorrection:
    if observation_id not in await mapped_observations(run_id, db):
        raise HTTPException(404, "Mapped observation not found.")
    weakness = None
    if isinstance(body, ReplaceCwe):
        matches = cwe_catalog.search(str(body.id))
        if not matches or matches[0].id != body.id:
            raise HTTPException(422, "Select an eligible CWE.")
        weakness = matches[0]
    correction = CweCorrection(
        revision=body.revision + 1,
        action=body.action,
        id=weakness.id if weakness else None,
        name=weakness.name if weakness else None,
        version=cwe_catalog.VERSION if weakness else None,
    )
    # Restore is a new revision, not a deletion: old tabs must remain stale.
    key = f"{run_id}:{observation_id}"
    row: Record = {"_id": key, "storageVersion": "1", **correction.model_dump()}
    conflict = "The correction changed. Reload before continuing."

    async def save(session: AsyncClientSession) -> None:
        if body.revision == 0:
            try:
                await db.cwe_corrections.insert_one(row, session=session)
            except DuplicateKeyError:
                raise HTTPException(409, conflict) from None
            return
        result = await db.cwe_corrections.replace_one(
            {"_id": key, "storageVersion": "1", "revision": body.revision},
            row,
            session=session,
        )
        if not result.matched_count:
            raise HTTPException(409, conflict)

    await audit.commit(db, user, f"cwe.{body.action}", key, save)
    return correction


async def debug_scan(run_id: Identifier, db: DB, user: User) -> Scan:
    if not user.local and not development():
        raise HTTPException(404, "Not found.")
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


@app.get("/v1/runs/{run_id}", response_model=Review)
async def review(
    run_id: Identifier, db: DB, user: User, project: Identifier | None = None
) -> Review | Response:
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
    result = Review(
        scan=scan,
        project_scope=scope,
        threat_context=context,
        engine=engine,
        report=report,
        execution=details,
        usage=summarize(details) if details else None,
    )
    if user.admin or not details:
        return result
    # As in the picker, keep worker credential configuration out of reader views.
    hidden = {"target": {"token_env"}, "cwe_model": {"target": {"token_env"}}}
    return Response(
        result.model_dump_json(exclude={"execution": {"job": {"plan": hidden}}}),
        media_type="application/json",
    )


frontend = Path(__file__).resolve().parents[2] / "frontend"
if frontend.is_dir():
    # Only browser routes serve the shell. Leave assets and /v1 errors untouched.
    @app.get("/configuration/projects", include_in_schema=False)
    @app.get("/configuration/providers", include_in_schema=False)
    @app.get("/configuration/models", include_in_schema=False)
    @app.get("/configuration/cwe", include_in_schema=False)
    @app.get("/configuration/oidc", include_in_schema=False)
    @app.get("/configuration/permissions", include_in_schema=False)
    @app.get("/projects/{slug}", include_in_schema=False)
    @app.get("/projects/{slug}/runs", include_in_schema=False)
    @app.get("/projects/{slug}/runs/{run_id}", include_in_schema=False)
    @app.get("/projects/{slug}/runs/{run_id}/{section:path}", include_in_schema=False)
    async def browser(request: Request) -> FileResponse:
        params = request.path_params
        section = params.get("section")
        if (
            "slug" in params
            and not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", params["slug"])
        ) or (
            "run_id" in params
            and not re.fullmatch(
                r"[a-zA-Z0-9][\w.-]*|~(?:new|[0-9a-f]{32})", params["run_id"], re.ASCII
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
            or (
                section.startswith("debug")
                and not request.state.actor.local
                and not development()
            )
        ):
            raise HTTPException(404)
        return FileResponse(frontend / "index.html")

    app.mount("/", StaticFiles(directory=frontend, html=True))
