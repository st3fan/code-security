"""Local, read-only review browser. No worker or model connection."""

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError
from starlette.middleware.base import RequestResponseEndpoint

from codesec.domain import Identifier, Scan, ScanRef, ScanValue
from codesec.projects import Execution, execution
from codesec.projects import projects as configured_projects
from codesec.publication import load_report
from codesec.report import ReportDocument
from codesec.storage import MONGO_URI, Database, Record, list_scans, load_scan

ORIGINS: set[str] = {"http://127.0.0.1:8080", "http://localhost:8080"}
if preview := os.environ.get("CODESEC_PREVIEW_ORIGIN"):
    ORIGINS.add(preview.rstrip("/"))


class Project(ScanValue):
    id: Identifier
    repository: str


class Review(ScanValue):
    scan: Scan
    report: tuple[ReportDocument, ...] | None
    execution: Execution | None = Field(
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
        return Response(status_code=405, headers={"Allow": "GET, HEAD"})
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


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


@app.get("/v1/projects")
async def projects() -> list[Project]:
    return [
        Project(id=key, repository=name) for key, name in configured_projects().items()
    ]


@app.get("/v1/projects/{project}/runs")
async def history(project: Identifier, db: DB) -> list[Scan]:
    configured = configured_projects()
    if project not in configured:
        raise HTTPException(404, "Project not found.")
    return await list_scans(db, configured[project])


@app.get("/v1/runs/{run_id}")
async def review(run_id: Identifier, db: DB) -> Review:
    ref = ScanRef(run_id=run_id)
    try:
        scan = await load_scan(db, ref)
    except LookupError:
        raise HTTPException(404, "Run not found.") from None
    if scan.request.repository.name not in configured_projects().values():
        raise HTTPException(404, "Run not found.")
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
    details = (
        await execution(db, ref) if scan.request.config.provider == "deepseek" else None
    )
    return Review(scan=scan, report=report, execution=details)


frontend = Path(__file__).resolve().parents[2] / "frontend"
if frontend.is_dir():
    app.mount("/", StaticFiles(directory=frontend, html=True))
