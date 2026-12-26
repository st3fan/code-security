"""Exercise the local HTTP boundary against a disposable MongoDB database."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from bson import ObjectId
from httpx2 import ASGITransport, AsyncClient
from pydantic import TypeAdapter
from pymongo.errors import DuplicateKeyError

from codesec import (
    access,
    catalog,
    cwe_catalog,
    manual,
    project_catalog,
    project_plan,
    snapshot,
)
from codesec.api import Review, app, database, lifespan
from codesec.cwe_result import CweResult
from codesec.domain import Repository, Scan, ScanConfig, ScanRef, ScanRequest
from codesec.fixtures import REQUEST
from codesec.project_catalog import Project, ProjectRepository
from codesec.projects import (
    CATALOG,
    EERO_MCP,
    HELLO_WEB,
    JUICE_SHOP,
    SOLOID,
    WEBGOAT,
    Job,
)
from codesec.publication import load_report, publish_review, run_direct, save_assessment
from codesec.report import Progress
from codesec.scripted import MODELS, source_for
from codesec.stages import assess, propose
from codesec.storage import Database, create_scan, load_scan, transition_scan
from examples.inventory import regular

pytestmark = pytest.mark.asyncio
START = datetime(2026, 12, 20, tzinfo=UTC)
REF = ScanRef(run_id="example")
SETTINGS = "/v1/project-settings"
SUMMARIES = "/v1/project-summaries"
ORIGIN = {"Origin": "http://127.0.0.1:8080"}


@pytest_asyncio.fixture
async def client(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[AsyncClient]:
    await project_catalog.initialize(db)
    monkeypatch.setitem(app.dependency_overrides, database, lambda: db)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://127.0.0.1:8080"
    ) as http:
        yield http


async def test_read_only_origin_and_static_files(client: AsyncClient) -> None:
    assert (await client.get("/v1/session")).json() == {
        "development": True,
        "subject": "Local developer",
        "role": "admin",
        "run": True,
    }
    assert (await client.get("/v1/oidc")).json() == {"enabled": False}
    assert all((await client.get("/v1/permissions")).json()["you"].values())
    home = await client.get("/")
    assert home.status_code == 200 and "/review.js" in home.text
    assert "default-src 'self'" in home.headers["content-security-policy"]
    assert (await client.get("/review.js")).status_code == 200
    assert (await client.get("/backend/codesec/api.py")).status_code == 404
    path = "/v1/projects"
    projects = (await client.get(path)).json()
    assert [{k: v for k, v in p.items() if k != "manual"} for p in projects] == [
        {"id": "hello-web", "repository": "st3fan/hello-web"},
        {"id": "omlx-gateway", "repository": "st3fan/omlx-gateway"},
        {"id": "eero-mcp", "repository": "st3fan/eero-mcp"},
        {"id": "soloid", "repository": "st3fan/SoloID"},
        {"id": "webgoat", "repository": "WebGoat/WebGoat"},
        {"id": "juice-shop", "repository": "juice-shop/juice-shop"},
    ]
    for headers in ({"Host": "other.test:8080"}, {"Origin": "https://other.test"}):
        assert (await client.get(path, headers=headers)).status_code == 403
    assert all(p["manual"]["enabled"] for p in projects)
    for method in ("POST", "PATCH", "DELETE"):
        assert (await client.request(method, path)).status_code == 405


@pytest.mark.parametrize(
    "issuer", ["", "https://id.example", "http://untrusted.example"]
)
async def test_locked_startup(issuer: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODESEC_ACCESS_MODE", raising=False)
    monkeypatch.setenv("CODESEC_OIDC_ISSUER", issuer)
    monkeypatch.setenv("CODESEC_OIDC_ORIGIN", ORIGIN["Origin"])
    monkeypatch.setenv("CODESEC_OIDC_CLIENT_ID", "example")
    monkeypatch.setenv(
        "CODESEC_OIDC_CLIENT_SECRET",
        "" if issuer.startswith("https") else "hidden-value",
    )
    monkeypatch.setenv("CODESEC_DEBUG", "1")
    monkeypatch.setenv("CODESEC_DEVELOPMENT", "1")
    monkeypatch.setattr("codesec.api.AsyncMongoClient", None)
    async with (
        lifespan(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url=ORIGIN["Origin"]
        ) as http,
    ):
        warning = await http.get("/")
        assert (
            warning.status_code == 503 and "Sign-in is not configured" in warning.text
        )
        assert "hidden-value" not in warning.text and "<script" not in warning.text
        for path in (
            "/health",
            "/configuration/oidc",
            "/configuration/permissions",
            "/v1/permissions",
            "/projects/p/runs/one",
            "/review.js",
            "/auth/login",
            "/auth/callback",
            "/missing",
            "/v1/openapi.json",
            "/v1/debug/r/temporal",
            "/v1/projects",
            "/v1/oidc",
        ):
            for method in ("GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"):
                response = await http.request(
                    method,
                    path,
                    headers={
                        "Accept": "application/json",
                        "Cookie": "codesec-session=old",
                    },
                    content="{",
                )
                assert response.status_code == 503
                assert response.content == (
                    b"" if method == "HEAD" else warning.content
                )
                assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("role", ["view", "triage", "admin"])
@pytest.mark.parametrize("run", [True, False])
async def test_oidc_permissions(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    role: access.Role,
    run: bool,
) -> None:
    await catalog.initialize(db)
    for name in ("EDIT_MODELS", "EDIT_PROJECTS", "EDIT_CWE", "DEBUG"):
        monkeypatch.setenv(f"CODESEC_{name}", "1")
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    monkeypatch.setenv("CODESEC_SHARE_THREAT_MODELS", "hello-web")
    settings = access.Settings.model_validate(
        {
            "origin": ORIGIN["Origin"],
            "issuer": "https://id.example",
            "client_id": "reader",
            "client_secret": "never-return-this",
        }
    )
    sessions = access.Sessions(settings)
    app.state.access = sessions
    monkeypatch.setenv("CODESEC_ACCESS_MODE", "oidc")
    assert (await client.get("/v1/permissions")).status_code == 401
    assert (await client.get("/v1/projects")).status_code == 401
    assert (await client.get("/v1/openapi.json")).status_code == 401
    assert (
        await client.post("/v1/providers", json={}, headers=ORIGIN)
    ).status_code == 401
    sessions.active["handle"] = access.Session(
        access.Actor(settings.issuer, "demo", role, run),
        access.monotonic(),
        "refresh-secret",
    )
    client.cookies.set("codesec-session", "handle")
    admin = role == "admin"
    assert (await client.get("/configuration/permissions")).status_code == 200
    response = await client.get("/v1/permissions")
    assert (
        "never-return-this" not in response.text and "id.example" not in response.text
    )
    matrix = response.json()
    assert matrix["you"] == {
        "read": True,
        "correct": role != "view",
        "manage": admin,
        "discover": admin or run,
        "start": run,
        "share": admin and run,
    }
    assert matrix["runGroup"] == "codesec-run"
    assert matrix["roles"][role]["group"] == f"codesec-{role}"
    assert {
        key: run if grant == "run" else grant
        for key, grant in matrix["roles"][role]["grants"].items()
    } == matrix["you"]
    assert (await client.post("/v1/permissions", headers=ORIGIN)).status_code == 405
    for url in (
        "/configuration/projects",
        "/configuration/models",
        "/configuration/cwe",
        "/configuration/providers",
        "/configuration/oidc",
        "/v1/oidc",
        SETTINGS,
        f"{SETTINGS}/hello-web",
        "/v1/openapi.json",
        "/projects/hello-web/runs/x/debug",
    ):
        result = await client.get(url)
        assert result.status_code == (200 if admin else 403)
        assert (
            "never-return-this" not in result.text
            and "refresh-secret" not in result.text
        )
    if admin:
        info = (await client.get("/v1/oidc")).json()
        assert info["clientSecretSet"] and info["groups"]["run"] == "codesec-run"
        assert info["callback"] == ORIGIN["Origin"] + "/auth/callback"
    assert (await client.get("/v1/debug/unknown/temporal")).status_code == (
        404 if admin else 403
    )
    assert (await client.get("/v1/cwe?q=79")).status_code == (
        403 if role == "view" else 200
    )
    assert (
        await client.put("/v1/runs/one/cwe/two", json={}, headers=ORIGIN)
    ).status_code == (403 if role == "view" else 422)
    assert (
        await client.post("/v1/providers", json={}, headers=ORIGIN)
    ).status_code == (422 if admin else 403)
    providers = await client.get("/v1/providers")
    assert providers.status_code == (200 if admin or run else 403)
    if not admin:
        assert "tokenEnv" not in providers.text
    project = await project_catalog.find(db, "hello-web")
    assert project
    await db.projects.insert_one(
        project_catalog.record(
            Project(slug="extra", name="Extra", repositories=project.repositories)
        )
    )
    await db.projects.update_one(
        {"slug": "hello-web"}, {"$set": {"threatModel": "private text"}}
    )
    listed = await client.get("/v1/projects")
    assert "private text" not in listed.text
    assert ("X-Codesec-Development" in listed.headers) == admin
    assert any(row["id"] == "extra" for row in listed.json())
    assert (await client.get("/v1/projects/extra/runs")).status_code == 200
    assert ("manual" in listed.json()[0]) == run
    if run:
        assert listed.json()[0]["manual"]["threatModel"] == (
            "optional" if admin else "local"
        )
    url = "/v1/projects/hello-web/runs"
    assert (await client.post(url, json={}, headers=ORIGIN)).status_code == (
        422 if run else 403
    )
    headers = match_revision(1) | {"Idempotency-Key": str(uuid4())}
    body = {"scope": "full", "providerId": "one", "model": "gpt-6.2-sol"}
    assert (
        await client.post("/v1/projects/extra/runs", headers=headers, json=body)
    ).status_code == 403
    if not admin:
        assert (
            await client.post(
                url,
                headers=headers,
                json=body | {"threatDestination": "https://example.org"},
            )
        ).status_code == 403
    assert not await db.manual_requests.find_one({})
    assert not await db.access_events.find_one({})
    with monkeypatch.context() as switches:
        for name in ("EDIT_MODELS", "EDIT_PROJECTS", "EDIT_CWE", "DEBUG"):
            switches.setenv(f"CODESEC_{name}", "0")
        switches.delenv("CODESEC_MANUAL_PROJECTS")
        assert all("manual" not in p for p in (await client.get("/v1/projects")).json())
        assert (await client.post(url, headers=headers, json=body)).status_code == (
            405 if run else 403
        )
        if admin:
            assert not (await client.get(SETTINGS)).json()["editable"]
            assert (await client.get(f"{SETTINGS}/hello-web")).status_code == 403
            assert (
                await client.get("/projects/hello-web/runs/x/debug")
            ).status_code == 404
        assert (
            await client.post("/v1/providers/selections", headers=ORIGIN, json={})
        ).status_code == (405 if admin else 403)
        assert (
            await client.put("/v1/providers/review/selection", headers=headers, json={})
        ).status_code == (405 if admin else 403)
    change = await client.patch(
        f"{SETTINGS}/extra", headers=match_revision(1), json={"archived": True}
    )
    assert change.status_code == (204 if admin else 403)
    event = await db.access_events.find_one({})
    if admin:
        assert (
            event
            and event["action"] == "project.archive"
            and event["target"] == "extra"
        )
        assert event["subject"] == "demo" and event["issuer"] == settings.issuer
        assert set(event) == {
            "_id",
            "storageVersion",
            "issuer",
            "subject",
            "action",
            "target",
            "at",
        }
    else:
        assert event is None

    if run:
        reviewer = next(
            p for p in providers.json()["providers"] if p["name"] == "OpenAI"
        )
        headers["If-Match"] = f'"{reviewer["revision"]}"'
        body["providerId"] = reviewer["id"]
        tree = snapshot.Snapshot(
            HELLO_WEB, (regular("readme.txt", b"synthetic"),), branch="main"
        )
        monkeypatch.setattr(project_plan, "snapshot", AsyncMock(return_value=tree))
        accepted = await client.post(url, headers=headers, json=body)
        assert accepted.status_code == 202, accepted.text
        queued = await db.manual_queue.find_one({"_id": project.id})
        assert queued
        ref = ScanRef(run_id=accepted.json()["runId"])
        job = Job.model_validate(queued["job"])
        assert job.plan.engine and job.plan.engine.pin.id == "conversation-v4-v2"
        assert await manual.approved(db, ref, job)
        with monkeypatch.context() as policy:
            policy.setenv("CODESEC_MANUAL_PROJECTS", "other/*")
            assert not await manual.approved(db, ref, job)
            assert (
                await client.post(url, headers=headers, json=body)
            ).status_code == 403
            policy.setenv("CODESEC_ACCESS_MODE", "development")
            assert not await manual.approved(db, ref, job)
        await db.hosted_runs.insert_one(
            {
                "_id": accepted.json()["runId"],
                "storageVersion": "1",
                "job": queued["job"],
                "simulated": True,
            }
        )
        detail = await client.get(accepted.headers["Location"])
        assert detail.status_code == 200 and "gpt-6.2-sol" in detail.text
        assert ("tokenEnv" in detail.text) == admin
        assert await db.access_events.find_one(
            {
                "subject": "demo",
                "action": "review.request",
                "target": accepted.json()["runId"],
            }
        )
        # The first request at the deadline must use fresh permissions, even a retry.
        session = sessions.active["handle"]
        session.checked -= access.CHECK_SECONDS
        refreshed = access.Identity("demo", (f"codesec-{role}",), "rotated")
        monkeypatch.setattr(access.Client, "refresh", AsyncMock(return_value=refreshed))
        assert (await client.post(url, headers=headers, json=body)).status_code == 403
        assert (await client.get("/v1/session")).json()["run"] is False
        assert await db.access_events.count_documents({"action": "review.request"}) == 1


async def test_browser_deep_links_are_read_only_and_scoped_to_ui_paths(
    client: AsyncClient, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODESEC_DEBUG", "0")
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    shell = (await client.get("/")).content
    project = "/projects/hello-web"
    run = f"{project}/runs/{uuid4().hex}"
    for path in (
        "/configuration/projects",
        "/configuration/providers",
        "/configuration/models",
        "/configuration/cwe",
        "/configuration/oidc",
        "/configuration/permissions",
        project,
        f"{project}/runs",
        f"{project}/runs/new",
        f"{project}/runs/~new",
        f"{project}/runs/older.1",
        run,
        f"{run}/progress",
        f"{run}/recommendations",
        f"{run}/observations/OBS-001",
        f"{run}/chapters/05-dependencies",
        f"{run}/debug",
        f"{run}/debug/temporal",
        f"{run}/debug/documents/00-progress",
        f"{run}/debug/calls/read/0",
    ):
        response = await client.get(path)
        assert response.status_code == 200 and response.content == shell
        assert "default-src 'self'" in response.headers["content-security-policy"]
    assert not await db.manual_queue.find_one({})
    assert (await client.get(run, headers={"Host": "other.test"})).status_code == 403
    for path in (
        "/v1/missing",
        "/missing.js",
        "/configuration/missing",
        f"{project}/configuration/models",
        f"{project}/runs/new/progress",
        f"{run}/progress/more",
        f"{run}/review.js",
    ):
        assert (await client.get(path)).status_code == 404


async def test_project_seed_is_atomic_and_archived_slugs_stay_reserved(
    db: Database, tmp_path: Path
) -> None:
    invalid = tmp_path / "invalid.json"
    seed = project_catalog.DEFAULTS.read_text().rstrip()[:-1]
    invalid.write_text(seed + ', {"slug":"Invalid"}]')
    with pytest.raises(ValueError):
        await project_catalog.initialize(db, invalid)
    assert await db.projects.count_documents({}) == 0
    await asyncio.gather(*(project_catalog.initialize(db) for _ in range(4)))
    rows = await db.projects.find().sort("_id").to_list()
    assert [row["slug"] for row in rows] == list(CATALOG)
    for row, pin in zip(rows, CATALOG.values(), strict=True):
        assert isinstance(row["_id"], ObjectId)
        assert row["revision"] == 1 and row["archived"] is False
        assert project_catalog.saved(row.copy()).repositories == (
            ProjectRepository(
                repository=pin.repository.name, repository_id=pin.repository_id
            ),
        )
    await db.projects.update_many({}, {"$set": {"archived": True}})
    with pytest.raises(DuplicateKeyError):
        await db.projects.insert_one({**rows[0], "_id": ObjectId(), "archived": False})
    await project_catalog.initialize(db, invalid)
    assert await db.projects.find().sort("_id").to_list() == [
        {**row, "archived": True} for row in rows
    ]


@pytest.mark.parametrize("legacy_flag", [None, "0"])
async def test_anonymous_settings_permissions(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    legacy_flag: str | None,
) -> None:
    for flag in ("CODESEC_EDIT_PROJECTS", "CODESEC_EDIT_MODELS", "CODESEC_EDIT_CWE"):
        if legacy_flag is None:
            monkeypatch.delenv(flag, raising=False)
        else:
            monkeypatch.setenv(flag, legacy_flag)
    for flag in ("CODESEC_DEBUG", "CODESEC_DEVELOPMENT", "CODESEC_MANUAL_PROJECTS"):
        monkeypatch.delenv(flag, raising=False)
    await catalog.initialize(db)
    assert (await client.get(SETTINGS)).json()["editable"]
    providers = (await client.get("/v1/providers")).json()
    assert providers["editable"] and providers["discoveryEnabled"]
    url = f"{SETTINGS}/hello-web"
    assert (await client.get(url)).status_code == 200
    archived = await client.patch(
        url, headers=match_revision(1), json={"archived": True}
    )
    assert archived.status_code == 204
    assert (await client.get(url)).json()["archived"]
    for path in (SETTINGS, "/v1/providers", "/v1/providers/selections"):
        for headers in (
            {},
            {"Origin": "https://other.test"},
            ORIGIN | {"Sec-Fetch-Site": "cross-site"},
        ):
            assert (
                await client.post(path, headers=headers, json={})
            ).status_code == 403
        assert (
            await client.post(path, headers=ORIGIN, content="{}")
        ).status_code == 415
    assert (
        await client.post("/v1/projects/hello-web/runs", headers=ORIGIN, json={})
    ).status_code == 422
    assert (await client.delete(url, headers=ORIGIN)).status_code == 405
    assert not await db.runs.find_one({})
    assert not await db.manual_queue.find_one({})


def match_revision(revision: int) -> dict[str, str]:
    return ORIGIN | {"If-Match": f'"{revision}"'}


@pytest.fixture
def project_editor(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    ids = {
        HELLO_WEB.repository.name: HELLO_WEB.repository_id,
        "example/docs": 42,
        "example/site": 43,
    }

    async def public_branch(name: str, branch: str | None) -> tuple[str, int]:
        if branch == "timeout":
            raise TimeoutError
        if name.lower() not in ids or branch not in (None, "main"):
            raise ValueError
        return name.lower(), ids[name.lower()]

    monkeypatch.setattr(snapshot, "public_branch", public_branch)
    return ids


async def test_invalid_project_edits_are_atomic(
    client: AsyncClient, project_editor: dict[str, int]
) -> None:
    url = f"{SETTINGS}/hello-web"
    before = (await client.get(url)).json()
    match = match_revision(before["revision"])
    site = {"repository": "example/site"}
    docs = {"repository": "example/docs"}
    draft = {"slug": "hello-web", "name": "New", "repositories": [site]}
    assert (await client.put(url, headers=match, json=draft)).status_code == 422
    edit = draft | {"threatModel": "do-not-echo"}
    assert (await client.put(url, headers=ORIGIN, json=edit)).status_code == 422
    unquoted = ORIGIN | {"If-Match": "1"}
    assert (await client.put(url, headers=unquoted, json=edit)).status_code == 412
    project_editor[HELLO_WEB.repository.name] += 1
    project_editor["example/alias"] = project_editor["example/site"]
    for invalid in (
        {"slug": "renamed"},
        {"repositories": [{"repository": HELLO_WEB.repository.name}]},
        {"repositories": [site, {"repository": "example/alias"}]},
        {"repositories": [site | {"mode": "context"}]},
        {"repositories": [site | {"repositoryId": 43}]},
        {"repositories": [site, {"repository": "https://github.com/example/docs"}]},
        {"repositories": [site, docs | {"exclude": ["../private"]}]},
        {"repositories": [site, docs | {"branch": "missing"}]},
    ):
        response = await client.put(url, headers=match, json=edit | invalid)
        assert response.status_code == 422 and "do-not-echo" not in response.text
    transient = edit | {"repositories": [site, docs | {"branch": "timeout"}]}
    assert (await client.put(url, headers=match, json=transient)).status_code == 503
    assert (await client.get(url)).json() == before


async def test_concurrent_project_edits_have_one_winner(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Both requests must read the same revision before either can write.
    barrier = asyncio.Barrier(2)

    async def public_branch(name: str, branch: str | None) -> tuple[str, int]:
        await asyncio.wait_for(barrier.wait(), timeout=5)
        return name, HELLO_WEB.repository_id

    monkeypatch.setattr(snapshot, "public_branch", public_branch)
    url = f"{SETTINGS}/hello-web"
    match = match_revision(1)
    drafts = [
        {
            "slug": "hello-web",
            "name": name,
            "repositories": [{"repository": HELLO_WEB.repository.name}],
            "threatModel": f"# {name}",
        }
        for name in ("First", "Second")
    ]
    responses = await asyncio.gather(
        *(client.put(url, headers=match, json=d) for d in drafts)
    )
    statuses = [response.status_code for response in responses]
    assert sorted(statuses) == [204, 412]
    winner = drafts[statuses.index(204)]
    saved = (await client.get(url)).json()
    assert saved["revision"] == 2 and saved["name"] == winner["name"]
    assert saved["threatModel"] == winner["threatModel"]
    assert await db.runs.count_documents({}) == 0
    assert await db.manual_queue.count_documents({}) == 0


@pytest.mark.usefixtures("project_editor")
async def test_project_ownership_survives_edits_and_archive(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = await project_catalog.find(db, "hello-web")
    assert original
    shared = {
        "slug": "shared",
        "name": "Shared",
        "repositories": [{"repository": "ST3FAN/hello-web"}],
    }
    assert (await client.post(SETTINGS, headers=ORIGIN, json=shared)).status_code == 422
    shared["threatModel"] = None
    invalid = shared | {"slug": "bad--slug"}
    assert (
        await client.post(SETTINGS, headers=ORIGIN, json=invalid)
    ).status_code == 422
    created = await client.post(SETTINGS, headers=ORIGIN, json=shared)
    assert created.status_code == 201 and created.json() == {"slug": "shared"}
    sibling = await project_catalog.find(db, "shared")
    assert sibling and sibling.repositories == original.repositories
    assert await db.runs.count_documents({}) == 0
    request = ScanRequest(repository=HELLO_WEB.repository, config=REQUEST.config)
    legacy = ScanRef(run_id="shared-older")
    await create_scan(db, legacy, request, START)
    await db.runs.update_one({"_id": legacy.run_id}, {"$unset": {"projectId": ""}})
    await transition_scan(db, legacy, "running", START)
    await create_scan(db, REF, request, START, project_id=original.id)
    with pytest.raises(ValueError, match="Conflicting"):
        await create_scan(db, REF, request, START, project_id=sibling.id)
    await create_scan(
        db, ScanRef(run_id="hello-web-new"), request, START, project_id=sibling.id
    )
    await create_scan(db, ScanRef(run_id="standalone"), request, START)
    assert (await client.get("/v1/runs/standalone")).status_code == 404
    context = {
        "repository": "example/docs",
        "mode": "context",
        "branch": None,
        "include": ["src/**", "docs/**"],
        "exclude": ["src/private/**"],
    }
    primary = {
        "repository": "example/site",
        "mode": "scan",
        "branch": "main",
        "include": ["src/**"],
        "exclude": ["src/generated/**"],
    }
    edit = {
        "slug": original.slug,
        "name": "New name",
        "repositories": [context, primary],
        "threatModel": "## Private assumptions",
    }
    url = f"{SETTINGS}/hello-web"
    match = match_revision(original.revision)
    assert (await client.put(url, headers=match, json=edit)).status_code == 204
    details = (await client.get(url)).json()
    assert details == {
        **edit,
        "repositories": [
            context | {"repositoryId": 42},
            primary | {"repositoryId": 43},
        ],
        "revision": 2,
        "archived": False,
    }
    archive = {"archived": True}
    assert (await client.patch(url, headers=match, json=archive)).status_code == 412
    archived = await client.patch(url, headers=match_revision(2), json=archive)
    assert archived.status_code == 204
    assert (await client.post(SETTINGS, headers=ORIGIN, json=edit)).status_code == 409
    await project_catalog.initialize(db)
    saved = await project_catalog.find(db, original.slug)
    assert saved and saved.id == original.id and saved.revision == 3
    docs, site = (repo.rules for repo in saved.repositories)
    assert docs.selects("docs/a") and not site.selects("docs/a")
    assert docs.selects("src/generated/a") and not site.selects("src/generated/a")
    assert site.selects("src/private/a") and not docs.selects("src/private/a")
    settings = await client.get(SETTINGS)
    assert settings.json()["projects"][0]["archived"]
    assert "threatModel" not in settings.text
    assert "Private assumptions" not in settings.text
    assert (await client.get(url)).json()["threatModel"] == edit["threatModel"]
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web,shared")
    summaries = (await client.get(SUMMARIES)).json()
    assert summaries[-1] == {
        "id": "hello-web",
        "name": "New name",
        "repositories": ["example/docs", "example/site"],
        "archived": True,
        "state": "running",
        "review": None,
    }
    sibling_row = next(row for row in summaries if row["id"] == "shared")
    assert sibling_row["state"] == "queued" and sibling_row["review"] is None
    projects = await client.get("/v1/projects")
    assert "Private assumptions" not in projects.text
    assert projects.json()[0] == {
        "id": "hello-web",
        "name": "New name",
        "archived": True,
        "repository": "example/site",
    }
    for slug, expected in (
        ("hello-web", {legacy.run_id, REF.run_id}),
        ("shared", {"hello-web-new"}),
    ):
        history = await client.get(f"/v1/projects/{slug}/runs")
        assert "Private assumptions" not in history.text
        assert {s["runId"] for s in history.json()} == expected
        for run in expected:
            path = f"/v1/runs/{run}"
            unscoped = await client.get(path)
            assert (
                unscoped.status_code == 200
                and "Private assumptions" not in unscoped.text
            )
            assert (
                await client.get(f"{path}?project={slug}")
            ).content == unscoped.content
            wrong = "shared" if slug == "hello-web" else "hello-web"
            assert (await client.get(f"{path}?project={wrong}")).status_code == 404

    restored = await client.patch(
        url, headers=match_revision(3), json={"archived": False}
    )
    assert restored.status_code == 204
    assert (await client.get(url)).json() == details | {"revision": 4}
    settings = await client.get(SETTINGS)
    assert "threatModel" not in settings.text
    assert "Private assumptions" not in settings.text
    cleared = await client.put(
        url, headers=match_revision(4), json=edit | {"threatModel": None}
    )
    assert cleared.status_code == 204
    assert (await client.get(url)).json()["threatModel"] is None


async def test_seed_only_an_empty_catalog(db: Database, tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text(
        catalog.DEFAULTS.read_text().rstrip()[:-1] + ', {"name":"incomplete"}]'
    )
    with pytest.raises(ValueError):
        await catalog.initialize(db, invalid)
    assert await db.providers.count_documents({}) == 0
    await asyncio.gather(*(catalog.initialize(db) for _ in range(3)))
    rows = {p["name"]: p async for p in db.providers.find()}
    assert len(rows) == 4
    assert rows["DeepSeek"]["models"] == [
        {"id": "deepseek-flash"},
        {"id": "deepseek-v4-pro"},
    ]
    assert rows["Homelab"]["source"] == "dynamic" and not rows["Homelab"]["models"]
    await db.providers.delete_many({"source": "static"})
    await catalog.initialize(db, invalid)
    assert await db.providers.count_documents({}) == 1
    await db.providers.delete_many({})
    await catalog.initialize(db)
    assert await db.providers.count_documents({}) == 4


async def test_provider_crud(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await catalog.initialize(db)
    path = "/v1/providers"
    headers = {"Origin": "http://127.0.0.1:8080"}
    record = {
        "name": "Another",
        "endpoint": "https://example.org/v1",
        "tokenEnv": "LLM_API_KEY_OTHER",
        "source": "static",
        "flavour": "openai",
        "models": [{"id": "gpt-6.2-sol"}],
    }
    monkeypatch.delenv("CODESEC_EDIT_MODELS", raising=False)
    assert (await client.get(path)).json()["editable"]
    assert (await client.post(path, json=record)).status_code == 403
    assert (
        await client.post(path, headers={"Origin": "https://other.test"}, json=record)
    ).status_code == 403
    for invalid in (
        {"models": ["bare"]},
        {"models": [{}]},
        {"models": [{"id": "X"}, {"id": "X"}]},
        {"source": "dynamic"},
        {"endpoint": "https://user:do-not-echo@example.org"},
        {"token": "do-not-echo"},
    ):
        result = await client.post(path, headers=headers, json=record | invalid)
        assert result.status_code == 422 and "do-not-echo" not in result.text
    added = await client.post(path, headers=headers, json=record)
    assert added.status_code == 201 and added.json()["problem"]
    assert (
        await client.post(path, headers=headers, json=record | {"name": "another"})
    ).status_code == 409
    item = added.json()
    url = f"{path}/{item['id']}"
    match = headers | {"If-Match": f'"{item["revision"]}"'}
    updated = await client.put(
        url, headers=match, json=record | {"models": [{"id": "one"}, {"id": "two"}]}
    )
    assert updated.status_code == 200 and updated.json()["id"] == item["id"]
    assert (await client.delete(url, headers=match)).status_code == 412
    assert (await client.put(url, headers=match, json=record)).status_code == 412
    await catalog.initialize(db)
    providers = (await client.get(path)).json()
    assert providers["editable"] and updated.json() in providers["providers"]
    match["If-Match"] = f'"{updated.json()["revision"]}"'
    assert (await client.delete(url, headers=match)).status_code == 204
    assert await db.providers.count_documents({}) == 4


@pytest.mark.parametrize("key", ["review", "cwe"])
async def test_model_preference_permissions_and_revisions(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    await catalog.initialize(db)
    path = f"/v1/providers/{key}/selection"
    field = f"{key}Preference"
    other = "cwePreference" if key == "review" else "reviewPreference"
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    monkeypatch.delenv("CODESEC_EDIT_MODELS", raising=False)
    info = (await client.get("/v1/providers")).json()
    assert info[field] == {
        "revision": "initial",
        "choice": None,
        "problem": None,
    }
    provider = next(p for p in info["providers"] if p["name"] == "DeepSeek")
    assert "$0.15 uncached input / $0.6 output" in provider["rates"]["deepseek-flash"]
    choice = {
        "providerId": provider["id"],
        "providerRevision": provider["revision"],
        "model": "deepseek-flash",
    }
    headers = ORIGIN | {"If-Match": '"initial"'}
    body = {"choice": choice}
    assert (
        await client.put(path, headers={"If-Match": '"initial"'}, json=body)
    ).status_code == 403
    for invalid, status in (
        ({"endpoint": "https://other.test"}, 422),
        ({"providerRevision": "stale"}, 412),
        ({"model": "unknown"}, 412),
    ):
        assert (
            await client.put(path, headers=headers, json={"choice": choice | invalid})
        ).status_code == status
    writes = await asyncio.gather(
        *(client.put(path, headers=headers, json=body) for _ in range(2))
    )
    assert sorted(r.status_code for r in writes) == [200, 412]
    saved = next(r.json() for r in writes if r.status_code == 200)
    assert saved["choice"] == choice and not saved["problem"]
    await catalog.initialize(db)
    reloaded = (await client.get("/v1/providers")).json()
    assert reloaded[field] == saved
    assert reloaded[other] == info[other]
    await db.providers.delete_one({"_id": provider["id"]})
    assert (await client.get("/v1/providers")).json()[field]["problem"]
    assert (
        await client.put(path, headers=headers, json={"choice": None})
    ).status_code == 412
    headers["If-Match"] = f'"{saved["revision"]}"'
    reset = (await client.put(path, headers=headers, json={"choice": None})).json()
    assert reset["choice"] is None and reset["revision"] not in (
        "initial",
        saved["revision"],
    )
    assert not await db.runs.find_one({})


async def test_inline_model_edits_commit_together(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await catalog.initialize(db)
    path = "/v1/providers/selections"
    info = (await client.get("/v1/providers")).json()
    provider = next(p for p in info["providers"] if p["name"] == "DeepSeek")
    choice = {
        "providerId": provider["id"],
        "providerRevision": provider["revision"],
        "model": "deepseek-v4-pro",
    }
    changes = {
        "review": {"revision": "initial", "choice": choice},
        "cwe": {"revision": "initial", "choice": choice | {"model": "deepseek-flash"}},
    }
    monkeypatch.delenv("CODESEC_EDIT_MODELS", raising=False)
    assert (await client.post(path, json=changes)).status_code == 403
    for invalid in ({}, {"other": changes["review"]}):
        assert (
            await client.post(path, headers=ORIGIN, json=invalid)
        ).status_code == 422
    saved = (await client.post(path, headers=ORIGIN, json=changes)).json()
    for key, change in changes.items():
        assert saved[key]["choice"] == change["choice"]
    reset = {"revision": saved["review"]["revision"], "choice": None}
    conflict = {"review": reset, "cwe": changes["cwe"]}
    assert (await client.post(path, headers=ORIGIN, json=conflict)).status_code == 412
    events = await db.access_events.find({"issuer": "local"}).to_list()
    assert sorted((e["action"], e["target"]) for e in events) == [
        ("cwe.edit", saved["cwe"]["revision"]),
        ("review.edit", saved["review"]["revision"]),
    ]
    current = (await client.get("/v1/providers")).json()
    assert current["reviewPreference"] == saved["review"]
    assert current["cwePreference"] == saved["cwe"]
    result = await client.post(path, headers=ORIGIN, json={"review": reset})
    assert result.json()["review"]["choice"] is None
    assert (await client.get("/v1/providers")).json()["cwePreference"] == saved["cwe"]


@pytest.mark.parametrize("cross_provider", [True, False])
async def test_cwe_confirmation_and_frozen_consent(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    cross_provider: bool,
) -> None:
    await catalog.initialize(db)
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    tree = snapshot.Snapshot(
        HELLO_WEB, (regular("readme.txt", b"synthetic"),), branch="main"
    )
    read = AsyncMock(return_value=tree)
    monkeypatch.setattr(project_plan, "snapshot", read)
    providers = {
        p["name"]: p for p in (await client.get("/v1/providers")).json()["providers"]
    }
    reviewer = providers["OpenAI" if cross_provider else "DeepSeek"]
    mapper = providers["DeepSeek"]
    choice = {
        "providerId": mapper["id"],
        "providerRevision": mapper["revision"],
        "model": "deepseek-v4-pro",
    }
    path = "/v1/providers/cwe/selection"
    saved = await client.put(
        path, headers=ORIGIN | {"If-Match": '"initial"'}, json={"choice": choice}
    )
    revision = saved.json()["revision"]
    url = "/v1/projects/hello-web/runs"
    headers = ORIGIN | {
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{reviewer["revision"]}"',
    }
    body = {
        "scope": "full",
        "providerId": reviewer["id"],
        "model": reviewer["models"][0]["id"],
        "cweVersion": cwe_catalog.VERSION,
        "cweRevision": revision,
        "cweDestination": mapper["endpoint"] if cross_provider else None,
    }
    for invalid in (
        {"cweDestination": None if cross_provider else mapper["endpoint"]},
        {"cweDestination": "https://other.test"},
        {"cweRevision": "initial"},
        {"cweRevision": None},
    ):
        assert (
            await client.post(url, headers=headers, json=body | invalid)
        ).status_code == 412
    read.assert_not_called()
    accepted = await client.post(url, headers=headers, json=body)
    assert accepted.status_code == 202, accepted.text
    ref = ScanRef(run_id=accepted.json()["runId"])
    plan = await project_plan.load_plan(db, ref)
    row = await db.manual_queue.find_one({"runId": ref.run_id})
    assert row
    job = Job.model_validate(row["job"])
    assert (
        plan.cwe_model
        and plan.cwe_model == job.plan.cwe_model == plan.combined_job().plan.cwe_model
    )
    assert (
        plan.cwe_model.selection.model == choice["model"]
        and plan.selection.model == body["model"]
    )
    assert plan.cwe_model.target.endpoint == mapper["endpoint"]
    assert plan.quoted_rates == {
        "review": reviewer["rates"][body["model"]],
        "cwe": mapper["rates"][choice["model"]],
    }
    reset = await client.put(
        path, headers=ORIGIN | {"If-Match": f'"{revision}"'}, json={"choice": None}
    )
    assert reset.status_code == 200
    assert await manual.approved(db, ref, job)
    assert (
        await client.post(url, headers=headers, json=body)
    ).json() == accepted.json()
    assert (
        await client.post(
            url, headers=headers, json=body | {"cweRevision": reset.json()["revision"]}
        )
    ).status_code == 409
    read.assert_awaited_once()
    await db.manual_queue.update_one(
        {"runId": ref.run_id}, {"$set": {"cweDestination": "https://other.test"}}
    )
    assert not await manual.approved(db, ref, job)


async def test_classifier_rechecked_at_confirmation_and_after_source_reads(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await catalog.initialize(db)
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    providers = {
        p["name"]: p for p in (await client.get("/v1/providers")).json()["providers"]
    }
    reviewer, mapper = providers["OpenAI"], providers["Homelab"]
    available = (catalog.Model(id="local-model"),)
    discovery = AsyncMock(side_effect=[available, (), available])
    monkeypatch.setattr(manual, "discover", discovery)
    choice = {
        "providerId": mapper["id"],
        "providerRevision": mapper["revision"],
        "model": "local-model",
    }
    saved = await client.put(
        "/v1/providers/cwe/selection",
        headers=ORIGIN | {"If-Match": '"initial"'},
        json={"choice": choice},
    )
    revision = saved.json()["revision"]

    async def reset_during_preparation(
        *args: object, **kwargs: object
    ) -> snapshot.Snapshot:
        await catalog.save_preferences(
            db, {"cwe": catalog.ModelPreference(choice=None, revision=revision)}
        )
        return snapshot.Snapshot(
            HELLO_WEB, (regular("readme.txt", b"synthetic"),), branch="main"
        )

    monkeypatch.setattr(project_plan, "snapshot", reset_during_preparation)
    for _ in range(2):
        response = await client.post(
            "/v1/projects/hello-web/runs",
            headers=ORIGIN
            | {
                "Idempotency-Key": str(uuid4()),
                "If-Match": f'"{reviewer["revision"]}"',
            },
            json={
                "scope": "full",
                "providerId": reviewer["id"],
                "model": "gpt-6.2-sol",
                "cweVersion": cwe_catalog.VERSION,
                "cweRevision": revision,
                "cweDestination": mapper["endpoint"],
            },
        )
        assert response.status_code == 412
    assert discovery.await_count == 3
    assert (await catalog.model_preference(db, "cwe")).choice is None
    assert not await db.runs.find_one({})
    assert not await db.manual_requests.find_one({})


@pytest.mark.usefixtures("project_editor")
async def test_manual_run_boundary(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("codesec.manual.prepare", AsyncMock(side_effect=AssertionError))
    await catalog.initialize(db)
    choices = (await client.get("/v1/providers")).json()["providers"]
    sol = next(p for p in choices if p["name"] == "OpenAI")
    path = "/v1/projects/hello-web/runs"
    headers = {
        "Origin": "http://127.0.0.1:8080",
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{sol["revision"]}"',
    }
    full = {"scope": "full", "providerId": sol["id"], "model": "gpt-6.2-sol"}
    monkeypatch.setenv("CODESEC_DEVELOPMENT", "1")
    monkeypatch.delenv("CODESEC_MANUAL_PROJECTS", raising=False)
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    monkeypatch.setenv("LLM_PROVIDER", "OPENAI")
    monkeypatch.setenv("LLM_MODEL_OPENAI", "gpt-6.2-sol")
    options = (await client.get("/v1/projects")).json()
    assert (
        options[0]["manual"]["enabled"] and options[0]["manual"]["projectRevision"] == 1
    )
    assert options[0]["manual"]["confirmedScope"] == "hello-web"
    assert (
        options[0]["manual"]["repositories"][0]["repository"]
        == HELLO_WEB.repository.name
    )
    assert options[1]["manual"]["enabled"]
    assert (await client.post(path, json=full)).status_code == 403
    assert (
        await client.post(path, headers=headers, json=full | {"projectRevision": 2})
    ).status_code == 412
    for invalid in (
        {"Origin": "https://other.test"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Host": "localhost:8080"},
    ):
        assert (
            await client.post(path, headers=headers | invalid, json=full)
        ).status_code == 403
    assert (
        await client.post("/v1/projects/unknown/runs", headers=headers, json=full)
    ).status_code == 412
    assert (
        await client.post("/v1/projects", headers=headers, json=full)
    ).status_code == 405
    assert (await client.post(path, headers=headers, content="{}")).status_code == 415
    assert (
        await client.post(
            path, headers=headers | {"If-Match": '"deepseek-flash"'}, json=full
        )
    ).status_code == 412
    for provider, model in (
        (sol, "other"),
        (next(p for p in choices if p["name"] == "Kimi"), "kimi-k3.2-flash"),
    ):
        response = await client.post(
            path,
            headers=headers | {"If-Match": f'"{provider["revision"]}"'},
            json=full | {"providerId": provider["id"], "model": model},
        )
        assert response.status_code == 412
    for invalid in (
        full | {"scope": "changed"},
        full | {"ref": "main"},
        full | {"endpoint": "https://other.test"},
        {"scope": "full"},
        full | {"engine": "other"},
        full | {"engine": {"id": "conversation-v4", "build": "2"}},
        full | {"engine": None},
        full | {"projectRevision": True},
    ):
        assert (
            await client.post(path, headers=headers, json=invalid)
        ).status_code == 422
    original = await project_catalog.find(db, "hello-web")
    assert original
    edit = {
        "slug": original.slug,
        "name": original.name,
        "repositories": [
            {"repository": original.primary.repository, "include": ["src/**"]}
        ],
        "threatModel": None,
    }
    updated = await client.put(
        f"{SETTINGS}/hello-web", headers=match_revision(1), json=edit
    )
    assert updated.status_code == 204
    settings = (await client.get(SETTINGS)).json()["projects"][0]
    option = (await client.get("/v1/projects")).json()[0]["manual"]
    assert settings["enabled"] and settings["manualPermission"].startswith("hello-web@")
    assert option["enabled"]
    assert (await client.post(path, headers=headers, json=full)).status_code == 412
    repo = original.primary.model_dump()
    other = {"repository": "example/docs", "repositoryId": 42, "mode": "context"}
    for repos in (
        [repo | {"repositoryId": 42}],
        [repo | {"repository": "example/site"}],
        [repo | {"branch": "feature"}],
        [repo | {"exclude": ["generated/**"]}],
        [repo, other],
    ):
        await db.projects.update_one(
            {"_id": original.id}, {"$set": {"repositories": repos}}
        )
        option = (await client.get("/v1/projects")).json()[0]["manual"]
        assert option["enabled"]
        assert (await client.post(path, headers=headers, json=full)).status_code == 412
    await db.projects.update_one(
        {"_id": original.id}, {"$set": {"repositories": [repo], "archived": True}}
    )
    assert (await client.post(path, headers=headers, json=full)).status_code == 412
    assert await db.runs.count_documents({}) == 0


@pytest.mark.parametrize(
    "policy",
    [
        None,
        "",
        "st3fan/*,WebGoat/WebGoat,juice-shop/juice-shop",
    ],
)
async def test_anonymous_repositories_at_api_and_worker(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    policy: str | None,
) -> None:
    project = Project(
        slug="new-project",
        name="New project",
        repositories=(
            ProjectRepository(
                repository="digininja/DVWA", repository_id=19, branch="release"
            ),
            ProjectRepository(
                repository="outside/docs", repository_id=42, mode="context"
            ),
        ),
        threat_model="Private context stays local",
    )
    await db.projects.insert_one(project_catalog.record(project))
    if policy is None:
        monkeypatch.delenv("CODESEC_MANUAL_PROJECTS", raising=False)
    else:
        monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", policy)
    monkeypatch.delenv("CODESEC_SHARE_THREAT_MODELS", raising=False)
    await catalog.initialize(db)
    provider = next(
        p
        for p in (await client.get("/v1/providers")).json()["providers"]
        if p["name"] == "OpenAI"
    )

    async def read(name: str, revision: object, **kwargs: object) -> snapshot.Snapshot:
        # A legacy policy change during GitHub I/O cannot revoke anonymous access.
        monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "unrelated/repository")
        source = next(r for r in project.repositories if r.repository == name)
        pin = snapshot.Pin(
            repository=Repository(name=name, commit="a" * 40),
            repository_id=source.repository_id,
            tree="b" * 40,
        )
        return snapshot.Snapshot(
            pin, (regular("policy.txt", b"fixture"),), branch="release"
        )

    monkeypatch.setattr(project_plan, "snapshot", read)
    settings = next(
        p
        for p in (await client.get(SETTINGS)).json()["projects"]
        if p["slug"] == project.slug
    )
    assert settings["enabled"] and settings["problem"] is None
    option = next(
        p for p in (await client.get("/v1/projects")).json() if p["id"] == project.slug
    )["manual"]
    assert option["enabled"]
    headers = ORIGIN | {
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{provider["revision"]}"',
    }
    body = {
        "scope": "full",
        "providerId": provider["id"],
        "model": "gpt-6.2-sol",
        "projectRevision": 1,
        "confirmedScope": settings["manualPermission"],
    }
    path = f"/v1/projects/{project.slug}/runs"
    response = await client.post(path, headers=headers, json=body)
    assert response.status_code == 202, response.text

    assert option["threatModel"] == "local"
    ref = ScanRef(run_id=response.json()["runId"])
    retry = await client.post(path, headers=headers, json=body)
    assert retry.status_code == 202 and retry.json()["runId"] == ref.run_id
    events = await db.access_events.find({}, {"_id": 0, "at": 0}).to_list()
    assert events == [
        {
            "storageVersion": "1",
            "issuer": "local",
            "subject": "Local developer",
            "action": "review.request",
            "target": ref.run_id,
        }
    ]
    plan = await project_plan.load_plan(db, ref)
    job = plan.combined_job()
    assert await manual.approved(db, ref, job)
    with monkeypatch.context() as worker:
        worker.delenv("CODESEC_ACCESS_MODE")
        worker.setenv("CODESEC_MANUAL_PROJECTS", "digininja/*")
        assert not await manual.approved(db, ref, job)
        worker.setenv("CODESEC_MANUAL_PROJECTS", "digininja/*,outside/docs")
        assert await manual.approved(db, ref, job)
    assert (await load_scan(db, ref)).state == "queued"
    stale = await client.post(
        path, headers=headers, json=body | {"confirmedScope": "new-project@" + "0" * 64}
    )
    assert stale.status_code == 412
    sharing = await client.post(
        path,
        headers=headers | {"Idempotency-Key": str(uuid4())},
        json=body | {"threatDestination": provider["endpoint"]},
    )
    assert sharing.status_code == 412
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "unrelated/repository")
    assert await manual.approved(db, ref, job)
    assert next(
        p for p in (await client.get("/v1/projects")).json() if p["id"] == project.slug
    )["manual"]["enabled"]
    retry = await client.post(path, headers=headers, json=body)
    assert retry.status_code == 202 and retry.json()["runId"] == ref.run_id
    await db.manual_queue.update_one({}, {"$set": {"confirmedScope": "stale"}})
    assert not await manual.approved(db, ref, job)


async def test_catalog_isolates_histories_and_hides_saved_fixtures(
    db: Database, client: AsyncClient
) -> None:
    await create_scan(db, REF, REQUEST, START)
    assert (await client.get("/v1/projects/orders/runs")).status_code == 404
    assert (await client.get("/v1/runs/example")).status_code == 404
    assert (await load_scan(db, REF)).request == REQUEST

    config = ScanConfig(scope="full", provider="deepseek", model="deepseek-flash")
    for project, pin in (
        ("eero-mcp", EERO_MCP),
        ("soloid", SOLOID),
        ("webgoat", WEBGOAT),
        ("juice-shop", JUICE_SHOP),
    ):
        path = f"/v1/projects/{project}/runs"
        assert (await client.get(path)).json() == []
        request = ScanRequest(repository=pin.repository, config=config)
        ref = ScanRef(run_id=f"{project}-run")
        await create_scan(
            db,
            ref,
            request,
            START,
            project_id=await project_catalog.identity(db, project),
        )
        scans = TypeAdapter(list[Scan]).validate_json((await client.get(path)).content)
        assert scans == [await load_scan(db, ref)]


@pytest_asyncio.fixture
async def orders(db: Database, client: AsyncClient) -> ObjectId:
    project = Project(
        slug="orders",
        name="Orders",
        repositories=(
            ProjectRepository(repository=REQUEST.repository.name, repository_id=1),
        ),
    )
    return (await db.projects.insert_one(project_catalog.record(project))).inserted_id


async def test_anonymous_debug_requires_a_visible_scan(
    db: Database, client: AsyncClient, orders: ObjectId, monkeypatch: pytest.MonkeyPatch
) -> None:
    await create_scan(db, REF, REQUEST, START, project_id=orders)
    await create_scan(db, ScanRef(run_id="hidden"), REQUEST, START)
    read = AsyncMock(side_effect=RuntimeError("private connection details"))
    monkeypatch.setattr("codesec.api.workflow_history", read)
    path = "/v1/debug/example/temporal"
    monkeypatch.setenv("CODESEC_DEBUG", "0")
    assert (await client.get("/v1/debug/hidden/temporal")).status_code == 404
    review = await client.get("/v1/runs/example")
    assert review.status_code == 200
    assert review.headers["X-Codesec-Development"] == "1"
    read.assert_not_awaited()
    response = await client.get(path)
    read.assert_awaited_once_with("example")
    assert response.status_code == 503 and "private" not in response.text


async def test_project_history_and_interruption(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    path = "/v1/projects/orders/runs"
    assert (await client.get(path)).json() == []
    assert (await client.get("/v1/projects/other/runs")).status_code == 404
    assert (await client.get("/v1/runs/example")).status_code == 404
    other = ScanRequest(
        repository=Repository(name="other/orders", commit="b" * 40),
        config=REQUEST.config,
    )
    await create_scan(db, ScanRef(run_id="hidden"), other, START)
    assert (await client.get("/v1/runs/hidden")).status_code == 404
    await create_scan(db, REF, REQUEST, START, project_id=orders)
    await create_scan(
        db,
        ScanRef(run_id="a"),
        REQUEST,
        START + timedelta(seconds=1),
        project_id=orders,
    )
    assert (await client.get("/v1/projects/hello-web/runs")).json() == []
    assert (await client.get("/v1/projects/omlx-gateway/runs")).json() == []
    scans = TypeAdapter(list[Scan]).validate_json((await client.get(path)).content)
    assert [scan.run_id for scan in scans] == ["a", "example"]
    assert scans[1].state == "queued"
    await transition_scan(db, REF, "running", START)
    await save_assessment(
        db, REF, await assess(source_for(REF, REQUEST), MODELS["assess"])
    )
    for state in ("running", "failed", "partial"):
        if state == "failed":
            await transition_scan(db, REF, "failed", START)
        elif state == "partial":
            await db.runs.update_one(
                {"_id": REF.run_id}, {"$set": {"state": "partial"}}
            )
        result = Review.model_validate_json(
            (await client.get("/v1/runs/example")).content
        )
        assert result.scan.state == state and len(result.scan.documents) == 8
        assert result.report is None
        history = (await client.get(path)).json()[1]
        assert history["state"] == state
        assert not any(d["key"] == "13-validation" for d in history["documents"])
    await db.runs.delete_one({"_id": "a"})
    rows = (await client.get(SUMMARIES)).json()
    row = next(r for r in rows if r["id"] == "orders")
    assert row["state"] == "failed" and row["review"] is None


@pytest_asyncio.fixture
async def scripted_report(db: Database, orders: ObjectId) -> None:
    await run_direct(db, REF, REQUEST)
    await db.runs.update_one({"_id": REF.run_id}, {"$set": {"projectId": orders}})


async def test_empty_project_summaries(db: Database, client: AsyncClient) -> None:
    await db.projects.delete_many({})
    assert (await client.get(SUMMARIES)).json() == []


@pytest.mark.usefixtures("scripted_report")
async def test_project_summaries_keep_the_last_completed_review(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    # An overlapping run was requested later but finished first. Only the most
    # recent finish should supply the link, date and scale.
    other = ScanRef(run_id="overlap")
    request = ScanRequest(
        repository=REQUEST.repository,
        config=ScanConfig(scope="full", provider="fixture", model="scripted"),
    )
    await run_direct(db, other, request)
    await db.runs.update_one({"_id": other.run_id}, {"$set": {"projectId": orders}})
    overlap = await load_scan(db, other)
    assert overlap.finished_at
    await db.runs.update_one(
        {"_id": REF.run_id},
        {"$set": {"finishedAt": overlap.finished_at + timedelta(seconds=1)}},
    )
    scan = await load_scan(db, REF)
    assert scan.finished_at
    next_run = ScanRef(run_id="next")
    at = scan.finished_at + timedelta(seconds=1)
    await create_scan(db, next_run, REQUEST, at, project_id=orders)
    rows = (await client.get(SUMMARIES)).json()
    assert len(rows) == len(CATALOG) + 1
    assert {row["id"] for row in rows} == {*CATALOG, "orders"}
    assert all(
        row["state"] is row["review"] is None for row in rows if row["id"] != "orders"
    )
    row = next(row for row in rows if row["id"] == "orders")
    assert row == {
        "id": "orders",
        "name": "Orders",
        "repositories": ["demo/orders"],
        "archived": False,
        "state": "queued",
        "review": {
            "runId": REF.run_id,
            "finishedAt": scan.model_dump(mode="json")["finishedAt"],
            "counts": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "informational": 1,
            },
            "scopeChanged": False,
            "fixture": True,
        },
    }
    await transition_scan(db, next_run, "running", at)
    await transition_scan(db, next_run, "failed", at)
    await db.projects.update_one(
        {"_id": orders}, {"$set": {"archived": True, "repositories.0.branch": "other"}}
    )
    archived = (await client.get(SUMMARIES)).json()[-1]
    assert archived["state"] == "failed" and archived["archived"]
    assert archived["review"] == row["review"] | {"scopeChanged": True}


async def test_legacy_summary_follows_original_owner_and_scale(
    db: Database, client: AsyncClient
) -> None:
    request = ScanRequest(
        repository=HELLO_WEB.repository,
        config=ScanConfig(scope="full", provider="fixture", model="scripted"),
    )
    await run_direct(db, REF, request)
    await db.runs.update_one({"_id": REF.run_id}, {"$unset": {"projectId": ""}})
    await run_direct(db, ScanRef(run_id="standalone"), request)
    await db.projects.update_one(
        {"slug": "hello-web"}, {"$set": {"repositories.0.repository": "example/new"}}
    )
    rows = (await client.get(SUMMARIES)).json()
    review = next(row["review"] for row in rows if row["id"] == "hello-web")
    assert review["runId"] == REF.run_id and review["scopeChanged"]
    assert review["counts"]["critical"] is None
    assert review["counts"]["informational"] == 1


async def mapped_report(
    db: Database, owner: ObjectId | None, ref: ScanRef, result: CweResult
) -> None:
    await create_scan(db, ref, REQUEST, START, project_id=owner)
    await transition_scan(db, ref, "running", START)
    assessment = await assess(source_for(ref, REQUEST), MODELS["assess"])
    await save_assessment(db, ref, assessment)
    await publish_review(db, ref, await propose(assessment), cwe={"OBS-001": result})


async def test_cwe_corrections_preserve_export_and_detect_concurrent_edits(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    original = CweResult(
        status="matched",
        id=863,
        name="Incorrect Authorization",
        version="previous",
        rationale="Original reasoning.",
    )
    await mapped_report(db, orders, REF, original)
    await mapped_report(db, orders, ScanRef(run_id="another"), original)
    for q in ("862", "CWE-862", "missing authorization"):
        results = (await client.get("/v1/cwe", params={"q": q})).json()
        assert results[0]["id"] == 862 and results[0]["description"]
    path = "/v1/runs/example"
    url = f"{path}/cwe/OBS-001"
    export = await client.get(path)
    assert export.status_code == 200 and original.rationale in export.text
    manifest = await db.project_reviews.find_one({"_id": REF.run_id})
    empty = {"editable": True, "corrections": {}}
    assert (await client.get(f"{path}/cwe")).json() == empty
    for revision, action in enumerate(("replace", "clear", "restore")):
        body: dict[str, object] = {"revision": revision, "action": action}
        if action == "replace":
            body["id"] = 862
        responses = await asyncio.gather(
            *(client.put(url, headers=ORIGIN, json=body) for _ in range(2))
        )
        assert sorted(r.status_code for r in responses) == [200, 409]
        expected = {
            "revision": revision + 1,
            "action": action,
            "id": body.get("id"),
            "name": "Missing Authorization" if action == "replace" else None,
            "version": cwe_catalog.VERSION if action == "replace" else None,
        }
        assert next(r.json() for r in responses if r.status_code == 200) == expected
        assert (await client.get(f"{path}/cwe")).json() == {
            "editable": True,
            "corrections": {"OBS-001": expected},
        }
        assert (await client.get("/v1/runs/another/cwe")).json() == empty
        assert (await client.get(path)).content == export.content
        assert await db.project_reviews.find_one({"_id": REF.run_id}) == manifest
    stale = {"revision": 0, "action": "clear"}
    assert (await client.put(url, headers=ORIGIN, json=stale)).status_code == 409


@pytest.mark.usefixtures("scripted_report")
@pytest.mark.parametrize("legacy_flag", [None, "0"])
async def test_cwe_permissions_and_scope(
    db: Database,
    client: AsyncClient,
    orders: ObjectId,
    monkeypatch: pytest.MonkeyPatch,
    legacy_flag: str | None,
) -> None:
    original = CweResult(
        status="unavailable",
        id=None,
        name=None,
        version="5.0",
        rationale="Unavailable.",
    )
    await mapped_report(db, orders, ScanRef(run_id="mapped"), original)
    await mapped_report(db, None, ScanRef(run_id="hidden"), original)
    path = "/v1/runs/mapped/cwe"
    url = f"{path}/OBS-001"
    body = {"revision": 0, "action": "replace", "id": 862}
    if legacy_flag is None:
        monkeypatch.delenv("CODESEC_EDIT_CWE", raising=False)
    else:
        monkeypatch.setenv("CODESEC_EDIT_CWE", legacy_flag)
    assert (await client.get(path)).json()["editable"]
    assert (await client.get("/v1/cwe?q=862")).status_code == 200
    for headers in (
        {},
        {"Origin": "https://other.test"},
        ORIGIN | {"Sec-Fetch-Site": "cross-site"},
    ):
        assert (await client.put(url, headers=headers, json=body)).status_code == 403
    assert (await client.put(url, headers=ORIGIN, content="{}")).status_code == 415
    for invalid in (
        {"id": True},
        {"id": "862"},
        {"id": 20},
        {"id": 999999},
        {"revision": -1},
        {"revision": False},
        {"name": "Injected"},
        {"action": "clear"},
        {"action": "restore"},
    ):
        assert (
            await client.put(url, headers=ORIGIN, json=body | invalid)
        ).status_code == 422
    assert (await client.get("/v1/runs/hidden/cwe")).status_code == 404
    assert not (await client.get("/v1/runs/example/cwe")).json()["editable"]
    for invalid_url in (
        f"{path}/OBS-002",
        "/v1/runs/hidden/cwe/OBS-001",
        "/v1/runs/example/cwe/OBS-001",
    ):
        assert (
            await client.put(invalid_url, headers=ORIGIN, json=body)
        ).status_code == 404
    assert await db.cwe_corrections.count_documents({}) == 0
    assert (await client.put(url, headers=ORIGIN, json=body)).status_code == 200
    await db.report_entries.update_one(
        {"ref.runId": "mapped", "ref.key": "11-observation-index"},
        {"$set": {"content.items.0.cwe.rationale": "Altered"}},
    )
    assert (await client.get(path)).status_code == 409
    assert (
        await client.put(url, headers=ORIGIN, json=body | {"revision": 1})
    ).status_code == 409


@pytest.mark.usefixtures("scripted_report")
async def test_historical_publication_survives_export_and_redelivery(
    db: Database, client: AsyncClient
) -> None:
    docs = await load_report(db, REF)
    progress = docs[-2].content
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.unassessed
    # Recreate the pre-change record and its original digest independently of replay.
    old = (
        docs[-2]
        .model_dump_json()
        .replace('"outcome":"complete"', '"outcome":"partial"')
    )
    await db.report_entries.update_one(
        {"ref.key": "00-progress"}, {"$set": {"content.outcome": "partial"}}
    )
    await db.project_reviews.update_one(
        {"documents.key": "00-progress"},
        {"$set": {"documents.$.sha256": sha256(old.encode()).hexdigest()}},
    )
    path = "/v1/runs/example"
    assert (await client.get(path)).status_code == 409  # scan still says complete
    await db.runs.update_one({"_id": REF.run_id}, {"$set": {"state": "partial"}})
    history = (await client.get("/v1/projects/orders/runs")).json()[0]
    assert history["state"] == "partial"
    assert history["documents"][-1]["key"] == "13-validation"
    rows = (await client.get(SUMMARIES)).json()
    row = next(r for r in rows if r["id"] == "orders")
    assert row["state"] == "complete" and row["review"]["runId"] == REF.run_id
    export = await client.get(path)
    assert export.json()["scan"]["state"] == "partial"
    assert export.json()["report"][-2]["content"]["outcome"] == "partial"
    assessment = await assess(source_for(REF, REQUEST), MODELS["assess"])
    assert await publish_review(db, REF, await propose(assessment)) == REF
    assert (await client.get(path)).content == export.content
    await db.report_entries.update_one(
        {"ref.key": "00-progress"}, {"$set": {"content.unassessed": []}}
    )
    assert (await client.get(path)).status_code == 409


@pytest.mark.usefixtures("scripted_report")
async def test_only_verified_reports_are_served(
    db: Database, client: AsyncClient
) -> None:
    path = "/v1/runs/example"
    result = Review.model_validate_json((await client.get(path)).content)
    assert result.scan == await load_scan(db, REF)
    assert result.report == await load_report(db, REF)
    assert len(result.report) == 15
    await db.report_entries.update_one(
        {"ref.key": "09-executive-summary"}, {"$set": {"content.summary": "Altered"}}
    )
    invalid = await client.get(path)
    assert invalid.status_code == 409 and "Altered" not in invalid.text
    await db.report_entries.delete_one({"ref.key": "09-executive-summary"})
    assert (await client.get(path)).status_code == 409


@pytest.mark.usefixtures("scripted_report")
async def test_damaged_summary_does_not_hide_other_projects(
    db: Database, client: AsyncClient
) -> None:
    healthy = ScanRef(run_id="healthy")
    request = ScanRequest(repository=HELLO_WEB.repository, config=REQUEST.config)
    await run_direct(db, healthy, request)
    await db.runs.update_one({"_id": healthy.run_id}, {"$unset": {"projectId": ""}})
    target = {"ref.runId": REF.run_id, "ref.key": "09-executive-summary"}
    for change in ({"content.summary": "Altered"}, {"content.breakdown": None}, None):
        if change:
            await db.report_entries.update_one(target, {"$set": change})
        else:
            await db.report_entries.delete_one(target)
        rows = {row["id"]: row for row in (await client.get(SUMMARIES)).json()}
        assert rows["hello-web"]["review"]["runId"] == healthy.run_id
        assert rows["orders"]["state"] == "complete"
        assert rows["orders"]["review"] is None
