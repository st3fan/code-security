"""Exercise the local HTTP boundary against a disposable MongoDB database."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from bson import ObjectId
from fastapi import FastAPI
from httpx2 import ASGITransport, AsyncClient, MockTransport, Request, Response
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import TypeAdapter
from pymongo.errors import DuplicateKeyError

from codesec import (
    catalog,
    cwe_mcp,
    discovery,
    findings_mcp,
    manual,
    project_catalog,
    project_plan,
    snapshot,
)
from codesec.api import Review, app, build_links, database, local_only
from codesec.cwe_result import CweResult
from codesec.domain import Repository, Scan, ScanRef, ScanRequest
from codesec.findings import VerifiedResolution
from codesec.fixtures import REQUEST
from codesec.project_catalog import Project, ProjectRepository
from codesec.projects import (
    CATALOG,
    EERO_MCP,
    HELLO_WEB,
    JUICE_SHOP,
    SOLOID,
    WEBGOAT,
    ProjectJob,
)
from codesec.publication import load_report, publish_review, run_direct, save_assessment
from codesec.report import Progress
from codesec.scripted import assess, propose, source_for
from codesec.storage import Database, create_scan, load_scan, transition_scan
from examples.inventory import regular
from integration.test_storage import prepared
from tests.test_provider_adapters import HOME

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
    for slug, pin in CATALOG.items():
        repo = ProjectRepository(
            repository=pin.repository.name, repository_id=pin.repository_id
        )
        project = Project(slug=slug, name=repo.repository, repositories=(repo,))
        await db.projects.insert_one(project_catalog.record(project))
    await project_catalog.initialize(db)
    monkeypatch.setitem(app.dependency_overrides, database, lambda: db)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://127.0.0.1:8080"
    ) as http:
        yield http


async def test_build_links_without_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = "https://github.com/st3fan/code-security"
    commit = "abcdef01" * 5
    monkeypatch.setenv("CODESEC_REVISION", f"v1.2.3-0-g{commit}")
    tagged = build_links(tmp_path)
    assert f'href="{repo}/releases/tag/v1.2.3"' in tagged
    assert ">v1.2.3</a> · " in tagged
    assert f'href="{repo}/commit/{commit}"' in tagged and ">abcdef0</a>" in tagged

    for revision in (commit, f"v1.2.3-2-g{commit}", f"v1.2.3-rc1-0-g{commit}"):
        monkeypatch.setenv("CODESEC_REVISION", revision)
        untagged = build_links(tmp_path)
        assert f'href="{repo}/commit/{commit}"' in untagged
        assert ">abcdef0</a>" in untagged and "releases" not in untagged
        assert " · " not in untagged
    monkeypatch.delenv("CODESEC_REVISION")
    assert build_links(tmp_path) == ""


async def test_read_only_origin_and_static_files(client: AsyncClient) -> None:
    home = await client.get("/")
    assert home.status_code == 200 and "/review.js" in home.text
    assert "<!-- build links -->" not in home.text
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
    assert (await client.post(path)).status_code == 403
    for method in ("PATCH", "DELETE"):
        assert (await client.request(method, path)).status_code == 405


async def test_browser_deep_links_are_read_only_and_scoped_to_ui_paths(
    client: AsyncClient, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    shell = (await client.get("/")).content
    project = "/projects/hello-web"
    run = f"{project}/runs/{uuid4().hex}"
    for path in (
        "/queue",
        "/configuration/projects",
        "/configuration/providers",
        "/configuration/models",
        "/configuration/cwe",
        "/configuration/oidc",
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
        f"{run}/debug/calls/assess/1",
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
    db: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CODESEC_EXAMPLE_PROJECTS", raising=False)
    await project_catalog.initialize(db)
    for value in ("0", "true"):
        monkeypatch.setenv("CODESEC_EXAMPLE_PROJECTS", value)
        await project_catalog.initialize(db)
    assert await db.projects.count_documents({}) == 0

    monkeypatch.setenv("CODESEC_EXAMPLE_PROJECTS", "1")
    invalid = tmp_path / "invalid.json"
    seed = project_catalog.DEFAULTS.read_text().rstrip()[:-1]
    invalid.write_text(seed + ', {"slug":"Invalid"}]')
    with pytest.raises(ValueError):
        await project_catalog.initialize(db, invalid)
    assert await db.projects.count_documents({}) == 0
    await asyncio.gather(*(project_catalog.initialize(db) for _ in range(4)))
    rows = await db.projects.find().sort("_id").to_list()
    assert [row["slug"] for row in rows] == ["bad-frontend", "bad-backend"]
    assert [
        [
            (repo.repository, repo.repository_id, repo.mode)
            for repo in project_catalog.saved(row.copy()).repositories
        ]
        for row in rows
    ] == [
        [("st3fan/bad-frontend", 1509345510, "scan")],
        [("st3fan/bad-backend", 1509345206, "scan")],
    ]
    for row in rows:
        assert isinstance(row["_id"], ObjectId)
        assert row["revision"] == 1 and row["archived"] is False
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
    for flag in ("CODESEC_DEVELOPMENT", "CODESEC_MANUAL_PROJECTS"):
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
    running = ScanRef(run_id="shared-running")
    await create_scan(db, running, request, START, project_id=original.id)
    await transition_scan(db, running, "running", START)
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
        ("hello-web", {running.run_id, REF.run_id}),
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
    assert set(rows) == {"DeepSeek", "Kimi", "XAI"}
    assert rows["XAI"]["models"] == [{"id": "grok-4.7"}]
    assert rows["XAI"]["tokenEnv"] == "LLM_API_KEY_XAI"
    assert rows["XAI"]["endpoint"] == "https://api.x.ai/v1"
    assert all(p["maxConcurrentRequests"] == 1 for p in rows.values())
    assert rows["DeepSeek"]["models"] == [
        {"id": "deepseek-flash"},
        {"id": "deepseek-v4-pro"},
    ]
    await db.providers.delete_one({"name": "Kimi"})
    await catalog.initialize(db, invalid)
    assert await db.providers.count_documents({}) == 2
    await db.providers.delete_many({})
    await catalog.initialize(db)
    assert await db.providers.count_documents({}) == 3


@pytest.mark.parametrize(
    "kimi,deepseek", [(False, True), (True, False), (True, True), (False, False)]
)
@pytest.mark.parametrize("xai", [False, True])
async def test_first_review_model(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    kimi: bool,
    deepseek: bool,
    xai: bool,
) -> None:
    monkeypatch.setenv("CODESEC_HAS_KIMI", "1" if kimi else "")
    monkeypatch.setenv("CODESEC_HAS_DEEPSEEK", "1" if deepseek else "")
    monkeypatch.setenv("CODESEC_HAS_XAI", "1" if xai else "")
    await catalog.initialize(db)
    info = (await client.get("/v1/providers")).json()
    preference = info["reviewPreference"]
    assert preference["problem"] is None
    if not kimi and (deepseek or xai):
        name = "DeepSeek" if deepseek else "XAI"
        provider = next(p for p in info["providers"] if p["name"] == name)
        assert preference["choice"] == {
            "providerId": provider["id"],
            "providerRevision": provider["revision"],
            "model": "deepseek-flash" if deepseek else "grok-4.7",
        }
    else:
        assert preference["choice"] is None  # Use the built-in Kimi default.

    monkeypatch.setenv("CODESEC_HAS_KIMI", "" if kimi else "1")
    monkeypatch.setenv("CODESEC_HAS_DEEPSEEK", "1")
    monkeypatch.setenv("CODESEC_HAS_XAI", "" if xai else "1")
    await catalog.initialize(db)
    assert (await client.get("/v1/providers")).json()["reviewPreference"] == preference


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
        {"models": [{"id": "gpt-6.2-sol", "reasoningEffort": "high"}]},
        {"source": "dynamic"},
        {"maxConcurrentRequests": 0},
        {"maxConcurrentRequests": -1},
        {"maxConcurrentRequests": 2**53},
        {"maxConcurrentRequests": True},
        {"maxConcurrentRequests": "2"},
        {"maxConcurrentRequests": 1.5},
        {"maxConcurrentRequests": None},
        {"endpoint": "https://user:do-not-echo@example.org"},
        {"token": "do-not-echo"},
    ):
        result = await client.post(path, headers=headers, json=record | invalid)
        assert result.status_code == 422 and "do-not-echo" not in result.text
    added = await client.post(path, headers=headers, json=record)
    assert added.status_code == 201 and added.json()["problem"] is None
    assert added.json()["unavailable"] == {"gpt-6.2-sol": "Unsupported model"}
    assert added.json()["maxConcurrentRequests"] == 1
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
    assert await db.providers.count_documents({}) == 3


async def test_provider_limit_on_existing_dynamic_provider(
    db: Database, client: AsyncClient
) -> None:
    await db.providers.insert_one(catalog.record(HOME))
    await catalog.initialize(db)
    await db.providers.update_one(
        {"source": "dynamic"}, {"$unset": {"maxConcurrentRequests": ""}}
    )
    path = "/v1/providers"
    info = (await client.get(path)).json()
    item = next(p for p in info["providers"] if p["source"] == "dynamic")
    assert item["maxConcurrentRequests"] == 1
    body = HOME.model_dump()
    body["maxConcurrentRequests"] = 2**53 - 1
    result = await client.put(
        f"{path}/{item['id']}",
        headers=ORIGIN | {"If-Match": f'"{item["revision"]}"'},
        json=body,
    )
    assert result.status_code == 200 and not result.json()["problem"]
    assert result.json()["maxConcurrentRequests"] == 2**53 - 1
    assert result.json() in (await client.get(path)).json()["providers"]


@pytest.mark.parametrize("name", ["DeepSeek", "Kimi"])
async def test_provider_tuning_preserves_only_current_model_choices(
    db: Database, client: AsyncClient, name: str
) -> None:
    await catalog.initialize(db)
    path = "/v1/providers"
    info = (await client.get(path)).json()
    item = next(p for p in info["providers"] if p["name"] == name)
    url = f"{path}/{item['id']}"
    changes = {
        "review": {
            "revision": "initial",
            "choice": {
                "providerId": item["id"],
                "providerRevision": item["revision"],
                "model": item["models"][0]["id"],
            },
        }
    }
    saved = (
        await client.post(f"{path}/selections", headers=ORIGIN, json=changes)
    ).json()
    headers = ORIGIN | {"If-Match": f'"{item["revision"]}"'}
    body = next(p for p in catalog.load_defaults() if p.name == name).model_dump()
    if name == "Kimi":
        assert item["reasoningLevels"]["kimi-k3"] == ["low", "high", "max"]
        for level in ("medium", "none"):
            body["models"][0]["reasoningEffort"] = level
            assert (
                await client.put(url, headers=headers, json=body)
            ).status_code == 422
        body["models"][0]["reasoningEffort"] = "high"
    else:
        body["maxConcurrentRequests"] = 4
    updated = (await client.put(url, headers=headers, json=body)).json()
    assert updated["revision"] != item["revision"]
    assert (await client.put(url, headers=headers, json=body)).status_code == 412
    row = await db.providers.find_one({"_id": item["id"]})
    assert row and row["maxConcurrentRequests"] == body["maxConcurrentRequests"]
    current = (await client.get(path)).json()
    assert next(p for p in current["providers"] if p["id"] == item["id"])[
        "models"
    ] == list(body["models"])
    preference = current["reviewPreference"]
    assert (
        not preference["problem"]
        and preference["revision"] != saved["review"]["revision"]
    )
    assert preference["choice"] == saved["review"]["choice"] | {
        "providerRevision": updated["revision"]
    }
    stale_reset = await client.put(
        f"{path}/review/selection",
        headers=ORIGIN | {"If-Match": f'"{saved["review"]["revision"]}"'},
        json={"choice": None},
    )
    assert stale_reset.status_code == 412

    # Adding a model invalidates the pin, even if the selected model remains.
    # Older editors omit the limit; changing it later must not revive stale pins.
    headers["If-Match"] = f'"{updated["revision"]}"'
    limit = body.pop("maxConcurrentRequests")
    body["models"] = [*item["models"], {"id": "another"}]
    changed = (await client.put(url, headers=headers, json=body)).json()
    assert changed["maxConcurrentRequests"] == limit
    headers["If-Match"] = f'"{changed["revision"]}"'
    body["maxConcurrentRequests"] = 2
    assert (await client.put(url, headers=headers, json=body)).status_code == 200
    stale = (await client.get(path)).json()
    assert stale["reviewPreference"]["problem"]
    assert stale["reviewPreference"]["choice"] == preference["choice"]


async def test_model_preference_permissions_and_revisions(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await catalog.initialize(db)
    path = "/v1/providers/review/selection"
    field = "reviewPreference"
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
    assert "cwePreference" not in reloaded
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


async def test_inline_model_edit_only_accepts_review_default(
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
    }
    monkeypatch.delenv("CODESEC_EDIT_MODELS", raising=False)
    assert (await client.post(path, json=changes)).status_code == 403
    for invalid in ({}, {"cwe": changes["review"]}):
        assert (
            await client.post(path, headers=ORIGIN, json=invalid)
        ).status_code == 422
    saved = (await client.post(path, headers=ORIGIN, json=changes)).json()
    for key, change in changes.items():
        assert saved[key]["choice"] == change["choice"]
    reset = {"revision": saved["review"]["revision"], "choice": None}
    assert (await client.post(path, headers=ORIGIN, json=changes)).status_code == 412
    current = (await client.get("/v1/providers")).json()
    assert current["reviewPreference"] == saved["review"]
    result = await client.post(path, headers=ORIGIN, json={"review": reset})
    assert result.json()["review"]["choice"] is None


@pytest.mark.parametrize("enabled", [True, False])
async def test_manual_review_freezes_worker_cwe_configuration(
    db: Database,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    enabled: bool,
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
    reviewer = providers["Kimi"]
    endpoint = "https://cwe.example/mcp" if enabled else None
    worker = AsyncMock(return_value=cwe_mcp.Configuration(endpoint=endpoint))
    monkeypatch.setattr(manual, "worker_configuration", worker)
    assert (await client.get("/v1/cwe/configuration")).json() == {
        "endpoint": endpoint,
        "problem": None,
    }
    url = "/v1/projects/hello-web/runs"
    headers = ORIGIN | {
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{reviewer["revision"]}"',
    }
    body = {
        "scope": "full",
        "providerId": reviewer["id"],
        "model": "kimi-k3.2-flash",
    }
    assert (
        await client.post(
            url,
            headers=headers,
            json=body | {"cweMcpEndpoint": "https://other.test/mcp"},
        )
    ).status_code == 422
    assert (
        await client.post(url, headers=headers, json=body | {"cweVersion": "5.0"})
    ).status_code == 422
    read.assert_not_called()
    accepted = await client.post(url, headers=headers, json=body)
    assert accepted.status_code == 202, accepted.text
    ref = ScanRef(run_id=accepted.json()["runId"])
    plan = await project_plan.load_plan(db, ref)
    row = await db.manual_queue.find_one({"runId": ref.run_id})
    assert row
    job = ProjectJob.model_validate(row["job"])
    assert plan.review_version == 5
    assert (
        plan.cwe_mcp_endpoint
        == job.plan.cwe_mcp_endpoint
        == plan.combined_job().plan.cwe_mcp_endpoint
        == endpoint
    )
    assert plan.quoted_rates == {"review": reviewer["rates"][body["model"]]}
    worker.return_value = cwe_mcp.Configuration(endpoint="https://changed.example/mcp")
    assert await manual.approved(db, ref, job)
    assert (
        await client.post(url, headers=headers, json=body)
    ).json() == accepted.json()
    assert (await project_plan.load_plan(db, ref)).cwe_mcp_endpoint == endpoint
    read.assert_awaited_once()
    await db.manual_queue.update_one(
        {"runId": ref.run_id}, {"$set": {"cweMcpEndpoint": "https://other.test/mcp"}}
    )
    assert not await manual.approved(db, ref, job)


async def test_manual_retry_keeps_its_receipt_after_slot_replacement(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await catalog.initialize(db)
    provider = next(
        p
        for p in (await client.get("/v1/providers")).json()["providers"]
        if p["name"] == "DeepSeek"
    )
    tree = snapshot.Snapshot(HELLO_WEB, (regular("a.txt", b"public"),), branch="main")
    read = AsyncMock(return_value=tree)
    monkeypatch.setattr(project_plan, "snapshot", read)
    path = "/v1/projects/hello-web/runs"
    headers = ORIGIN | {
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{provider["revision"]}"',
    }
    body = {"scope": "full", "providerId": provider["id"], "model": "deepseek-flash"}
    first = await client.post(path, headers=headers, json=body)
    assert first.status_code == 202, first.text
    scan = Scan.model_validate_json(first.content)
    job = (await project_plan.load_plan(db, scan.ref)).combined_job()
    assert job.plan.request == scan.request
    assert await manual.approved(db, scan.ref, job)
    assert "engine" not in (await client.get("/v1/queue")).json()[0]
    detail = (await client.get(first.headers["Location"])).json()
    assert "engine" not in detail
    assert detail["threatContext"] == {"revision": 1, "status": "absent"}

    retry = await client.post(path, headers=headers, json=body)
    assert retry.status_code == 202 and retry.json() == first.json()
    assert await db.manual_requests.count_documents({}) == 1
    assert (
        await client.post(
            path, headers=headers, json=body | {"model": "deepseek-v4-pro"}
        )
    ).status_code == 409
    other = headers | {"Idempotency-Key": str(uuid4())}
    assert (await client.post(path, headers=other, json=body)).json() == first.json()
    assert await db.runs.count_documents({}) == 1
    read.assert_awaited_once()

    assert await manual.cancel_run(db, job.project, scan.ref) == "cancelled"
    assert not await manual.approved(db, scan.ref, job)
    new = headers | {"Idempotency-Key": str(uuid4())}
    replacement = await client.post(path, headers=new, json=body)
    assert replacement.status_code == 202 and replacement.json()["runId"] != scan.run_id
    retry = await client.post(path, headers=headers, json=body)
    assert retry.status_code == 202 and retry.json()["runId"] == scan.run_id
    assert retry.json()["state"] == "skipped" and read.await_count == 2
    history = (await client.get(path)).json()
    assert {item["runId"] for item in history} == {
        scan.run_id,
        replacement.json()["runId"],
    }
    assert all("engine" not in item for item in history)


@pytest.mark.usefixtures("project_editor")
async def test_manual_run_boundary(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare = AsyncMock(side_effect=AssertionError)
    monkeypatch.setattr(manual, "prepare", prepare)
    await catalog.initialize(db)
    choices = (await client.get("/v1/providers")).json()["providers"]
    deepseek = next(p for p in choices if p["name"] == "DeepSeek")
    path = "/v1/projects/hello-web/runs"
    headers = {
        "Origin": "http://127.0.0.1:8080",
        "Idempotency-Key": str(uuid4()),
        "If-Match": f'"{deepseek["revision"]}"',
    }
    full = {"scope": "full", "providerId": deepseek["id"], "model": "deepseek-flash"}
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
        (deepseek, "other"),
        (next(p for p in choices if p["name"] == "Kimi"), "kimi-unknown"),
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
        full | {"threatDestination": deepseek["endpoint"]},
        {"scope": "full"},
        full | {"engine": "conversation-v4-v5"},
        full | {"engine": None},
        full | {"reviewVersion": 5},
        full | {"projectRevision": True},
    ):
        assert (
            await client.post(path, headers=headers, json=invalid)
        ).status_code == 422
    prepare.assert_not_called()
    assert not await db.manual_queue.find_one({})
    assert not await db.manual_requests.find_one({})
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
        threat_model="Private deployment assumptions",
    )
    await db.projects.insert_one(project_catalog.record(project))
    if policy is None:
        monkeypatch.delenv("CODESEC_MANUAL_PROJECTS", raising=False)
    else:
        monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", policy)
    await catalog.initialize(db)
    provider = next(
        p
        for p in (await client.get("/v1/providers")).json()["providers"]
        if p["name"] == "DeepSeek"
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
        "model": "deepseek-flash",
        "projectRevision": 1,
        "confirmedScope": settings["manualPermission"],
    }
    path = f"/v1/projects/{project.slug}/runs"
    response = await client.post(path, headers=headers, json=body)
    assert response.status_code == 202, response.text

    assert "threatModel" not in option
    detail = await client.get(response.headers["Location"])
    assert detail.json()["threatContext"] == {"revision": 1, "status": "unsent"}
    assert "Private deployment assumptions" not in detail.text
    ref = ScanRef(run_id=response.json()["runId"])
    plan = await project_plan.load_plan(db, ref)
    job = plan.combined_job()
    assert await manual.approved(db, ref, job)
    assert (await load_scan(db, ref)).state == "queued"
    stale = await client.post(
        path, headers=headers, json=body | {"confirmedScope": "new-project@" + "0" * 64}
    )
    assert stale.status_code == 412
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

    for project, pin in (
        ("eero-mcp", EERO_MCP),
        ("soloid", SOLOID),
        ("webgoat", WEBGOAT),
        ("juice-shop", JUICE_SHOP),
    ):
        path = f"/v1/projects/{project}/runs"
        assert (await client.get(path)).json() == []
        request = ScanRequest(repository=pin.repository, config=REQUEST.config)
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


async def test_recent_queue_limits_visible_scans_by_finish_time(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    path = "/v1/queue/recent"
    assert (await client.get(path)).json() == []
    web = await project_catalog.identity(db, "hello-web")
    for i in range(11):
        ref = ScanRef(run_id=f"run-{i}")
        await create_scan(
            db,
            ref,
            REQUEST,
            START + timedelta(seconds=i),
            project_id=orders if i else web,
        )
        await transition_scan(db, ref, "running", START + timedelta(seconds=11))
        await transition_scan(db, ref, "failed", START + timedelta(seconds=30 - i))
    await create_scan(db, REF, REQUEST, START)
    await transition_scan(db, REF, "skipped", START + timedelta(minutes=1))
    rows = (await client.get(path)).json()
    assert [row["runId"] for row in rows] == [f"run-{i}" for i in range(10)]
    assert rows[0]["project"] == "hello-web" and rows[1]["project"] == "orders"
    assert rows[0]["state"] == "failed" and not rows[0]["published"]
    assert (await client.get("/v1/queue")).json() == []


async def test_queue_cancels_only_the_named_active_manual_runs(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    await create_scan(db, ScanRef(run_id="hidden"), REQUEST, START)
    await create_scan(db, REF, REQUEST, START, project_id=orders)
    await transition_scan(db, REF, "running", START)
    source = source_for(REF, REQUEST)
    assessment = assess(source)
    await save_assessment(db, REF, assessment)
    web = await project_catalog.identity(db, "hello-web")
    assert web
    queued = ScanRef(run_id="waiting")
    await create_scan(db, queued, REQUEST, START + timedelta(seconds=1), project_id=web)
    for owner, ref in [(orders, REF), (web, queued)]:
        await db.manual_queue.insert_one({"_id": owner, "runId": ref.run_id})
    path = "/v1/queue"
    rows = (await client.get(path)).json()
    assert [r["runId"] for r in rows] == [REF.run_id, queued.run_id]
    assert all(r["cancellable"] for r in rows)
    running = {"project": "orders", "runId": REF.run_id}
    waiting = {"project": "hello-web", "runId": queued.run_id}
    body = {
        "runs": [
            waiting,
            running | {"runId": "hidden"},
            waiting | {"project": "orders"},
            running,
            waiting,
        ]
    }
    cancel = path + "/cancel"
    assert (await client.post(cancel, json=body)).status_code == 403
    assert (await client.get(path)).json() == rows
    response = await client.post(cancel, json=body, headers=ORIGIN)
    assert [r["outcome"] for r in response.json()] == [
        "cancelled",
        "unconfirmed",
        "unconfirmed",
        "cancelling",
    ]
    assert (await client.get(path)).json() == [
        rows[0] | {"cancellable": False, "cancelling": True}
    ]
    stopped = await load_scan(db, queued)
    recent = (await client.get(path + "/recent")).json()
    assert len(recent) == 1 and recent[0]["runId"] == queued.run_id
    assert recent[0]["cancelRequestedAt"] and recent[0]["startedAt"] is None
    assert (
        stopped.state == "skipped"
        and stopped.cancel_requested_at == stopped.finished_at
    )
    pending = await load_scan(db, REF)
    assert (
        pending.state == "running"
        and pending.cancel_requested_at
        and len(pending.documents) == 8
    )
    assert (
        await client.post(cancel, json=body, headers=ORIGIN)
    ).json() == response.json()
    assert (
        await load_scan(db, queued) == stopped and await load_scan(db, REF) == pending
    )
    proposal = propose(assessment)
    with pytest.raises(ValueError, match="after cancellation"):
        await publish_review(db, REF, proposal)
    assert not await db.project_reviews.find_one({})
    assert await load_scan(db, REF) == pending
    summaries = {s["id"]: s["state"] for s in (await client.get(SUMMARIES)).json()}
    assert summaries["orders"] == "cancelling" and summaries["hello-web"] == "cancelled"


@pytest.mark.usefixtures("scripted_report")
async def test_anonymous_debug_requires_a_visible_scan(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await run_direct(db, ScanRef(run_id="hidden"), REQUEST)
    read = AsyncMock(side_effect=RuntimeError("private connection details"))
    monkeypatch.setattr("codesec.api.workflow_history", read)
    path = "/v1/debug/example/temporal"
    assert (await client.get("/v1/debug/hidden/temporal")).status_code == 404
    assert (
        await client.get("/v1/debug/hidden/documents/00-progress")
    ).status_code == 404
    review = await client.get("/v1/runs/example")
    assert review.status_code == 200
    assert review.headers["X-Codesec-Development"] == "1"
    document = await client.get("/v1/debug/example/documents/00-progress")
    assert document.json() == review.json()["report"][-2]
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
    await save_assessment(db, REF, assess(source_for(REF, REQUEST)))
    for state in ("running", "failed"):
        if state == "failed":
            await transition_scan(db, REF, "failed", START)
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


@pytest.mark.parametrize("token", [None, "", "   "])
async def test_findings_mcp_disabled_without_token(
    monkeypatch: pytest.MonkeyPatch, token: str | None
) -> None:
    monkeypatch.setenv("CWE_MCP_BEARER_TOKEN", "cwe-test-token")
    if token is None:
        monkeypatch.delenv("CODESEC_MCP_BEARER_TOKEN", raising=False)
    else:
        monkeypatch.setenv("CODESEC_MCP_BEARER_TOKEN", token)
    server = FastAPI()
    findings_mcp.register(server)
    async with AsyncClient(transport=ASGITransport(app=server)) as http:
        response = await http.post("http://127.0.0.1:8080/mcp", json={})
        assert response.status_code == 404


async def test_findings_mcp_http(
    db: Database, client: AsyncClient, orders: ObjectId, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODESEC_MCP_BEARER_TOKEN", "findings-test-token")
    monkeypatch.setenv("CWE_MCP_BEARER_TOKEN", "cwe-test-token")
    server = FastAPI()
    server.state.database = db
    server.middleware("http")(local_only)
    findings_mcp.register(server)
    for day in (1, 2):
        ref, proposal, ctx = await prepared(db, orders, day)
        data = proposal.model_dump()
        if day == 1:
            data["consolidated"]["classified"]["ratings"][0]["severity"] = "high"
        await publish_review(db, ref, proposal.model_validate(data), context=ctx)

    async with (
        server.router.lifespan_context(server),
        AsyncClient(
            transport=ASGITransport(app=server), base_url=client.base_url
        ) as http,
    ):
        for headers in (
            {},
            {"Authorization": "Basic findings-test-token"},
            {"Authorization": "Bearer cwe-test-token"},
        ):
            denied = await http.post("/mcp", headers=headers, json={})
            assert denied.status_code == 401
            assert denied.headers["WWW-Authenticate"].startswith("Bearer")
            assert "test-token" not in denied.text
        http.headers["Authorization"] = "Bearer findings-test-token"
        for headers in (
            {"Host": "other.test:8080"},
            {"Origin": "https://other.test"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            assert (
                await http.post("/mcp", headers=headers, json={})
            ).status_code == 403
        assert (await http.post("/mcp", content="{}")).status_code == 415
        assert (await client.post(SETTINGS, json={})).status_code == 403
        async with (
            streamable_http_client(
                "http://127.0.0.1:8080/mcp", http_client=http
            ) as streams,
            ClientSession(*streams) as agent,
        ):
            await agent.initialize()
            tools = (await agent.list_tools()).tools
            assert {t.name for t in tools} == {
                "list_projects",
                "search_findings",
                "get_finding",
            }
            assert all(t.annotations and t.annotations.read_only_hint for t in tools)
            projects = (
                await agent.call_tool("list_projects", {"limit": 1})
            ).structured_content
            assert projects and projects["total"] == len(CATALOG) + 1
            assert projects["next_offset"] == 1
            matches = (
                await agent.call_tool("list_projects", {"query": "DEMO/orders"})
            ).structured_content
            assert matches and [p["project"] for p in matches["items"]] == ["orders"]
            filters = {
                "project": "orders",
                "query": "EXPORT",
                "tags": ["test-coverage"],
            }
            hits = (
                await agent.call_tool("search_findings", filters)
            ).structured_content
            assert hits and [h["id"] for h in hits["items"]] == ["orders:1"]
            for extra in (
                {"severity": "high"},
                {"tags": ["security", "test-coverage"]},
                {"status": "resolved"},
            ):
                empty = (
                    await agent.call_tool("search_findings", {**filters, **extra})
                ).structured_content
                assert empty and empty["total"] == 0
            for run, severity in ((None, "informational"), ("scan-1", "high")):
                result = await agent.call_tool(
                    "get_finding", {"id": "orders:1", "run_id": run}
                )
                assert result.structured_content
                assessment = result.structured_content["assessment"]
                assert (
                    assessment["severity"] == severity
                    and assessment["confidence"] == "high"
                )
                assert assessment["run_id"] == (run or "scan-2")
                assert (
                    assessment["evidence"][0]["permalink"]
                    == f"https://github.com/demo/orders/blob/{'a' * 40}/policy.txt?plain=1#L1"
                )
                for private in (
                    "Export policy",
                    "Column order",
                    "threatContext",
                    "execution",
                    "excerpt",
                ):
                    assert private not in result.model_dump_json()
            missing = await agent.call_tool("get_finding", {"id": "orders:99"})
            unknown = await agent.call_tool("get_finding", {"id": "unknown:1"})
            assert missing.is_error and unknown.is_error
            assert (await agent.call_tool("get_finding", {"id": "OBS-001"})).is_error
            assert (
                await agent.call_tool(
                    "get_finding", {"id": "orders:1", "run_id": "other"}
                )
            ).is_error
            assert (
                await agent.call_tool("search_findings", {"project": "hello-web"})
            ).is_error


async def test_project_findings_outlive_reports(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    path = "/v1/projects/orders/findings"
    assert (await client.get(path)).json() is None
    first, proposal, ctx = await prepared(db, orders, 1)
    data = proposal.model_dump()
    data["consolidated"]["classified"]["ratings"][0].update(
        severity="high", tags=["ci-cd", "hardening"]
    )
    await publish_review(db, first, proposal.model_validate(data), context=ctx)
    original = (await client.get("/v1/runs/scan-1")).json()
    index = next(
        d["content"]
        for d in original["report"]
        if d["ref"]["key"] == "11-observation-index"
    )
    assert index["items"][0]["rating"]["tags"] == ["ci-cd", "hardening"]
    view = (await client.get(path)).json()
    [item] = view["items"]
    assert item["tags"] == ["ci-cd", "hardening"]
    key = item["id"]
    detail = f"{path}?finding={key}"
    assert item["reference"] == "orders:1"
    assert (await client.get(f"{path}?number=1")).json() == (
        await client.get(detail)
    ).json()
    assert (await client.get(f"{path}?number=2")).status_code == 404
    assert (await client.get(f"{detail}&number=1")).status_code == 422
    assert item["title"] == "Check the export columns"
    assert item["firstSeen"] == item["lastSeen"]
    assert item["firstSeen"]["at"] == original["scan"]["finishedAt"]
    assert (await client.get(f"/projects/orders/findings/{key}")).status_code == 200
    assert (await client.get(detail.replace("orders", "hello-web"))).status_code == 404
    missed, blank, ctx = await prepared(db, orders, 2, empty=True, hosted=True)
    await publish_review(db, missed, blank, context=ctx)
    row = next(p for p in (await client.get(SUMMARIES)).json() if p["id"] == "orders")
    assert row["openCounts"]["high"] == 1 and row["review"]["counts"]["high"] == 0
    view = (await client.get(detail)).json()
    assert view["items"] == (await client.get(path)).json()["items"]
    assert view["items"][0]["inconclusive"]["scan-2"]["blocker"] == "missing-plan"
    assert view["items"][0]["lastSeen"] == item["lastSeen"]
    assert view["openCounts"] == row["openCounts"]
    assert view["startRunId"] == "scan-1" and view["runId"] == "scan-2"
    assert view["unassessed"] is not None

    fixed, blank, ctx = await prepared(db, orders, 3, empty=True)
    proof = VerifiedResolution(
        finding_id=key,
        last_seen_run_id=first.run_id,
        run_id=fixed.run_id,
        reason="fixed",
        explanation="Verified both files.",
        evidence_ids=("E1", "E2"),
    )
    await publish_review(db, fixed, blank, context=ctx, verified=(proof,))
    await db.projects.update_one({"_id": orders}, {"$set": {"archived": True}})
    view = (await client.get(detail)).json()
    assert sum(view["openCounts"].values()) == 0
    assert (await client.get(SUMMARIES)).json()[-1]["openCounts"] == view["openCounts"]
    assert view["items"][0]["resolution"]["reason"] == "fixed"
    assert view["items"][0]["reference"] == "orders:1"
    assert view["events"] == [item["firstSeen"], view["items"][0]["resolution"]]
    assert (await client.get("/v1/runs/scan-1")).json() == original
    assert (await client.get("/v1/runs/scan-1?project=orders")).json()[
        "findingIds"
    ] == {"OBS-001": key}
    assert (await client.get("/v1/runs/scan-1?project=orders")).json()[
        "findingRefs"
    ] == {"OBS-001": "orders:1"}
    assert (
        "findingIds" not in (await client.get("/v1/runs/scan-3?project=orders")).json()
    )

    back, proposal, ctx = await prepared(db, orders, 4)
    await publish_review(db, back, proposal, context=ctx)
    reopened = (await client.get(detail)).json()
    assert reopened["items"][0]["reference"] == "orders:1"
    assert reopened["items"][0]["resolution"] is None
    assert reopened["items"][0]["tags"] == ["test-coverage"]
    assert (await client.get("/v1/runs/scan-1")).json() == original
    assert reopened["events"][:-1] == view["events"]
    assert (
        reopened["openCounts"]["informational"]
        == sum(reopened["openCounts"].values())
        == 1
    )
    await db.findings.delete_one({"_id": key})
    assert "openCounts" not in (await client.get(SUMMARIES)).json()[-1]
    assert (await client.get(path)).status_code == 409


@pytest.mark.usefixtures("scripted_report")
async def test_project_summaries_keep_the_last_completed_review(
    db: Database, client: AsyncClient, orders: ObjectId
) -> None:
    # An overlapping run was requested later but finished first. Only the most
    # recent finish should supply the link, date and counts.
    other = ScanRef(run_id="overlap")
    await run_direct(db, other, REQUEST)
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


async def test_summary_follows_project_id_not_the_repository_name(
    db: Database, client: AsyncClient
) -> None:
    owner = await project_catalog.identity(db, "hello-web")
    assert owner
    request = ScanRequest(repository=HELLO_WEB.repository, config=REQUEST.config)
    await run_direct(db, REF, request)
    await db.runs.update_one({"_id": REF.run_id}, {"$set": {"projectId": owner}})
    await run_direct(db, ScanRef(run_id="standalone"), request)
    await db.projects.update_one(
        {"slug": "hello-web"}, {"$set": {"repositories.0.repository": "example/new"}}
    )
    rows = (await client.get(SUMMARIES)).json()
    review = next(row["review"] for row in rows if row["id"] == "hello-web")
    assert review["runId"] == REF.run_id and review["scopeChanged"]
    assert review["counts"]["critical"] == 0
    assert review["counts"]["informational"] == 1


async def mapped_report(
    db: Database, owner: ObjectId | None, ref: ScanRef, result: CweResult
) -> None:
    await create_scan(db, ref, REQUEST, START, project_id=owner)
    await transition_scan(db, ref, "running", START)
    assessment = assess(source_for(ref, REQUEST))
    await save_assessment(db, ref, assessment)
    await publish_review(db, ref, propose(assessment), cwe={"OBS-001": result})


@pytest.fixture
def cwe_catalog_worker(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CWE_MCP_ENDPOINT", "https://cwe.example/mcp")
    monkeypatch.setenv("CWE_MCP_BEARER_TOKEN", "catalog-test-token")
    record = {"id": 862, "name": "Missing Authorization", "description": "No check."}

    def respond(request: Request) -> Response:
        assert request.headers["Authorization"] == "Bearer catalog-test-token"
        data = json.loads(request.content)
        if data["method"] == "notifications/initialized":
            return Response(202)
        result: dict[str, object]
        if data["method"] == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cwe-mcp", "version": "1"},
            }
        else:
            params = data["params"]
            if params["name"] == "search_cwe":
                assert params["arguments"] == {
                    "query": "missing authorization",
                    "limit": 10,
                    "mode": "keyword",
                }
                content = {
                    "hits": [
                        record | {"eligibility": "eligible"},
                        {"id": 20, "name": "Invalid", "eligibility": "excluded"},
                    ]
                }
            else:
                assert params["name"] == "get_cwe"
                number = int(params["arguments"]["identifier"])
                content = {
                    "version": "5.1",
                    "record": record | {"id": number},
                    "eligibility": "excluded" if number == 20 else "eligible",
                }
            result = {"content": [], "structuredContent": content}
            if params["arguments"].get("identifier") == "999999":
                result = {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": "Unknown CWE identifier in release 5.1.",
                        }
                    ],
                }
        return Response(
            200, json={"jsonrpc": "2.0", "id": data["id"], "result": result}
        )

    worker = discovery.DiscoveryActivity(db, MockTransport(respond))

    async def matches(db: Database, query: str | int) -> discovery.CweMatches | None:
        return await worker.cwe_matches(query)

    monkeypatch.setattr(discovery, "cwe_matches", matches)


@pytest.mark.usefixtures("cwe_catalog_worker")
async def test_cwe_corrections_preserve_export_and_detect_concurrent_edits(
    db: Database, client: AsyncClient, orders: ObjectId, monkeypatch: pytest.MonkeyPatch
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
        assert [row["id"] for row in results] == [862]
        if q != "missing authorization":
            assert results[0]["description"] == "No check."
    assert (await client.get("/v1/cwe?q=999999")).json() == []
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
        elif action == "clear":
            monkeypatch.delenv("CWE_MCP_BEARER_TOKEN")
            assert (await client.get("/v1/cwe?q=862")).status_code == 503
            assert (
                await client.put(
                    url, headers=ORIGIN, json=body | {"action": "replace", "id": 862}
                )
            ).status_code == 503
        responses = await asyncio.gather(
            *(client.put(url, headers=ORIGIN, json=body) for _ in range(2))
        )
        assert sorted(r.status_code for r in responses) == [200, 409]
        expected = {
            "revision": revision + 1,
            "action": action,
            "id": body.get("id"),
            "name": "Missing Authorization" if action == "replace" else None,
            "version": "5.1" if action == "replace" else None,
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


@pytest.mark.usefixtures("scripted_report", "cwe_catalog_worker")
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
async def test_publication_survives_export_and_redelivery(
    db: Database, client: AsyncClient
) -> None:
    docs = await load_report(db, REF)
    progress = docs[-2].content
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.unassessed
    path = "/v1/runs/example"
    history = (await client.get("/v1/projects/orders/runs")).json()[0]
    assert history["state"] == "complete"
    assert history["documents"][-1]["key"] == "13-validation"
    rows = (await client.get(SUMMARIES)).json()
    row = next(r for r in rows if r["id"] == "orders")
    assert row["state"] == "complete" and row["review"]["runId"] == REF.run_id
    export = await client.get(path)
    assert export.json()["scan"]["state"] == "complete"
    assert export.json()["report"][-2]["content"]["outcome"] == "complete"
    assessment = assess(source_for(REF, REQUEST))
    assert await publish_review(db, REF, propose(assessment)) == REF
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
    owner = await project_catalog.identity(db, "hello-web")
    assert owner
    await db.runs.update_one({"_id": healthy.run_id}, {"$set": {"projectId": owner}})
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
