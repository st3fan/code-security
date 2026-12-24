"""Exercise the local HTTP boundary against a disposable MongoDB database."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from bson import ObjectId
from httpx2 import ASGITransport, AsyncClient
from pydantic import TypeAdapter
from pymongo.errors import DuplicateKeyError

from codesec import catalog, project_catalog
from codesec.api import Review, app, database
from codesec.domain import Repository, Scan, ScanConfig, ScanRef, ScanRequest
from codesec.fixtures import REQUEST
from codesec.project_catalog import Project, ProjectRepository
from codesec.projects import CATALOG, EERO_MCP, HELLO_WEB, JUICE_SHOP, SOLOID, WEBGOAT
from codesec.publication import load_report, publish_review, run_direct, save_assessment
from codesec.report import Progress
from codesec.scripted import MODELS, source_for
from codesec.stages import assess, propose
from codesec.storage import Database, create_scan, load_scan, transition_scan

pytestmark = pytest.mark.asyncio
START = datetime(2026, 12, 20, tzinfo=UTC)
REF = ScanRef(run_id="example")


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
    home = await client.get("/")
    assert home.status_code == 200 and "/review.js" in home.text
    assert "default-src 'self'" in home.headers["content-security-policy"]
    assert (await client.get("/review.js")).status_code == 200
    assert (await client.get("/backend/codesec/api.py")).status_code == 404
    path = "/v1/projects"
    assert (await client.get(path)).json() == [
        {"id": "hello-web", "repository": "st3fan/hello-web"},
        {"id": "omlx-gateway", "repository": "st3fan/omlx-gateway"},
        {"id": "eero-mcp", "repository": "st3fan/eero-mcp"},
        {"id": "soloid", "repository": "st3fan/SoloID"},
        {"id": "webgoat", "repository": "WebGoat/WebGoat"},
        {"id": "juice-shop", "repository": "juice-shop/juice-shop"},
    ]
    for headers in ({"Host": "other.test:8080"}, {"Origin": "https://other.test"}):
        assert (await client.get(path, headers=headers)).status_code == 403
    for method in ("POST", "PATCH", "DELETE"):
        assert (await client.request(method, path)).status_code == 405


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


async def test_project_ownership_survives_edits_and_archive(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = await project_catalog.find(db, "hello-web")
    assert original
    shared = Project(slug="shared", name="Shared", repositories=original.repositories)
    other = (await db.projects.insert_one(project_catalog.record(shared))).inserted_id
    request = ScanRequest(repository=HELLO_WEB.repository, config=REQUEST.config)
    legacy = ScanRef(run_id="shared-older")
    await create_scan(db, legacy, request, START)
    await db.runs.update_one({"_id": legacy.run_id}, {"$unset": {"projectId": ""}})
    await transition_scan(db, legacy, "running", START)
    await create_scan(db, REF, request, START, project_id=original.id)
    with pytest.raises(ValueError, match="Conflicting"):
        await create_scan(db, REF, request, START, project_id=other)
    await create_scan(
        db, ScanRef(run_id="hello-web-new"), request, START, project_id=other
    )
    await create_scan(db, ScanRef(run_id="standalone"), request, START)
    assert (await client.get("/v1/runs/standalone")).status_code == 404
    context = ProjectRepository(
        repository="example/docs", repository_id=42, mode="context"
    )
    primary = ProjectRepository(
        repository="example/site",
        repository_id=43,
        branch="main",
        include=("src/**",),
        exclude=("src/generated/**",),
    )
    edit = Project(
        slug=original.slug,
        name="New name",
        repositories=(context, primary),
        threat_model="## Private assumptions",
    )
    await db.projects.update_one(
        {"_id": original.id},
        {
            "$set": {
                **edit.model_dump(),
                "revision": 2,
                "archived": True,
            }
        },
    )
    await project_catalog.initialize(db)
    saved = await project_catalog.find(db, original.slug)
    assert saved and saved.id == original.id and saved.revision == 2
    assert (
        saved.repositories == (context, primary)
        and saved.threat_model == edit.threat_model
    )
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web,shared")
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
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    monkeypatch.setenv("CODESEC_DEVELOPMENT", "1")
    monkeypatch.delenv("CODESEC_EDIT_MODELS", raising=False)
    assert not (await client.get(path)).json()["editable"]
    assert (await client.post(path, headers=headers, json=record)).status_code == 405
    monkeypatch.setenv("CODESEC_EDIT_MODELS", "1")
    monkeypatch.delenv("CODESEC_MANUAL_PROJECTS")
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


async def test_manual_run_boundary(
    db: Database, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    assert (await client.post(path, headers=headers, json=full)).status_code == 405
    monkeypatch.setenv("CODESEC_MANUAL_PROJECTS", "hello-web")
    monkeypatch.setenv("LLM_PROVIDER", "OPENAI")
    monkeypatch.setenv("LLM_MODEL_OPENAI", "gpt-6.2-sol")
    options = (await client.get("/v1/projects")).json()
    assert options[0]["manual"] == {"enabled": True}
    assert not options[1]["manual"]["enabled"]
    assert (await client.post(path, json=full)).status_code == 403
    for invalid in (
        {"Origin": "https://other.test"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Host": "localhost:8080"},
    ):
        assert (
            await client.post(path, headers=headers | invalid, json=full)
        ).status_code == 403
    for other in ("eero-mcp", "unknown"):
        assert (
            await client.post(f"/v1/projects/{other}/runs", headers=headers, json=full)
        ).status_code == 403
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
    ):
        assert (
            await client.post(path, headers=headers, json=invalid)
        ).status_code == 422
    original = await project_catalog.find(db, "hello-web")
    assert original
    repo = original.primary.model_dump()
    other = {"repository": "example/docs", "repositoryId": 42, "mode": "context"}
    for repos in (
        [repo | {"repositoryId": 42}],
        [repo | {"repository": "example/site"}],
        [repo | {"branch": "feature"}],
        [repo | {"include": ["src/**"]}],
        [repo | {"exclude": ["generated/**"]}],
        [repo, other],
    ):
        await db.projects.update_one(
            {"_id": original.id}, {"$set": {"repositories": repos}}
        )
        option = (await client.get("/v1/projects")).json()[0]["manual"]
        assert not option["enabled"] and option["problem"]
        assert (await client.post(path, headers=headers, json=full)).status_code == 412
    await db.projects.update_one(
        {"_id": original.id}, {"$set": {"repositories": [repo], "archived": True}}
    )
    assert (await client.post(path, headers=headers, json=full)).status_code == 412
    assert await db.runs.count_documents({}) == 0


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


@pytest_asyncio.fixture
async def scripted_report(db: Database, orders: ObjectId) -> None:
    await run_direct(db, REF, REQUEST)
    await db.runs.update_one({"_id": REF.run_id}, {"$set": {"projectId": orders}})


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
