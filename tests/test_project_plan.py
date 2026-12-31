"""Project planning is independent of MongoDB, Temporal and model calls."""

from dataclasses import replace
from unittest.mock import AsyncMock

import httpx2
import pytest

from codesec import catalog, project_catalog
from codesec.domain import OPENAI_SOL, ScanRef
from codesec.hosted import read_approved
from codesec.inventory import inventory
from codesec.project_catalog import Project, ProjectRepository
from codesec.project_plan import ProjectChanged, prepare
from codesec.project_review import read_project
from codesec.review_contract import EngineRoute
from codesec.reviewer_v1.reading import AGENT_ENGINE
from codesec.reviewer_v2.conversation import ROUTE, SAMPLED_ROUTE
from codesec.reviewer_v4 import ROUTE as V4
from codesec.reviewer_v4.context import Context
from codesec.snapshot import RepositoryUnavailable, SnapshotLimit
from codesec.stages import FIXED_ENGINE
from codesec.storage import _VERSION
from examples.inventory import mixed_tree, regular
from examples.provider_contracts import SOL as SOL_PROVIDER

pytestmark = pytest.mark.asyncio
WEB = ProjectRepository(
    repository="example/web", repository_id=19, branch="release/v2", exclude=("z.txt",)
)
DOCS = ProjectRepository(
    repository="example/docs", repository_id=7, mode="context", include=("*.txt",)
)
PROJECT = project_catalog.saved(
    project_catalog.record(Project(slug="desk", name="Desk", repositories=(WEB, DOCS)))
)
SOL = catalog.saved(catalog.record(SOL_PROVIDER))


async def test_v4_context_is_sealed_without_changing_old_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = replace(mixed_tree(), branch="main")
    monkeypatch.setattr("codesec.project_plan.snapshot", AsyncMock(return_value=tree))
    source = ProjectRepository(
        repository=tree.pin.repository.name, repository_id=tree.pin.repository_id
    )
    project = PROJECT.model_copy(update={"repositories": (source,)})
    prepared = await prepare(project, (source,), V4, SOL, OPENAI_SOL.model)
    assert prepared.job is None
    job = prepared.plan.combined_job()
    context = job.plan.context
    assert context and context.room(922_000, 128_000) == 0
    assert context.room(922_001, 1000) == -1
    assert type(job).model_validate_json(job.model_dump_json()) == job
    different = prepared.plan.model_copy(
        update={"context": Context(source="unknown", window=None)}
    )
    assert (
        different.combined_job().plan.request.plan_digest
        != job.plan.request.plan_digest
    )
    legacy = prepared.plan.model_copy(
        update={"context": None, "engine": FIXED_ENGINE.route}
    )
    assert "context" not in legacy.model_dump()
    assert "context" not in legacy.combined_job().plan.model_dump()


async def test_scope_is_checked_in_full_before_reading() -> None:
    def unexpected(request: httpx2.Request) -> httpx2.Response:
        pytest.fail("No repository should be read")

    for allowed in (
        (WEB,),
        (WEB, DOCS.model_copy(update={"mode": "scan"})),
        (WEB.model_copy(update={"exclude": ()}), DOCS),
    ):
        with pytest.raises(ProjectChanged):
            await prepare(
                PROJECT,
                allowed,
                FIXED_ENGINE.route,
                SOL,
                OPENAI_SOL.model,
                transport=httpx2.MockTransport(unexpected),
            )


@pytest.mark.parametrize("engine", [FIXED_ENGINE.route, SAMPLED_ROUTE, ROUTE])
async def test_pin_order_filters_and_reopen(
    monkeypatch: pytest.MonkeyPatch, engine: EngineRoute
) -> None:
    monkeypatch.delenv("CODESEC_GITHUB_TOKEN", raising=False)
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 1)
    requests: list[str] = []
    moved = False
    private = False
    changed = False

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        requests.append(path)
        source = DOCS if "/example/docs" in path else WEB
        base = f"/repos/{source.repository}"
        commit = "a" * 40 if source == DOCS else "c" * 40
        tree = "b" * 40 if source == DOCS else "d" * 40
        pinned = moved or requests.count(base) > 1
        if path == base:
            return httpx2.Response(
                200,
                json={
                    "full_name": source.repository,
                    "id": source.repository_id,
                    "visibility": "public",
                    "private": private,
                    "default_branch": "new" if pinned else "trunk",
                },
            )
        if path.startswith(f"{base}/commits/"):
            revision = commit if pinned else f"heads/{source.branch or 'trunk'}"
            assert path == f"{base}/commits/{revision}"
            return httpx2.Response(
                200, json={"sha": commit, "commit": {"tree": {"sha": tree}}}
            )
        files = (
            regular("z.txt", b"more"),
            regular("a.txt", source.repository.encode()),
            regular("zz.txt", b"later batch of source"),
        )
        if path == f"{base}/git/trees/{tree}":
            entries = [f.entry.model_dump() for f in files]
            return httpx2.Response(
                200,
                json={
                    "sha": tree,
                    "truncated": False,
                    "tree": entries[1:] if changed else entries,
                },
            )
        assert request.url.host == "raw.githubusercontent.com"
        assert path != f"/example/web/{commit}/z.txt"
        for file in files:
            if path == f"/{source.repository}/{commit}/{file.entry.path}":
                return httpx2.Response(200, content=file.data)
        raise AssertionError(path)

    transport = httpx2.MockTransport(github)
    prepared = await prepare(
        PROJECT,
        (DOCS, WEB),
        engine,
        SOL,
        OPENAI_SOL.model,
        transport=transport,
    )
    assert prepared.job is None and prepared.plan.selection == OPENAI_SOL
    docs, web = prepared.plan.repositories
    assert (docs.source, docs.branch) == (DOCS, "trunk")
    assert (web.source, web.branch) == (WEB, "release/v2")
    assert docs.pin and docs.pin.repository.commit == "a" * 40
    assert web.pin and web.pin.repository.commit == "c" * 40
    left, right = prepared.inventories
    later = "eligible" if engine == ROUTE else "unavailable"
    assert [(p.path, p.disposition) for p in right.files] == [
        ("a.txt", "eligible"),
        ("z.txt", "filtered"),
        ("zz.txt", later),
    ]
    assert left.files[0].path == "a.txt" and left.files[0].blob != right.files[0].blob
    assert [p.disposition for p in left.files] == [later, "eligible", later]
    with pytest.raises(ValueError, match="inventory differs"):
        docs.check_inventory(right)

    moved = True
    ref = ScanRef(run_id="reopen")
    db = AsyncMock()
    db.project_plans.find_one.return_value = {
        "_id": ref.run_id,
        "storageVersion": _VERSION,
        **prepared.plan.model_dump(),
    }
    db.project_inventories.find_one.side_effect = [
        {
            "_id": files.pin.repository_id,
            "storageVersion": _VERSION,
            **files.model_dump(),
        }
        for files in prepared.inventories
    ]
    context = await read_project(db, ref, prepared.plan.combined_job(), transport, None)
    for files in prepared.inventories:
        reopened = context.reads[files.pin.repository_id].snapshot
        assert inventory(reopened) == files
        assert bool(reopened.deferred) == (engine != ROUTE)
    changed = True
    with pytest.raises(ValueError, match="inventory differs"):
        await web.reopen(transport, complete=engine == ROUTE)
    private = True
    requests.clear()
    with pytest.raises(RepositoryUnavailable):
        await docs.reopen(transport, complete=engine == ROUTE)
    assert requests == ["/repos/example/docs"]


@pytest.fixture
def many_files(monkeypatch: pytest.MonkeyPatch) -> httpx2.MockTransport:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", "test-public-read-token")
    # 127 text files and one binary in the first 128; 65 text and six binaries left.
    files = {
        f"{i:03}.txt": regular(f"{i:03}.txt", b"x" if 1 <= i <= 192 else b"\0")
        for i in range(199)
    }
    commit, tree = "a" * 40, "b" * 40

    def github(request: httpx2.Request) -> httpx2.Response:
        assert request.headers.get("authorization") == (
            "Bearer test-public-read-token"
            if request.url.host == "api.github.com"
            else None
        )
        path = request.url.path
        source = DOCS if "/example/docs" in path else WEB
        base = f"/repos/{source.repository}"
        if path == base:
            return httpx2.Response(
                200,
                json={
                    "id": source.repository_id,
                    "full_name": source.repository,
                    "visibility": "public",
                    "private": False,
                    "default_branch": "main",
                },
            )
        if path.startswith(f"{base}/commits/"):
            return httpx2.Response(
                200, json={"sha": commit, "commit": {"tree": {"sha": tree}}}
            )
        if path == f"{base}/git/trees/{tree}":
            entries = [file.entry.model_dump() for file in files.values()]
            return httpx2.Response(
                200, json={"sha": tree, "truncated": False, "tree": entries}
            )
        assert request.url.host == "raw.githubusercontent.com"
        file = files[path.removeprefix(f"/{source.repository}/{commit}/")]
        return httpx2.Response(200, content=file.data)

    return httpx2.MockTransport(github)


@pytest.mark.parametrize(
    "engine", [FIXED_ENGINE.route, AGENT_ENGINE.route, SAMPLED_ROUTE, ROUTE]
)
async def test_only_full_v2_approves_all_ranges_across_the_request_boundary(
    many_files: httpx2.MockTransport, engine: EngineRoute
) -> None:
    source = ProjectRepository(
        repository=WEB.repository, repository_id=WEB.repository_id
    )
    project = PROJECT.model_copy(update={"repositories": (source,)})
    provider = SOL.model_copy(
        update={"models": (catalog.Model(id=OPENAI_SOL.model, reasoning_effort="low"),)}
    )
    prepared = await prepare(
        project, (source,), engine, provider, OPENAI_SOL.model, transport=many_files
    )
    assert prepared.job and prepared.plan.matches(prepared.job)
    assert prepared.job.plan.request.config.reasoning_effort == "low"
    assert not prepared.plan.model_copy(update={"reasoning_effort": None}).matches(
        prepared.job
    )
    (files,) = prepared.inventories
    complete = engine == ROUTE
    assert len(files.files) == 199
    assert len(prepared.job.plan.excerpts) == (192 if complete else 127)
    assert prepared.job.plan.excerpts[-1].path == ("192.txt" if complete else "127.txt")
    reopened = await read_approved(
        ScanRef(run_id="reopen"), prepared.job.plan, many_files
    )
    assert reopened.snapshot.deferred == (0 if complete else 71)
    assert reopened.inventory == files


@pytest.mark.parametrize("limit", [198, 397], ids=["one-snapshot", "combined"])
async def test_snapshot_memory_limit_stops_the_project_instead_of_recording_a_gap(
    monkeypatch: pytest.MonkeyPatch, many_files: httpx2.MockTransport, limit: int
) -> None:
    monkeypatch.setattr("codesec.snapshot.MAX_SNAPSHOT_BYTES", limit)
    with pytest.raises(SnapshotLimit, match="memory limit"):
        await prepare(
            PROJECT,
            PROJECT.repositories,
            ROUTE,
            SOL,
            OPENAI_SOL.model,
            transport=many_files,
        )


@pytest.mark.parametrize("engine", [FIXED_ENGINE.route, ROUTE])
async def test_failed_and_empty_sources_keep_their_place(
    monkeypatch: pytest.MonkeyPatch, engine: EngineRoute
) -> None:
    monkeypatch.delenv("CODESEC_GITHUB_TOKEN", raising=False)
    blank = regular("a.txt", "\u2003".encode())
    missing = ProjectRepository(repository="example/missing", repository_id=8)
    project = PROJECT.model_copy(update={"repositories": (WEB, missing, DOCS)})

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/repos/example/missing":
            return httpx2.Response(503)
        if path == "/repos/example/docs":
            return httpx2.Response(404)
        assert "example/web" in path
        if path.endswith("/web"):
            return httpx2.Response(
                200,
                json={
                    "full_name": WEB.repository,
                    "id": WEB.repository_id,
                    "visibility": "public",
                    "private": False,
                },
            )
        if "/commits/" in path:
            return httpx2.Response(
                200, json={"sha": "c" * 40, "commit": {"tree": {"sha": "d" * 40}}}
            )
        if "/trees/" in path:
            return httpx2.Response(
                200,
                json={
                    "sha": "d" * 40,
                    "truncated": False,
                    "tree": [blank.entry.model_dump()],
                },
            )
        return httpx2.Response(200, content=blank.data)

    transport = httpx2.MockTransport(github)
    result = await prepare(
        project,
        project.repositories,
        engine,
        SOL,
        OPENAI_SOL.model,
        transport=transport,
    )
    assert result.job is None
    assert [(r.source, r.problem) for r in result.plan.repositories] == [
        (DOCS, "access-or-identity"),
        (missing, "unavailable"),
        (WEB, "no-source"),
    ]
    (files,) = result.inventories
    assert files.pin == result.plan.repositories[-1].pin
    for repo in result.plan.repositories:
        with pytest.raises(ValueError, match="not ready"):
            await repo.reopen(transport)
