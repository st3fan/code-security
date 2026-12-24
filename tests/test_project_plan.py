"""Project planning is independent of MongoDB, Temporal and model calls."""

import httpx2
import pytest

from codesec import catalog, project_catalog
from codesec.domain import OPENAI_SOL
from codesec.project_catalog import Project, ProjectRepository
from codesec.project_plan import ProjectChanged, prepare
from codesec.snapshot import RepositoryUnavailable
from codesec.stages import FIXED_ENGINE
from examples.inventory import regular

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
SOL = catalog.saved(
    catalog.record(next(p for p in catalog.load_defaults() if p.name == "OpenAI"))
)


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


async def test_pin_order_filters_and_reopen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODESEC_GITHUB_TOKEN", raising=False)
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
        if path == base:
            return httpx2.Response(
                200,
                json={
                    "full_name": source.repository,
                    "id": source.repository_id,
                    "visibility": "public",
                    "private": private,
                    "default_branch": "new" if moved else "trunk",
                },
            )
        if path.startswith(f"{base}/commits/"):
            revision = commit if moved else f"heads/{source.branch or 'trunk'}"
            assert path == f"{base}/commits/{revision}"
            return httpx2.Response(
                200, json={"sha": commit, "commit": {"tree": {"sha": tree}}}
            )
        files = (
            regular("z.txt", b"more"),
            regular("a.txt", source.repository.encode()),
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
        FIXED_ENGINE.route,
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
    assert [(p.path, p.disposition) for p in right.files] == [
        ("a.txt", "eligible"),
        ("z.txt", "filtered"),
    ]
    assert left.files[0].path == "a.txt" and left.files[0].blob != right.files[0].blob
    assert left.files[1].disposition == "eligible"
    with pytest.raises(ValueError, match="inventory differs"):
        docs.check_inventory(right)

    moved = True
    for repo in (docs, web):
        assert (await repo.reopen(transport)).pin == repo.pin
    changed = True
    with pytest.raises(ValueError, match="inventory differs"):
        await web.reopen(transport)
    private = True
    requests.clear()
    with pytest.raises(RepositoryUnavailable):
        await docs.reopen(transport)
    assert requests == ["/repos/example/docs"]


async def test_failed_and_empty_sources_keep_their_place(
    monkeypatch: pytest.MonkeyPatch,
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
        FIXED_ENGINE.route,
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
