"""Project planning is independent of MongoDB, Temporal and model calls."""

from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock

import httpx2
import pytest
from pydantic import ValidationError

from codesec import catalog, project_catalog
from codesec.domain import OPENAI_SOL, ScanRef
from codesec.inventory import inventory
from codesec.project_catalog import Project, ProjectRepository
from codesec.project_plan import ProjectChanged, ProjectPlan, prepare
from codesec.project_review import read_project
from codesec.reviewer_v5.context import Context
from codesec.snapshot import RepositoryUnavailable, SnapshotLimit
from codesec.storage import _VERSION
from examples.inventory import mixed_tree
from examples.provider_contracts import SOL as SOL_PROVIDER
from tests.test_clone import TOKEN, Remote, git

pytestmark = pytest.mark.asyncio
WEB = ProjectRepository(
    repository="example/web", repository_id=19, branch="main", exclude=("z.txt",)
)
DOCS = ProjectRepository(
    repository="example/docs", repository_id=7, mode="context", include=("*.txt",)
)
PROJECT = project_catalog.saved(
    project_catalog.record(Project(slug="desk", name="Desk", repositories=(WEB, DOCS)))
)
SOL = catalog.saved(catalog.record(SOL_PROVIDER))


async def test_single_repository_job_binds_v5_context_and_model_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = replace(mixed_tree(), branch="main")
    read = AsyncMock(return_value=tree)
    monkeypatch.setattr("codesec.project_plan.snapshot", read)
    source = ProjectRepository(
        repository=tree.pin.repository.name, repository_id=tree.pin.repository_id
    )
    project = PROJECT.model_copy(update={"repositories": (source,)})
    provider = SOL.model_copy(
        update={"models": (catalog.Model(id=OPENAI_SOL.model, reasoning_effort="low"),)}
    )
    prepared = await prepare(project, (source,), provider, OPENAI_SOL.model)
    assert read.await_args and read.await_args.kwargs["complete"] is True
    assert not read.await_args.kwargs["clone_dir"].parent.exists()
    job = prepared.plan.combined_job()
    assert prepared.plan.review_version == 5
    assert job.plan.request.config.severity_scale == "five-level"
    assert job.plan.request.config.reasoning_effort == "low"
    context = job.plan.context
    assert context == prepared.plan.context
    assert context.room(922_000, 128_000) == 0
    assert context.room(922_001, 1000) == -1
    assert type(job).model_validate_json(job.model_dump_json()) == job
    different = prepared.plan.model_copy(
        update={"context": Context(source="unknown", window=None)}
    )
    assert (
        different.combined_job().plan.request.plan_digest
        != job.plan.request.plan_digest
    )
    for plan in (prepared.plan, job.plan):
        with pytest.raises(ValidationError, match="context"):
            type(plan).model_validate(plan.model_dump(exclude={"context"}))
    frozen = prepared.plan.model_dump(exclude={"review_version"})
    for invalid in (frozen, frozen | {"reviewVersion": 4}):
        with pytest.raises(ValidationError, match="reviewVersion"):
            ProjectPlan.model_validate(invalid)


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
                SOL,
                OPENAI_SOL.model,
                transport=httpx2.MockTransport(unexpected),
            )


def remote_for(
    root: Path, source: ProjectRepository, files: dict[str, bytes]
) -> Remote:
    directory = root / source.repository.split("/")[1]
    directory.mkdir()
    git(directory, "init", "-q", "-b", "main")
    git(directory, "config", "uploadpack.allowFilter", "true")
    for path, data in files.items():
        (directory / path).write_bytes(data)
    git(directory, "add", ".")
    git(directory, "commit", "--no-gpg-sign", "-qm", "pin")
    return Remote(directory, source.repository, source.repository_id)


async def test_pin_order_filters_and_reopen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    remotes = {
        source: remote_for(
            tmp_path,
            source,
            {"a.txt": source.repository.encode(), "z.txt": b"more", "zz.txt": b"last"},
        )
        for source in PROJECT.repositories
    }
    requests: list[str] = []
    moved = False
    private = False

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        requests.append(path)
        source = DOCS if "/example/docs" in path else WEB
        remote = remotes[source]
        base = f"/repos/{source.repository}"
        if path == base:
            # The web repository has a configured branch, not the default.
            default = "main" if source == DOCS else "trunk"
            return httpx2.Response(
                200,
                json=remote.serve(request).json()
                | {"private": private, "default_branch": "new" if moved else default},
            )
        if path.startswith(f"{base}/commits/"):
            revision = remote.pin if moved else "heads/main"
            assert path == f"{base}/commits/{revision}"
        return remote.serve(request)

    transport = httpx2.MockTransport(github)
    prepared = await prepare(
        PROJECT,
        (DOCS, WEB),
        SOL,
        OPENAI_SOL.model,
        transport=transport,
    )
    assert prepared.plan.selection == OPENAI_SOL
    docs, web = prepared.plan.repositories
    assert (docs.source, docs.branch) == (DOCS, "main")
    assert (web.source, web.branch) == (WEB, "main")
    assert docs.pin and docs.pin.repository.commit == remotes[DOCS].pin
    assert web.pin and web.pin.repository.commit == remotes[WEB].pin
    left, right = prepared.inventories
    assert [(p.path, p.disposition) for p in right.files] == [
        ("a.txt", "eligible"),
        ("z.txt", "filtered"),
        ("zz.txt", "eligible"),
    ]
    assert left.files[0].path == "a.txt" and left.files[0].blob != right.files[0].blob
    assert all(p.disposition == "eligible" for p in left.files)
    assert right.files[1].blob.encode() not in remotes[WEB].fetches[-1]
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
    context = await read_project(
        db, ref, prepared.plan.combined_job(), transport, root=tmp_path
    )
    for files in prepared.inventories:
        reopened = context.reads[files.pin.repository_id].snapshot
        assert inventory(reopened) == files
        assert not reopened.deferred
    changed = web.model_copy(update={"inventory_digest": "0" * 64})
    with pytest.raises(ValueError, match="inventory differs"):
        await changed.reopen(transport, clone_dir=tmp_path / "changed")
    private = True
    requests.clear()
    with pytest.raises(RepositoryUnavailable):
        await docs.reopen(transport, clone_dir=tmp_path / "private")
    assert requests == ["/repos/example/docs"]


@pytest.fixture
def many_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> httpx2.MockTransport:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    files = {f"{i:03}.txt": b"x" if 1 <= i <= 192 else b"\0" for i in range(199)}
    docs = remote_for(tmp_path, DOCS, files)
    web = remote_for(tmp_path, WEB, files)

    def github(request: httpx2.Request) -> httpx2.Response:
        remote = docs if DOCS.repository in request.url.path else web
        return remote.serve(request)

    return httpx2.MockTransport(github)


async def test_approval_and_reopen_use_the_complete_filtered_clone(
    many_files: httpx2.MockTransport, tmp_path: Path
) -> None:
    project = PROJECT.model_copy(update={"repositories": (WEB,)})
    prepared = await prepare(
        project, (WEB,), SOL, OPENAI_SOL.model, transport=many_files
    )
    (files,) = prepared.inventories
    assert len(files.files) == 199
    assert sum(p.disposition == "eligible" for p in files.files) == 192
    (repo,) = prepared.plan.repositories
    reopened = await repo.reopen(many_files, clone_dir=tmp_path / "reopened")
    assert reopened.require_complete() == 199
    assert inventory(reopened) == files


@pytest.mark.parametrize("limit", [198, 397], ids=["one-snapshot", "combined"])
async def test_snapshot_memory_limit_stops_the_project_instead_of_recording_a_gap(
    monkeypatch: pytest.MonkeyPatch, many_files: httpx2.MockTransport, limit: int
) -> None:
    monkeypatch.setattr("codesec.snapshot.MAX_SNAPSHOT_BYTES", limit)
    with pytest.raises(SnapshotLimit, match="memory limit"):
        await prepare(
            PROJECT,
            PROJECT.repositories,
            SOL,
            OPENAI_SOL.model,
            transport=many_files,
        )


async def test_failed_and_empty_sources_keep_their_place(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    web = remote_for(tmp_path, WEB, {"a.txt": "\u2003".encode()})
    missing = ProjectRepository(repository="example/missing", repository_id=8)
    project = PROJECT.model_copy(update={"repositories": (WEB, missing, DOCS)})

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/repos/example/missing":
            return httpx2.Response(503)
        if path == "/repos/example/docs":
            return httpx2.Response(404)
        return web.serve(request)

    transport = httpx2.MockTransport(github)
    result = await prepare(
        project,
        project.repositories,
        SOL,
        OPENAI_SOL.model,
        transport=transport,
    )
    assert [(r.source, r.problem) for r in result.plan.repositories] == [
        (DOCS, "access-or-identity"),
        (missing, "unavailable"),
        (WEB, "no-source"),
    ]
    (files,) = result.inventories
    assert files.pin == result.plan.repositories[-1].pin
    for repo in result.plan.repositories:
        with pytest.raises(ValueError, match="not ready"):
            await repo.reopen(transport, clone_dir=tmp_path / "blocked")
