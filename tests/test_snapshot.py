import subprocess
from collections.abc import AsyncIterator
from pathlib import Path

import httpx2
import pytest

from codesec.coverage import coverage
from codesec.domain import Repository, ScanRef
from codesec.file_rules import FileRules
from codesec.inventory import Inventory, inventory
from codesec.project_catalog import ProjectRepository
from codesec.projects import whole_repository_plan
from codesec.reader import Scope, SourceReader
from codesec.snapshot import (
    MAX_BYTES,
    BranchHead,
    Entry,
    File,
    Pin,
    SnapshotLimit,
    public_branch,
    snapshot,
)
from codesec.stages import FIXED_ENGINE
from examples.inventory import regular

pytestmark = pytest.mark.asyncio
NAME = "demo/orders"
META = {"id": 7, "full_name": NAME, "visibility": "public", "private": False}
TOKEN = "test-public-read-token"


@pytest.fixture(autouse=True)
def anonymous(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODESEC_GITHUB_TOKEN", raising=False)


@pytest.mark.parametrize("branch", [None, "feature/fix#1"])
async def test_public_branch_reads_only_exact_metadata(
    monkeypatch: pytest.MonkeyPatch, branch: str | None
) -> None:
    monkeypatch.setenv("GH_TOKEN", "ignored")
    if branch:
        monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    calls: list[str] = []
    base = f"https://api.github.com/repos/{NAME}"

    def github(request: httpx2.Request) -> httpx2.Response:
        assert request.method == "GET"
        assert request.headers["accept-encoding"] == "identity"
        assert request.headers.get("authorization") == (
            f"Bearer {TOKEN}" if branch else None
        )
        calls.append(str(request.url))
        if str(request.url) == base:
            return httpx2.Response(
                200,
                json={
                    **META,
                    "full_name": "Demo/Orders",
                    "default_branch": "release/v2",
                },
            )
        return httpx2.Response(200, json={"name": branch or "release/v2"})

    result = await public_branch(NAME, branch, transport=httpx2.MockTransport(github))
    assert result == ("Demo/Orders", 7)
    encoded = "feature%2Ffix%231" if branch else "release%2Fv2"
    assert calls == [base, f"{base}/branches/{encoded}"]


@pytest.mark.parametrize(
    "name,branch",
    [
        ("../orders", None),
        ("demo/orders/branches", None),
        ("https://other.test", None),
        ("a/" + "b" * 256, None),
        (NAME, ""),
        (NAME, "-x"),
        (NAME, "HEAD"),
        (NAME, "@"),
        (NAME, "a@{b"),
        (NAME, "a..b"),
        (NAME, "a//b"),
        (NAME, "a/b."),
        (NAME, "a/../b"),
        (NAME, "a/.b"),
        (NAME, "a.lock/b"),
        (NAME, "a b"),
        (NAME, "a\nb"),
        (NAME, "a\\b"),
        (NAME, "a~1"),
        (NAME, "a?b"),
        (NAME, "a*"),
        (NAME, "x" * 256),
    ],
)
async def test_public_branch_rejects_unsafe_input_before_request(
    name: str, branch: str | None
) -> None:
    def unexpected(request: httpx2.Request) -> httpx2.Response:
        pytest.fail("Invalid input must not reach GitHub")

    with pytest.raises(ValueError):
        await public_branch(name, branch, transport=httpx2.MockTransport(unexpected))


@pytest.mark.parametrize(
    "change",
    [
        {"visibility": "internal"},
        {"private": True},
        {"private": 0},
        {"id": 0},
        {"id": True},
        {"id": "7"},
        {"full_name": "other/orders"},
        {"default_branch": None},
        {"default_branch": ""},
        {"default_branch": "../bad"},
    ],
)
async def test_public_branch_requires_public_identity_and_valid_default(
    change: dict[str, object],
) -> None:
    def github(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path == f"/repos/{NAME}"
        return httpx2.Response(200, json={**META, "default_branch": "main", **change})

    with pytest.raises(ValueError):
        await public_branch(NAME, None, transport=httpx2.MockTransport(github))


@pytest.mark.parametrize(
    "body",
    [
        b"{",
        b"{}",
        b'{"name":"Main"}',
        b'{"name":"main"}' + b" " * 65536,
        b'{"name":"main","echo":"' + TOKEN.encode() + b'"}',
    ],
    ids=["malformed", "missing", "different-case", "oversized", "credential"],
)
async def test_public_branch_rejects_invalid_branch_response(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)

    def github(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith(NAME):
            return httpx2.Response(200, json=META)
        assert request.url.path == f"/repos/{NAME}/branches/main"
        return httpx2.Response(200, content=body)

    with pytest.raises(ValueError) as error:
        await public_branch(NAME, "main", transport=httpx2.MockTransport(github))
    assert TOKEN not in str(error.value)


@pytest.mark.parametrize("status", [301, 403, 404, 422])
@pytest.mark.parametrize("endpoint", ["", "/branches/main"])
async def test_public_branch_rejects_inaccessible_without_redirects(
    status: int, endpoint: str
) -> None:
    def github(request: httpx2.Request) -> httpx2.Response:
        if endpoint and request.url.path == f"/repos/{NAME}":
            return httpx2.Response(200, json=META)
        assert str(request.url) == f"https://api.github.com/repos/{NAME}{endpoint}"
        return httpx2.Response(status, headers={"Location": "https://other.test"})

    with pytest.raises(ValueError):
        await public_branch(NAME, "main", transport=httpx2.MockTransport(github))


@pytest.mark.parametrize(
    "status,headers",
    [
        (401, {}),
        (403, {"X-RateLimit-Remaining": "0"}),
        (403, {"Retry-After": "30"}),
        (429, {}),
        (503, {}),
    ],
)
async def test_public_branch_propagates_github_failures(
    monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str]
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)

    def github(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(status, headers=headers, content=TOKEN)

    with pytest.raises(httpx2.HTTPStatusError) as error:
        await public_branch(NAME, "main", transport=httpx2.MockTransport(github))
    assert error.value.response.status_code == status
    assert "authorization" not in error.value.request.headers
    assert TOKEN not in str(error.value)


async def test_public_branch_token_config_and_timeouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("Timed out")

    transport = httpx2.MockTransport(timeout)
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN + "\n")
    with pytest.raises(httpx2.HTTPError, match="token format") as config:
        await public_branch(NAME, None, transport=transport)
    assert TOKEN not in str(config.value)
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    with pytest.raises(httpx2.ReadTimeout) as error:
        await public_branch(NAME, None, transport=transport)
    assert "authorization" not in error.value.request.headers


def public_tree(
    files: tuple[File, ...], reads: list[str], *, name: str = NAME, repo_id: int = 7
) -> httpx2.MockTransport:
    tree = "b" * 40
    by_path = {f.entry.path: f for f in files}

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path.endswith(name):
            return httpx2.Response(200, json={**META, "id": repo_id, "full_name": name})
        if "/commits/" in path:
            return httpx2.Response(
                200, json={"sha": "a" * 40, "commit": {"tree": {"sha": tree}}}
            )
        if "/trees/" in path:
            entries = [f.entry.model_dump() for f in files]
            return httpx2.Response(
                200, json={"sha": tree, "tree": entries, "truncated": False}
            )
        assert request.url.host == "raw.githubusercontent.com"
        assert "authorization" not in request.headers
        relative = path.removeprefix(f"/{name}/{'a' * 40}/")
        reads.append(relative)
        data = by_path[relative].data
        if data is None:
            return httpx2.Response(404)
        if "range" in request.headers:
            assert request.headers["range"] == "bytes=0-4095"
            data = data[:4096]
        return httpx2.Response(200, content=data)

    return httpx2.MockTransport(github)


async def test_repository_rules_precede_downloads_probes_and_continuation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = (
        regular("src/generated/api.rs", b"x"),
        regular("src/lib.rs", b"source"),
        regular("src/net/io.rs", b"more source"),
        regular("tests/lib.rs", b"test"),
        File(
            Entry(
                path="src/generated/large.rs",
                mode="100755",
                size=MAX_BYTES + 1,
                sha="f" * 40,
            ),
            None,
        ),
    )
    api = ProjectRepository(
        repository=NAME,
        repository_id=7,
        include=("src/**/*.rs", "src/*", "src/lib.rs"),
        exclude=("src/generated/**",),
    )
    docs = ProjectRepository(
        repository="demo/docs",
        repository_id=8,
        mode="context",
        include=("src/generated/api.rs",),
    )
    reads: list[str] = []
    transport = public_tree(files, reads)
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 1)
    first = await snapshot(NAME, "main", rules=api.rules, transport=transport)
    assert reads == ["src/lib.rs"]
    with pytest.raises(ValueError, match="original file rules"):
        await snapshot(
            NAME, first.pin, rules=FileRules(), resume=first, transport=transport
        )
    second = await snapshot(NAME, first.pin, resume=first, transport=transport)
    assert reads == ["src/lib.rs", "src/net/io.rs"]
    frozen = Inventory.model_validate_json(inventory(second).model_dump_json())
    assert frozen.rules == api.rules
    assert [(p.path, p.disposition) for p in frozen.files] == [
        ("src/generated/api.rs", "filtered"),
        ("src/generated/large.rs", "filtered"),
        ("src/lib.rs", "eligible"),
        ("src/net/io.rs", "eligible"),
        ("tests/lib.rs", "filtered"),
    ]
    assert not any(p.gap for p in frozen.files)
    reads.clear()
    assert second == await snapshot(
        NAME, first.pin, rules=api.rules, transport=transport, complete=True
    )
    assert reads == ["src/lib.rs", "src/net/io.rs"]
    reads.clear()
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 10)
    replay = await snapshot(NAME, first.pin, rules=frozen.rules, transport=transport)
    assert inventory(replay) == frozen
    assert reads == ["src/lib.rs", "src/net/io.rs"]
    reads.clear()
    other = await snapshot(
        docs.repository,
        "main",
        rules=docs.rules,
        transport=public_tree(files, reads, name=docs.repository, repo_id=8),
    )
    assert other.pin.repository_id == 8 and reads == ["src/generated/api.rs"]
    assert [
        p.path for p in inventory(other).files if p.disposition == "eligible"
    ] == reads


async def test_zero_match_never_falls_back_to_the_whole_repository() -> None:
    reads: list[str] = []
    tree = await snapshot(
        NAME,
        "main",
        rules=FileRules(include=("absent/**",)),
        transport=public_tree((regular("main", b"text"),), reads),
    )
    assert not reads and inventory(tree).files[0].disposition == "filtered"
    with pytest.raises(ValueError, match="No eligible primary source"):
        whole_repository_plan(tree, "development")


async def test_documented_default_after_first_128_files() -> None:
    small = tuple(regular(f"{i:03}.txt", b"note\n") for i in range(128))
    policy = regular("README.md", b"Exports omit email addresses by default.\n")
    reads: list[str] = []
    transport = public_tree((policy, *small), reads)
    first = await snapshot(NAME, "main", transport=transport)
    assert len(reads) == 128 and first.files[-1].data is None
    assert [f.entry.path for f in first.files] == [*reads, "README.md"]
    before = coverage(first, inventory(first))
    assert before.paths[-1].disposition == "deferred-requests"
    assert before.available_lines == 128 and not before.complete
    reads.clear()
    second = await snapshot(NAME, first.pin, resume=first, transport=transport)
    assert second.files == (*small, policy) and reads == ["README.md"]
    scope = Scope(scan=ScanRef(run_id="batch"), reader="docs", pin=first.pin)
    plan = inventory(second)
    reader = SourceReader(second, plan, scope)
    line = await reader.read_lines("README.md", 1, 1)
    assert line.excerpt == "Exports omit email addresses by default."
    after = coverage(second, plan)
    assert after.available_lines == 129 and after.supplied_lines == 0
    assert not after.complete and after.pin == before.pin
    assert second == await snapshot(
        NAME, first.pin, resume=first, transport=public_tree((*small, policy), reads)
    )
    assert reads == ["README.md", "README.md"]
    with pytest.raises(ValueError, match="original pin"):
        await snapshot(NAME, "main", resume=first, transport=transport)
    changed = regular("README.md", b"new default")
    with pytest.raises(ValueError, match="inventory changed"):
        await snapshot(
            NAME,
            first.pin,
            resume=first,
            transport=public_tree((*small, changed), reads),
        )
    assert len(reads) == 2


@pytest.mark.parametrize(
    "change,error",
    [
        ("identity", "identity changed"),
        ("private", "identity changed"),
        ("commit", "pinned revision"),
        ("tree", "pinned revision"),
        ("entry", "inventory changed"),
    ],
)
async def test_complete_rechecks_each_batch_before_more_blob_reads(
    monkeypatch: pytest.MonkeyPatch, change: str, error: str
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 1)
    files = (regular("a", b"a"), regular("b", b"b"))
    commit, tree = "a" * 40, "b" * 40
    reads: list[str] = []

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if request.url.host == "raw.githubusercontent.com":
            assert "authorization" not in request.headers
            reads.append(path)
            return httpx2.Response(200, content=b"a")
        assert request.url.host == "api.github.com"
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        mutation = change if reads else None
        if path.endswith(NAME):
            meta = {**META, "id": 8 if mutation == "identity" else 7}
            return httpx2.Response(200, json={**meta, "private": mutation == "private"})
        if "/commits/" in path:
            ref = commit if reads else "heads%2Frelease%2Fv2%231"
            assert str(request.url).endswith(f"/commits/{ref}")
            sha = "c" * 40 if mutation == "commit" else commit
            root = "d" * 40 if mutation == "tree" else tree
            return httpx2.Response(
                200, json={"sha": sha, "commit": {"tree": {"sha": root}}}
            )
        assert path.endswith(f"/git/trees/{tree}")
        entries = [file.entry.model_dump() for file in files]
        if mutation == "entry":
            entries[0]["sha"] = "e" * 40
        return httpx2.Response(
            200, json={"sha": tree, "tree": entries, "truncated": False}
        )

    head = BranchHead(repository_id=7, branch="release/v2#1")
    with pytest.raises(ValueError, match=error):
        await snapshot(
            NAME, head, complete=True, transport=httpx2.MockTransport(github)
        )
    assert reads == [f"/{NAME}/{commit}/a"]


async def test_aggregate_size_exceeds_one_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notes = regular("notes", b"x" * (MAX_BYTES // 2))
    lock = regular("uv.lock", b"version = 1\n" + b"x" * (MAX_BYTES // 2))
    reads: list[str] = []
    transport = public_tree((lock, notes), reads)
    first = await snapshot(NAME, "main", transport=transport)
    assert reads == ["notes", "uv.lock"]
    assert first.files[0] == notes and first.files[1].data is None
    assert coverage(first, inventory(first)).paths[1].disposition == "deferred-bytes"
    second = await snapshot(NAME, first.pin, resume=first, transport=transport)
    assert second.files == (notes, lock) and reads == ["notes", "uv.lock", "uv.lock"]
    assert [f.disposition for f in inventory(second).files] == ["eligible", "eligible"]
    with pytest.raises(ValueError, match="first snapshot batch"):
        whole_repository_plan(second, "development", engine=FIXED_ENGINE.route)
    reads.clear()
    # The classification probe counts against its batch, not retained bytes.
    monkeypatch.setattr(
        "codesec.snapshot.MAX_SNAPSHOT_BYTES", MAX_BYTES + len(b"version = 1\n")
    )
    assert second == await snapshot(NAME, first.pin, complete=True, transport=transport)
    assert reads == ["notes", "uv.lock", "uv.lock"]


async def test_complete_stops_at_memory_limit_without_returning_a_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 1)
    monkeypatch.setattr("codesec.snapshot.MAX_SNAPSHOT_BYTES", 2)
    reads: list[str] = []
    transport = public_tree(tuple(regular(p, b"x") for p in "abcd"), reads)
    with pytest.raises(SnapshotLimit, match="memory limit"):
        await snapshot(NAME, "main", complete=True, transport=transport)
    assert reads == ["a", "b", "c"]


async def test_continuation_only_fetches_deferred_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("codesec.snapshot.MAX_READS", 2)
    missing = File(regular("missing", b"x").entry, None)
    image = regular("image", b"\x89PNG\r\n\x1a\n\0")
    notes = regular("notes", b"Overview of exports")
    reads: list[str] = []
    transport = public_tree((missing, image, notes), reads)
    first = await snapshot(NAME, "main", transport=transport)
    second = await snapshot(NAME, first.pin, resume=first, transport=transport)
    assert reads == ["missing", "image", "notes"]
    summary = coverage(second, inventory(second))
    assert [p.disposition for p in summary.paths] == [
        "image",
        "unavailable",
        "eligible",
    ]
    assert summary.available_lines == 1 and not summary.complete
    reads.clear()
    assert second == await snapshot(NAME, first.pin, complete=True, transport=transport)
    assert reads == ["missing", "image", "notes"]


@pytest.mark.parametrize("authenticated", [False, True])
async def test_retry_reads_only_committed_blobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, authenticated: bool
) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
            cwd=tmp_path,
            text=True,
        ).strip()

    git("init", "-q", "-b", "main")
    path = tmp_path / "docs #1"
    path.write_text("original")
    git("add", ".")
    git("commit", "-qm", "first")
    original = git("rev-parse", "HEAD")
    monkeypatch.setenv("GITHUB_TOKEN", "sentinel")
    monkeypatch.setenv("GH_TOKEN", "sentinel")
    if authenticated:
        monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    calls: list[str] = []

    def github(request: httpx2.Request) -> httpx2.Response:
        assert request.method == "GET"
        if authenticated and request.url.host == "api.github.com":
            assert request.headers.get("authorization") == f"Bearer {TOKEN}"
        else:
            assert "authorization" not in request.headers
        url = str(request.url)
        calls.append(url)
        base = f"https://api.github.com/repos/{NAME}"
        if url == base:
            return httpx2.Response(200, json=META)
        if url in (f"{base}/commits/main", f"{base}/commits/{original}"):
            commit = git("rev-parse", url.split("/")[-1])
            tree = git("rev-parse", f"{commit}^{{tree}}")
            return httpx2.Response(
                200, json={"sha": commit, "commit": {"tree": {"sha": tree}}}
            )
        tree = git("rev-parse", f"{original}^{{tree}}")
        if url == f"{base}/git/trees/{tree}?recursive=1":
            blob = git("rev-parse", f"{tree}:docs #1")
            entries = [
                {"mode": "100644", "path": "docs #1", "sha": blob, "size": 8},
                {"mode": "120000", "path": "link", "sha": blob, "size": 8},
                {"mode": "160000", "path": "module", "sha": original},
                {
                    "mode": "100755",
                    "path": "oversize",
                    "sha": blob,
                    "size": MAX_BYTES + 1,
                },
            ]
            return httpx2.Response(
                200, json={"sha": tree, "tree": entries, "truncated": False}
            )
        if url.endswith("/oversize"):
            assert request.headers["range"] == "bytes=0-4095"
            return httpx2.Response(
                206,
                content=b"x" * 4096,
                headers={"Content-Range": f"bytes 0-4095/{MAX_BYTES + 1}"},
            )
        assert url == f"https://raw.githubusercontent.com/{NAME}/{original}/docs%20%231"
        return httpx2.Response(200, content=git("show", f"{original}:docs #1").encode())

    transport = httpx2.MockTransport(github)
    first = await snapshot(NAME, "main", transport=transport)
    assert first.pin.repository.commit == original and first.pin.repository_id == 7
    assert [f.data for f in first.files] == [b"original", None, None, None]
    path.write_text("second")
    git("commit", "-qam", "move branch")
    path.write_text("dirty")
    pin = Pin.model_validate_json(first.pin.model_dump_json())
    retried = await snapshot(NAME, pin, transport=transport)
    assert retried == first
    assert inventory(retried).model_dump_json() == inventory(first).model_dump_json()
    assert len(calls) == 10 and calls[0] == calls[5]


@pytest.mark.parametrize("exhaust", ["requests", "bytes"])
async def test_binary_prefixes_are_not_evidence_or_full_downloads(
    monkeypatch: pytest.MonkeyPatch,
    exhaust: str,
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    if exhaust == "requests":
        monkeypatch.setattr("codesec.snapshot.MAX_READS", 5)
    # Leave room for exactly four samples in the byte-limited case.
    size = MAX_BYTES - 4 * 4096 if exhaust == "bytes" else 600_000
    # The first 4 KiB look like media and end halfway through a UTF-8 character.
    text = b"GIF89a" + b"x" * 4089 + "é".encode() + b"y" * (size - 4097)
    source = regular("source", text)
    sizes = {
        "media": 500_000,
        "huge": MAX_BYTES + 1,
        "failed": MAX_BYTES + 2,
        "ignored": MAX_BYTES + 3,
        "exhausted": MAX_BYTES + 4,
    }
    tree = "b" * 40
    calls: list[str] = []

    class Header(httpx2.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"\x89PNG\r\n\x1a\n" + bytes(4088)
            raise AssertionError("Read beyond the image signature sample")

    def github(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path.endswith(NAME):
            return httpx2.Response(200, json=META)
        if "/commits/" in path:
            return httpx2.Response(
                200, json={"sha": "a" * 40, "commit": {"tree": {"sha": tree}}}
            )
        if "/trees/" in path:
            entries = [
                {"path": p, "size": n, "mode": "100644", "sha": "c" * 40}
                for p, n in sizes.items()
            ]
            return httpx2.Response(
                200,
                json={
                    "sha": tree,
                    "tree": [*entries, source.entry.model_dump()],
                    "truncated": False,
                },
            )
        assert request.url.host == "raw.githubusercontent.com"
        assert "authorization" not in request.headers
        name = path.rsplit("/", 1)[1]
        calls.append(name)
        if name == "source":
            assert "range" not in request.headers
            return httpx2.Response(200, content=text)
        if name == "media":
            return httpx2.Response(200, stream=Header())
        assert request.headers["range"] == "bytes=0-4095"
        if name == "failed":
            return httpx2.Response(503)
        if name == "huge":
            return httpx2.Response(
                206,
                stream=Header(),
                headers={"Content-Range": f"bytes 0-4095/{sizes[name]}"},
            )
        return httpx2.Response(200, stream=Header())

    result = await snapshot(NAME, "main", transport=httpx2.MockTransport(github))
    assert calls == ["media", "source", "huge", "failed", "ignored"]
    assert [f for f in result.files if f.data is not None] == [source]
    assert {f.path: f.disposition for f in inventory(result).files} == {
        "media": "image",
        "source": "eligible",
        "huge": "image",
        "failed": "oversized",
        "ignored": "image",
        "exhausted": "oversized",
    }


@pytest.mark.parametrize(
    "change",
    [
        {"id": 8},
        {"private": True},
        {"visibility": "internal"},
        {"visibility": "private"},
        {"visibility": None},
        {"full_name": "other/orders"},
    ],
)
async def test_retry_must_reconfirm_public_identity(
    change: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    pin = Pin(
        repository=Repository(name=NAME, commit="a" * 40),
        repository_id=7,
        tree="b" * 40,
    )

    def denied(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path == f"/repos/{NAME}"
        return httpx2.Response(200, json={**META, **change})

    with pytest.raises(ValueError):
        await snapshot(NAME, pin, transport=httpx2.MockTransport(denied))


@pytest.mark.parametrize("status", [301, 401, 403, 404, 503])
async def test_no_redirect_or_cache_fallback(
    status: int, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    calls = 0

    def unavailable(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        assert request.url.host == "api.github.com"
        assert request.headers.get("authorization") == f"Bearer {TOKEN}"
        return httpx2.Response(status, headers={"Location": "https://other.test"})

    with pytest.raises(httpx2.HTTPStatusError) as error:
        await snapshot(NAME, "main", transport=httpx2.MockTransport(unavailable))
    assert calls == 1
    assert "authorization" not in error.value.request.headers
    assert TOKEN not in str(error.value) + caplog.text


async def test_reject_credentials_before_parsing_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def echo(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={**META, "full_name": TOKEN})

    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    with pytest.raises(ValueError, match="contains credentials") as error:
        await snapshot(NAME, "main", transport=httpx2.MockTransport(echo))
    assert TOKEN not in str(error.value)

    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN + "\n")
    with pytest.raises(ValueError, match="token format"):
        await snapshot(NAME, "main", transport=httpx2.MockTransport(echo))


async def test_reject_wrong_commit_incomplete_tree_and_oversized_response() -> None:
    commit = "a" * 40
    tree = "b" * 40

    def github(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith(NAME):
            return httpx2.Response(200, json=META)
        if request.url.path.endswith("/huge"):
            return httpx2.Response(200, content=b"x" * (2 * 1024 * 1024 + 1))
        if "/commits/" in request.url.path:
            return httpx2.Response(
                200, json={"sha": commit, "commit": {"tree": {"sha": tree}}}
            )
        return httpx2.Response(200, json={"sha": tree, "tree": [], "truncated": True})

    for ref, error in (
        ("c" * 40, "pinned"),
        (commit, "truncated"),
        ("huge", "size limit"),
    ):
        with pytest.raises(ValueError, match=error):
            await snapshot(NAME, ref, transport=httpx2.MockTransport(github))
