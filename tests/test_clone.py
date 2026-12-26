"""Offline GitHub REST metadata and real stateless Git upload-pack exchanges."""

import asyncio
import os
import subprocess
from pathlib import Path

import httpx2
import pytest

from codesec.file_rules import FileRules
from codesec.inventory import inventory
from codesec.reviewer_v3 import clone
from codesec.snapshot import MAX_BYTES, BranchHead, SnapshotLimit, snapshot

pytestmark = pytest.mark.asyncio
NAME = "demo/orders"
HEAD = BranchHead(repository_id=7)
RULES = FileRules(exclude=("private/**",))
TOKEN = "metadata-only-token"


def git(directory: Path, *args: str, data: bytes = b"") -> bytes:
    return subprocess.check_output(
        ["git", "-c", "user.email=test@example.org", "-c", "user.name=Test", *args],
        input=data,
        cwd=directory,
        env={"PATH": os.defpath, "GIT_PROTOCOL": "version=2"},
    )


class Remote:
    def __init__(
        self, source: Path, name: str = NAME, key: int = 7, token: str = TOKEN
    ) -> None:
        self.source = source
        self.name = name
        self.key = key
        self.token = token
        self.fetches: list[bytes] = []
        self.pin = git(source, "rev-parse", "HEAD").decode().strip()
        self.tree = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
        self.entries: dict[str, dict[str, object]] = {}
        for line in git(source, "ls-tree", "-rtzl", "HEAD").decode().split("\0")[:-1]:
            info, path = line.split("\t", 1)
            mode, _, sha, size = info.split()
            self.entries[path] = {
                "path": path,
                "mode": mode,
                "sha": sha,
                "size": int(size) if size != "-" else None,
            }

    def serve(self, request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        api = f"https://api.github.com/repos/{self.name}"
        if request.url.host == "api.github.com":
            assert request.headers["authorization"] == f"Bearer {self.token}"
            assert request.method == "GET"
            if url == api:
                return httpx2.Response(
                    200,
                    json={
                        "full_name": self.name,
                        "id": self.key,
                        "private": False,
                        "visibility": "public",
                        "default_branch": "main",
                    },
                )
            if url in (f"{api}/commits/heads%2Fmain", f"{api}/commits/{self.pin}"):
                return httpx2.Response(
                    200,
                    json={
                        "sha": self.pin,
                        "commit": {"tree": {"sha": self.tree}},
                    },
                )
            assert url == f"{api}/git/trees/{self.tree}?recursive=1"
            return httpx2.Response(
                200,
                json={
                    "sha": self.tree,
                    "tree": list(self.entries.values()),
                    "truncated": False,
                },
            )

        base = f"https://github.com/{self.name}.git"
        assert request.headers["git-protocol"] == "version=2"
        assert (
            "authorization" not in request.headers and "cookie" not in request.headers
        )
        args = ["upload-pack", "--stateless-rpc"]
        if request.method == "GET":
            assert url == f"{base}/info/refs?service=git-upload-pack"
            args.append("--advertise-refs")
        else:
            assert request.method == "POST" and url == f"{base}/git-upload-pack"
            self.fetches.append(request.content)
        content = git(self.source, *args, ".", data=request.content)
        if request.method == "GET":
            content = b"001e# service=git-upload-pack\n0000" + content
        elif b"deepen 1\n" in request.content:
            # GitHub sends the shallow line without an LF, as does local Git
            # today. Keep that framing if the fixture's Git changes.
            line = f"shallow {self.pin}".encode()
            content = content.replace(b"0035" + line + b"\n", b"0034" + line, 1)
        return httpx2.Response(
            200,
            content=content,
            headers={"Set-Cookie": "session=do-not-forward; Path=/"},
        )


@pytest.fixture
def remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Remote:
    source = tmp_path / "remote"
    source.mkdir()
    git(source, "init", "-q", "-b", "main")
    git(source, "config", "uploadpack.allowFilter", "true")
    git(source, "commit", "--allow-empty", "-qm", "parent")
    (source / "src").mkdir()
    (source / "src/run #1").write_bytes(b"original\n")
    (source / "src/run #1").chmod(0o755)
    (source / "private").mkdir()
    (source / "private/hidden").write_bytes(b"excluded marker")
    (source / "private/twin").write_bytes(b"original\n")
    (source / "link").symlink_to("private/hidden")
    (source / "binary").write_bytes(b"\0binary")
    (source / "oversized").write_bytes(b"x" * (MAX_BYTES + 1))
    git(source, "add", ".")
    parent = git(source, "rev-parse", "HEAD").decode().strip()
    git(source, "update-index", "--add", "--cacheinfo", f"160000,{parent},module")
    git(source, "commit", "-qm", "pin")
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", TOKEN)
    return Remote(source)


async def test_blobless_then_only_selected_objects_at_pin(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An ambient Git configuration must not redirect or contaminate the local repo.
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "wrong"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "invalid")
    transport = httpx2.MockTransport(remote.serve)
    directory = tmp_path / "clone"
    result = await snapshot(
        NAME, HEAD, rules=RULES, clone_dir=directory, transport=transport
    )
    assert result.pin.repository.commit == remote.pin and result.branch == "main"
    assert result.require_complete() == len(b"original\n\0binary")
    assert {f.path: f.disposition for f in inventory(result).files} == {
        "binary": "binary",
        "link": "symlink",
        "module": "submodule",
        "oversized": "oversized",
        "private/hidden": "filtered",
        "private/twin": "filtered",
        "src/run #1": "eligible",
    }
    assert {f.entry.path: f.data for f in result.files if f.data is not None} == {
        "binary": b"\0binary",
        "src/run #1": b"original\n",
    }
    metadata, blobs = remote.fetches
    assert b"deepen 1\n" in metadata and b"filter blob:none\n" in metadata
    assert f"want {remote.pin}\n".encode() in metadata
    assert metadata.count(b"want ") == 1 and blobs.count(b"want ") == 2
    objects = git(directory, "cat-file", "--batch-check", "--batch-all-objects")
    for path in ("private/hidden", "link", "module", "oversized"):
        oid = str(remote.entries[path]["sha"]).encode()
        assert oid not in blobs and oid not in objects
    assert git(directory, "rev-parse", "--is-bare-repository") == b"true\n"
    assert git(directory, "rev-parse", "--is-shallow-repository") == b"true\n"
    assert git(directory, "rev-list", "HEAD").decode().strip() == remote.pin
    assert not git(directory, "remote") and not (directory / "src").exists()

    (remote.source / "src/run #1").write_text("branch moved")
    git(remote.source, "commit", "-qam", "move branch")
    replay = await snapshot(
        NAME,
        result.pin,
        rules=RULES,
        clone_dir=tmp_path / "fresh",
        complete=True,
        transport=transport,
    )
    assert replay.files == result.files and inventory(replay) == inventory(result)
    assert remote.fetches[2:] == [metadata, blobs]


async def test_unsupported_filter_refused_before_fetch(
    remote: Remote, tmp_path: Path
) -> None:
    git(remote.source, "config", "uploadpack.allowFilter", "false")
    with pytest.raises(ValueError, match="shallow filtered"):
        await snapshot(
            NAME,
            HEAD,
            clone_dir=tmp_path / "clone",
            transport=httpx2.MockTransport(remote.serve),
        )
    assert not remote.fetches


async def test_zero_selected_files_never_requests_blobs(
    remote: Remote, tmp_path: Path
) -> None:
    directory = tmp_path / "clone"
    result = await snapshot(
        NAME,
        HEAD,
        rules=FileRules(exclude=("**",)),
        clone_dir=directory,
        transport=httpx2.MockTransport(remote.serve),
    )
    assert result.require_complete() == 0 and len(remote.fetches) == 1
    assert b"blob" not in git(
        directory, "cat-file", "--batch-check", "--batch-all-objects"
    )


@pytest.mark.parametrize("substitute", [False, True])
async def test_missing_blob_is_a_gap_but_unsolicited_objects_fail_closed(
    remote: Remote, tmp_path: Path, substitute: bool
) -> None:
    def partial(request: httpx2.Request) -> httpx2.Response:
        if not remote.fetches:
            return remote.serve(request)
        # Omit one want or deliver a different blob instead. Neither case may
        # trigger another request to fill the gap.
        omitted = f"0032want {remote.entries['binary']['sha']}\n".encode()
        hidden = f"0032want {remote.entries['private/hidden']['sha']}\n".encode()
        data = request.content.replace(omitted, hidden if substitute else b"")
        return httpx2.Response(
            200,
            content=git(
                remote.source, "upload-pack", "--stateless-rpc", ".", data=data
            ),
        )

    operation = snapshot(
        NAME,
        HEAD,
        rules=RULES,
        clone_dir=tmp_path / "clone",
        transport=httpx2.MockTransport(partial),
    )
    if substitute:
        with pytest.raises(ValueError, match="Unexpected objects"):
            await operation
    else:
        paths = inventory(await operation).files
        assert paths[0].path == "binary" and paths[0].disposition == "unavailable"
        assert paths[-1].disposition == "eligible"


@pytest.mark.parametrize("change", ["sha", "size", "memory", "wire"])
async def test_reject_inconsistent_or_over_budget_pack(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    if change == "sha":
        remote.entries["src/run #1"]["sha"] = remote.entries["private/hidden"]["sha"]
        error, fetches = "pinned inventory", 1
    elif change == "size":
        remote.entries["src/run #1"]["size"] = 1
        error, fetches = "pinned Git blob", 2
    elif change == "memory":
        monkeypatch.setattr(clone, "MAX_SNAPSHOT_BYTES", 1)
        error, fetches = "memory limit", 0
    else:
        monkeypatch.setattr(clone, "_BLOB_WIRE_BYTES", 1)
        error, fetches = "byte limit", 2
    with pytest.raises(
        SnapshotLimit if change in ("memory", "wire") else ValueError, match=error
    ):
        await snapshot(
            NAME,
            HEAD,
            rules=RULES,
            clone_dir=tmp_path / "clone",
            transport=httpx2.MockTransport(remote.serve),
        )
    assert len(remote.fetches) == fetches


async def test_cancel_before_blob_transfer(remote: Remote, tmp_path: Path) -> None:
    started = asyncio.Event()

    async def hold(request: httpx2.Request) -> httpx2.Response:
        if remote.fetches:
            started.set()
            await asyncio.Future[None]()
        return remote.serve(request)

    task = asyncio.create_task(
        snapshot(
            NAME,
            HEAD,
            rules=RULES,
            clone_dir=tmp_path / "clone",
            transport=httpx2.MockTransport(hold),
        )
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(remote.fetches) == 1
