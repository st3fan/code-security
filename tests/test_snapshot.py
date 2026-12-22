import subprocess
from collections.abc import AsyncIterator
from pathlib import Path

import httpx2
import pytest

from codesec.domain import Repository
from codesec.inventory import inventory
from codesec.snapshot import MAX_BYTES, Pin, snapshot
from examples.inventory import regular

pytestmark = pytest.mark.asyncio
NAME = "demo/orders"
META = {"id": 7, "full_name": NAME, "visibility": "public", "private": False}
TOKEN = "test-public-read-token"


@pytest.fixture(autouse=True)
def anonymous(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODESEC_GITHUB_TOKEN", raising=False)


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
