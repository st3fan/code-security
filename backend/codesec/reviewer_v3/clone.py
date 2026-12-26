"""Anonymous, shallow Git acquisition. Never give Git a remote or a worktree.

Git fetch silently falls back to unfiltered packs on some servers. Speak the
small stateless fetch subset of Git protocol v2 directly, so we can require
filter support *before* sending a want and bound both packs before writing.
Git itself indexes and checks the packs, resolves trees and reads local objects.
"""

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import suppress
from pathlib import Path

import httpx2

from codesec.file_rules import FileRules
from codesec.snapshot import (
    MAX_BYTES,
    MAX_SNAPSHOT_BYTES,
    Entry,
    File,
    Pin,
    SnapshotLimit,
)

# Two self-contained packs plus their indexes (bounded by the tree entry count).
_TREE_WIRE_BYTES = 2 * MAX_BYTES
_BLOB_WIRE_BYTES = MAX_SNAPSHOT_BYTES + MAX_BYTES


async def _git(
    directory: Path, *args: str, data: bytes = b"", limit: int = MAX_BYTES
) -> bytes:
    process = await asyncio.create_subprocess_exec(
        "git",
        "-c",
        f"core.hooksPath={os.devnull}",
        *args,
        cwd=directory,
        env={
            "PATH": os.defpath,
            "GIT_DIR": ".",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        },
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    assert process.stdin and process.stdout
    try:
        process.stdin.write(data)
        process.stdin.close()
        output = bytearray()
        while chunk := await process.stdout.read(65536):
            if len(output) + len(chunk) > limit:
                raise SnapshotLimit("Local Git output exceeds the byte limit")
            output.extend(chunk)
        if await process.wait():
            raise ValueError("Cannot verify local Git objects")
        return bytes(output)
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.communicate()


async def _packets(
    client: httpx2.AsyncClient, base: str, request: bytes | None, limit: int
) -> AsyncIterator[bytes]:
    """Decode bounded pkt-lines; preserve section delimiters, require a flush."""
    headers = {"Git-Protocol": "version=2"}
    if request is None:
        method, endpoint = "GET", "/info/refs?service=git-upload-pack"
    else:
        method, endpoint = "POST", "/git-upload-pack"
        headers["Content-Type"] = "application/x-git-upload-pack-request"
    client.cookies.clear()
    async with client.stream(
        method, base + endpoint, headers=headers, content=request
    ) as response:
        response.raise_for_status()
        if response.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Unexpected Git response encoding")
        buffer = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=65536):
            limit -= len(chunk)
            if limit < 0:
                raise SnapshotLimit("Git transfer exceeds the byte limit")
            if request is None:
                # GitHub may prepend the smart HTTP service banner and its flush
                # to the v2 advertisement (bounded to this single 64 KiB chunk).
                chunk = chunk.removeprefix(b"001e# service=git-upload-pack\n0000")
            buffer.extend(chunk)
            while len(buffer) >= 4 and buffer[:4] != b"0000":
                size = int(buffer[:4], 16)
                if size == 1:
                    size = 4
                elif not 5 <= size <= 65520:
                    raise ValueError("Invalid Git packet length")
                if len(buffer) < size:
                    break
                yield bytes(buffer[4:size])
                del buffer[:size]
        if buffer != b"0000":
            raise ValueError("Invalid Git packet stream")


def _packet(line: str) -> bytes:
    return f"{len(line) + 5:04x}{line}\n".encode("ascii")


async def _fetch(
    client: httpx2.AsyncClient,
    base: str,
    directory: Path,
    wants: list[str],
    *,
    trees: bool,
    max_objects: int,
) -> None:
    request = _packet("command=fetch") + b"0001" + _packet("no-progress")
    if trees:
        request += _packet("deepen 1") + _packet("filter blob:none")
    request += b"".join(_packet(f"want {oid}") for oid in wants)
    request += _packet("done") + b"0000"
    limit = _TREE_WIRE_BYTES if trees else _BLOB_WIRE_BYTES
    pack = bytearray()
    started = False
    async for packet in _packets(client, base, request, limit):
        if not started:
            packet = packet.removesuffix(b"\n")
            if packet == b"packfile":
                started = True
            elif not trees or packet not in (
                b"shallow-info",
                f"shallow {wants[0]}".encode(),
                b"",
            ):
                raise ValueError("Unexpected Git fetch response")
        elif packet.startswith(b"\x01"):
            pack.extend(packet[1:])
        elif not packet.startswith(b"\x02"):
            raise ValueError("Git pack transfer failed")
    if not pack.startswith(b"PACK") or int.from_bytes(pack[8:12]) > max_objects:
        raise ValueError("Unexpected Git pack contents")
    # No thin packs, unpack-objects, checkout, filters, or fetching missing bases.
    await _git(directory, "index-pack", "--stdin", "--threads=1", data=bytes(pack))


async def _check_tree(directory: Path, pin: Pin, entries: tuple[Entry, ...]) -> None:
    commit = pin.repository.commit
    root = await _git(directory, "rev-parse", f"{commit}^{{tree}}")
    if root.strip() != pin.tree.encode():
        raise ValueError("Local commit does not match the pinned tree")
    listing = await _git(directory, "ls-tree", "-rtz", commit)
    expected: set[bytes] = set()
    for entry in entries:
        kind = {"040000": "tree", "160000": "commit"}.get(entry.mode, "blob")
        expected.add(f"{entry.mode} {kind} {entry.sha}\t{entry.path}".encode())
    records = listing.split(b"\0")[:-1]
    if len(records) != len(entries) or set(records) != expected:
        raise ValueError("Local tree does not match the pinned inventory")


async def _read_blobs(directory: Path, wants: list[str]) -> dict[str, bytes]:
    output = await _git(
        directory,
        "cat-file",
        "--batch",
        data="".join(f"{oid}\n" for oid in wants).encode(),
        limit=MAX_SNAPSHOT_BYTES + 64 * len(wants),
    )
    blobs: dict[str, bytes] = {}
    position = 0
    for oid in wants:
        end = output.index(b"\n", position)
        header = output[position:end].decode()
        position = end + 1
        if header == f"{oid} missing":
            continue
        actual, kind, size = header.split()
        if actual != oid or kind != "blob":
            raise ValueError("Unexpected Git blob")
        end = position + int(size)
        blobs[oid] = output[position:end]
        position = end + 1
    return blobs


async def clone_files(
    client: httpx2.AsyncClient,
    directory: Path,
    pin: Pin,
    entries: tuple[Entry, ...],
    rules: FileRules,
) -> tuple[File, ...]:
    files = sorted((e for e in entries if e.mode != "040000"), key=lambda e: e.path)
    selected = {
        e.path: e
        for e in files
        if e.mode in ("100644", "100755")
        and e.size is not None
        and e.size <= MAX_BYTES
        and rules.selects(e.path)
    }
    if sum(e.size or 0 for e in selected.values()) > MAX_SNAPSHOT_BYTES:
        raise SnapshotLimit("Source exceeds the snapshot memory limit")

    base = f"https://github.com/{pin.repository.name}.git"
    capabilities = [
        p.removesuffix(b"\n") async for p in _packets(client, base, None, 65536)
    ]
    if capabilities[:1] != [b"version 2"] or not any(
        p.startswith(b"fetch=") and {b"shallow", b"filter"} <= set(p[6:].split())
        for p in capabilities
    ):
        raise ValueError("Git server does not support shallow filtered acquisition")

    directory.mkdir(mode=0o700)
    await _git(directory, "init", "--bare", "--template=")
    commit = pin.repository.commit
    trees = {pin.tree, *(e.sha for e in entries if e.mode == "040000")}
    await _fetch(
        client, base, directory, [commit], trees=True, max_objects=1 + len(trees)
    )
    (directory / "shallow").write_text(f"{commit}\n")
    await _check_tree(directory, pin, entries)
    await _git(directory, "update-ref", "--no-deref", "HEAD", commit)

    wants = sorted({e.sha for e in selected.values()})
    blobs: dict[str, bytes] = {}
    if wants:
        await _fetch(
            client, base, directory, wants, trees=False, max_objects=len(wants)
        )
        blobs = await _read_blobs(directory, wants)
    # A missing requested object is an inventory gap. An unsolicited object
    # (even in place of a missing one) means we cannot trust the filtered clone.
    objects = await _git(
        directory, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"
    )
    if set(objects.decode().splitlines()) != {commit, *trees, *blobs}:
        raise ValueError("Unexpected objects in filtered Git clone")
    return tuple(
        File(e, blobs.get(e.sha) if e.path in selected else None) for e in files
    )
