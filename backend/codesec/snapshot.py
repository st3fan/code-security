"""Bounded, public GitHub reads. Never materialize a working tree."""

import asyncio
import os
import re
from dataclasses import dataclass, field
from hashlib import sha1
from pathlib import Path
from typing import Literal
from urllib.parse import quote

import httpx2
from pydantic import (
    BaseModel,
    Field,
    PositiveInt,
    StrictBool,
    TypeAdapter,
    ValidationError,
    field_validator,
)

from codesec.content import SAMPLE_BYTES, BinaryKind, classify_content
from codesec.domain import GitId, Repository, RepositoryName, ScanValue
from codesec.file_rules import FileRules

MAX_BYTES = 4 * 1024 * 1024
MAX_READS = 128
MAX_TREE_ENTRIES = 10_000
# Retained blobs across batches and readable repositories, not a larger batch.
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


class Pin(ScanValue):
    repository: Repository
    repository_id: PositiveInt
    tree: GitId


class BranchHead(ScanValue):
    repository_id: PositiveInt
    branch: str | None = None


class RepositoryUnavailable(ValueError):
    """Public access or the expected repository identity could not be confirmed."""


class SnapshotLimit(ValueError):
    """Acquisition must stop, not fall back to a partial approval."""


class _Metadata(BaseModel):
    id: PositiveInt
    full_name: RepositoryName
    visibility: Literal["public"]
    private: StrictBool
    default_branch: str | None = None


class _Branch(BaseModel):
    name: str


class _Object(BaseModel):
    sha: GitId


class _CommitData(BaseModel):
    tree: _Object


class _Commit(_Object):
    commit: _CommitData


class _Comparison(BaseModel):
    status: Literal["ahead"]
    base_commit: _Object
    merge_base_commit: _Object
    commits: list[_Object]


async def descendant(
    prior: Pin, current: Pin, transport: httpx2.AsyncBaseTransport | None
) -> bool:
    """Require the original commit as merge base, not just the same branch name."""
    if prior.repository_id != current.repository_id:
        return False
    if prior == current:
        return True
    name = current.repository.name
    base = f"https://api.github.com/repos/{name}"
    old, new = prior.repository.commit, current.repository.commit
    try:
        async with _client(transport) as client:
            if (await _metadata(client, base, name)).id != current.repository_id:
                return False
            data = await _get(client, f"{base}/compare/{old}...{new}", MAX_BYTES)
            comparison = _Comparison.model_validate_json(data, strict=True)
    except httpx2.HTTPError, ValueError:
        return False
    return (
        comparison.base_commit.sha == comparison.merge_base_commit.sha == old
        and bool(comparison.commits)
        and comparison.commits[-1].sha == new
    )


class Entry(_Object, frozen=True):
    path: str
    mode: Literal["040000", "100644", "100755", "120000", "160000"]
    size: int | None = Field(default=None, ge=0)

    @field_validator("path")
    @classmethod
    def relative(cls, path: str) -> str:
        if any(p in ("", ".", "..") for p in path.split("/")) or "\0" in path:
            raise ValueError("Expected a relative Git path")
        return path


class _Tree(_Object):
    truncated: Literal[False]
    tree: tuple[Entry, ...] = Field(max_length=MAX_TREE_ENTRIES)


@dataclass(frozen=True)
class File:
    entry: Entry
    data: bytes | None = field(repr=False)
    exclusion: BinaryKind | None = None
    deferred: Literal["requests", "bytes"] | None = None

    def __post_init__(self) -> None:
        if self.deferred and (self.data is not None or self.exclusion):
            raise ValueError("A deferred file cannot supply content or an exclusion")
        if self.data is not None:
            if self.exclusion is not None:
                raise ValueError("An excluded prefix cannot supply file content")
            size = len(self.data)
            digest = sha1(f"blob {size}\0".encode() + self.data, usedforsecurity=False)
            if size != self.entry.size or digest.hexdigest() != self.entry.sha:
                raise ValueError("File does not match the pinned Git blob")


@dataclass(frozen=True)
class Snapshot:
    pin: Pin
    files: tuple[File, ...]
    resumed: bool = False
    rules: FileRules = field(default_factory=FileRules)
    branch: str | None = None

    @property
    def deferred(self) -> int:
        return sum(f.deferred is not None for f in self.files)

    def _check_size(self, retained: int = 0) -> int:
        total = retained + sum(len(f.data) for f in self.files if f.data)
        if total > MAX_SNAPSHOT_BYTES:
            raise SnapshotLimit("Source exceeds the snapshot memory limit")
        return total

    def require_complete(self, retained: int = 0) -> int:
        """Check the approval and account for the blobs the worker must hold."""
        if self.deferred:
            raise SnapshotLimit(
                "Cannot approve a complete snapshot with deferred files"
            )
        return self._check_size(retained)


def _client(transport: httpx2.AsyncBaseTransport | None) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        headers={"Accept-Encoding": "identity"},
        timeout=10,
    )


class _InvalidToken(ValueError):
    pass


async def _get(client: httpx2.AsyncClient, url: str, limit: int) -> bytes:
    # The same client also reads raw files, which must remain anonymous.
    token = (
        os.getenv("CODESEC_GITHUB_TOKEN")
        if url.startswith("https://api.github.com/repos/")
        else None
    )
    if token and not re.fullmatch(r"[!-~]+", token):
        raise _InvalidToken("Invalid GitHub token format")
    if token and token in url:
        raise ValueError("GitHub URL contains credentials")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with client.stream("GET", url, headers=headers) as response:
        if not response.is_success:
            response.request.headers.pop("Authorization", None)
        response.raise_for_status()
        if response.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Unexpected response encoding")
        data = bytearray()
        async for chunk in response.aiter_bytes():
            if len(data) + len(chunk) > limit:
                raise ValueError("GitHub response exceeds the size limit")
            data.extend(chunk)
        if token and token.encode() in data:
            raise ValueError("GitHub response contains credentials")
        return bytes(data)


async def _metadata(
    client: httpx2.AsyncClient, base: str, name: str, expected_id: int | None = None
) -> _Metadata:
    try:
        meta = _Metadata.model_validate_json(
            await _get(client, base, 65536), strict=True
        )
    except httpx2.HTTPStatusError as exc:
        if expected_id is not None and (
            exc.response.is_redirect or exc.response.status_code in (401, 403, 404, 410)
        ):
            raise RepositoryUnavailable("Cannot verify public repository") from None
        raise
    except ValidationError:
        raise RepositoryUnavailable("Cannot verify public repository") from None
    if (
        meta.private
        or meta.full_name.lower() != name.lower()
        or (expected_id is not None and meta.id != expected_id)
    ):
        raise RepositoryUnavailable("Repository identity changed")
    return meta


async def verify_public(pin: Pin, transport: httpx2.AsyncBaseTransport | None) -> None:
    name = pin.repository.name
    async with _client(transport) as client:
        await _metadata(
            client, f"https://api.github.com/repos/{name}", name, pin.repository_id
        )


def _checked_branch(branch: str | None) -> str:
    if (
        not isinstance(branch, str)
        or len(branch.encode()) > 255
        or branch in ("@", "HEAD")
        or branch.startswith("-")
        or branch.endswith(".")
        or ".." in branch
        or "@{" in branch
        or re.search(r"[\x00-\x20\x7f~^:?*\[\\]", branch)
        or any(
            not part or part.startswith(".") or part.endswith(".lock")
            for part in branch.split("/")
        )
    ):
        raise ValueError("Invalid GitHub branch")
    return branch


async def public_branch(
    name: str,
    branch: str | None,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> tuple[str, int]:
    """Verify a public repository and an exact branch without resolving a commit."""
    try:
        name = TypeAdapter(RepositoryName).validate_python(name, strict=True)
        if len(name) > 255:
            raise ValueError("Invalid GitHub repository name")
        if branch is not None:
            _checked_branch(branch)
        base = f"https://api.github.com/repos/{name}"
        async with asyncio.timeout(20), _client(transport) as client:
            meta = await _metadata(client, base, name)
            if branch is None:
                branch = _checked_branch(meta.default_branch)
            url = f"{base}/branches/{quote(branch, safe='')}"
            result = _Branch.model_validate_json(await _get(client, url, 65536))
            if result.name != branch:
                raise ValueError("GitHub did not return the requested branch")
            return meta.full_name, meta.id
    except ValidationError:
        raise ValueError("Invalid GitHub repository or branch") from None
    except _InvalidToken as exc:
        raise httpx2.HTTPError(str(exc)) from None
    except httpx2.HTTPStatusError as exc:
        response = exc.response
        status = response.status_code
        if status == 403 and (
            response.headers.get("x-ratelimit-remaining") == "0"
            or "retry-after" in response.headers
        ):
            raise
        if response.is_redirect or status in (400, 403, 404, 409, 410, 422, 451):
            raise ValueError("Inaccessible GitHub repository or branch") from None
        raise
    except httpx2.RequestError as exc:
        exc.request.headers.pop("Authorization", None)
        raise


async def _blob(client: httpx2.AsyncClient, url: str, entry: Entry, limit: int) -> File:
    # Stream once when the blob fits. Otherwise request only a classification sample.
    sample_only = limit != entry.size
    headers = {"Range": f"bytes=0-{limit - 1}"} if sample_only else {}
    async with client.stream("GET", url, headers=headers) as response:
        response.raise_for_status()
        if response.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Unexpected response encoding")
        if response.status_code == 206 and (
            not sample_only
            or response.headers.get("content-range")
            != f"bytes 0-{limit - 1}/{entry.size}"
        ):
            raise ValueError("Unexpected GitHub byte range")
        data = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=SAMPLE_BYTES):
            if len(data) + len(chunk) > limit:
                raise ValueError("GitHub response exceeds the size limit")
            data.extend(chunk)
            if len(data) == SAMPLE_BYTES and entry.size != SAMPLE_BYTES:
                kind = classify_content(chunk, partial=True)
                if kind not in ("eligible", "non-utf8"):
                    return File(entry, None, kind)
                if sample_only:
                    # A server ignoring Range must not turn this into a full read.
                    return File(entry, None)
        return File(entry, None if sample_only else bytes(data))


async def _files(
    client: httpx2.AsyncClient,
    pin: Pin,
    tree: _Tree,
    rules: FileRules,
    resume: Snapshot | None,
) -> tuple[File, ...]:
    entries = {e.path: e for e in tree.tree if e.mode != "040000"}
    previous = {f.entry.path: f for f in resume.files} if resume else {}
    if resume and entries != {path: f.entry for path, f in previous.items()}:
        raise ValueError("Pinned file inventory changed between batches")
    repo = pin.repository
    base = f"https://raw.githubusercontent.com/{repo.name}/{repo.commit}"
    files: list[File] = []
    remaining = MAX_BYTES
    reads = 0
    # Read smaller files first, before spending remaining requests on oversized probes.
    for entry in sorted(entries.values(), key=lambda e: (e.size or 0, e.path)):
        if not rules.selects(entry.path):
            files.append(File(entry, None))
            continue
        prior = previous.get(entry.path)
        if prior and not prior.deferred:
            files.append(prior)
            continue
        file = File(entry, None)
        if entry.mode in ("100644", "100755") and entry.size is not None:
            if reads >= MAX_READS or min(entry.size, SAMPLE_BYTES) > remaining:
                reason = "requests" if reads >= MAX_READS else "bytes"
                files.append(File(entry, None, deferred=reason))
                continue
            limit = entry.size if entry.size <= remaining else SAMPLE_BYTES
            remaining -= limit
            reads += 1
            try:
                file = await _blob(client, f"{base}/{quote(entry.path)}", entry, limit)
                if file.exclusion:
                    remaining += limit - SAMPLE_BYTES
                elif limit < entry.size <= MAX_BYTES:
                    # A probe is not a verified blob. Retry it in a fresh batch.
                    file = File(entry, None, deferred="bytes")
            except httpx2.HTTPError:
                # Missing files stay in the tree so planning can account for them.
                pass
        files.append(file)
    return tuple(sorted(files, key=lambda f: f.entry.path))


async def snapshot(
    name: str,
    revision: str | Pin | BranchHead,
    *,
    rules: FileRules | None = None,
    resume: Snapshot | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    complete: bool = False,
    clone_dir: Path | None = None,
) -> Snapshot:
    """Read HTTP batches, or acquire a complete V3 clone in a fresh workspace path."""
    if clone_dir is not None and resume is not None:
        raise ValueError("A local clone must start from a fresh pin, not a batch")
    if resume and revision != resume.pin:
        raise ValueError("Continuation requires the original pin")
    if rules is None:
        rules = resume.rules if resume else FileRules()
    elif resume and rules != resume.rules:
        raise ValueError("Continuation requires the original file rules")
    name = TypeAdapter(RepositoryName).validate_python(name)
    async with _client(transport) as client:
        while True:
            result = await _batch(client, name, revision, rules, resume, clone_dir)
            if not complete:
                return result
            result._check_size()
            pending = result.deferred
            if not pending:
                return result
            if resume and pending >= resume.deferred:
                raise SnapshotLimit("Snapshot limits prevent further progress")
            revision, resume = result.pin, result


async def _batch(
    client: httpx2.AsyncClient,
    name: str,
    revision: str | Pin | BranchHead,
    rules: FileRules,
    resume: Snapshot | None,
    clone_dir: Path | None,
) -> Snapshot:
    base = f"https://api.github.com/repos/{name}"
    async with asyncio.timeout(60):
        meta = await _metadata(
            client,
            base,
            name,
            None if isinstance(revision, str) else revision.repository_id,
        )
        branch = None
        if isinstance(revision, BranchHead):
            if name != meta.full_name:
                raise RepositoryUnavailable("Canonical repository name changed")
            branch = _checked_branch(
                meta.default_branch if revision.branch is None else revision.branch
            )
            ref = f"heads/{branch}"
        else:
            ref = revision.repository.commit if isinstance(revision, Pin) else revision
        if (
            not ref
            or (branch is None and len(ref) > 255)
            or any(s in ("", ".", "..") for s in ref.split("/"))
        ):
            raise ValueError("Invalid revision")
        commit = _Commit.model_validate_json(
            await _get(client, f"{base}/commits/{quote(ref, safe='')}", 2 * 1024 * 1024)
        )
        pin = Pin(
            repository=Repository(name=name, commit=commit.sha),
            repository_id=meta.id,
            tree=commit.commit.tree.sha,
        )
        if (isinstance(revision, Pin) and revision != pin) or (
            re.fullmatch("[0-9a-fA-F]{40}", ref) and ref.lower() != commit.sha
        ):
            raise ValueError("GitHub did not return the pinned revision")
        tree = _Tree.model_validate_json(
            await _get(client, f"{base}/git/trees/{pin.tree}?recursive=1", MAX_BYTES)
        )
        if tree.sha != pin.tree or len({e.path for e in tree.tree}) != len(tree.tree):
            raise ValueError("Inconsistent Git tree")
        if clone_dir is None:
            files = await _files(client, pin, tree, rules, resume)
        else:
            from codesec.clone import clone_files

            files = await clone_files(client, clone_dir, pin, tree.tree, rules)
        return Snapshot(
            pin,
            files,
            resumed=resume is not None,
            rules=rules,
            branch=resume.branch if resume else branch,
        )
