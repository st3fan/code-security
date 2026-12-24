"""Bounded, public GitHub reads. Never materialize a working tree."""

import asyncio
import os
import re
from dataclasses import dataclass, field
from hashlib import sha1
from typing import Literal
from urllib.parse import quote

import httpx2
from pydantic import BaseModel, Field, PositiveInt, TypeAdapter, field_validator

from codesec.content import SAMPLE_BYTES, BinaryKind, classify_content
from codesec.domain import GitId, Repository, RepositoryName, ScanValue
from codesec.file_rules import FileRules

MAX_BYTES = 4 * 1024 * 1024
MAX_READS = 128


class Pin(ScanValue):
    repository: Repository
    repository_id: PositiveInt
    tree: GitId


class DefaultBranch(ScanValue):
    repository_id: PositiveInt


class _Metadata(BaseModel):
    id: PositiveInt
    full_name: RepositoryName
    visibility: Literal["public"]
    private: Literal[False]
    default_branch: str | None = None


class _Object(BaseModel):
    sha: GitId


class _CommitData(BaseModel):
    tree: _Object


class _Commit(_Object):
    commit: _CommitData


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
    tree: tuple[Entry, ...] = Field(max_length=10000)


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


async def _get(client: httpx2.AsyncClient, url: str, limit: int) -> bytes:
    # The same client also reads raw files, which must remain anonymous.
    token = (
        os.getenv("CODESEC_GITHUB_TOKEN")
        if url.startswith("https://api.github.com/repos/")
        else None
    )
    if token and not re.fullmatch(r"[!-~]+", token):
        raise ValueError("Invalid GitHub token format")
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
    if tree.sha != pin.tree or len({e.path for e in tree.tree}) != len(tree.tree):
        raise ValueError("Inconsistent Git tree")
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
    revision: str | Pin | DefaultBranch,
    *,
    rules: FileRules | None = None,
    resume: Snapshot | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> Snapshot:
    """Read one bounded batch. Only an explicit resume advances beyond the first."""
    if resume and revision != resume.pin:
        raise ValueError("Continuation requires the original pin")
    if rules is None:
        rules = resume.rules if resume else FileRules()
    elif resume and rules != resume.rules:
        raise ValueError("Continuation requires the original file rules")
    name = TypeAdapter(RepositoryName).validate_python(name)
    base = f"https://api.github.com/repos/{name}"
    async with (
        asyncio.timeout(60),
        httpx2.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
            timeout=10,
        ) as client,
    ):
        meta = _Metadata.model_validate_json(await _get(client, base, 65536))
        if meta.full_name.lower() != name.lower() or (
            not isinstance(revision, str) and revision.repository_id != meta.id
        ):
            raise ValueError("Repository identity changed")
        if isinstance(revision, DefaultBranch):
            if not meta.default_branch:
                raise ValueError("Missing default branch")
            ref = f"heads/{meta.default_branch}"
        else:
            ref = revision.repository.commit if isinstance(revision, Pin) else revision
        if (
            not ref
            or len(ref) > 255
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
        files = await _files(client, pin, tree, rules, resume)
        return Snapshot(pin, files, resumed=resume is not None, rules=rules)
