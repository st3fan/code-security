"""Local project settings and ownership of historical runs."""

import asyncio
import os
from pathlib import Path
from typing import Annotated, Literal, Self

import httpx2
from bson import ObjectId
from pydantic import Field, InstanceOf, TypeAdapter, model_validator
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.errors import DuplicateKeyError

from codesec import snapshot
from codesec.domain import RepositoryName, Scan, ScanRef, ScanRequest, ScanValue
from codesec.file_rules import FilePattern, FileRules
from codesec.projects import CATALOG
from codesec.storage import _VERSION, Database, Record, _parse_scan, _payload, _scan_row

DEFAULTS = Path(__file__).with_name("projects.json")
type Slug = Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=63)]
type Nonblank = Annotated[str, Field(pattern=r"\S")]


class RepositorySettings(ScanValue):
    repository: RepositoryName
    branch: Nonblank | None = None
    mode: Literal["scan", "context"] = "scan"
    include: tuple[FilePattern, ...] = ()
    exclude: tuple[FilePattern, ...] = ()


class ProjectRepository(RepositorySettings):
    repository_id: int = Field(strict=True, gt=0)

    @property
    def rules(self) -> FileRules:
        return FileRules(include=self.include, exclude=self.exclude)


class ProjectSettings[R: RepositorySettings](ScanValue):
    slug: Slug
    name: Nonblank
    repositories: tuple[R, ...]
    threat_model: str | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def check_repositories(self) -> Self:
        repos = self.repositories
        if not any(r.mode == "scan" for r in repos):
            raise ValueError("A project needs at least one primary repository")
        if len({r.repository.lower() for r in repos}) != len(repos):
            raise ValueError("Duplicate project repository")
        return self


class Project(ProjectSettings[ProjectRepository]):
    @model_validator(mode="after")
    def check_ids(self) -> Self:
        if len({r.repository_id for r in self.repositories}) != len(self.repositories):
            raise ValueError("Duplicate project repository")
        return self


class SavedProject(Project):
    id: InstanceOf[ObjectId]
    revision: int = Field(strict=True, gt=0)
    archived: bool = Field(strict=True)

    @property
    def primary(self) -> ProjectRepository:
        return next(r for r in self.repositories if r.mode == "scan")

    def run_filter(self) -> Record:
        owned = {"projectId": self.id}
        original = CATALOG.get(self.slug)
        if not original:
            return owned
        return {
            "$or": [
                owned,
                {
                    "projectId": {"$exists": False},
                    "request.repository.name": original.repository.name,
                },
            ]
        }


def record(project: Project) -> Record:
    return {
        "_id": ObjectId(),
        "storageVersion": _VERSION,
        "revision": 1,
        "archived": False,
        **project.model_dump(),
    }


def saved(row: Record) -> SavedProject:
    return SavedProject.model_validate({"id": row["_id"], **_payload(row)})


async def find(db: Database, slug: str) -> SavedProject | None:
    row = await db.projects.find_one({"slug": slug})
    return saved(row) if row else None


class InvalidRepository(Exception):
    pass


class GitHubUnavailable(Exception):
    pass


class Draft(ProjectSettings[RepositorySettings]):
    name: Nonblank = Field(max_length=160)
    repositories: tuple[RepositorySettings, ...] = Field(max_length=32)
    threat_model: str | None = Field(max_length=100_000, repr=False)

    async def resolve(self, previous: SavedProject | None = None) -> Project:
        known = (
            {r.repository.lower(): r.repository_id for r in previous.repositories}
            if previous
            else {}
        )
        resolved: list[ProjectRepository] = []
        try:
            async with asyncio.timeout(25):
                for i, repo in enumerate(self.repositories):
                    field = f"repositories.{i}.repository"
                    try:
                        name, identity = await snapshot.public_branch(
                            repo.repository, repo.branch
                        )
                    except ValueError:
                        raise InvalidRepository(
                            f"{field}: Check the public GitHub repository and branch."
                        ) from None
                    if known.get(name.lower(), identity) != identity:
                        raise InvalidRepository(
                            f"{field}: The GitHub repository identity changed."
                        )
                    if any(r.repository_id == identity for r in resolved):
                        raise InvalidRepository(
                            f"{field}: This repository appears twice."
                        )
                    resolved.append(
                        ProjectRepository(
                            repository=name,
                            repository_id=identity,
                            branch=repo.branch,
                            mode=repo.mode,
                            include=repo.include,
                            exclude=repo.exclude,
                        )
                    )
        except httpx2.HTTPError, TimeoutError:
            raise GitHubUnavailable from None
        return Project(
            slug=self.slug,
            name=self.name,
            repositories=tuple(resolved),
            threat_model=self.threat_model or None,
        )


async def identity(db: Database, slug: str) -> ObjectId | None:
    row = await db.projects.find_one({"slug": slug}, {"_id": 1})
    if not row:
        return None
    if not isinstance(row["_id"], ObjectId):
        raise TypeError("Invalid project identity")
    return row["_id"]


def owner_filter(row: Record, scan: Scan, slug: str | None = None) -> Record | None:
    owner = row.get("projectId")
    if "projectId" not in row:
        if not isinstance(scan.request, ScanRequest):
            return None
        original = next(
            (
                key
                for key, pin in CATALOG.items()
                if pin.repository.name == scan.request.repository.name
            ),
            None,
        )
        if original is None or (slug is not None and original != slug):
            return None
        query: Record = {"slug": original}
    else:
        if owner is None:
            return None
        query = {"_id": owner}
        if slug is not None:
            query["slug"] = slug
    return query


async def visible_scan(db: Database, ref: ScanRef, slug: str | None) -> Scan:
    row = await _scan_row(db, ref)
    scan = _parse_scan(row.copy())
    query = owner_filter(row, scan, slug)
    if not query or not await db.projects.find_one(query, {"_id": 1}):
        raise LookupError("Unknown project")
    return scan


async def initialize(db: Database, path: Path = DEFAULTS) -> None:
    await db.projects.create_index("slug", unique=True)
    await db.runs.create_index([("projectId", 1), ("requestedAt", -1), ("_id", -1)])
    await db.runs.create_index([("finishedAt", -1), ("_id", -1)])
    # Both the queue viewer and the worker poll active scans, never the full history.
    await db.runs.create_index(
        [("state", 1), ("requestedAt", 1), ("_id", 1)],
        partialFilterExpression={"state": {"$in": ["queued", "running"]}},
    )
    if os.getenv("CODESEC_EXAMPLE_PROJECTS") != "1":
        return

    async def seed(session: AsyncClientSession) -> None:
        if await db.projects.find_one({}, {"_id": 1}, session=session):
            return
        projects = TypeAdapter(list[Project]).validate_json(path.read_bytes())
        if not projects or len({p.slug for p in projects}) != len(projects):
            raise ValueError("Expected distinct project slugs in projects.json")
        await db.projects.insert_many([record(p) for p in projects], session=session)

    async with db.client.start_session() as session:
        try:
            await session.with_transaction(seed)
        except DuplicateKeyError:
            # A concurrent startup committed the entire seed first.
            if not await db.projects.find_one({}, {"_id": 1}):
                raise
