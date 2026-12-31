"""Freeze a project at confirmation and verify the same sources on replay."""

from contextlib import nullcontext
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal, Self

import httpx2
from bson import ObjectId
from pydantic import Field, InstanceOf, PositiveInt, model_validator
from pymongo.asynchronous.client_session import AsyncClientSession

from codesec.catalog import SavedProvider
from codesec.domain import (
    CURRENT_SEVERITY_SCALE,
    Identifier,
    ModelSelection,
    ProjectRequest,
    ProviderTarget,
    ReasoningEffort,
    ScanConfig,
    ScanRef,
    ScanValue,
    SeverityScale,
    supported_model,
)
from codesec.inventory import Inventory, inventory
from codesec.pricing import rate_label
from codesec.project_catalog import ProjectRepository, SavedProject, Slug
from codesec.projects import (
    CombinedPlan,
    CweModel,
    Job,
    ProjectJob,
    reading_policy,
    whole_repository_plan,
)
from codesec.review_contract import EngineRoute
from codesec.reviewer_v2.conversation import ROUTE, Policy
from codesec.reviewer_v3.session import ROUTE as V3
from codesec.reviewer_v4 import ROUTE as V4
from codesec.reviewer_v4.context import Context
from codesec.reviewer_v5 import ROUTE as V5
from codesec.snapshot import (
    BranchHead,
    Pin,
    RepositoryUnavailable,
    Snapshot,
    SnapshotLimit,
    snapshot,
)
from codesec.storage import _VERSION, Database, _payload
from codesec.workspace import workspace


class ProjectChanged(Exception):
    pass


class RepositoryPlan(ScanValue):
    source: ProjectRepository
    branch: str | None = None
    pin: Pin | None = None
    inventory_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    problem: Literal["access-or-identity", "unavailable", "no-source"] | None = None

    @model_validator(mode="after")
    def check_pin(self) -> Self:
        if self.pin is None:
            if (
                self.problem not in ("access-or-identity", "unavailable")
                or self.branch
                or self.inventory_digest
            ):
                raise ValueError("Expected an explicit repository failure")
        elif (
            self.pin.repository_id != self.source.repository_id
            or self.pin.repository.name != self.source.repository
            or not self.branch
            or self.source.branch not in (None, self.branch)
            or not self.inventory_digest
            or self.problem not in (None, "no-source")
        ):
            raise ValueError("Inconsistent repository pin")
        return self

    def check_inventory(self, files: Inventory) -> None:
        if (
            files.pin != self.pin
            or files.rules != self.source.rules
            or files.digest != self.inventory_digest
        ):
            raise ValueError("Repository inventory differs from approval")

    async def reopen(
        self,
        transport: httpx2.AsyncBaseTransport | None = None,
        *,
        complete: bool = False,
        clone_dir: Path | None = None,
    ) -> Snapshot:
        """Never consult a branch, reuse cached source or fall back to a smaller set."""
        if not self.pin or self.problem:
            raise ValueError("Repository was not ready at confirmation")
        tree = await snapshot(
            self.source.repository,
            self.pin,
            rules=self.source.rules,
            transport=transport,
            complete=complete,
            clone_dir=clone_dir,
        )
        self.check_inventory(inventory(tree))
        return tree


class ProjectPlan(ScanValue):
    context: Context | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_mcp_endpoint: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_version: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_model: CweModel | None = Field(default=None, exclude_if=lambda v: v is None)
    quoted_rates: dict[Literal["review", "cwe"], str] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    project_id: InstanceOf[ObjectId]
    project: Slug
    project_revision: PositiveInt
    name: str
    engine: EngineRoute
    policy: Policy | None = Field(default=None, exclude_if=lambda v: v is None)
    severity_scale: SeverityScale = "four-level"
    provider_id: Identifier
    provider_revision: Identifier
    selection: ModelSelection
    reasoning_effort: ReasoningEffort = None
    target: ProviderTarget
    threat_ref: InstanceOf[ObjectId] | None
    approved_threat_digest: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", exclude_if=lambda v: v is None
    )
    repositories: tuple[RepositoryPlan, ...]

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if (
            self.cwe_model
            and self.cwe_model.provider_id == self.provider_id
            and (
                self.cwe_model.provider_revision != self.provider_revision
                or self.cwe_model.target != self.target
                or self.cwe_model.selection.provider != self.selection.provider
            )
        ):
            raise ValueError("Inconsistent destinations for the same provider")
        if self.approved_threat_digest and not self.threat_ref:
            raise ValueError("Missing approved threat model reference")
        ids = [r.source.repository_id for r in self.repositories]
        if ids != sorted(set(ids)) or not any(
            r.source.mode == "scan" for r in self.repositories
        ):
            raise ValueError("Expected ordered, distinct repositories and a primary")
        return self

    def combined_job(self) -> ProjectJob:
        # Bind every public setting and inventory without copying private context
        # or Mongo-specific values into a checkpoint or report.
        public = self.model_dump_json(exclude={"project_id", "threat_ref"})
        request = ProjectRequest(
            version=2,
            project_id=str(self.project_id),
            project=self.project,
            project_revision=self.project_revision,
            plan_digest=sha256(f"{self.project_id}:{public}".encode()).hexdigest(),
            config=ScanConfig(
                scope="full",
                provider=self.selection.provider,
                model=self.selection.model,
                reasoning_effort=self.reasoning_effort,
                severity_scale=self.severity_scale,
            ),
        )
        return ProjectJob(
            plan=CombinedPlan(
                context=self.context,
                cwe_mcp_endpoint=self.cwe_mcp_endpoint,
                cwe_version=self.cwe_version,
                cwe_model=self.cwe_model,
                request=request,
                engine=self.engine,
                policy=self.policy,
                selection=self.selection,
                target=self.target,
            )
        )

    def matches(self, job: Job) -> bool:
        if len(self.repositories) != 1 or self.approved_threat_digest:
            return False
        (repo,) = self.repositories
        return (
            not repo.problem
            and self.project == job.project
            and self.cwe_mcp_endpoint == job.plan.cwe_mcp_endpoint
            and self.cwe_version == job.plan.cwe_version
            and self.cwe_model == job.plan.cwe_model
            and self.engine == job.plan.engine
            and self.policy == job.plan.policy
            and self.severity_scale == job.plan.severity_scale
            and self.selection == job.plan.selection
            and self.reasoning_effort == job.plan.reasoning_effort
            and self.target == job.plan.target
            and repo.pin == job.plan.pin
            and repo.source.rules == job.plan.rules
            and repo.inventory_digest == job.plan.whole_repository_digest
        )


@dataclass(frozen=True)
class Prepared:
    plan: ProjectPlan
    inventories: tuple[Inventory, ...]
    job: Job | None


def threat_digest(ref: ObjectId, markdown: str) -> str:
    return sha256(ref.binary + markdown.encode()).hexdigest()


async def approved_markdown(db: Database, ref: ScanRef, plan: ProjectPlan) -> str:
    if plan.threat_ref and plan.approved_threat_digest:
        row = await db.project_contexts.find_one(
            {
                "_id": plan.threat_ref,
                "storageVersion": _VERSION,
                "runId": ref.run_id,
                "projectId": plan.project_id,
                "projectRevision": plan.project_revision,
            }
        )
        text = row.get("threatModel") if row else None
        if (
            isinstance(text, str)
            and threat_digest(plan.threat_ref, text) == plan.approved_threat_digest
        ):
            return text
    raise ValueError("Approved threat model unavailable")


async def prepare(
    project: SavedProject,
    allowed: tuple[ProjectRepository, ...],
    engine: EngineRoute,
    provider: SavedProvider,
    model: str,
    *,
    discovered_window: int | None = None,
    share_threat: bool = False,
    cwe_mcp_endpoint: str | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> Prepared:
    """Check the entire trusted scope before the first read, including context."""
    if project.archived or set(project.repositories) != set(allowed):
        raise ProjectChanged
    threat_ref = ObjectId() if project.threat_model else None
    digest = None
    if share_threat:
        if not threat_ref or not project.threat_model:
            raise ProjectChanged
        digest = threat_digest(threat_ref, project.threat_model)
    selection = supported_model(provider.name.lower(), model)
    if not selection or provider.problem:
        raise ValueError("Unapproved model selection")
    effort = next((m.reasoning_effort for m in provider.models if m.id == model), None)
    repositories: list[RepositoryPlan] = []
    manifests: list[Inventory] = []
    complete = engine in (ROUTE, V3, V4, V5)
    retained = 0
    job = None
    for source in sorted(project.repositories, key=lambda r: r.repository_id):
        try:
            with workspace() if engine in (V3, V4, V5) else nullcontext() as root:
                tree = await snapshot(
                    source.repository,
                    BranchHead(
                        repository_id=source.repository_id, branch=source.branch
                    ),
                    rules=source.rules,
                    transport=transport,
                    complete=complete,
                    clone_dir=root / "clone" if root else None,
                )
        except SnapshotLimit:
            # A host limit must not turn a required repository into an optional gap.
            raise
        except RepositoryUnavailable:
            repositories.append(
                RepositoryPlan(source=source, problem="access-or-identity")
            )
            continue
        except httpx2.HTTPError, TimeoutError, ValueError:
            repositories.append(RepositoryPlan(source=source, problem="unavailable"))
            continue
        files = inventory(tree)
        manifests.append(files)
        eligible = {item.path for item in files.files if item.disposition == "eligible"}
        usable = any(
            f.data and f.data.decode().strip()
            for f in tree.files
            if f.entry.path in eligible
        )
        if complete:
            total = tree.require_complete(retained if usable else 0)
            if usable:
                retained = total
        repositories.append(
            RepositoryPlan(
                source=source,
                branch=tree.branch,
                pin=tree.pin,
                inventory_digest=files.digest,
                problem=None if usable else "no-source",
            )
        )
        # Only the combined job binds consent to its request digest.
        if (
            engine not in (V3, V4, V5)
            and not share_threat
            and len(project.repositories) == 1
            and usable
            and not source.branch
            and source.rules.empty()
        ):
            job = Job(
                project=project.slug,
                plan=whole_repository_plan(
                    tree,
                    "development",
                    engine=engine,
                    selection=selection,
                    reasoning_effort=effort,
                    target=provider.target,
                    cwe_mcp_endpoint=cwe_mcp_endpoint,
                ),
            )
    plan = ProjectPlan(
        context=Context.resolve(selection, discovered_window)
        if engine in (V4, V5)
        else None,
        cwe_mcp_endpoint=cwe_mcp_endpoint,
        quoted_rates={"review": rate_label(selection)},
        project_id=project.id,
        project=project.slug,
        project_revision=project.revision,
        name=project.name,
        engine=engine,
        policy=reading_policy(engine, selection, "development"),
        severity_scale=CURRENT_SEVERITY_SCALE,
        provider_id=provider.id,
        provider_revision=provider.revision,
        selection=selection,
        reasoning_effort=effort,
        target=provider.target,
        threat_ref=threat_ref,
        approved_threat_digest=digest,
        repositories=tuple(repositories),
    )
    return Prepared(plan, tuple(manifests), job)


async def save_plan(
    db: Database,
    ref: ScanRef,
    prepared: Prepared,
    project: SavedProject,
    session: AsyncClientSession,
) -> None:
    plan = prepared.plan
    await db.project_plans.insert_one(
        {"_id": ref.run_id, "storageVersion": _VERSION, **plan.model_dump()},
        session=session,
    )
    # A combined inventory can exceed the BSON document limit. Keep each path
    # scoped by both the run ID and GitHub repository ID.
    for files in prepared.inventories:
        key = {"runId": ref.run_id, "repositoryId": files.pin.repository_id}
        await db.project_inventories.insert_one(
            {"_id": key, "storageVersion": _VERSION, **files.model_dump()},
            session=session,
        )
    if plan.threat_ref:
        await db.project_contexts.insert_one(
            {
                "_id": plan.threat_ref,
                "storageVersion": _VERSION,
                "runId": ref.run_id,
                "projectId": project.id,
                "projectRevision": project.revision,
                "threatModel": project.threat_model,
            },
            session=session,
        )


async def load_plan(db: Database, ref: ScanRef) -> ProjectPlan:
    row = await db.project_plans.find_one({"_id": ref.run_id})
    return ProjectPlan.model_validate(_payload(row))


async def load_inventory(db: Database, ref: ScanRef, repo: RepositoryPlan) -> Inventory:
    key = {"runId": ref.run_id, "repositoryId": repo.source.repository_id}
    files = Inventory.model_validate(
        _payload(await db.project_inventories.find_one({"_id": key}))
    )
    repo.check_inventory(files)
    return files
