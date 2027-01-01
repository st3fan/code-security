"""One host-verified evidence set for a frozen project, independent of publication."""

from dataclasses import dataclass
from pathlib import Path

import httpx2

from codesec.citations import ReadContext, resolve_reads
from codesec.domain import ScanRef
from codesec.inventory import Inventory
from codesec.project_plan import ProjectPlan, load_inventory, load_plan
from codesec.projects import ProjectJob
from codesec.reader import ReadLog
from codesec.review import (
    Citation,
    Evidence,
    RepositoryCoverage,
    ReviewInput,
    project_scope,
)
from codesec.reviewer_v5.session import Session
from codesec.storage import Database


@dataclass(frozen=True)
class VerifiedInput:
    source: ReviewInput
    plan: ProjectPlan

    @classmethod
    async def restore(
        cls,
        db: Database,
        job: ProjectJob,
        source: ReviewInput,
    ) -> VerifiedInput:
        plan = await load_plan(db, source.scan)
        if plan.combined_job() != job or source.request != job.plan.request:
            raise ValueError("Evidence differs from the approved project")
        for repo, coverage in zip(plan.repositories, source.coverage, strict=True):
            if (
                coverage.pin != repo.pin
                or coverage.repository_id != repo.source.repository_id
                or coverage.mode != repo.source.mode
                or coverage.repository != repo.source.repository
                or (repo.problem and coverage.supplied)
                or (
                    not repo.problem
                    and coverage.mode == "scan"
                    and not coverage.supplied
                )
            ):
                raise ValueError("Coverage differs from the approved repository")
            if repo.pin:
                await load_inventory(db, source.scan, repo)
        return cls(source, plan)


@dataclass
class ProjectContext:
    ref: ScanRef
    plan: ProjectPlan
    inventories: dict[int, Inventory]
    reads: dict[int, ReadContext]
    session: Session

    def evidence(self) -> tuple[tuple[Evidence, ...], tuple[RepositoryCoverage, ...]]:
        # Number in delivery order, even when a conversation returns to an earlier repo.
        ids = {span: f"E{i}" for i, span in enumerate(self.session.span_ids, 1)}
        evidence: dict[str, Evidence] = {}
        coverage: list[RepositoryCoverage] = []
        for repo in self.plan.repositories:
            key = repo.source.repository_id
            files = self.inventories.get(key)
            paths = files.files if files else ()
            if repo.problem:
                gaps = (
                    repo.problem,
                    *(f"{p.path}: {p.disposition}" for p in paths if p.gap),
                )
                supplied = ()
            else:
                context = self.reads[key]
                if any(span.id not in ids for span in context.log.spans):
                    raise ValueError("Unexpected project read")
                refs = tuple(
                    Citation(id=ids[s.id], span_id=s.id) for s in context.log.spans
                )
                items, gaps = resolve_reads(
                    context, refs, mode=repo.source.mode, exact_gaps=True
                )
                supplied = tuple(e.id for e in items)
                evidence.update((e.id, e) for e in items)
            coverage.append(
                RepositoryCoverage(
                    repository_id=key,
                    repository=repo.source.repository,
                    mode=repo.source.mode,
                    pin=repo.pin,
                    gaps=gaps,
                    supplied=supplied,
                    excluded=tuple(
                        p for p in paths if not p.gap and p.disposition != "eligible"
                    ),
                )
            )
        if len(evidence) != len(self.session.span_ids):
            raise ValueError("Project evidence differs from delivered spans")
        return tuple(evidence[key] for key in ids.values()), tuple(coverage)

    def source(self) -> ReviewInput:
        if not self.session.finished:
            raise ValueError("Project reading is incomplete")
        evidence, coverage = self.evidence()
        return ReviewInput(
            scan=self.ref,
            request=self.plan.combined_job().plan.request,
            schema_version=2,
            evidence=evidence,
            coverage=coverage,
            missing=tuple(f"{c.repository}: {gap}" for c in coverage for gap in c.gaps),
            knowledge_base="disabled",
            prompt_revision="498377af4798a6e926aa5fb108fd5bed5c2db2e1",
        )


async def read_project(
    db: Database,
    ref: ScanRef,
    job: ProjectJob,
    github: httpx2.AsyncBaseTransport | None,
    *,
    root: Path,
) -> ProjectContext:
    plan = await load_plan(db, ref)
    if plan.combined_job() != job:
        raise ValueError("Project differs from the frozen job")
    request = job.plan.request
    session = Session(version=plan.review_version, scan=ref, request=request)
    context = ProjectContext(ref, plan, {}, {}, session)
    retained = 0
    for repo in plan.repositories:
        if not repo.pin:
            continue
        key = repo.source.repository_id
        files = await load_inventory(db, ref, repo)
        context.inventories[key] = files
        if repo.problem:
            continue
        tree = await repo.reopen(github, clone_dir=root / str(key))
        retained = tree.require_complete(retained)
        scope = project_scope(ref, request, repo.pin, repo.source.mode)
        log = ReadLog(scope=scope, spans=())
        context.reads[key] = ReadContext(tree, files, scope, log)
    if not any(r.source.mode == "scan" and not r.problem for r in plan.repositories):
        raise ValueError("No readable primary repository")
    return context
