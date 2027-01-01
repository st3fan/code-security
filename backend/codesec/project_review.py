"""One host-verified evidence set for a frozen project, independent of publication."""

from dataclasses import dataclass
from pathlib import Path

import httpx2

from codesec.citations import ReadContext, resolve_reads
from codesec.domain import ScanRef
from codesec.inventory import Inventory
from codesec.project_plan import ProjectPlan, load_inventory, load_plan
from codesec.projects import ProjectJob, whole_excerpts
from codesec.reader import Limits, ReadLog, SourceReader
from codesec.review import (
    Citation,
    Evidence,
    RepositoryCoverage,
    ReviewInput,
    project_scope,
)
from codesec.reviewer_v1.project import ProjectSession, answer
from codesec.reviewer_v2.conversation import ROUTE
from codesec.reviewer_v2.conversation import Session as V2Session
from codesec.reviewer_v3 import session as v3
from codesec.reviewer_v4 import ROUTE as V4
from codesec.reviewer_v4 import session as v4
from codesec.reviewer_v5 import ROUTE as V5
from codesec.snapshot import MAX_BYTES, verify_public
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
        github: httpx2.AsyncBaseTransport | None,
    ) -> VerifiedInput:
        plan = await load_plan(db, source.scan)
        if (
            plan.engine != V5
            or plan.combined_job() != job
            or source.request != job.plan.request
        ):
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
                if not repo.problem:
                    await verify_public(repo.pin, github)
        return cls(source, plan)


@dataclass
class ProjectContext:
    ref: ScanRef
    plan: ProjectPlan
    inventories: dict[int, Inventory]
    reads: dict[int, ReadContext]
    session: ProjectSession | V2Session | v3.Session | v4.Session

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
                    Citation(
                        id=ids[s.id],
                        span_id=s.id,
                        extent="lines" if "read" in self.plan.engine.stages else "file",
                    )
                    for s in context.log.spans
                )
                items, gaps = resolve_reads(
                    context,
                    refs,
                    mode=repo.source.mode,
                    exact_gaps=self.plan.engine in (v3.ROUTE, V4, V5),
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
        if "read" in self.plan.engine.stages and not self.session.finished:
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
    saved: ProjectSession | None,
    *,
    root: Path | None = None,
) -> ProjectContext:
    plan = await load_plan(db, ref)
    if plan.combined_job() != job:
        raise ValueError("Project differs from the frozen job")
    request = job.plan.request
    if saved and (saved.scan != ref or saved.request != request):
        raise ValueError("Reading checkpoint belongs to a different project run")
    if (plan.engine in (v3.ROUTE, V4, V5)) != (root is not None) or (root and saved):
        raise ValueError("Mismatched project workspace")
    session = (
        v4.Session(version=5 if plan.engine == V5 else 4, scan=ref, request=request)
        if plan.engine in (V4, V5)
        else v3.Session(version=3, scan=ref, request=request)
        if root
        else ProjectSession(version=2, scan=ref, request=request)
    )
    context = ProjectContext(ref, plan, {}, {}, session)
    fixed = "read" not in job.plan.stages
    complete = plan.engine in (ROUTE, v3.ROUTE, V4, V5)
    retained = 0
    ids: list[str] = []
    for repo in plan.repositories:
        if not repo.pin:
            continue
        key = repo.source.repository_id
        files = await load_inventory(db, ref, repo)
        context.inventories[key] = files
        if repo.problem:
            continue
        tree = await repo.reopen(
            github, complete=complete, clone_dir=root / str(key) if root else None
        )
        if complete:
            retained = tree.require_complete(retained)
        scope = project_scope(ref, request, repo.pin, repo.source.mode)
        log = ReadLog(scope=scope, spans=())
        if fixed:
            ranges = whole_excerpts(tree, files)
            limits = Limits(
                calls=len(ranges), results=sum(r.end for r in ranges), bytes=MAX_BYTES
            )
            reader = SourceReader(tree, files, scope, limits)
            for part in ranges:
                await reader.read_lines(part.path, part.start, part.end)
            log = reader.log
            ids.extend(s.id for s in log.spans)
        context.reads[key] = ReadContext(tree, files, scope, log)
    if not any(r.source.mode == "scan" and not r.problem for r in plan.repositories):
        raise ValueError("No readable primary repository")
    if fixed:
        if saved is not None:
            raise ValueError("Unexpected reading checkpoint")
        context.session = session.model_copy(update={"span_ids": tuple(ids)})
    elif saved:
        # Recreate only host reads, never inference. A changed pin, action result
        # or evidence order must fail before the next provider reservation.
        for turn in saved.history:
            await answer(context, turn.move)
        if context.session != saved:
            raise ValueError(
                "Project reading checkpoint does not match the pinned reads"
            )
    return context
