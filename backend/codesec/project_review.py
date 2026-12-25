"""One host-verified evidence set for a frozen project, independent of publication."""

from dataclasses import dataclass, replace
from typing import Literal

import httpx2
from pydantic import Field

from codesec.citations import ReadContext, resolve_reads
from codesec.conversation_v2 import ROUTE
from codesec.conversation_v2 import Session as V2Session
from codesec.domain import ProjectRequest, ScanRef, ScanValue
from codesec.inventory import Inventory
from codesec.project_plan import ProjectPlan, load_inventory, load_plan
from codesec.projects import ProjectJob, whole_excerpts
from codesec.reader import Limits, ReadLog, SourceReader
from codesec.reading import (
    MAX_TURNS,
    Finish,
    Move,
    ProjectMove,
    ProjectTurn,
    RepositoryView,
    Session,
    View,
)
from codesec.review import (
    Citation,
    Evidence,
    RepositoryCoverage,
    ReviewInput,
    project_scope,
)
from codesec.snapshot import MAX_BYTES
from codesec.storage import Database


class ProjectSession(ScanValue):
    version: Literal[2]
    scan: ScanRef
    request: ProjectRequest
    history: tuple[ProjectTurn, ...] = Field(default=(), max_length=MAX_TURNS)
    span_ids: tuple[str, ...] = ()

    @property
    def finished(self) -> bool:
        return bool(self.history and isinstance(self.history[-1].move.action, Finish))


@dataclass
class ProjectContext:
    ref: ScanRef
    plan: ProjectPlan
    inventories: dict[int, Inventory]
    reads: dict[int, ReadContext]
    session: ProjectSession | V2Session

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
                items, gaps = resolve_reads(context, refs, mode=repo.source.mode)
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

    def view(self) -> View:
        if not isinstance(self.session, ProjectSession):
            raise TypeError("Expected a V1 project session")
        return View(
            turns_left=MAX_TURNS - len(self.session.history),
            history=self.session.history,
            evidence=self.evidence()[0],
            repositories=tuple(
                RepositoryView(pin=r.pin, mode=r.source.mode)
                for r in self.plan.repositories
                if r.pin and not r.problem
            ),
        )

    async def answer(self, move: ProjectMove) -> ProjectSession:
        if not isinstance(self.session, ProjectSession):
            raise TypeError("Expected a V1 project session")
        if self.session.finished:
            raise ValueError("Project reading is complete")
        key = move.repository_id
        ids = self.session.span_ids
        if isinstance(move.action, Finish):
            if key is not None or not any(
                c.mode == "scan" and c.supplied for c in self.evidence()[1]
            ):
                raise ValueError("Finish requires primary evidence and no repository")
            result = "finished"
        else:
            if key is None or key not in self.reads:
                raise ValueError("Repository outside the readable project scope")
            context = self.reads[key]
            before = len(context.log.spans)
            local = await Session(log=context.log).answer(
                context,
                Move(register=move.notes, action=move.action),
                offset=len(ids) - before,
            )
            result = local.history[-1].result
            self.reads[key] = replace(context, log=local.log)
            ids += tuple(span.id for span in local.log.spans[before:])
        self.session = ProjectSession(
            version=2,
            scan=self.ref,
            request=self.session.request,
            span_ids=ids,
            history=(*self.session.history, ProjectTurn(move=move, result=result)),
        )
        return self.session


async def read_project(
    db: Database,
    ref: ScanRef,
    job: ProjectJob,
    github: httpx2.AsyncBaseTransport | None,
    saved: ProjectSession | None,
) -> ProjectContext:
    plan = await load_plan(db, ref)
    if plan.combined_job() != job:
        raise ValueError("Project differs from the frozen job")
    request = job.plan.request
    if saved and (saved.scan != ref or saved.request != request):
        raise ValueError("Reading checkpoint belongs to a different project run")
    session = ProjectSession(version=2, scan=ref, request=request)
    context = ProjectContext(ref, plan, {}, {}, session)
    fixed = "read" not in job.plan.stages
    complete = plan.engine == ROUTE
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
        tree = await repo.reopen(github, complete=complete)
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
            await context.answer(turn.move)
        if context.session != saved:
            raise ValueError(
                "Project reading checkpoint does not match the pinned reads"
            )
    return context
