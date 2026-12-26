from dataclasses import replace
from typing import TYPE_CHECKING, Literal

from pydantic import Field

from codesec.domain import ProjectRequest, ScanRef, ScanValue
from codesec.reviewer_v1.reading import (
    MAX_TURNS,
    Finish,
    Move,
    ProjectMove,
    ProjectTurn,
    RepositoryView,
    Session,
    View,
)

if TYPE_CHECKING:
    from codesec.project_review import ProjectContext


class ProjectSession(ScanValue):
    version: Literal[2]
    scan: ScanRef
    request: ProjectRequest
    history: tuple[ProjectTurn, ...] = Field(default=(), max_length=MAX_TURNS)
    span_ids: tuple[str, ...] = ()

    @property
    def finished(self) -> bool:
        return bool(self.history and isinstance(self.history[-1].move.action, Finish))


def view(project: ProjectContext) -> View:
    if not isinstance(project.session, ProjectSession):
        raise TypeError("Expected a V1 project session")
    return View(
        turns_left=MAX_TURNS - len(project.session.history),
        history=project.session.history,
        evidence=project.evidence()[0],
        repositories=tuple(
            RepositoryView(pin=r.pin, mode=r.source.mode)
            for r in project.plan.repositories
            if r.pin and not r.problem
        ),
    )


async def answer(project: ProjectContext, move: ProjectMove) -> ProjectSession:
    if not isinstance(project.session, ProjectSession):
        raise TypeError("Expected a V1 project session")
    if project.session.finished:
        raise ValueError("Project reading is complete")
    key = move.repository_id
    ids = project.session.span_ids
    if isinstance(move.action, Finish):
        if key is not None or not any(
            c.mode == "scan" and c.supplied for c in project.evidence()[1]
        ):
            raise ValueError("Finish requires primary evidence and no repository")
        result = "finished"
    else:
        if key is None or key not in project.reads:
            raise ValueError("Repository outside the readable project scope")
        context = project.reads[key]
        before = len(context.log.spans)
        local = await Session(log=context.log).answer(
            context,
            Move(register=move.notes, action=move.action),
            offset=len(ids) - before,
        )
        result = local.history[-1].result
        project.reads[key] = replace(context, log=local.log)
        ids += tuple(span.id for span in local.log.spans[before:])
    project.session = ProjectSession(
        version=2,
        scan=project.ref,
        request=project.session.request,
        span_ids=ids,
        history=(*project.session.history, ProjectTurn(move=move, result=result)),
    )
    return project.session
