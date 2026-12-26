"""One scoped source conversation. Only the host answers a proposed read."""

from dataclasses import replace
from enum import StrEnum
from typing import Literal

from pydantic import Field, PositiveInt, ValidationError

from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanRequest, ScanValue
from codesec.reader import Matches, ReadLog, SourceReader
from codesec.review import Citation, Evidence, ReviewInput, Role
from codesec.review_contract import EnginePin, Infer, ReviewEngine, step
from codesec.snapshot import Pin
from codesec.stages import FIXED_ENGINE

MAX_TURNS = 16


class ListFiles(ScanValue):
    kind: Literal["list"]


class Search(ScanValue):
    kind: Literal["search"]
    literal: str = Field(min_length=1, max_length=256)


class Lines(ScanValue):
    kind: Literal["read"]
    path: str
    start: PositiveInt
    end: PositiveInt


class Finish(ScanValue):
    kind: Literal["finish"] = Field(
        description="Finish only after reading source lines as evidence, not just listing or searching."
    )


class Move(ScanValue):
    notes: str = Field(
        alias="register",
        min_length=1,
        max_length=2048,
        description=(
            "A brief handoff, not the assessment or a transcript. Target at most 800 "
            "characters; the hard limit is 2048. Replace, do not append: keep only key "
            "supported facts and open questions. Prior reads remain in history and "
            "evidence. Keep this equally short when finishing."
        ),
    )
    action: ListFiles | Search | Lines | Finish


class Turn(ScanValue):
    move: Move
    result: Matches | str


class ProjectMove(Move):
    repository_id: PositiveInt | None


class ReadingIssue(StrEnum):
    """Only these descriptions can cross from validation into a retry or report."""

    JSON = "The response must be valid JSON"
    MULTIPLE = "Multiple actions were proposed; choose one and wait for its result"
    REGISTER = "The register must be a string of 1 to 2048 characters"
    LONG_REGISTER = "The register exceeds the 2048-character limit"
    EVIDENCE = "Read source lines from a scan repository before finishing; a listing or search alone is not evidence"
    REPOSITORY = "repositoryId must be a positive integer or null for finish"
    ACTION = "action.kind must be list, search, read or finish"
    PATH = "action.path must be a string"
    START = "action.start must be a positive integer"
    END = "action.end must be a positive integer"
    SEARCH = "action.literal must be a string of 1 to 256 characters"
    EXTRA = "The response contains an unexpected field"
    SCHEMA = "The response must be a reading action with a register"


def reading_issue(error: ValidationError) -> ReadingIssue:
    # A union reports errors for every action. Ignore alternatives whose kind
    # didn't match, and never interpolate an untrusted key, input or message.
    errors = error.errors(include_input=False)
    locations = {e["loc"]: e["type"] for e in errors}
    if locations.get(("register",)) == "string_too_long":
        return ReadingIssue.LONG_REGISTER
    if ("register",) in locations:
        return ReadingIssue.REGISTER
    if ("repositoryId",) in locations:
        return ReadingIssue.REPOSITORY
    if ("action",) in locations:
        return ReadingIssue.ACTION
    for loc, kind in locations.items():
        if (
            len(loc) == 3
            and loc[0] == "action"
            and ("action", loc[1], "kind") not in locations
        ):
            if kind == "extra_forbidden":
                return ReadingIssue.EXTRA
            return {
                "path": ReadingIssue.PATH,
                "start": ReadingIssue.START,
                "end": ReadingIssue.END,
                "literal": ReadingIssue.SEARCH,
            }.get(loc[2], ReadingIssue.EXTRA)
    if any(loc[:1] == ("action",) for loc in locations):
        return ReadingIssue.ACTION
    return ReadingIssue.EXTRA if any(locations) else ReadingIssue.SCHEMA


class ProjectTurn(ScanValue):
    move: ProjectMove
    result: Matches | str


class RepositoryView(ScanValue):
    pin: Pin
    mode: Role


class View(ScanValue):
    turns_left: int
    history: tuple[ProjectTurn | Turn, ...]
    evidence: tuple[Evidence, ...]
    repositories: tuple[RepositoryView, ...] = Field(
        default=(), exclude_if=lambda v: not v
    )


class Session(ScanValue):
    log: ReadLog
    history: tuple[Turn, ...] = Field(default=(), max_length=MAX_TURNS)

    @property
    def finished(self) -> bool:
        return bool(self.history and isinstance(self.history[-1].move.action, Finish))

    def source(self, context: ReadContext, request: ScanRequest) -> ReviewInput:
        if context.log != self.log:
            raise ValueError("Read session differs from host log")
        return verify_citations(
            context,
            request,
            tuple(
                Citation(id=f"E{i}", span_id=s.id)
                for i, s in enumerate(self.log.spans, 1)
            ),
        )

    def view(
        self, context: ReadContext, request: ScanRequest, limit: int = MAX_TURNS
    ) -> View:
        if self.finished or len(self.history) >= limit:
            raise ValueError("Reading session closed or exhausted")
        if (
            self.log.scope != context.expected
            or self.log != context.log
            or context.snapshot.pin != context.expected.pin
            or request.repository != context.expected.pin.repository
        ):
            raise ValueError("Mismatched reading session")
        return View(
            turns_left=limit - len(self.history),
            history=self.history,
            evidence=self.source(context, request).evidence if self.log.spans else (),
        )

    async def answer(
        self, context: ReadContext, move: Move, *, offset: int = 0
    ) -> Session:
        reader = SourceReader(
            context.snapshot, context.inventory, context.expected, previous=self.log
        )
        result: Matches | str
        match move.action:
            case ListFiles():
                result = await reader.list_files()
            case Search(literal=literal):
                result = await reader.search(literal)
            case Lines(path=path, start=start, end=end):
                read = await reader.read_lines(path, start, end)
                if read.span and not read.excerpt.strip():
                    return self._append(move, "blank", self.log)
                result = read.status
                if read.span:
                    result += f" E{offset + len(reader.log.spans)} through line {read.span.end}"
            case Finish():
                if not self.log.spans:
                    raise ValueError("A listing or search alone is not evidence")
                result = "finished"
        return self._append(move, result, reader.log)

    def _append(self, move: Move, result: Matches | str, log: ReadLog) -> Session:
        return Session(log=log, history=(*self.history, Turn(move=move, result=result)))


async def choose(view: View, infer: Infer) -> Move:
    task = (
        "Document existing controls for the V4 assessment. List eligible files, search "
        "for literal text or read inclusive line ranges starting at 1. Only E IDs from "
        "reads count as evidence. Compare documentation, examples and tests. Maintain "
        "a short register of supported facts, revisions and unresolved questions. "
        "Correct earlier claims when evidence differs. Finish before turnsLeft runs out."
    )
    if view.repositories:
        task += (
            " Set repositoryId to the repository for each action, or null to finish. "
            "Use paths relative to that repository. Read scan evidence before finishing. "
            "Context repositories can only supplement scan evidence."
        )
        return await infer(view, task, ProjectMove)
    return await infer(view, task, Move)


AGENT_ENGINE = ReviewEngine(
    EnginePin(id="conversation-v4", build="1", contract=1),
    (step("read", View, choose), *FIXED_ENGINE.steps),
)


async def read_turn(
    engine: ReviewEngine,
    session: Session,
    context: ReadContext,
    view: View,
    infer: Infer,
) -> Session:
    move = await engine.advance("read", view, infer)
    if not isinstance(move, Move):
        raise TypeError("Expected a read proposal")
    return await session.answer(context, move)


async def explore(
    engine: ReviewEngine, context: ReadContext, request: ScanRequest, infer: Infer
) -> tuple[Session, ReviewInput]:
    """Standalone host for the same turns the worker checkpoints individually."""
    if context.log.spans:
        raise ValueError("Start a new reading session without prior evidence")
    session = Session(log=context.log)
    while not session.finished:
        session = await read_turn(
            engine, session, context, session.view(context, request), infer
        )
        context = replace(context, log=session.log)
    return session, session.source(context, request)
