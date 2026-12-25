"""Conversational V2 wire types and private, replayable reading checkpoint."""

from typing import Annotated, Literal

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.domain import Request, ScanRef, ScanValue
from codesec.reader import Matches
from codesec.review_contract import EnginePin, EngineRoute

ROUTE = EngineRoute(
    pin=EnginePin(id="conversation-v4-v2", build="1", contract=2),
    stages=("read", "assess", "observe", "classify", "consolidate", "report"),
)

type Brief = Annotated[str, Field(pattern=r"\S", max_length=512)]


class Edit(ScanValue):
    operation: Literal["add", "revise", "supersede"]
    note_id: str | None = Field(description="Null for add, otherwise an active N ID")
    kind: Literal["statement", "question"]
    text: Brief
    evidence_ids: tuple[str, ...] = Field(
        description="Previously received E IDs. Required for statements."
    )


class Note(ScanValue):
    id: str
    version: PositiveInt
    supersedes: str | None
    kind: Literal["statement", "question"]
    text: Brief
    evidence_ids: tuple[str, ...]


class ListFiles(ScanValue):
    kind: Literal["list"]
    repository_id: PositiveInt
    prefix: str
    offset: NonNegativeInt


class Search(ScanValue):
    kind: Literal["search"]
    repository_id: PositiveInt
    literal: str = Field(min_length=1, max_length=256)


class Read(ScanValue):
    kind: Literal["read"]
    repository_id: PositiveInt
    path: str
    start: PositiveInt
    end: PositiveInt
    purpose: Brief = Field(description="The question and what this range could settle")


class Recall(ScanValue):
    kind: Literal["recall"]
    evidence_id: str


class Reconsider(ScanValue):
    kind: Literal["reconsider"]
    gaps: Brief = Field(description="Explain any areas left unread or uncertain")


class Finish(ScanValue):
    kind: Literal["finish"]
    evidence_ids: tuple[str, ...] = Field(
        min_length=1,
        description="Supporting, conflicting and qualifying evidence, including every readable scan repository",
    )
    limitations: tuple[Brief, ...]


class Extension(ScanValue):
    question_id: str
    target: Read


class Move(ScanValue):
    edits: tuple[Edit, ...] = Field(max_length=8)
    action: ListFiles | Search | Read | Recall | Reconsider | Finish
    extension: Extension | None = None


class Turn(ScanValue):
    # The dispatch number includes rejected attempts, unlike the history index.
    call: PositiveInt
    move: Move
    delivered: tuple[str, ...]
    result: Matches | str
    grant: str | None = None


class Session(ScanValue):
    route: EngineRoute
    scan: ScanRef
    request: Request
    history: tuple[Turn, ...] = ()
    revisions: tuple[Note, ...] = ()
    span_ids: tuple[str, ...] = ()
    phase: Literal["read", "reconsider", "finished"] = "read"
    stalled: NonNegativeInt = 0
    allowance: PositiveInt | None

    def model_post_init(self, context: object) -> None:
        if self.route != ROUTE:
            raise ValueError("Incompatible Conversational V2 checkpoint")

    @property
    def finished(self) -> bool:
        return self.phase == "finished"
