"""Conversational V2 wire types and private, replayable reading checkpoint."""

from typing import Annotated, Literal

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.domain import Request, ScanConfig, ScanRef, ScanValue
from codesec.reader import Matches
from codesec.review_contract import EnginePin, EngineRoute, Recall

SAMPLED_ROUTE = EngineRoute(
    pin=EnginePin(id="conversation-v4-v2", build="1", contract=2),
    stages=("read", "assess", "observe", "classify", "consolidate", "report"),
)
ROUTE = EngineRoute(
    pin=EnginePin(id="conversation-v4-v2", build="2", contract=3),
    stages=SAMPLED_ROUTE.stages,
)

type Brief = Annotated[str, Field(pattern=r"\S", max_length=512)]


class Policy(ScanValue):
    profile: Literal["standard-1", "homelab-1", "full-1", "full-2"]
    # Target for reading batches and optional context, excluding instructions,
    # schema and output. Older approvals used it as a hard limit on every stage.
    input_bytes: PositiveInt
    ceiling: PositiveInt | None
    expand_required: bool = Field(default=False, exclude_if=lambda v: not v)

    @property
    def full(self) -> bool:
        return self.profile in ("full-1", "full-2")

    @property
    def file_backed(self) -> bool:
        return self.profile == "full-2"


def policy_for(
    config: ScanConfig,
    *,
    route: EngineRoute = ROUTE,
    requests: int | None = None,
    input_tokens: int | None = None,
) -> Policy:
    if route not in (ROUTE, SAMPLED_ROUTE):
        raise ValueError("Unknown V2 reading policy")
    # The catalog only guarantees model IDs, not advertised context lengths.
    # Use conservative per-adapter envelopes. The wire budget still applies.
    local = config.provider == "homelab"
    size = {"openai": 192, "deepseek": 128, "kimi": 128}.get(config.provider, 64) * 1024
    if local and route == ROUTE:
        size = 128 * 1024
    ceiling = 36 if route == SAMPLED_ROUTE and not local else None
    if requests is not None:
        spare = requests - 5
        ceiling = spare if ceiling is None else min(ceiling, spare)
    if input_tokens is not None:
        size = min(size, input_tokens - 16384)
    return Policy(
        profile="full-2" if route == ROUTE else "homelab-1" if local else "standard-1",
        input_bytes=size,
        ceiling=ceiling,
        expand_required=route == ROUTE and requests is None and input_tokens is None,
    )


class LimitReached(ValueError):
    """Safe, host-authored reason to stop instead of manufacturing a finish."""


class PrimaryFile(ScanValue):
    repository_id: PositiveInt
    path: str
    lines: PositiveInt
    # The mandatory pass always delivers a contiguous prefix, including blanks.
    through: NonNegativeInt


class ReadingProgress(ScanValue):
    files: tuple[PrimaryFile, ...]
    excluded: NonNegativeInt
    gaps: tuple[str, ...]
    excerpts: NonNegativeInt
    assessment_ids: tuple[str, ...]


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


class Batch(ScanValue):
    kind: Literal["batch"] = "batch"


class Move(ScanValue):
    edits: tuple[Edit, ...] = Field(max_length=8)
    action: ListFiles | Search | Read | Recall | Reconsider | Finish | Batch
    extension: Extension | None = None


class Turn(ScanValue):
    # The dispatch number includes rejected attempts, unlike the history index.
    call: PositiveInt
    move: Move
    delivered: tuple[str, ...]
    result: Matches | str
    progressed: bool
    grant: str | None = None


class Delivery(ScanValue):
    call: PositiveInt
    delivered: tuple[str, ...]
    recall: str | None


class Session(ScanValue):
    route: EngineRoute
    scan: ScanRef
    request: Request
    history: tuple[Turn, ...] = ()
    assessment: tuple[Delivery, ...] = ()
    revisions: tuple[Note, ...] = ()
    span_ids: tuple[str, ...] = ()
    phase: Literal["read", "reconsider", "finished"] = "read"
    stalled: NonNegativeInt = 0
    allowance: PositiveInt | None

    def model_post_init(self, context: object) -> None:
        if self.route not in (ROUTE, SAMPLED_ROUTE):
            raise ValueError("Incompatible Conversational V2 checkpoint")

    @property
    def notes(self) -> tuple[Note, ...]:
        active: dict[str, Note] = {}
        for note in self.revisions:
            if note.supersedes:
                active.pop(note.supersedes, None)
            active[note.id] = note
        return tuple(active.values())

    @property
    def finished(self) -> bool:
        return self.phase == "finished"
