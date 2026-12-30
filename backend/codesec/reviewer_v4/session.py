"""Durable evidence and closing decisions, independent of conversation history."""

from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Annotated, Literal

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.citations import ReadContext
from codesec.domain import ProjectRequest, ScanRef, ScanValue
from codesec.project_plan import ProjectPlan
from codesec.reader import Span, lines, source_files, span_for, supplied_ranges
from codesec.review import project_scope
from codesec.workspace import Scratch

type Brief = Annotated[str, Field(min_length=1, max_length=2048, pattern=r"\S")]


class Receipt(ScanValue):
    repository_id: PositiveInt
    span: Span


class Handoff(ScanValue):
    summary: Brief
    evidence_ids: list[str] = Field(min_length=1)
    limitations: Brief


class Session(ScanValue):
    version: Literal[4]
    scan: ScanRef
    request: ProjectRequest
    calls: NonNegativeInt = 0
    receipts: tuple[Receipt, ...] = ()
    closing: (
        Literal[
            "reader context",
            "repeated results",
            "tool corrections exhausted",
            "assessment capacity",
            "worker capacity",
        ]
        | None
    ) = None
    recent: tuple[str, ...] = ()
    repeats: NonNegativeInt = 0
    corrections: NonNegativeInt = 0
    room: int | None = None
    reconsideration: Brief | None = None
    handoff: Handoff | None = None

    @property
    def span_ids(self) -> tuple[str, ...]:
        return tuple(r.span.id for r in self.receipts)

    @property
    def finished(self) -> bool:
        return self.handoff is not None


class Review:
    def __init__(
        self,
        plan: ProjectPlan,
        reads: dict[int, ReadContext],
        saved: Session,
        scratch: Scratch | None,
    ) -> None:
        if not plan.context or plan.combined_job().plan.request != saved.request:
            raise ValueError("Missing or mismatched V4 approval")
        self.plan = plan
        self.context = plan.context
        self.scratch = scratch
        # The workspace starts empty, including on resume. Never checkpoint it.
        self.scratch_sizes: dict[str, tuple[int, int]] = {}
        self.reads = reads.copy()
        self.files: dict[int, dict[str, bytes]] = {}
        self.text: dict[str, str] = {}
        self.check_active: Callable[[], Awaitable[None]] | None = None
        self.narrow: str | None = None
        self.primary: set[int] = set()
        for repo in plan.repositories:
            if repo.problem:
                continue
            key = repo.source.repository_id
            read = self.reads.get(key)
            if not read or not repo.pin or repo.pin.repository_id != key:
                raise ValueError("Missing V4 source")
            scope = project_scope(saved.scan, saved.request, repo.pin, repo.source.mode)
            if (
                read.expected != scope
                or read.log.scope != scope
                or read.log.spans
                or read.snapshot.pin != repo.pin
            ):
                raise ValueError("Expected a fresh approved read context")
            self.files[key] = source_files(read.snapshot, read.inventory)
            if repo.source.mode == "scan":
                self.primary.add(key)
        if not self.primary or self.files.keys() != self.reads.keys():
            raise ValueError("Invalid V4 repository scope")
        self.session = saved.model_copy(update={"receipts": (), "handoff": None})
        for receipt in saved.receipts:
            span = receipt.span
            self.read(receipt.repository_id, span.path, span.start, span.end)
        if self.session.receipts != saved.receipts:
            raise ValueError("V4 receipts differ from approved source")
        self.session = saved
        if saved.handoff:
            self.validate(saved.handoff)

    @property
    def missing(self) -> set[int]:
        return self.primary - {r.repository_id for r in self.session.receipts}

    def coverage(self) -> int:
        return sum(
            end - start + 1
            for read in self.reads.values()
            for ranges in supplied_ranges(read.log.spans).values()
            for start, end in ranges
        )

    def excerpt(self, key: int, path: str, start: int, end: int) -> str:
        data = self.files.get(key, {}).get(path)
        if data is None or start < 1 or end < start or end - start >= 500:
            raise ValueError("Use a listed file and 1–500 inclusive lines")
        selected = lines(data)[start - 1 : end]
        if not selected:
            raise ValueError("No lines in range")
        text = b"\n".join(selected)
        if len(text) > 32768:
            raise ValueError("Select a smaller range (32 KiB maximum)")
        return text.decode()

    def read(self, key: int, path: str, start: int, end: int) -> str:
        text = self.excerpt(key, path, start, end)
        if not text.strip():
            raise ValueError("Blank range; no evidence")
        last = start + text.count("\n")
        for i, item in enumerate(self.session.receipts, 1):
            if item.repository_id == key and (
                item.span.path,
                item.span.start,
                item.span.end,
            ) == (path, start, last):
                return f"E{i}"
        data = text.encode()
        ctx = self.reads[key]
        log = ctx.log
        span = span_for(ctx.expected, len(log.spans) + 1, path, start, last, data)
        self.reads[key] = replace(
            ctx, log=log.model_copy(update={"spans": (*log.spans, span)})
        )
        receipt = Receipt(repository_id=key, span=span)
        self.session = self.session.model_copy(
            update={
                "receipts": (*self.session.receipts, receipt),
                "reconsideration": None,
            }
        )
        evidence_id = f"E{len(self.session.receipts)}"
        self.text[evidence_id] = text
        return evidence_id

    def validate(self, handoff: Handoff) -> None:
        if not self.session.reconsideration:
            raise ValueError("Reconsider gaps after the last read before finishing")
        ids = set(handoff.evidence_ids)
        if len(ids) != len(handoff.evidence_ids) or not ids <= self.text.keys():
            raise ValueError("Use distinct E IDs returned by read_lines")
        if self.primary - {
            self.session.receipts[int(i[1:]) - 1].repository_id for i in ids
        }:
            raise ValueError("Include evidence from every readable scan repository")
