"""Durable evidence and closing decisions, independent of conversation history."""

import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Annotated, Literal, Self

from pydantic import Field, NonNegativeInt, PositiveInt, model_validator

from codesec.citations import ReadContext
from codesec.domain import ProjectRequest, ScanRef, ScanValue
from codesec.project_plan import ProjectPlan
from codesec.reader import Span, lines, source_files, span_for, supplied_ranges
from codesec.review import MAX_READER_LEADS, Evidence, Origin, ReaderLead, project_scope
from codesec.review_contract import ReadingFocus, ReviewVersion
from codesec.reviewer_v5.context import estimate
from codesec.reviewer_v5.evidence import Window, original, wire_size
from codesec.reviewer_v5.reader_resume import Turn, validate_handoff
from codesec.workspace import Scratch

type Brief = Annotated[str, Field(min_length=1, max_length=2048, pattern=r"\S")]


class OversizedRead(ValueError):
    pass


class Receipt(ScanValue):
    repository_id: PositiveInt
    span: Span


class Handoff(ScanValue):
    summary: Brief
    evidence_ids: list[str] = Field(min_length=1)
    limitations: Brief
    leads: tuple[ReaderLead, ...] = Field(
        default=(), max_length=MAX_READER_LEADS, exclude_if=lambda v: not v
    )

    @model_validator(mode="after")
    def check_leads(self) -> Self:
        selected = set(self.evidence_ids)
        if any(not selected.issuperset(lead.evidence_ids) for lead in self.leads):
            raise ValueError(
                "Use only E IDs selected in final_result.evidenceIds for leads"
            )
        return self


class FinalHandoff(Handoff):
    """New reader replies must explicitly supply leads, even when empty."""

    leads: tuple[ReaderLead, ...] = Field(max_length=MAX_READER_LEADS)


class Session(ScanValue):
    version: ReviewVersion
    scan: ScanRef
    request: ProjectRequest
    calls: NonNegativeInt = 0
    last_turn: Turn | None = Field(default=None, exclude_if=lambda v: v is None)
    receipts: tuple[Receipt, ...] = ()
    closing: (
        Literal[
            "reader context",
            "repeated results",
            "tool corrections exhausted",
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
        if (
            plan.review_version != saved.version
            or plan.combined_job().plan.request != saved.request
        ):
            raise ValueError("Missing or mismatched reader approval")
        self.plan = plan
        self.focus: ReadingFocus | None = None
        self.context = plan.context
        self.scratch = scratch
        # The workspace starts empty, including on resume. Never checkpoint it.
        self.scratch_sizes: dict[str, tuple[int, int]] = {}
        self.reads = reads.copy()
        self.files: dict[int, dict[str, bytes]] = {}
        self.text: dict[str, str] = {}
        self.primary_reserve: dict[int, int] = {}
        self.fits_worker: Callable[[Session], bool] | None = None
        self.check_active: Callable[[], Awaitable[None]] | None = None
        self.narrow: str | None = None
        self.primary: set[int] = set()
        self.omitted_primary: tuple[int, ...] = ()
        for repo in plan.repositories:
            if repo.problem:
                continue
            key = repo.source.repository_id
            read = self.reads.get(key)
            if not read or not repo.pin or repo.pin.repository_id != key:
                raise ValueError("Missing V5 source")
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
                # Pick a small real option across the repository. A minified
                # first line must not consume the whole navigation budget.
                best: tuple[int, str, bytes] | None = None
                for path, data in self.files[key].items():
                    path_size = len(path.encode())
                    if best and path_size + 1 >= best[0]:
                        continue
                    for line in lines(data):
                        size = path_size + len(line)
                        if len(line) > 32768 or (best and size >= best[0]):
                            continue
                        if line.decode().strip():
                            best = size, path, line
                if best:
                    wire = json.dumps(
                        [best[1], best[2].decode(), repo.pin.model_dump()],
                        ensure_ascii=False,
                    )
                    self.primary_reserve[key] = 256 + estimate(
                        json.dumps(wire, ensure_ascii=False)
                    )
        if not self.primary or self.files.keys() != self.reads.keys():
            raise ValueError("Invalid V5 repository scope")
        self.session = saved.model_copy(update={"receipts": (), "handoff": None})
        for receipt in saved.receipts:
            span = receipt.span
            self.read(receipt.repository_id, span.path, span.start, span.end)
        if self.session.receipts != saved.receipts:
            raise ValueError("V5 receipts differ from approved source")
        self.session = saved
        if saved.handoff:
            validate_handoff(self, saved.handoff.evidence_ids)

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
        if data is None or start < 1 or end < start:
            raise ValueError("Use a listed file and 1–500 inclusive lines")
        if end - start >= 500:
            raise OversizedRead("Select a smaller range (500 lines maximum)")
        selected = lines(data)[start - 1 : end]
        if not selected:
            raise ValueError("No lines in range")
        text = b"\n".join(selected)
        if len(text) > 32768:
            raise OversizedRead("Select a smaller range (32 KiB maximum)")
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
        evidence_id = f"E{len(self.session.receipts) + 1}"
        evidence = Evidence(
            id=evidence_id,
            path=path,
            line=start,
            excerpt=text,
            origin=Origin.from_span(
                ctx.expected.pin, "scan" if key in self.primary else "context", span
            ),
        )
        # An original is indivisible. Reserve the assessor's tool and
        # control envelope, not space for every earlier read.
        window = Window(self.context, self.plan.selection.provider == "openai")
        if wire_size(original(evidence)) + 4096 > window.limit:
            raise OversizedRead(
                "Excerpt exceeds assessment capacity. Request fewer lines."
            )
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
        self.text[evidence_id] = text
        return evidence_id
