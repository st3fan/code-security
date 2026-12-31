"""Durable evidence and closing decisions, independent of conversation history."""

import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Annotated, Literal

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.citations import ReadContext
from codesec.domain import ProjectRequest, ScanRef, ScanValue
from codesec.project_plan import ProjectPlan
from codesec.reader import Span, lines, source_files, span_for, supplied_ranges
from codesec.reader_resume import Turn
from codesec.review import Evidence, Origin, project_scope
from codesec.review_contract import ReadingFocus
from codesec.reviewer_v4 import ROUTE
from codesec.reviewer_v4.context import estimate
from codesec.reviewer_v5 import ROUTE as V5
from codesec.reviewer_v5.evidence import Window, original, wire_size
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


class Session(ScanValue):
    version: Literal[4, 5]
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
        if (
            not plan.context
            or plan.engine != (V5 if saved.version == 5 else ROUTE)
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
        self.evidence_tokens = 0
        self.primary_reserve: dict[int, int] = {}
        self.fits_worker: Callable[[Session], bool] | None = None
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
        if self.session.version == 5:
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
        if self.session.version == 5:
            return evidence_id
        # Incremental projection of the JSON inside a provider message. Rebuilt
        # from verified reads after a yield, never trusted as a checkpoint.
        wire = evidence.model_dump_json(exclude={"origin": {"span_id"}})
        self.evidence_tokens += estimate(json.dumps(wire, ensure_ascii=False)) + 1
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
