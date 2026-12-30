"""One editable assessment over the run's sealed evidence, independent of chat history."""

from collections.abc import Iterator
from copy import copy
from typing import Annotated, Literal, get_args

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.domain import ScanValue
from codesec.projects import AssessmentProgress
from codesec.review import (
    Assessment,
    AssessmentDraft,
    Chapter,
    ChapterSupport,
    ConcernDraft,
    Limitation,
    Omission,
    OutputRule,
    RejectedOutput,
    Strength,
    Text,
    assemble_assessment,
)
from codesec.reviewer_v4.session import Brief, Handoff
from codesec.reviewer_v5.evidence import Archive, EvidenceId, Index, Open
from codesec.storage import Record

type NoteId = Annotated[str, Field(pattern=r"^N[1-9][0-9]*$")]
type Question = Annotated[str, Field(pattern=r"\S", max_length=256)]


class Browse(ScanValue):
    view: Literal["overview", "gaps", "notebook", "skips"]
    offset: NonNegativeInt = 0


class Support(ScanValue):
    chapter: Chapter
    supporting: tuple[EvidenceId, ...] = ()
    conflicting: tuple[EvidenceId, ...] = ()

    @property
    def ids(self) -> tuple[str, ...]:
        return self.supporting + self.conflicting


class Edit(ScanValue):
    kind: Literal["strength", "concern", "limitation", "question"]
    statement: Brief
    chapters: tuple[Support, ...] = Field(min_length=1, max_length=7)
    limitation: Brief | None = None
    note_id: NoteId | None = None
    supersedes: tuple[NoteId, ...] = ()


class Skip(ScanValue):
    repository_id: PositiveInt
    reason: Brief
    limitation: Brief
    ids: tuple[EvidenceId, ...] = ()
    paths: tuple[Text, ...] = ()


class Assess(ScanValue):
    next: Index | Open | Browse | Literal["more"] | None
    question: Question | None = None
    include_notes: tuple[NoteId, ...] = ()
    edits: tuple[Edit, ...] = ()
    skips: tuple[Skip, ...] = ()
    reconsidered: bool = False

    @property
    def has_conclusion(self) -> bool:
        return any(
            edit.kind == "limitation"
            or (
                edit.kind in ("strength", "concern")
                and any(link.supporting for link in edit.chapters)
            )
            for edit in self.edits
        )


class Notebook:
    stage: Literal["assess"] = "assess"
    output = Assess
    task = """Assess this project across seven chapters in any order. Follow a question across files and repositories. Save conclusions as edits, not a transcript. Only scan evidence can originate a decision. Context can qualify it.

Use next to choose your next page: {} for the full index (optionally repositoryId, prefix and offset), ids to open originals, or view for overview (scope and reader handoff), gaps, notebook or skips. Use more for the rest of this view. Carry a short question and includeNotes to revisit relevant entries. The handoff contains leads, not proof. Only delivered originals, including this page, are citable. To skip pending indexed IDs give exact IDs or complete paths within one repository, why and what remains unknown. Skips cannot establish absence. Reopening a skipped original withdraws that skip; revisit its limitation.

Use null noteId for a new entry, an active N ID to replace it, and supersedes to retire other entries. Link supporting and contradictory originals per chapter. Cite each strength. Explain unsupported concerns and chapters with limitations. Resolve open questions or revise them into limitations. After accounting for all evidence and opening an original from every readable scan repository, revisit the notebook. Reconsider contradictions and omissions after the last change, then finish with reconsidered true and next null on a separate turn."""

    def __init__(self, archive: Archive, handoff: Handoff) -> None:
        self.archive = archive
        self.handoff = handoff
        self.query: Index | Open | Browse = Browse(view="overview")
        self.offset = 0
        self.question: str | None = None
        self.include: tuple[str, ...] = ()
        self.indexed: set[str] = set()
        self.delivered: set[str] = set()
        self.reopened: set[str] = set()
        self.omissions: tuple[Omission, ...] = ()
        self.notes: dict[str, Edit] = {}
        self.serial = 0
        self.result: Assessment | None = None

    @property
    def skipped(self) -> set[str]:
        return {key for skip in self.omissions for key in skip.evidence_ids}

    @property
    def progress(self) -> AssessmentProgress:
        cited = {
            key
            for note in self.notes.values()
            if note.kind in ("strength", "concern")
            for chapter in note.chapters
            for key in chapter.ids
        }
        return AssessmentProgress(
            delivered=len(self.delivered),
            skipped=len(self.skipped),
            pending=len(self.archive.items) - len(self.delivered) - len(self.skipped),
            cited=len(cited),
            notes=len(self.notes),
        )

    @property
    def missing_primary(self) -> list[int]:
        return [
            c.repository_id
            for c in self.archive.source.coverage
            if c.mode == "scan" and c.supplied and self.delivered.isdisjoint(c.supplied)
        ]

    @property
    def needs_first_note(self) -> bool:
        # Allow one reread for comparison, even after accounting for every ID.
        return (
            isinstance(self.query, Open)
            and not self.notes
            and self.reopened.issuperset(self.query.ids)
            and not self.progress.pending
            and not self.missing_primary
        )

    def header(self) -> Record:
        entered = {
            s.chapter
            for n in self.notes.values()
            if n.kind != "question"
            for s in n.chapters
        }
        return {
            "question": self.question,
            "coverage": self.progress.model_dump(),
            "missingPrimary": self.missing_primary,
            "unaddressed": [c for c in get_args(Chapter.__value__) if c not in entered],
            "openQuestions": sum(n.kind == "question" for n in self.notes.values()),
            "nextNoteId": f"N{self.serial + 1}",
            "view": self.query.view
            if isinstance(self.query, Browse)
            else "index"
            if isinstance(self.query, Index)
            else "open",
        }

    def _entries(self) -> Iterator[Record]:
        query = self.query
        if isinstance(query, Open):
            yield from self.archive.open(query)
        elif isinstance(query, Index):
            skipped = self.skipped
            for row in self.archive.index(query):
                key = row["id"]
                row["state"] = (
                    "delivered"
                    if key in self.delivered
                    else "skipped"
                    if key in skipped
                    else "pending"
                )
                yield row
        elif query.view == "overview":
            for repo in self.archive.source.coverage:
                yield {
                    "repositoryId": repo.repository_id,
                    "repository": repo.repository,
                    "mode": repo.mode,
                    "excerpts": len(repo.supplied),
                    "unread": len(repo.gaps),
                }
            yield {"readerSummary": self.handoff.summary}
            yield {"readerLimitations": self.handoff.limitations}
            for key in self.handoff.evidence_ids:
                yield {"lead": key}
        elif query.view == "gaps":
            for gap in self.archive.source.missing:
                yield {"unread": gap}
        elif query.view == "notebook":
            for edit in self.notes.values():
                yield edit.model_dump()
        else:
            for skip in self.omissions:
                yield skip.model_dump()

    def rows(self) -> list[Record]:
        start = self.query.offset if isinstance(self.query, Browse) else 0
        notes = [self.notes[key].model_dump() for key in self.include]
        return (notes + list(self._entries())[start:])[self.offset :]

    def _skip(self, request: Skip) -> None:
        pending = self.archive.items.keys() - self.delivered - self.skipped
        eligible = {
            k: e.path
            for k, e in self.archive.items.items()
            if k in pending
            and e.origin
            and e.origin.pin.repository_id == request.repository_id
        }
        if bool(request.ids) == bool(request.paths):
            raise RejectedOutput(OutputRule.SKIP)
        ids = request.ids
        if request.paths:
            paths = set(request.paths)
            if not paths <= set(eligible.values()) or len(paths) != len(request.paths):
                raise RejectedOutput(OutputRule.SKIP)
            ids = tuple(k for k, path in eligible.items() if path in paths)
        if len(ids) != len(set(ids)) or not set(ids) <= self.indexed & eligible.keys():
            raise RejectedOutput(OutputRule.SKIP)
        self.omissions += (
            Omission(
                repository_id=request.repository_id,
                evidence_ids=ids,
                reason=request.reason,
                limitation=request.limitation,
            ),
        )

    def _edit(self, edits: tuple[Edit, ...]) -> None:
        available = set(self.notes)
        for edit in edits:
            targets = list(edit.supersedes)
            if edit.note_id:
                targets.append(edit.note_id)
            if (
                not set(targets) <= available
                or len(set(targets)) != len(targets)
                or len({s.chapter for s in edit.chapters}) != len(edit.chapters)
            ):
                raise RejectedOutput(OutputRule.NOTE_EDIT)
            available.difference_update(targets)
            for link in edit.chapters:
                if (
                    len(set(link.ids)) != len(link.ids)
                    or not set(link.ids) <= self.delivered
                ):
                    raise RejectedOutput(OutputRule.DELIVERY)
                if edit.kind == "strength" and not link.supporting:
                    raise RejectedOutput(OutputRule.UNASSESSED)
                if edit.kind == "concern" and not link.ids and not edit.limitation:
                    raise RejectedOutput(OutputRule.MISSING_LIMITATION)
            for key in edit.supersedes:
                del self.notes[key]
            if not edit.note_id:
                self.serial += 1
            key = edit.note_id or f"N{self.serial}"
            self.notes[key] = edit.model_copy(update={"note_id": key, "supersedes": ()})

    def accept(self, sent: list[Record], more: bool, turn: ScanValue) -> Notebook:
        # Apply delivery and all proposed edits on a candidate. One bad edit or
        # a rejected close must not change what the next turn can cite.
        if not isinstance(turn, Assess) or self.result:
            raise ValueError("Unexpected assessment edit")
        book = copy(self)
        book.notes = self.notes.copy()
        ids = {str(row["id"]) for row in sent if "id" in row}
        if isinstance(self.query, Index):
            book.indexed = self.indexed | ids
        elif isinstance(self.query, Open):
            book.reopened = self.reopened | (ids & self.delivered)
            book.delivered = self.delivered | ids
            book.omissions = tuple(
                skip.model_copy(update={"evidence_ids": remaining})
                for skip in self.omissions
                if (remaining := tuple(k for k in skip.evidence_ids if k not in ids))
            )
        for skip in turn.skips:
            book._skip(skip)
        book._edit(turn.edits)
        book.question = turn.question
        if turn.next is None:
            if book.progress.pending or book.missing_primary:
                raise RejectedOutput(OutputRule.COVERAGE)
            if (
                not turn.reconsidered
                or turn.edits
                or turn.skips
                or book.delivered != self.delivered
                or any(n.kind == "question" for n in book.notes.values())
            ):
                raise RejectedOutput(OutputRule.RECONSIDER)
            book.result = book._assemble()
        elif turn.next == "more":
            if (
                not more
                or turn.include_notes
                or not set(self.include) <= book.notes.keys()
                or (
                    isinstance(self.query, Browse)
                    and self.query.view == "notebook"
                    and any(e.supersedes for e in turn.edits)
                )
            ):
                raise RejectedOutput(OutputRule.PAGE)
            book.offset += len(sent)
            book.question = turn.question or self.question
        else:
            if isinstance(turn.next, Open):
                self.archive.open(turn.next)  # validate before committing the cursor
            if not set(turn.include_notes) <= book.notes.keys() or len(
                set(turn.include_notes)
            ) != len(turn.include_notes):
                raise RejectedOutput(OutputRule.NOTE_EDIT)
            book.query = turn.next
            book.offset = 0
            book.include = turn.include_notes
        return book

    def _assemble(self) -> Assessment:
        strengths: list[Strength] = []
        gaps: list[Limitation] = []
        concerns: list[ConcernDraft] = []
        for note in self.notes.values():
            if note.kind == "concern":
                concerns.append(
                    ConcernDraft(
                        concern=note.statement,
                        support=tuple(
                            ChapterSupport(chapter=c.chapter, evidence_ids=c.ids)
                            for c in note.chapters
                        ),
                        limitation=note.limitation,
                    )
                )
                continue
            for c in note.chapters:
                if note.kind == "strength":
                    strengths.append(
                        Strength(
                            chapter=c.chapter,
                            statement=note.statement,
                            evidence_ids=c.ids,
                        )
                    )
                if note.kind == "limitation":
                    gaps.append(Limitation(chapter=c.chapter, reason=note.statement))
                if note.limitation:
                    gaps.append(Limitation(chapter=c.chapter, reason=note.limitation))
        return assemble_assessment(
            self.archive.source,
            AssessmentDraft(
                strengths=tuple(strengths),
                limitations=tuple(gaps),
                concerns=tuple(concerns),
            ),
            omissions=self.omissions,
        )
