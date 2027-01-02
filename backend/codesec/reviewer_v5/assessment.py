"""One editable assessment over the run's sealed evidence, independent of chat history."""

from collections.abc import Iterator
from copy import copy
from typing import Annotated, Literal, get_args

from pydantic import Field, NonNegativeInt, PositiveInt, StrictBool, ValidationError

from codesec.domain import Identifier, ScanValue
from codesec.projects import AssessmentProgress
from codesec.review import (
    AcceptedLead,
    Assessment,
    AssessmentDraft,
    Chapter,
    ChapterSupport,
    ConcernDraft,
    EvidenceId,
    LeadDecision,
    LeadOutcome,
    LeadTarget,
    Limitation,
    Omission,
    OutputRule,
    Question,
    RejectedOutput,
    Strength,
    Text,
    assemble_assessment,
)
from codesec.reviewer_v5.evidence import Archive, Index, Open, original
from codesec.reviewer_v5.session import Brief, Handoff
from codesec.storage import Record

type NoteId = Annotated[str, Field(pattern=r"^N[1-9][0-9]*$")]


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


class Note[Kind: str](ScanValue):
    kind: Kind
    statement: Brief
    chapters: tuple[Support, ...] = Field(min_length=1, max_length=7)
    limitation: Brief | None = None


class FirstNote(ScanValue):
    """Add the first entries to the empty notebook."""

    edits: tuple[Note[Literal["strength", "concern", "limitation"]], ...] = Field(
        min_length=1
    )


class Edit(Note[Literal["strength", "concern", "limitation", "question"]]):
    note_id: NoteId | None = None
    supersedes: tuple[NoteId, ...] = ()

    @property
    def conclusions(self) -> set[Chapter]:
        return {
            link.chapter
            for link in self.chapters
            if self.kind == "limitation"
            or (self.kind in ("strength", "concern") and link.supporting)
        }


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

    @property
    def has_conclusion(self) -> bool:
        return any(edit.conclusions for edit in self.edits)


class Choose(ScanValue):
    action: Open | Edit | Literal["more"]


class Resolve(ScanValue):
    edits: tuple[Edit, ...] = Field(max_length=1)
    question: Question | None = None


class LeadReply(ScanValue):
    lead_id: Identifier
    outcome: LeadOutcome | Note[Literal["concern"]] | Literal["more"]
    question: Question | None = None


class Review(ScanValue):
    decision: Literal["more", "finish", "revise"]
    edits: tuple[Edit, ...] = ()
    reconsidered: StrictBool = False


EDIT_RULES = """Use null noteId for a new entry, an active N ID to replace it, and supersedes to retire other entries. Link supporting and contradictory originals per chapter. Cite each strength. Explain unsupported concerns and chapters with limitations. Only scan evidence can originate a decision. Context can qualify it."""

ASSESS = f"""Assess this project across seven chapters in any order. Follow a question across files and repositories. Save conclusions as edits, not a transcript.

Use next to choose a page: {{}} for the index (optionally repositoryId, prefix and offset), ids to open originals, or view for overview (scope and reader handoff), gaps, notebook or skips. Carry a short question and includeNotes to revisit relevant entries. On an open page with more true, save any edits and set next to more. The worker completes the selection automatically before taking another request. In other views use more to continue browsing.

The handoff contains leads, not proof. Only delivered originals, including this page, are citable. To skip pending indexed IDs give exact IDs or complete paths within one repository, why and what remains unknown. Skips cannot establish absence. Reopening a skipped original withdraws that skip; revisit its limitation.

{EDIT_RULES} Save unresolved questions as question notes. Resolve them or turn them into limitations. Cover all seven chapters, open an original from each readable scan repository and explain any skips. Use next null when ready. Once the draft and coverage validate, the worker asks about each readerLead before final review, regardless of next."""

REVIEW = f"""Review the saved notebook and any lead decisions for contradictions and omissions. Treat skipped and unread material as unknown. If more is true, choose more to advance one page. On the last page choose finish with reconsidered true only after checking the draft. Neither choice allows edits.

To change the draft on any page, choose revise with edits and reconsidered false. To revisit evidence, save a question note stating what to check and why. The index will reopen with that question. Changes restart lead decisions and review. {EDIT_RULES}"""


class Notebook:
    stage: Literal["assess"] = "assess"

    def __init__(self, archive: Archive, handoff: Handoff) -> None:
        self.archive = archive
        self.handoff = handoff
        self.leads = tuple(
            LeadTarget(id=f"L{i}", **lead.model_dump())
            for i, lead in enumerate(handoff.leads, 1)
        )
        self.query: Index | Open | Browse = Browse(view="overview")
        self.offset = 0
        self.question: str | None = None
        self.include: tuple[str, ...] = ()
        self.requested_notes: tuple[str, ...] = ()
        self.recovering_evidence = False
        self.resolving: NoteId | Chapter | None = None
        self.indexed: set[str] = set()
        self.delivered: set[str] = set()
        self.reopened: set[str] = set()
        self.omissions: tuple[Omission, ...] = ()
        self.notes: dict[str, Edit] = {}
        self.serial = 0
        self.draft: Assessment | None = None
        self.reviewed = 0
        self.result: Assessment | None = None

    @property
    def pending_lead(self) -> LeadTarget | None:
        if self.draft and len(self.draft.lead_decisions) < len(self.leads):
            return self.leads[len(self.draft.lead_decisions)]
        return None

    @property
    def edit_type(self) -> type[Assess | Choose | Resolve | LeadReply | Review]:
        if self.resolving:
            return Choose if isinstance(self.query, Index) else Resolve
        if self.pending_lead:
            return LeadReply
        return Review if self.draft else Assess

    @property
    def output(
        self,
    ) -> type[FirstNote | Assess | Choose | Resolve | LeadReply | Review]:
        return FirstNote if self.needs_first_note else self.edit_type

    @property
    def focus_rule(self) -> OutputRule:
        if self.output is Choose:
            return OutputRule.CHOOSE_EVIDENCE
        if self.resolving in self.notes:
            return OutputRule.QUESTION_PROGRESS
        return OutputRule.CHAPTER_PROGRESS

    def schema_rule(self, cause: BaseException | None) -> OutputRule:
        # Only fixed codes cross the SDK boundary. Even a field name can be model text.
        while cause is not None and not isinstance(cause, ValidationError):
            cause = cause.__cause__
        if cause is None:
            return OutputRule.SCHEMA
        output = self.output
        if output is LeadReply:
            return OutputRule.LEAD_DECISION
        rule = OutputRule.SCHEMA
        for error in cause.errors(
            include_input=False, include_context=False, include_url=False
        ):
            loc = error["loc"]
            if output is Choose or (
                self.resolving and loc in (("edits",), ("next",), ("decision",))
            ):
                return self.focus_rule
            if output is FirstNote and loc in (
                ("edits",),
                ("next",),
                ("question",),
                ("includeNotes",),
                ("skips",),
            ):
                return OutputRule.FIRST_NOTE
            if output is Assess and loc and loc[0] == "next":
                # The union reports every alternative. Only a top-level omission
                # means next is missing. A mixed object may have only extra fields
                # in each branch, plus the same failed "more" check as a scalar.
                match loc[1:], error["type"]:
                    case (), "missing":
                        rule = OutputRule.ASSESS_NEXT_MISSING
                    case ("Open", "ids", *_), kind if kind != "missing":
                        return OutputRule.ASSESS_IDS
                    case ("Index" | "Open" | "Browse",), "model_type":
                        rule = OutputRule.ASSESS_NEXT_SHAPE
                    case ("Index" | "Open" | "Browse", _), (
                        "extra_forbidden" | "missing" | "literal_error"
                    ):
                        rule = OutputRule.ASSESS_NEXT_CHOICE
                    case _ if rule is OutputRule.SCHEMA:
                        rule = OutputRule.ASSESS_NEXT
                continue
            if error["type"] == "extra_forbidden":
                continue
            match loc:
                case ("edits", _, "kind") if output is FirstNote:
                    return OutputRule.FIRST_NOTE
                case ("question",):
                    return OutputRule.ASSESS_QUESTION
                case ("includeNotes", *_) | ("edits", _, "noteId" | "supersedes", *_):
                    return OutputRule.ASSESS_NOTES
                case ("edits", _, "chapters", *_):
                    return OutputRule.ASSESS_CHAPTERS
                case ("edits", *_):
                    return OutputRule.ASSESS_EDIT
                case ("skips", *_):
                    return OutputRule.ASSESS_SKIP
                case ("decision" | "reconsidered",):
                    return OutputRule.REVIEW_DECISION
        return rule

    @property
    def task(self) -> str:
        output = self.output
        if output in (FirstNote, Choose, Resolve, LeadReply):
            if output is LeadReply:
                task = (
                    "Answer the reader's question in target. It is not evidence. "
                    f"{OutputRule.LEAD_DECISION.feedback}. Each page starts fresh. "
                    "Use question to carry relevant E IDs and register IDs to the next page. "
                    "Link an existing concern if it fits. A new concern needs supporting E IDs. "
                    "Skipped excerpts remain unknown. No finding is required."
                )
            elif output is FirstNote:
                task = (
                    f"{OutputRule.FIRST_NOTE.feedback}. "
                    "The worker assigns note IDs and advances the page automatically."
                )
            elif output is Choose:
                target = (
                    "replace target.noteId"
                    if self.resolving in self.notes
                    else "cover target.chapter with null noteId"
                )
                task = (
                    f"{self.focus_rule.feedback}. To decide now, {target} with empty "
                    "supersedes. Cite supporting E IDs for a strength or concern, or "
                    "record a limitation stating what remains unknown."
                )
            else:
                task = (
                    "The worker pages through the selected originals in order. "
                    "Each page starts fresh. While more is true, you can update question "
                    "to carry useful E IDs and contradictions to the next page. "
                    f"{self.focus_rule.feedback}."
                )
            return (
                f"{task} Only delivered originals are citable. "
                "Context can qualify a decision but cannot originate it."
            )
        if self.recovering_evidence:
            return (
                f"Account for outstanding evidence. {OutputRule.EVIDENCE_PROGRESS.feedback}. "
                "The index is not citable. To skip, give IDs within one repository, "
                "a reason and what remains unknown. Use next {} if only skipping."
            )
        return REVIEW if self.draft else ASSESS

    @property
    def opening_new(self) -> bool:
        return isinstance(self.query, Open) and not self.delivered.issuperset(
            self.query.ids
        )

    def redirect(self, *, continuing: bool = False) -> None:
        # The last turn may have selected new originals without seeing them yet.
        if self.draft or self.opening_new:
            return
        if self.progress.pending or self.missing_primary:
            if not continuing:
                self.query = Index()
                self.offset = 0
                self.include = ()
                self.question = None
                self.recovering_evidence = True
            return
        if not self.notes:
            return  # Once covered, rereads use the first-note rule.

        # An open selection can have paged past the requested note already.
        opening = isinstance(self.query, Open)
        if questions := self.questions:
            requested = self.requested_notes if opening else self.include
            self.resolving = next(
                (k for k in requested if k in questions), questions[0]
            )
        elif chapters := self.unaddressed:
            self.resolving = chapters[0]
        else:
            return  # All gaps closed partway through an open selection.
        if opening:
            self.include = tuple(k for k in self.include if k != self.resolving)
        else:
            self.query = Index()
            self.offset = 0
            self.include = ()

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

    @property
    def questions(self) -> tuple[str, ...]:
        return tuple(k for k, n in self.notes.items() if n.kind == "question")

    @property
    def _contents(self) -> set[Edit]:
        # Repeating a note under a fresh ID isn't a revision.
        return {n.model_copy(update={"note_id": None}) for n in self.notes.values()}

    @property
    def unaddressed(self) -> list[Chapter]:
        entered = {
            s.chapter
            for n in self.notes.values()
            if n.kind != "question"
            for s in n.chapters
        }
        return [c for c in get_args(Chapter.__value__) if c not in entered]

    def header(self) -> Record:
        if self.resolving:
            return {
                "view": "choose" if self.output is Choose else "resolve",
                "target": self.notes[self.resolving].model_dump()
                if self.resolving in self.notes
                else {"chapter": self.resolving},
                "question": self.question,
                "coverage": self.progress.model_dump(),
            }
        if lead := self.pending_lead:
            return {
                "view": "lead",
                "target": lead.model_dump(),
                "question": self.question if self.reviewed else None,
                "coverage": self.progress.model_dump(),
            }
        if self.draft:
            return {
                "view": "review",
                "coverage": self.progress.model_dump(),
                "reviewed": self.reviewed,
            }
        return {
            "question": self.question,
            "coverage": self.progress.model_dump(),
            "missingPrimary": self.missing_primary,
            "unaddressed": self.unaddressed,
            "openQuestions": len(self.questions),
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
            # If every ID was accounted for but a primary was skipped in full,
            # offer only its originals for explicit reopening.
            missing = (
                self.missing_primary
                if self.recovering_evidence and not self.progress.pending
                else []
            )
            for row in self.archive.index(query):
                key = row["id"]
                row["state"] = (
                    "delivered"
                    if key in self.delivered
                    else "skipped"
                    if key in skipped
                    else "pending"
                )
                if self.resolving:
                    if key in self.delivered:
                        yield row
                elif (
                    not self.recovering_evidence
                    or row["state"] == "pending"
                    or row["repositoryId"] in missing
                ):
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
            for lead in self.leads:
                yield {"readerLead": lead.model_dump()}
            for key in self.handoff.evidence_ids:
                yield {"lead": key}
        elif query.view == "gaps":
            for gap in self.archive.source.missing:
                yield {"unread": gap}
        elif query.view == "notebook":
            for note in self.notes.values():
                yield note.model_dump()
        else:
            for skip in self.omissions:
                yield skip.model_dump()

    def rows(self) -> list[Record]:
        if not self.draft:
            start = self.query.offset if isinstance(self.query, Browse) else 0
            notes = [self.notes[key].model_dump() for key in self.include]
            return (notes + list(self._entries())[start:])[self.offset :]
        if lead := self.pending_lead:
            rows = [
                original(self.archive.items[key])
                if key in self.delivered
                else {"id": key, "state": "skipped"}
                for key in lead.evidence_ids
            ]
            rows.extend(
                {"registerId": entry.id, "concern": entry.concern}
                for entry in self.draft.register_entries
            )
            return rows[self.reviewed :]
        rows = [note.model_dump() for note in self.notes.values()]
        if self.draft.lead_decisions:
            concerns = (row for row in rows if row["kind"] == "concern")
            for row, entry in zip(concerns, self.draft.register_entries, strict=True):
                row["registerId"] = entry.id
            rows.extend(
                {"leadDecision": d.model_dump()} for d in self.draft.lead_decisions
            )
        rows.extend({"skipped": skip.model_dump()} for skip in self.omissions)
        rows.extend({"unread": gap} for gap in self.archive.source.missing)
        return rows[self.reviewed :]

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
        if self.result or not isinstance(turn, self.edit_type):
            raise ValueError("Unexpected assessment edit")
        book = copy(self)
        book.recovering_evidence = False
        book.notes = self.notes.copy()
        if isinstance(turn, LeadReply):
            lead = self.pending_lead
            assert lead and self.draft
            outcome = turn.outcome
            if turn.lead_id != lead.id or more != (outcome == "more"):
                raise RejectedOutput(OutputRule.LEAD_DECISION)
            if outcome == "more":
                book.question = turn.question or (
                    self.question if self.reviewed else None
                )
                book.reviewed += len(sent)
                return book
            draft = self.draft
            if isinstance(outcome, Note):
                edit = Edit.model_validate(outcome.model_dump())
                if not edit.conclusions:
                    raise RejectedOutput(OutputRule.LEAD_DECISION)
                book._edit((edit,))
                draft = book._assemble()
                outcome = AcceptedLead(
                    kind="accepted", register_id=draft.register_entries[-1].id
                )
            elif isinstance(outcome, AcceptedLead) and not any(
                entry.id == outcome.register_id for entry in draft.register_entries
            ):
                raise RejectedOutput(OutputRule.LEAD_DECISION)
            decision = LeadDecision(**lead.model_dump(), outcome=outcome)
            book.draft = draft.model_copy(
                update={"lead_decisions": (*self.draft.lead_decisions, decision)}
            )
            book.question = None
            book.reviewed = 0
            return book

        if isinstance(turn, Review):
            if turn.decision == "finish":
                if more or turn.edits or not turn.reconsidered:
                    raise RejectedOutput(OutputRule.RECONSIDER)
                book.result = self.draft
            elif turn.decision == "more":
                if not more or turn.edits or turn.reconsidered:
                    raise RejectedOutput(OutputRule.PAGE)
                book.reviewed += len(sent)
            else:
                book._edit(turn.edits)
                if turn.reconsidered or book._contents == self._contents:
                    raise RejectedOutput(OutputRule.RECONSIDER)
                book.reviewed = 0
                # A revision can change what a REG ID means. Decisions belong
                # to the old draft and must not carry over to the new one.
                book.draft = book._candidate(required=not book.questions)
                if not book.draft:
                    book.query = Index()
                    book.offset = 0
                    book.include = book.questions
                    book.question = None
            return book

        if isinstance(turn, Choose):
            if turn.action == "more":
                if not more:
                    raise RejectedOutput(self.focus_rule)
                book.offset += len(sent)
                return book
            if isinstance(turn.action, Open):
                ids = turn.action.ids
                if len(set(ids)) != len(ids) or not self.delivered.issuperset(ids):
                    raise RejectedOutput(self.focus_rule)
                book.query = turn.action
                book.offset = 0
                return book
            # A direct decision has the same obligations as the last reread page.
            turn = Resolve(edits=(turn.action,))
            more = False

        if isinstance(turn, Resolve):
            if not more and not turn.edits:
                raise RejectedOutput(self.focus_rule)
            for edit in turn.edits:
                if self.resolving in self.notes:
                    valid = edit.note_id == self.resolving and (
                        edit.kind == "question" if more else bool(edit.conclusions)
                    )
                else:
                    valid = (
                        not more
                        and not edit.note_id
                        and self.resolving in edit.conclusions
                    )
                if edit.supersedes or not valid:
                    raise RejectedOutput(self.focus_rule)
            book._edit(turn.edits)
            if more:
                book.offset += len(sent)
                book.question = turn.question or self.question
            else:
                book.resolving = None
                book.query = Index()
                book.offset = 0
                book.include = book.questions
                book.question = None
                book.draft = book._candidate(required=False)
            return book

        assert isinstance(turn, Assess)
        if self.needs_first_note and not turn.has_conclusion:
            raise RejectedOutput(OutputRule.FIRST_NOTE)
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
        if more and isinstance(self.query, Open):
            # Only acknowledged rows advance the selection. Keep the unread
            # suffix stable if a prefix note is retired or a later ID skipped.
            end = self.offset + len(sent)
            remaining = self.query.ids[max(0, end - len(self.include)) :]
            if turn.skips:
                newly_skipped = book.skipped - self.skipped
                remaining = tuple(k for k in remaining if k not in newly_skipped)
            book.include = tuple(k for k in self.include[end:] if k in book.notes)
            book.question = turn.question or self.question
            book.offset = 0
            if remaining:
                book.query = Open(ids=remaining)
            else:
                book.query = Index()
                book.draft = book._candidate(required=False)
            return book

        if self.recovering_evidence and not (
            isinstance(turn.next, Open)
            and set(turn.next.ids) <= ids
            or ids.intersection(book.skipped - self.skipped)
        ):
            raise RejectedOutput(OutputRule.EVIDENCE_PROGRESS)

        book.question = turn.question
        book.draft = book._candidate(required=turn.next is None)
        if turn.next == "more":
            if not more or turn.include_notes:
                raise RejectedOutput(OutputRule.PAGE)
            if self.recovering_evidence:
                # Skips remove rows from the filtered view. Rebuild it instead
                # of reusing its offset.
                book.redirect()
                return book
            if not set(self.include) <= book.notes.keys() or (
                isinstance(self.query, Browse)
                and self.query.view == "notebook"
                and any(e.supersedes for e in turn.edits)
            ):
                raise RejectedOutput(OutputRule.PAGE)
            book.offset += len(sent)
            book.question = turn.question or self.question
        elif turn.next is not None:
            if isinstance(turn.next, Open):
                self.archive.open(turn.next)  # validate before committing the cursor
                book.requested_notes = turn.include_notes
            if not set(turn.include_notes) <= book.notes.keys() or len(
                set(turn.include_notes)
            ) != len(turn.include_notes):
                raise RejectedOutput(OutputRule.NOTE_EDIT)
            book.query = turn.next
            book.offset = 0
            book.include = turn.include_notes
        return book

    def _candidate(self, *, required: bool) -> Assessment | None:
        if self.progress.pending or self.missing_primary:
            rule = OutputRule.COVERAGE
        elif self.questions:
            rule = OutputRule.RECONSIDER
        elif self.unaddressed:
            rule = OutputRule.UNASSESSED
        else:
            return self._assemble()
        if required:
            raise RejectedOutput(rule)
        return None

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
