"""Page a stage's inputs and replace individual decisions before binding the whole set."""

from collections.abc import Iterator
from copy import copy
from typing import Literal

from pydantic import NonNegativeInt

from codesec.domain import Identifier, ProjectRequest, ScanValue
from codesec.projects import Assumptions
from codesec.review import (
    ActionDraft,
    Assessment,
    Classified,
    Consolidated,
    ConsolidationDraft,
    Decision,
    Equivalence,
    Exclusion,
    Link,
    Observation,
    ObservationRef,
    Observations,
    OutputRule,
    Rating,
    RejectedOutput,
    ReportDraft,
    ReportProposal,
    Text,
    canonical_set,
)
from codesec.review_contract import Stage
from codesec.reviewer_v5.assessment import Notebook, Question
from codesec.reviewer_v5.evidence import original
from codesec.stages import REPORT_TASK, rating_instructions
from codesec.storage import Record


class Lookup(ScanValue):
    view: Literal["index", "details", "draft", "notes"]
    ids: tuple[Identifier, ...] = ()
    offset: NonNegativeInt = 0


class Page(ScanValue):
    next: Lookup | Literal["more", "work"] | None
    question: Question | None = None


class Resolution(ScanValue):
    register_id: Identifier
    decisions: tuple[Decision, ...] = ()
    exclusion: Exclusion | None = None


class Observe(Page):
    edits: tuple[Resolution, ...] = ()


class Classify(Page):
    edits: tuple[Rating, ...] = ()


class Assignment(ObservationRef):
    group_goal: Text | None
    equivalent: Equivalence | None = None
    links: tuple[Link, ...] = ()


class Consolidate(Page):
    edits: tuple[Assignment, ...] = ()


class Priority(ObservationRef):
    action: ActionDraft


class Report(Page):
    edits: tuple[Priority, ...] = ()
    summary: Text | None = None


type Previous = Assessment | Observations | Classified | Consolidated
type Edit = Resolution | Rating | Assignment | Priority

PAGING = """Each edit replaces one ID's draft, including edits on earlier pages. Carry a short question to the next turn. Use next 'more' to continue this view, or 'work' to resume the required pages after a lookup. Look up the project-wide index, details with originals, or saved draft by IDs (omit ids for all). The notes view shows all chapter notes. Use null to finish only after reading all work rows and checking decisions across pages. Treat skips and unread source as unknowns, never as evidence of absence."""


class Reporting:
    def __init__(
        self, book: Notebook, previous: Previous, assumptions: Assumptions | None
    ) -> None:
        assessment = book.result
        assert assessment
        self.book = book
        self.previous = previous
        self.stage: Stage
        self.output: type[Observe | Classify | Consolidate | Report]
        self.register = {r.id: r for r in assessment.register_entries}
        # Assembly combines supporting and conflicting IDs. Preserve the
        # distinction for later decisions, even if a note was revised.
        concerns = (n for n in book.notes.values() if n.kind == "concern")
        self.conflicts = {
            key: tuple(e for chapter in note.chapters for e in chapter.conflicting)
            for key, note in zip(self.register, concerns, strict=True)
        }
        self.items: dict[str, Observation] = {}
        self.ratings: dict[str, Rating] = {}
        self.work: list[Record] = []
        self.index: dict[str, Record] = {}
        self.edits: dict[str, Edit] = {}
        self.summary: str | None = None
        self.question: str | None = None
        self.query: Lookup | None = None
        self.cursor = self.offset = 0
        self.result: (
            Observations | Classified | Consolidated | ReportProposal | None
        ) = None

        if isinstance(previous, Assessment):
            self.stage, self.output = "observe", Observe
            task = """Give each independently verifiable decision its own action and check. Link all contributing register IDs, reusing them for distinct actions. Each decision needs scan evidence, not context alone. File it under its first register ID. Explain each exclusion and what would settle it. An empty edit clears that ID's decisions and exclusion. Every entry needs a decision or exclusion, never both. Missing tests do not show that a control fails."""
            self.index = {
                k: {"id": k, "concern": r.concern} for k, r in self.register.items()
            }
            relevant = {c for entry in self.register.values() for c in entry.chapters}
            cited = {e for entry in self.register.values() for e in entry.evidence_ids}
            for note in book.notes.values():
                if note.kind == "concern" or not any(
                    c.chapter in relevant for c in note.chapters
                ):
                    continue
                self.work.append(note.model_dump())
                for chapter in note.chapters:
                    for eid in chapter.ids:
                        if eid not in cited:
                            cited.add(eid)
                            self.work.append(original(book.archive.items[eid]))
        elif isinstance(previous, Observations):
            self.stage, self.output = "classify", Classify
            task = rating_instructions(assessment.source)
            self.items = {o.id: o for o in previous.items}
        elif isinstance(previous, Classified):
            self.stage, self.output = "consolidate", Consolidate
            task = """Compare across the entire index. Inspect details before linking decisions. Assign each observation a shared groupGoal or null for standalone work. Each goal needs two distinct decisions. When action, evidence and verification agree, record an equivalent set once under its first member. Equivalent IDs count as one and must agree on groupGoal. Record links under their source only. Link each pair once. A dependency points to a prerequisite. Check for cycles before finishing."""
            self.items = {o.id: o for o in previous.observations.items}
            self.ratings = {r.observation_id: r for r in previous.ratings}
        else:
            self.stage, self.output = "report", Report
            task = REPORT_TASK
            canonical = canonical_set(previous)
            self.items = {o.id: o for o in canonical.items}
            self.ratings = {r.observation_id: r for r in canonical.ratings}
            for s in assessment.sections:
                self.work.append(
                    {
                        "chapter": s.chapter,
                        "citations": len(s.evidence_ids),
                        "firstStrength": next(iter(s.strengths), None),
                        "firstLimitation": next(iter(s.limitations), None),
                        "strengths": len(s.strengths),
                        "limitations": len(s.limitations),
                    }
                )
            self.work.extend(
                {"exclusion": e.model_dump()} for e in canonical.exclusions
            )
            self.work.extend({"group": g.model_dump()} for g in canonical.groups)
            self.work.extend({"link": r.model_dump()} for r in canonical.relationships)

        if self.stage in ("observe", "report"):
            self.work.extend({"unread": gap} for gap in assessment.source.missing)
            self.work.extend(
                {"skipped": skip.model_dump()} for skip in assessment.omissions
            )
            self.work.extend(
                {
                    "repositoryId": c.repository_id,
                    "repository": c.repository,
                    "mode": c.mode,
                }
                for c in assessment.source.coverage
            )
        if assumptions and self.stage in ("classify", "report"):
            request = assessment.source.request
            assert isinstance(request, ProjectRequest)
            self.work.extend(
                {
                    "assumption": link.model_dump(),
                    "projectRevision": request.project_revision,
                }
                for link in assumptions.links
            )
            task += " Use linked assumptions only for conditional impact, uncertainty and priority. Cite project revision and section. Do not infer contents or use assumptions as evidence."
        self.task = f"{task}\n\n{PAGING}"
        for item in self.items.values():
            self.index[item.id] = {
                "id": item.id,
                "title": item.title,
                "action": item.recommendation,
                "registerIds": item.register_ids,
            }
        if self.stage == "consolidate":
            self.work.extend(self.index.values())
        else:
            self.work.extend(
                self._details(tuple(self.index), evidence=self.stage != "report")
            )

    def _details(self, ids: tuple[str, ...], *, evidence: bool) -> Iterator[Record]:
        seen: set[str] = set()
        for key in ids:
            if item := self.items.get(key):
                yield {"observation": item.model_dump()}
                if key in self.ratings:
                    yield {"rating": self.ratings[key].model_dump()}
                links = item.register_ids
            else:
                links = (key,)
            for link in links:
                if link in seen:
                    continue
                seen.add(link)
                entry = self.register[link]
                yield {
                    "register": entry.model_dump(),
                    "conflicting": self.conflicts[link],
                }
                if evidence:
                    for eid in entry.evidence_ids:
                        if eid not in seen:
                            seen.add(eid)
                            yield original(self.book.archive.items[eid])

    def header(self) -> Record:
        return {
            "view": self.query.view if self.query else "work",
            "question": self.question,
            "workRemaining": len(self.work) - self.cursor,
            "entries": len(self.index),
            "drafts": len(self.edits),
            "hasSummary": self.summary is not None,
        }

    def rows(self) -> list[Record]:
        query = self.query
        if not query:
            return self.work[self.cursor :]
        ids = query.ids or tuple(self.index)
        rows: list[Record]
        if query.view == "index":
            rows = [self.index[k] for k in ids]
        elif query.view == "details":
            rows = list(self._details(ids, evidence=True))
        elif query.view == "notes":
            rows = [n.model_dump() for n in self.book.notes.values()]
        else:
            rows = [
                {
                    "id": k,
                    "draft": self.edits[k].model_dump() if k in self.edits else None,
                }
                for k in ids
            ]
            if self.summary:
                rows.append({"summary": self.summary})
        return rows[self.offset :]

    def accept(self, sent: list[Record], more: bool, turn: ScanValue) -> Reporting:
        if not isinstance(turn, self.output) or self.result:
            raise ValueError("Unexpected reporting edit")
        page = copy(self)
        page.edits = self.edits.copy()
        changed: set[str] = set()
        for edit in turn.edits:
            key = (
                edit.register_id
                if isinstance(edit, Resolution)
                else edit.observation_id
            )
            if key in changed:
                raise RejectedOutput(OutputRule.REPEATED_ID)
            changed.add(key)
            if key not in self.index:
                raise RejectedOutput(
                    OutputRule.REGISTER
                    if isinstance(edit, Resolution)
                    else OutputRule.TARGET
                )
            if isinstance(edit, Resolution) and (
                (
                    edit.exclusion
                    and (edit.exclusion.register_id != key or edit.decisions)
                )
                or any(
                    d.register_ids[0] != key
                    or not set(d.register_ids) <= self.index.keys()
                    for d in edit.decisions
                )
            ):
                raise RejectedOutput(OutputRule.REGISTER)
            if isinstance(edit, Assignment):
                if edit.equivalent and (
                    edit.equivalent.members[0] != key
                    or not set(edit.equivalent.members) <= self.index.keys()
                ):
                    raise RejectedOutput(OutputRule.DUPLICATE)
                if any(
                    link.source != key or link.target not in self.index
                    for link in edit.links
                ):
                    raise RejectedOutput(OutputRule.TARGET)
            page.edits[key] = edit
        if isinstance(turn, Report) and turn.summary:
            page.summary = turn.summary
        if self.query is None:
            page.cursor += len(sent)
        page.question = turn.question
        if turn.next is None:
            if page.cursor != len(self.work):
                raise RejectedOutput(OutputRule.PAGE)
            page.result = page._finish()
        elif turn.next == "more":
            if not more:
                raise RejectedOutput(OutputRule.PAGE)
            page.offset += len(sent)
            page.question = turn.question or self.question
        elif turn.next == "work":
            page.query = None
            page.offset = page.cursor
        else:
            if (
                not set(turn.next.ids) <= self.index.keys()
                or len(set(turn.next.ids)) != len(turn.next.ids)
                or (turn.next.view == "notes" and turn.next.ids)
            ):
                raise RejectedOutput(OutputRule.PAGE)
            page.query = turn.next
            page.offset = turn.next.offset
        return page

    def _finish(self) -> Observations | Classified | Consolidated | ReportProposal:
        # The same global checks as V4 apply, independent of page or edit order.
        previous = self.previous
        edits = [self.edits[key] for key in self.index if key in self.edits]
        if isinstance(previous, Assessment):
            batches = [e for e in edits if isinstance(e, Resolution)]
            decisions = (d for batch in batches for d in batch.decisions)
            return Observations(
                assessment=previous,
                items=tuple(
                    Observation(id=f"OBS-{i:03}", **d.model_dump())
                    for i, d in enumerate(decisions, 1)
                ),
                exclusions=tuple(b.exclusion for b in batches if b.exclusion),
            )
        if isinstance(previous, Observations):
            return Classified(
                observations=previous,
                ratings=tuple(e for e in edits if isinstance(e, Rating)),
            )
        if isinstance(previous, Classified):
            assignments = [e for e in edits if isinstance(e, Assignment)]
            goals = tuple(
                dict.fromkeys(e.group_goal for e in assignments if e.group_goal)
            )
            numbers = {goal: i for i, goal in enumerate(goals, 1)}
            return ConsolidationDraft(
                equivalents=tuple(e.equivalent for e in assignments if e.equivalent),
                group_goals=goals,
                assignments={
                    e.observation_id: numbers[e.group_goal] if e.group_goal else None
                    for e in assignments
                },
                relationships=tuple(link for e in assignments for link in e.links),
            ).bind(previous)
        if not self.summary:
            raise RejectedOutput(OutputRule.SCHEMA)
        return ReportDraft(
            summary=self.summary,
            recommendations={
                e.observation_id: e.action for e in edits if isinstance(e, Priority)
            },
        ).bind(previous)
