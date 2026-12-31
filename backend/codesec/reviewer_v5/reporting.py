"""Assign outstanding decisions in bounded batches and validate each stage as a whole."""

from collections.abc import Iterator
from copy import copy
from typing import Literal

from pydantic import Field, NonNegativeInt, StrictBool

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

BATCH_SIZE = 8


class Lookup(ScanValue):
    ids: tuple[Identifier, ...] = Field(min_length=1, max_length=BATCH_SIZE)
    question: Question


class Page(ScanValue):
    finish: StrictBool
    lookup: Lookup | None = None


class Resolution(ScanValue):
    register_id: Identifier
    decisions: tuple[Decision, ...] = ()
    exclusion: Exclusion | None = None


class Observe(Page):
    edits: tuple[Resolution, ...]


class Classify(Page):
    edits: tuple[Rating, ...]


class Assignment(ObservationRef):
    group_goal: Text | None
    equivalent: Equivalence | None = None
    links: tuple[Link, ...] = ()


class Consolidate(Page):
    edits: tuple[Assignment, ...]


class Priority(ObservationRef):
    action: ActionDraft


class Report(Page):
    edits: tuple[Priority, ...]
    summary: Text | None = None


type Previous = Assessment | Observations | Classified | Consolidated
type Edit = Resolution | Rating | Assignment | Priority


class LegacyLookup(ScanValue):
    view: Literal["index", "details", "draft", "notes"]
    ids: tuple[Identifier, ...] = ()
    offset: NonNegativeInt = 0


class LegacyPage[T: Edit](ScanValue):
    """Replay only. The old tool let the model choose an arbitrary cursor."""

    next: LegacyLookup | Literal["more", "work"] | None
    question: Question | None = None
    edits: tuple[T, ...] = ()


class LegacyReport(LegacyPage[Priority]):
    summary: Text | None = None


type Legacy = (
    LegacyPage[Resolution] | LegacyPage[Rating] | LegacyPage[Assignment] | LegacyReport
)


PAGING = """Resolve the assigned IDs in edits. Each edit replaces one ID's draft. You can also revise earlier decisions. Treat skipped and unread material as unknown.

While more is true, set finish false and lookup null. Save any decisions you can support or use edits [] to see the next page. The worker advances automatically.

On the last page, resolve at least one remaining assigned ID with lookup null. Only if details are missing on the last work page, request one lookup with finish false, a specific question and distinct known IDs (register IDs in observation, observation IDs in later stages). The lookup supplies linked originals and saved drafts. Decide after the lookup instead of requesting another.

Set finish true with the last edits only when more and laterBatches are both false. If nothing remains, finish with edits []. The final report needs a summary even with no actions."""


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
        self.legacy_output: type[Legacy]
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
        self.context: list[Record] = []
        self.index: dict[str, Record] = {}
        self.edits: dict[str, Edit] = {}
        self.summary: str | None = None
        self.focus: Lookup | None = None
        self.legacy_query: LegacyLookup | None = None
        self.legacy_cursor = 0
        self.result: (
            Observations | Classified | Consolidated | ReportProposal | None
        ) = None

        if isinstance(previous, Assessment):
            self.stage, self.output = "observe", Observe
            self.legacy_output = LegacyPage[Resolution]
            task = """For each register entry give a supported decision or an exclusion, never both. If scan evidence is insufficient, explain why and what would settle it. No finding is required. Context alone cannot support a decision. Missing tests do not show that a control fails. Give each independently verifiable decision its own action and check. Link all contributing register IDs and file the decision under the first. Reuse an ID for distinct actions. To move an earlier decision, clear its old draft with empty decisions and no exclusion."""
            self.index = {
                k: {"id": k, "concern": r.concern} for k, r in self.register.items()
            }
        elif isinstance(previous, Observations):
            self.stage, self.output = "classify", Classify
            self.legacy_output = LegacyPage[Rating]
            task = rating_instructions(assessment.source)
            self.items = {o.id: o for o in previous.items}
        elif isinstance(previous, Classified):
            self.stage, self.output = "consolidate", Consolidate
            self.legacy_output = LegacyPage[Assignment]
            task = """Compare across the entire index. Use the supplied observations, ratings, register entries and originals to assign each observation a shared groupGoal or null for standalone work. When the details are here, return assignments directly with lookup null. Each goal needs two distinct decisions. When action, evidence and verification agree, record an equivalent set once under its first member. Equivalent IDs count as one and must agree on groupGoal. Record links under their source only. Link each pair once. A dependency points to a prerequisite. Check for cycles before finishing."""
            self.items = {o.id: o for o in previous.observations.items}
            self.ratings = {r.observation_id: r for r in previous.ratings}
        else:
            self.stage, self.output = "report", Report
            self.legacy_output = LegacyReport
            task = REPORT_TASK
            canonical = canonical_set(previous)
            self.items = {o.id: o for o in canonical.items}
            self.ratings = {r.observation_id: r for r in canonical.ratings}
            for s in assessment.sections:
                self.context.append(
                    {
                        "chapter": s.chapter,
                        "citations": len(s.evidence_ids),
                        "firstStrength": next(iter(s.strengths), None),
                        "firstLimitation": next(iter(s.limitations), None),
                        "strengths": len(s.strengths),
                        "limitations": len(s.limitations),
                    }
                )
            self.context.extend(
                {"exclusion": e.model_dump()} for e in canonical.exclusions
            )
            self.context.extend({"group": g.model_dump()} for g in canonical.groups)
            self.context.extend(
                {"link": r.model_dump()} for r in canonical.relationships
            )

        if self.stage in ("observe", "report"):
            self.context.extend({"unread": gap} for gap in assessment.source.missing)
            self.context.extend(
                {"skipped": skip.model_dump()} for skip in assessment.omissions
            )
            self.context.extend(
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
            self.context.extend(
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
        self._start_view()

    def _work(self, ids: tuple[str, ...]) -> Iterator[Record]:
        if self.stage == "observe":
            relevant = {c for key in ids for c in self.register[key].chapters}
            cited = {e for key in ids for e in self.register[key].evidence_ids}
            for note in self.book.notes.values():
                if note.kind == "concern" or not any(
                    c.chapter in relevant for c in note.chapters
                ):
                    continue
                yield note.model_dump()
                for chapter in note.chapters:
                    for eid in chapter.ids:
                        if eid not in cited:
                            cited.add(eid)
                            yield original(self.book.archive.items[eid])
        yield from self.context
        if self.stage == "consolidate":
            yield from self.index.values()
        else:
            yield from self._details(ids, evidence=self.stage != "report")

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

    def _outstanding(self) -> tuple[str, ...]:
        # A decision is filed once but can settle several concerns. Clearing
        # its draft reopens any IDs no longer covered by another decision.
        resolved: set[str] = set()
        for edit in self.edits.values():
            if isinstance(edit, Resolution):
                if edit.exclusion:
                    resolved.add(edit.register_id)
                for decision in edit.decisions:
                    resolved.update(decision.register_ids)
            else:
                resolved.add(edit.observation_id)
        return tuple(k for k in self.index if k not in resolved)

    def _start_view(self, focus: Lookup | None = None) -> None:
        # A lookup stays within the current assignment, even if its request
        # saved some decisions. Only the worker can start the next batch.
        if focus is None:
            self.pending = self._outstanding()
            self.batch = self.pending[:BATCH_SIZE]
        self.focus = focus
        # Freeze the rows until the last page. Edits on an intermediate page
        # must not shift an unread row behind the cursor on replay.
        self.cursor = 0
        self.work: list[Record] = []
        if self.summary:
            self.work.append({"summary": self.summary})
        for key, edit in self.edits.items():
            if (
                not self.pending
                or isinstance(edit, Assignment)
                or (focus and key in focus.ids)
            ):
                self.work.append({"id": key, "draft": edit.model_dump()})
            elif isinstance(edit, Priority):
                self.work.append({**self.index[key], "priority": edit.action.priority})
            elif isinstance(edit, Resolution):
                if edit.exclusion:
                    self.work.append(
                        {"id": key, "excluded": edit.exclusion.disposition}
                    )
                self.work.extend(
                    {"title": d.title, "registerIds": d.register_ids}
                    for d in edit.decisions
                )
        self.index_end: int | None = None
        if focus:
            self.work.extend(self.index[k] for k in self.batch if k not in focus.ids)
            self.work.extend(self.context)
            self.work.extend(self._details(focus.ids, evidence=True))
        else:
            self.work.extend(self._work(self.batch))
            if self.stage == "consolidate":
                # Earlier work pages ended at the index. Preserve that boundary
                # on replay so an accepted finish or lookup stays on a last page.
                self.index_end = len(self.work)
                self.work.extend(self._details(self.batch, evidence=True))

    def header(self) -> Record:
        outstanding = set(self._outstanding())
        header: Record = {
            "view": "lookup" if self.focus else "work",
            "question": self.focus.question if self.focus else None,
            "assigned": [k for k in self.batch if k in outstanding],
            "laterBatches": len(self.pending) > BATCH_SIZE,
            "remaining": len(outstanding),
            "hasSummary": self.summary is not None,
        }
        if self.cursor:
            # A stateless continuation may only contain originals. Carry short
            # labels alongside them; the work rows still deliver the full text.
            header["topicPreviews"] = {
                k: (self.items[k].title if self.items else self.register[k].concern)[
                    :128
                ]
                for k in (self.focus.ids if self.focus else self.batch)
            }
        return header

    def rows(self, *, index_only: bool = False) -> list[Record]:
        end = self.index_end if index_only else None
        return self.work[self.cursor : end]

    def legacy_rows(self) -> list[Record]:
        query = self.legacy_query
        if not query:
            return list(self._work(tuple(self.index)))[self.legacy_cursor :]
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
        return rows[query.offset :]

    def _replay(self, count: int, more: bool, turn: Legacy) -> None:
        query = self.legacy_query
        if not query:
            self.legacy_cursor += count
        if turn.next is None:
            if self.legacy_cursor != len(list(self._work(tuple(self.index)))):
                raise RejectedOutput(OutputRule.PAGE)
            self.result = self._finish()
        elif turn.next == "more":
            if not more:
                raise RejectedOutput(OutputRule.PAGE)
            if query:
                self.legacy_query = query.model_copy(
                    update={"offset": query.offset + count}
                )
        elif turn.next == "work":
            self.legacy_query = None
        else:
            if (
                not set(turn.next.ids) <= self.index.keys()
                or len(set(turn.next.ids)) != len(turn.next.ids)
                or (turn.next.view == "notes" and turn.next.ids)
            ):
                raise RejectedOutput(OutputRule.PAGE)
            self.legacy_query = turn.next
        if not self.result:
            self._start_view()

    def accept(self, sent: list[Record], more: bool, turn: ScanValue) -> Reporting:
        if self.result:
            raise ValueError("Reporting stage already complete")
        if isinstance(turn, LegacyPage):
            if not isinstance(turn, self.legacy_output):
                raise TypeError("Unexpected historical reporting edit")
        elif not isinstance(turn, self.output):
            raise TypeError("Unexpected reporting edit")
        page = copy(self)
        page.edits = self.edits.copy()
        later = set(self.pending[BATCH_SIZE:]) if isinstance(turn, Page) else set()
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
            if key in later or (
                isinstance(edit, Resolution)
                and any(later.intersection(d.register_ids) for d in edit.decisions)
            ):
                raise RejectedOutput(OutputRule.REPORT_BATCH)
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
        if isinstance(turn, (Report, LegacyReport)) and turn.summary:
            page.summary = turn.summary
        if isinstance(turn, LegacyPage):
            page._replay(len(sent), more, turn)
        elif turn.lookup:
            ids = turn.lookup.ids
            if self.focus:
                raise RejectedOutput(OutputRule.LOOKUP_CHAINED)
            if more:
                raise RejectedOutput(OutputRule.LOOKUP_EARLY)
            if turn.finish:
                raise RejectedOutput(OutputRule.LOOKUP_WITH_FINISH)
            if not set(ids) <= self.index.keys():
                raise RejectedOutput(OutputRule.LOOKUP_UNKNOWN_ID)
            if len(set(ids)) != len(ids):
                raise RejectedOutput(OutputRule.LOOKUP_REPEATED_ID)
            page._start_view(turn.lookup)
        elif turn.finish:
            if more or later:
                raise RejectedOutput(OutputRule.REPORT_BATCH)
            page.result = page._finish()
        elif more:
            page.cursor += len(sent)
        else:
            # Don't credit a decision twice, e.g. once alongside a lookup
            # and again when the reply to that lookup leaves the rest open.
            waiting = set(self.batch).intersection(self._outstanding())
            page._start_view()
            if len(page.pending) >= len(self.pending) or (
                waiting and waiting.issubset(page.pending)
            ):
                raise RejectedOutput(OutputRule.REPORT_PROGRESS)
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
            raise RejectedOutput(OutputRule.REPORT_PROGRESS)
        return ReportDraft(
            summary=self.summary,
            recommendations={
                e.observation_id: e.action for e in edits if isinstance(e, Priority)
            },
        ).bind(previous)
