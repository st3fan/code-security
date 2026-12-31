"""Replay validated V5 edits, never model requests or conversation history."""

import json
from hashlib import sha256
from typing import Literal

from bson import BSON
from pydantic import Field, NonNegativeInt
from pydantic_ai import Agent, ToolOutput, UsageLimits
from pydantic_ai.exceptions import (
    ModelRequestTimeout,
    ModelTimeoutError,
    OutputRetriesExceeded,
)
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.common import MAX_BSON_SIZE

from codesec.domain import Identifier, ScanValue
from codesec.projects import Assumptions, Execution, ProviderFailure
from codesec.review import (
    Consolidated,
    Observations,
    OutputRule,
    RejectedOutput,
    ReportProposal,
    ReviewInput,
)
from codesec.review_contract import Stage
from codesec.reviewer_v4.session import Handoff
from codesec.reviewer_v5 import ROUTE
from codesec.reviewer_v5.assessment import (
    Assess,
    Choose,
    LegacyAssess,
    Notebook,
    TurnVersion,
)
from codesec.reviewer_v5.evidence import Archive, Open, Window, wire_size
from codesec.reviewer_v5.reporting import Reporting
from codesec.stages import REVIEW_RULES
from codesec.storage import Database, Record
from codesec.tool_provider import Connection

STALL_LIMIT = 6
_agent = Agent(name="reviewer_v5", instructions=REVIEW_RULES, retries=0)


class Key(ScanValue):
    run_id: Identifier
    slot: NonNegativeInt


class Turn(ScanValue):
    key: Key = Field(alias="_id")
    storage_version: TurnVersion = "1"
    stage: Stage | Literal["assumptions"]
    count: NonNegativeInt
    page_digest: str
    edit: Record

    def model_post_init(self, context: object) -> None:
        if len(BSON.encode(self.model_dump())) > MAX_BSON_SIZE:
            raise ProviderFailure("V5 turn exceeds the BSON storage limit")

    @property
    def digest(self) -> str:
        return sha256(self.model_dump_json().encode()).hexdigest()

    async def commit(self, db: Database, guard: Record, update: Record) -> None:
        async def save(session: AsyncClientSession) -> None:
            result = await db.hosted_runs.update_one(guard, update, session=session)
            if not result.matched_count:
                raise ProviderFailure("Stale or interrupted V5 turn")
            await db.review_turns.insert_one(self.model_dump(), session=session)

        async with db.client.start_session() as session:
            await session.with_transaction(save)


class Journal:
    def __init__(self, source: ReviewInput, handoff: Handoff) -> None:
        self.ref = source.scan
        self.work: Notebook | Reporting = Notebook(Archive(source), handoff)
        self.assumptions: Assumptions | None = None
        self.stalls = 0
        self.seen: set[bytes] = set()
        self._redirect: tuple[TurnVersion, bool] | None = None

    @property
    def book(self) -> Notebook:
        return self.work if isinstance(self.work, Notebook) else self.work.book

    def _prepare_page(self, *, historical: bool = False) -> None:
        # Wait until we know whether the next page was already accepted. Replay
        # its original redirect, but give a resumed worker today's recovery task.
        if self._redirect:
            version, continuing = self._redirect
            self.book.redirect(
                version=version if historical else "4", continuing=continuing
            )
            self._redirect = None

    def _advance(self) -> None:
        result = self.work.result
        if result is None or isinstance(result, ReportProposal):
            raise ValueError("Invalid V5 stage transition")
        self.work = Reporting(self.book, result, self.assumptions)
        self.stalls = 0
        self.seen.clear()

    def interpret(self, slot: int, links: Assumptions) -> Turn:
        # Retain the typed links that classification saw, not the private text.
        # The run's public links will later point at canonical observations.
        if (
            self.assumptions is not None
            or not isinstance(self.work, Reporting)
            or not isinstance(self.work.previous, Observations)
            or self.seen
            or not self.work.items
            or any(link.observation_id not in self.work.items for link in links.links)
        ):
            raise ValueError("Unexpected V5 assumptions")
        observations = self.work.previous
        turn = Turn(
            key=Key(run_id=self.ref.run_id, slot=slot),
            stage="assumptions",
            count=len(observations.items),
            page_digest=sha256(
                observations.model_dump_json(include={"items"}).encode()
            ).hexdigest(),
            edit=links.model_dump(mode="json"),
        )
        self.assumptions = links
        self.work = Reporting(self.book, observations, links)
        return turn

    @classmethod
    async def restore(
        cls,
        db: Database,
        source: ReviewInput,
        handoff: Handoff,
        current: Execution,
        stage: Stage,
    ) -> Journal:
        journal = cls(source, handoff)
        turns = db.review_turns.find({"_id.runId": source.scan.run_id}).sort(
            "_id.slot", 1
        )
        progress = None
        for slot, attempt in enumerate(current.attempts):
            if attempt.stage == "read":
                continue
            result = journal.work.result
            if (attempt.stage == "cwe" and isinstance(result, Consolidated)) or (
                attempt.stage == "recheck" and isinstance(result, ReportProposal)
            ):
                continue  # Separate, at-most-once checkpoints.
            if result is not None:
                journal._advance()
            if attempt.stage == "assumptions":
                if not attempt.usage or not attempt.turn_digest or attempt.rejection:
                    raise ProviderFailure(
                        "Private request has no checkpoint. Refusing to resend."
                    )
            elif attempt.stage != journal.work.stage:
                raise ValueError("Unexpected stage in V5 ledger")
            if not attempt.usage or bool(attempt.turn_digest) == bool(
                attempt.rejection
            ):
                raise ProviderFailure(
                    f"{attempt.stage}: Attempt has no matching V5 checkpoint"
                )
            if attempt.rejection:
                continue
            saved = Turn.model_validate(await anext(turns, None))
            if saved.digest != attempt.turn_digest or saved.key != Key(
                run_id=source.scan.run_id, slot=slot
            ):
                raise ValueError("V5 turn differs from ledger")
            journal._prepare_page(historical=saved.storage_version != "4")
            if attempt.stage == "assumptions":
                restored = journal.interpret(
                    slot, Assumptions.model_validate(saved.edit)
                )
            elif (
                isinstance(journal.work, Notebook)
                and "next" in saved.edit
                and "reconsidered" in saved.edit
            ):
                # A historical turn could still browse after the draft validated.
                # Reconstruct its actual page, not the one we'd offer today.
                edit = LegacyAssess.model_validate(saved.edit)
                restored = journal.accept(
                    slot, journal.work.browse_rows(), saved.count, edit
                )
            elif isinstance(journal.work, Reporting) and "next" in saved.edit:
                edit = journal.work.legacy_output.model_validate(saved.edit)
                restored = journal.accept(
                    slot, journal.work.legacy_rows(), saved.count, edit
                )
            else:
                edit = journal.work.output.model_validate(saved.edit)
                rows = (
                    journal.work.rows(index_only=saved.storage_version == "1")
                    if isinstance(journal.work, Reporting)
                    else journal.work.rows()
                )
                restored = journal.accept(
                    slot, rows, saved.count, edit, version=saved.storage_version
                )
            if restored != saved:
                raise ValueError("V5 page differs from checkpoint")
            progress = journal.book.progress
        journal._prepare_page()
        if stage != journal.work.stage and journal.work.result is not None:
            journal._advance()
        if (
            await anext(turns, None) is not None
            or progress != current.assessment_progress
            or journal.assumptions != current.assumptions
            or stage != journal.work.stage
            or current.completed
            != ROUTE.stages.index(stage) + int(journal.work.result is not None)
        ):
            raise ValueError("Inconsistent V5 checkpoint")
        return journal

    def accept(
        self,
        slot: int,
        rows: list[Record],
        count: int,
        edit: ScanValue,
        *,
        version: TurnVersion = "1",
    ) -> Turn:
        if count > len(rows) or (not count and rows):
            raise ValueError("Invalid V5 page length")
        sent = rows[:count]
        turn = Turn(
            key=Key(run_id=self.ref.run_id, slot=slot),
            storage_version=version,
            stage=self.work.stage,
            count=count,
            page_digest=sha256(
                json.dumps(sent, ensure_ascii=False).encode()
            ).hexdigest(),
            edit=edit.model_dump(mode="json"),
        )
        before = self.work
        continuing = False
        if isinstance(before, Notebook):
            after = before.accept(sent, count < len(rows), edit, version=version)
            continuing = (
                version != "1" and isinstance(before.query, Open) and count < len(rows)
            )
            changed = (
                after.delivered != before.delivered
                or after.indexed != before.indexed
                or after.omissions != before.omissions
                or after.notes != before.notes
                or after.reviewed > before.reviewed
                # The worker can advance through familiar rows to deliver a new
                # original or finish a bounded task. Free browsing still stalls.
                or isinstance(edit, Choose)
                or (continuing and (after.opening_new or after.resolving is not None))
            )
        else:
            after = before.accept(sent, count < len(rows), edit)
            # A worker-directed page can repeat material from another batch.
            changed = (
                after.edits != before.edits
                or after.summary != before.summary
                or after.cursor > before.cursor
            )
            if isinstance(after.result, Consolidated) and self.assumptions:
                self.assumptions = self.assumptions.canonical(after.result.aliases)
        # A lookup at offset zero can expose new decisions. A larger offset
        # into an empty page or a permutation of old rows is not progress.
        prior = len(self.seen)
        self.seen.update(
            sha256(json.dumps(row, ensure_ascii=False).encode()).digest()
            for row in sent
        )
        self.stalls = 0 if changed or len(self.seen) > prior else self.stalls + 1
        if isinstance(after, Notebook) and self.stalls >= 2:
            self._redirect = version, continuing
        self.work = after
        return turn

    async def propose(
        self, slot: int, conn: Connection, window: Window, correction: str | None
    ) -> Turn:
        if self.stalls >= STALL_LIMIT:
            raise ProviderFailure("V5 stopped after six turns without progress")
        work = self.work
        task = f"{work.task}\n\nReturn exactly one tool call for this page. Multiple calls are discarded together."
        require_note = isinstance(work, Notebook) and work.needs_first_note
        if isinstance(work, Notebook) and self.stalls:
            task += (
                f"\n\nConsecutive turns without progress: {self.stalls}. The run stops at {STALL_LIMIT}. "
                "New rows, saved edits and explained skips reset the count. "
                "Revisiting the same rows with a new question does not."
            )
        if require_note:
            task += f"\n\n{OutputRule.FIRST_NOTE.feedback}."
        rows = work.rows()
        count = len(window.page(rows))
        while True:
            body = {**work.header(), "rows": rows[:count], "more": count < len(rows)}
            if correction:
                body["rejected"] = correction
            try:
                reply = await _agent.run(
                    json.dumps(body, ensure_ascii=False, separators=(",", ":")),
                    instructions=task,
                    model=conn.model,
                    model_settings=conn.settings,
                    output_type=ToolOutput(work.output, name=work.stage),
                    usage_limits=UsageLimits(request_limit=1),
                )
            except RejectedOutput:
                raise
            except ProviderFailure:
                if not window.overflow or conn.model.http.attempts or count <= 1:
                    raise
                # Only an undispatched local size check may shrink the page.
                excess = (conn.model.estimated_input or window.limit) - window.limit
                while excess >= 0 and count > 1:
                    count -= 1
                    excess -= wire_size(rows[count])
                continue
            except ModelRequestTimeout, ModelTimeoutError:
                # The agent can expire the request outside the HTTP adapter.
                raise ProviderFailure("Provider request timed out") from None
            except OutputRetriesExceeded as exc:
                if conn.usage and exc.last_cause == "validation_error":
                    rule = (
                        work.schema_rule(exc.__cause__)
                        if isinstance(work, Notebook)
                        else OutputRule.SCHEMA
                    )
                    raise RejectedOutput(rule) from None
                raise ProviderFailure("Invalid V5 tool response") from None
            except Exception:  # noqa: BLE001 - framework errors may include model text
                raise ProviderFailure(
                    "Unexpected V5 tool or framework failure"
                ) from None
            if conn.usage is None:
                raise ProviderFailure("V5 response has no token usage")
            # Only new replies must satisfy this rule. Replay of accepted turns
            # must still reconstruct notebooks that predate the warning.
            if require_note and not (
                isinstance(reply.output, Assess) and reply.output.has_conclusion
            ):
                raise RejectedOutput(OutputRule.FIRST_NOTE)
            version: TurnVersion = "1"
            if work.stage == "assess":
                version = "4"
            elif work.stage == "consolidate":
                version = "2"
            turn = self.accept(slot, rows, count, reply.output, version=version)
            self._prepare_page()
            return turn
