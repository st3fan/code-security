"""Run an approved V5 review one durable stage at a time."""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from time import monotonic

import httpx2
from bson import BSON
from pydantic import TypeAdapter, ValidationError
from pydantic_ai.exceptions import (
    ModelRequestTimeout,
    ModelTimeoutError,
    OutputRetriesExceeded,
    ToolRetriesExceeded,
    UnexpectedModelBehavior,
    UsageLimitExceeded,
)
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.common import MAX_BSON_SIZE
from pymongo.errors import ConnectionFailure, PyMongoError

from codesec import capacity, cwe_mcp, tool_provider, verification
from codesec.cwe_result import CweResult
from codesec.domain import Scan, ScanRef
from codesec.inference import interpret, provider_for
from codesec.manual import approved
from codesec.project_plan import load_plan, load_threat_model
from codesec.project_review import ProjectContext, VerifiedInput, read_project
from codesec.projects import (
    Attempt,
    AttemptStage,
    CombinedPlan,
    Execution,
    ProjectJob,
    ProviderFailure,
    ReaderUpdate,
    StageTiming,
    execution,
)
from codesec.provider import secrets
from codesec.provider_http import ProviderHTTP
from codesec.publication import (
    load_report,
    publish_review,
    read_record,
    save_assessment,
    start_review,
)
from codesec.report import Register, assessment_documents
from codesec.review import (
    Assessment,
    Consolidated,
    Observations,
    Origin,
    OutputRule,
    RejectedOutput,
    ReportProposal,
    canonical_set,
)
from codesec.review_contract import REVIEW_VERSION, STAGES, Stage
from codesec.review_inputs import (
    InputRef,
    StorageLimit,
    append_receipts,
    input_header,
    load_input,
    load_receipts,
)
from codesec.reviewer_v5.agent import explore
from codesec.reviewer_v5.context import ReaderContext
from codesec.reviewer_v5.evidence import Window
from codesec.reviewer_v5.journal import Journal
from codesec.reviewer_v5.provider import connection
from codesec.reviewer_v5.reporting import Reporting
from codesec.reviewer_v5.session import Review, Session
from codesec.snapshot import RepositoryUnavailable, SnapshotLimit
from codesec.storage import (
    _UTC,
    _VERSION,
    Database,
    Record,
    _payload,
    interrupt_scan,
    load_scan,
)
from codesec.workspace import Scratch, workspace

_WORKER_LIMIT = "Review checkpoint exceeds the BSON storage limit"
_mappings = TypeAdapter(dict[str, CweResult])
_unavailable = CweResult(
    status="unavailable",
    id=None,
    name=None,
    version=None,
    rationale="CWE classification did not finish.",
)


def _cwe_results(
    stage: Consolidated, plan: CombinedPlan, saved: object
) -> dict[str, CweResult] | None:
    if not plan.cwe_mcp_endpoint:
        return None
    progress = _mappings.validate_python(saved)
    version = None
    results: dict[str, CweResult] = {}
    for item in canonical_set(stage).items:
        result = progress.get(item.id)
        # A server upgrade mid-run must not mix catalog releases or stop publication.
        if result and result.version and (version is None or version == result.version):
            version = result.version
            results[item.id] = result
        else:
            results[item.id] = _unavailable
    return results


def _fits_worker(row: Record, *, reserve: int = 0) -> bool:
    # Always leave room to acknowledge one reservation with usage, a fixed
    # rejection code, a safe failure message and the interruption marker.
    return len(BSON.encode(row)) + reserve + 4096 <= MAX_BSON_SIZE


def _stage_attempt(row: Record, slot: int, attempt: Record, changes: Record) -> bool:
    """Size the exact next row. Discard this local copy if the conditional write fails."""
    ledger = row["attempts"]
    if not isinstance(ledger, list) or len(ledger) not in (slot, slot + 1):
        raise ValueError("Invalid attempt slot")
    # Append the reservation or replace it with its acknowledgement.
    ledger[slot : slot + 1] = [attempt]
    for field, value in changes.items():
        if field.startswith("cwe."):
            mappings = row.setdefault("cwe", {})
            assert isinstance(mappings, dict)
            mappings[field.removeprefix("cwe.")] = value
        else:
            row[field] = value
    return _fits_worker(row)


def _attempt_update(
    http: ProviderHTTP,
    slot: int,
    attempt: Attempt,
    changes: Record,
) -> Record:
    # Only the holder of the last reservation can prove it never dispatched.
    # Diagnostics omit successful HTTP calls, so use the transport's raw log.
    if not http.attempts and attempt.usage is None:
        return {"$pop": {"attempts": 1}, **({"$set": changes} if changes else {})}
    return {"$set": {**changes, f"attempts.{slot}": attempt.model_dump()}}


def _correction(stage: Stage, attempts: tuple[Attempt, ...]) -> OutputRule | None:
    # Each accepted page resets its own correction allowance. Journal.restore
    # has already refused any attempt without an acknowledged result or rejection.
    if (
        not attempts
        or attempts[-1].stage != stage
        or not (rule := attempts[-1].rejection)
    ):
        return None
    if len(attempts) >= 4 and all(
        a.stage == stage and a.rejection for a in attempts[-4:]
    ):
        raise ProviderFailure(
            f"{stage} [{rule}]: {rule.feedback}. Three corrections exhausted."
        )
    return rule


class HostedSteps:
    def __init__(
        self,
        db: Database,
        *,
        github: httpx2.AsyncBaseTransport | None = None,
        provider: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        if (github is None) != (provider is None):
            raise ValueError("Simulate both GitHub and the provider or neither")
        self.db = db
        self.github = github
        self.provider = provider

    async def _check_dispatch(self, ref: ScanRef) -> None:
        # A cancellation can arrive during provider backoff, before Temporal
        # delivers it to the Activity. Every outbound attempt needs a fresh check.
        if not await self.db.runs.find_one(
            {"_id": ref.run_id, "state": "running", "cancelRequestedAt": None},
            {"_id": 1},
        ):
            raise ProviderFailure("Review is no longer active")

    async def _read(
        self,
        ref: ScanRef,
        current: Execution,
        saved: object,
        pause_at: float | None,
        row: Record,
    ) -> bool | None:
        job = current.job
        session = Session.model_validate(saved)
        if (
            session.scan != ref
            or session.request != job.plan.request
            or session.finished
            or current.input_ref
            or session.calls != len(current.attempts)
            or any(
                a.stage != "read" or not a.usage or a.rejection
                for a in current.attempts
            )
        ):
            raise ProviderFailure("Reading attempt has no matching checkpoint")
        await load_receipts(self.db, ref, await load_plan(self.db, ref), session)
        await self.db.review_input_files.create_index(
            [("_id.runId", 1), ("excerpts.id", 1)], unique=True
        )
        await self.db.review_turns.create_index(
            [("_id.runId", 1), ("_id.slot", 1)], unique=True
        )
        with workspace(ref) as root:
            project = await read_project(self.db, ref, job, self.github, root=root)
            review = Review(
                project.plan, project.reads, session, Scratch(root / "scratch")
            )
            review.check_active = partial(self._check_dispatch, ref)

            # Reserve the final handoff, reconsideration, remaining primary
            # receipts and attempt metadata before admitting another read.
            def fits(saved: Session) -> bool:
                return _fits_worker(
                    {**row, "session": saved.model_dump()},
                    reserve=128 * 1024 + 8192 + len(project.reads) * 1024,
                )

            review.fits_worker = fits
            await self._explore(ref, current, review, pause_at, row, project)
            return None if review.session.finished else True

    async def _explore(
        self,
        ref: ScanRef,
        current: Execution,
        review: Review,
        pause_at: float | None,
        row: Record,
        project: ProjectContext,
    ) -> None:
        job = current.job
        runs = self.db.hosted_runs
        key = {"_id": ref.run_id, "completed": 0, "interrupted": {"$ne": True}}
        slot = review.session.calls
        updates = current.reader_updates
        excerpts = len(review.session.receipts)
        reserved = False
        async with connection(job, self.provider) as conn:
            conn.model.http.before_dispatch = partial(self._check_dispatch, ref)

            @asynccontextmanager
            async def reserve() -> AsyncGenerator[None]:
                nonlocal reserved
                if not await approved(self.db, ref, job):
                    raise ProviderFailure("Hosted review approval changed")
                async with capacity.request_slot(
                    self.db, ref, job.plan.selection.provider
                ):
                    reservation = Attempt(stage="read").model_dump()
                    if not _stage_attempt(row, slot, reservation, {}):
                        raise StorageLimit(_WORKER_LIMIT)
                    result = await runs.update_one(
                        {**key, f"attempts.{slot}": {"$exists": False}},
                        {"$push": {"attempts": reservation}},
                    )
                    if not result.matched_count:
                        raise ProviderFailure(
                            "Attempt already reserved or stage advanced"
                        )
                    conn.model.usage = None
                    conn.model.http.attempts.clear()
                    reserved = True
                    yield

            async def acknowledge(saved: Session) -> bool:
                nonlocal slot, reserved, updates, excerpts
                if not reserved or saved.calls != slot + 1 or conn.usage is None:
                    raise ProviderFailure("Missing reader request or usage")
                attempt = Attempt(
                    stage="read",
                    usage=conn.usage,
                    http_attempts=conn.model.http.diagnostics,
                )
                changes: Record = {
                    "completed": int(saved.finished),
                    "session": saved.model_dump(),
                }
                previous = excerpts
                seal = None
                if saved.finished:
                    source = replace(
                        project, session=saved, reads=review.reads
                    ).source()
                    seal = InputRef.for_source(source)
                    header = input_header(source, seal)
                    changes["inputRef"] = seal.model_dump()
                # Commit the activity only with the accepted turn. Never persist
                # a tool argument other than the validated focus label here.
                if len(saved.receipts) > excerpts:
                    excerpts = len(saved.receipts)
                    update = ReaderUpdate(
                        at=datetime.now(UTC), focus=review.focus, excerpts=excerpts
                    )
                    updates = (update, *updates[:2])
                    changes["readerUpdates"] = [u.model_dump() for u in updates]
                review.focus = None
                assert conn.model.estimated_input is not None
                changes["readerContext"] = ReaderContext(
                    window=job.plan.context.window,
                    latest_input=conn.usage.prompt_tokens,
                    input_estimate_error=conn.model.estimated_input
                    - conn.usage.prompt_tokens,
                    estimated_room=saved.room,
                    excerpts=len(saved.receipts),
                    closing=saved.closing,
                ).model_dump()
                if not _stage_attempt(row, slot, attempt.model_dump(), changes):
                    raise StorageLimit(_WORKER_LIMIT)
                changes[f"attempts.{slot}"] = attempt.model_dump()
                if saved.finished:
                    changes["stageTimings.read.finishedAt"] = datetime.now(UTC)

                async def commit(session: AsyncClientSession) -> None:
                    result = await runs.update_one(
                        {
                            **key,
                            f"attempts.{slot}.stage": "read",
                            f"attempts.{slot}.usage": None,
                            f"attempts.{slot + 1}": {"$exists": False},
                        },
                        {"$set": changes},
                        session=session,
                    )
                    if not result.matched_count:
                        raise ProviderFailure("Stale or interrupted reader request")
                    await append_receipts(self.db, review, previous, session)
                    if seal:
                        await self.db.review_inputs.insert_one(header, session=session)
                        await load_input(self.db, seal, session)

                async with self.db.client.start_session() as session:
                    await session.with_transaction(commit)
                reserved = False
                slot += 1
                return pause_at is not None and monotonic() >= pause_at

            try:
                await explore(
                    review,
                    conn.model,
                    settings=conn.settings,
                    reserve=reserve,
                    acknowledge=acknowledge,
                )
            except ProviderFailure, capacity.CapacityWait, StorageLimit:
                raise
            except Exception as exc:  # noqa: BLE001 - never expose framework inputs
                match exc:
                    case PyMongoError() if isinstance(
                        exc, ConnectionFailure
                    ) or exc.has_error_label("UnknownTransactionCommitResult"):
                        # Let Temporal reload the receipts. A missing checkpoint
                        # still blocks replay of the reserved model request.
                        raise ConnectionError(
                            "Could not confirm the reader checkpoint"
                        ) from None
                    case ModelRequestTimeout() | ModelTimeoutError():
                        problem = "Provider request timed out"
                    case OutputRetriesExceeded():
                        problem = "Reader handoff validation corrections exhausted"
                    case ToolRetriesExceeded():
                        problem = (
                            "Reader tool argument or execution corrections exhausted"
                        )
                    case UsageLimitExceeded():
                        problem = "Reader request, token or tool-call limit reached"
                    case UnexpectedModelBehavior():
                        problem = "Reader framework rejected the model response"
                    case _:
                        problem = "Unexpected reader tool or framework failure"
                raise ProviderFailure(problem) from None
            finally:
                # Keep billable usage even on invalid output. Never credit failed tools.
                if reserved:
                    attempt = Attempt(
                        stage="read",
                        usage=conn.usage,
                        http_attempts=conn.model.http.diagnostics,
                    )
                    failed: Record = {}
                    if conn.usage:
                        failed["readerContext.latestInput"] = conn.usage.prompt_tokens
                        failed["readerContext.inputEstimateError"] = None
                        failed["readerContext.estimatedRoom"] = None
                    await runs.update_one(
                        {
                            **key,
                            f"attempts.{slot}.stage": "read",
                            f"attempts.{slot}.usage": None,
                            f"attempts.{slot + 1}": {"$exists": False},
                        },
                        _attempt_update(conn.model.http, slot, attempt, failed),
                    )

    async def _journal(
        self, scan: Scan, current: Execution, saved_session: object, stage: Stage
    ) -> Journal:
        session = Session.model_validate(saved_session)
        link = current.input_ref
        prior = [a for a in current.attempts if a.stage == "read"]
        if (
            not link
            or session.calls != len(prior)
            or current.attempts[: len(prior)] != tuple(prior)
            or any(a.usage is None or a.rejection for a in prior)
            or link.run_id != scan.run_id
            or not session.handoff
            or session.scan != scan.ref
            or session.request != scan.request
            or current.job.plan.request != scan.request
        ):
            raise ValueError("Missing V5 reader checkpoint")
        if stage == "assess":
            source = await load_input(self.db, link)
        else:
            saved = tuple(
                [
                    await read_record(self.db, ref, expected_input=link)
                    for ref in scan.documents
                ]
            )
            if not saved or not isinstance(saved[-1].content, Register):
                raise ValueError("Missing V5 assessment register")
            source = saved[-1].content.source
        if source.scan != scan.ref or source.request != scan.request:
            raise ValueError("V5 evidence belongs to a different review")
        selected = set(session.handoff.evidence_ids)
        if (
            not session.reconsideration
            or len(selected) != len(session.handoff.evidence_ids)
            or not selected <= {e.id for e in source.evidence}
            or any(
                c.mode == "scan" and c.supplied and selected.isdisjoint(c.supplied)
                for c in source.coverage
            )
        ):
            raise ValueError("Invalid reader handoff")
        for receipt, item in zip(session.receipts, source.evidence, strict=True):
            span = receipt.span
            if (
                not item.origin
                or item.origin.pin.repository_id != receipt.repository_id
                or item.path != span.path
                or item.line != span.start
                or item.origin
                != Origin.from_span(item.origin.pin, item.origin.mode, span)
            ):
                raise ValueError("Sealed evidence differs from approved reads")
        journal = await Journal.restore(
            self.db, source, session.handoff, current, stage
        )
        if stage != "assess" and (
            not journal.book.result
            or assessment_documents(journal.book.result) != saved
        ):
            raise ValueError("V5 journal differs from the saved assessment")
        return journal

    async def run_stage(
        self,
        ref: ScanRef,
        job: ProjectJob,
        stage: Stage,
        *,
        pause_at: float | None = None,
        prior_timeout: str | None = None,
    ) -> bool | None:
        """Return True only when another Activity must continue this stage."""
        if not await approved(self.db, ref, job):
            raise ValueError("No matching hosted review approval")
        plan = job.plan
        plan.check_selection()
        index = STAGES.index(stage)
        simulated = self.provider is not None
        runs = self.db.hosted_runs.with_options(codec_options=_UTC)
        key = {"_id": ref.run_id}
        if index == 0:
            initial = {
                "storageVersion": _VERSION,
                "session": Session(
                    version=REVIEW_VERSION, scan=ref, request=plan.request
                ).model_dump(),
                **Execution(
                    job=job,
                    simulated=simulated,
                    reader_context=ReaderContext(window=plan.context.window),
                ).model_dump(),
            }
            if not _fits_worker({**key, **initial}):
                raise ProviderFailure(_WORKER_LIMIT)
            await runs.update_one(key, {"$setOnInsert": initial}, upsert=True)
        row = await runs.find_one(key)
        if row is None:
            raise LookupError("Missing hosted run")
        state = _payload(row.copy())
        saved_session = state.pop("session", None)
        state.pop("verification", None)
        mappings = state.pop("cwe", {})
        current = Execution.model_validate(state)
        if current.job != job or current.simulated != simulated:
            raise ValueError("Conflicting hosted plan")
        if current.interrupted:
            raise ProviderFailure(current.problem or "Review was interrupted")
        scan = await load_scan(self.db, ref)
        if scan.request != plan.request:
            raise ValueError("Conflicting hosted scan")
        if scan.finished_at:
            if not any(doc.key == "13-validation" for doc in scan.documents):
                raise ProviderFailure(current.problem or "Review was interrupted")
            await load_report(self.db, ref)
            return
        if scan.state == "queued":
            await start_review(self.db, ref)
        pending_write = stage == "report" or (stage == "assess" and not scan.documents)
        if current.completed > index and not pending_write:
            return
        if current.completed < index or (
            stage not in ("read", "assess") and not scan.documents
        ):
            raise ValueError("Missing prior stage")
        # Keep the original start across capacity waits, continuations and retries.
        if current.completed == index and stage not in current.stage_timings:
            timing = StageTiming(started_at=datetime.now(UTC))
            await runs.update_one(
                {
                    **key,
                    "completed": index,
                    "interrupted": {"$ne": True},
                    f"stageTimings.{stage}": {"$exists": False},
                },
                {"$set": {f"stageTimings.{stage}": timing.model_dump()}},
            )
            current.stage_timings[stage] = timing
            row["stageTimings"] = {
                name: t.model_dump() for name, t in current.stage_timings.items()
            }
        try:
            # Do not reopen the repository on every timer tick while queued.
            await capacity.check_wait(self.db, ref, plan.selection.provider)
            if stage == "read":
                return await self._read(ref, current, saved_session, pause_at, row)
            journal = await self._journal(scan, current, saved_session, stage)
            context = await VerifiedInput.restore(
                self.db, job, journal.book.archive.source
            )
            if current.completed == index:
                await self._advance(current, context, journal, row, pause_at)
                if journal.work.result is None:
                    return True
            # A lost write after the final turn only needs publication, not inference.
            if stage == "assess":
                await save_assessment(
                    self.db,
                    ref,
                    Assessment.model_validate(journal.work.result),
                    context=context,
                )
            elif stage == "report":
                proposal = ReportProposal.model_validate(journal.work.result)
                await self._verify_repairs(
                    scan,
                    job,
                    proposal.consolidated.classified.observations.assessment,
                    context,
                )
                await publish_review(
                    self.db,
                    ref,
                    proposal,
                    context=context,
                    cwe=_cwe_results(proposal.consolidated, plan, mappings),
                )
        except (ProviderFailure, SnapshotLimit, StorageLimit) as exc:
            problem = str(exc)
            if stage != "read" and not problem.startswith(
                (f"{stage}:", "assumptions:")
            ):
                problem = f"{stage}: {problem}"
        except TimeoutError:
            problem = "Source timeout reached"
        except httpx2.HTTPError:
            problem = f"{stage}: GitHub source request failed"
        except RepositoryUnavailable:
            problem = f"{stage}: Cannot verify public access and repository identity"
        except ValueError, LookupError:
            problem = f"{stage}: Source, checkpoint or publication validation failed"
        else:
            return
        if prior_timeout:
            problem = f"{prior_timeout}; {problem} Uncertain requests were not resent."
        await runs.update_one(
            {**key, "interrupted": {"$ne": True}, "completed": current.completed},
            {"$set": {"problem": problem}},
        )
        raise ProviderFailure(problem)

    async def _verify_repairs(
        self,
        scan: Scan,
        job: ProjectJob,
        assessment: Assessment,
        context: VerifiedInput,
    ) -> None:
        ref = scan.ref
        if not await self.db.fix_verifications.find_one(
            {"_id.runId": ref.run_id, "result": {"$exists": False}}, {"_id": 1}
        ):
            return
        runs = self.db.hosted_runs
        # Preparing evidence and waiting for capacity are part of the recheck.
        # Preserve its first start on redelivery without reserving a paid call.
        await runs.update_one(
            {
                "_id": ref.run_id,
                "stageTimings.recheck": {"$exists": False},
                "attempts.stage": {"$ne": "recheck"},
            },
            {"$set": {"stageTimings.recheck.startedAt": datetime.now(UTC)}},
        )
        await self._check_candidates(scan, job, assessment, context)
        # Skipped candidates and a lost reservation also proceed to publication.
        await runs.update_one(
            {
                "_id": ref.run_id,
                "stageTimings.recheck.startedAt": {"$exists": True},
                "stageTimings.recheck.finishedAt": None,
            },
            {"$set": {"stageTimings.recheck.finishedAt": datetime.now(UTC)}},
        )

    async def _check_candidates(
        self,
        scan: Scan,
        job: ProjectJob,
        assessment: Assessment,
        context: VerifiedInput,
    ) -> None:
        ref = scan.ref
        runs = self.db.hosted_runs
        key: Record = {
            "_id": ref.run_id,
            "completed": len(STAGES),
            "interrupted": {"$ne": True},
            "attempts.stage": {"$ne": "recheck"},
            "verification": {"$exists": False},
        }
        row = await runs.find_one(key)
        if not row or not isinstance(row["attempts"], list):
            return
        try:
            async with asyncio.timeout(20):
                batch = await verification.candidates(
                    self.db, scan, assessment, context, self.github
                )
        except TimeoutError, LookupError, ValueError:
            return
        if not batch:
            return
        slot = len(row["attempts"])
        reservation = Attempt(stage="recheck").model_dump()
        if not _stage_attempt(row, slot, reservation, {}):
            return
        async with capacity.request_slot(self.db, ref, job.plan.selection.provider):
            if not await approved(self.db, ref, job):
                return
            # Even a lost acknowledgment consumes the single verification call.
            reserved = await runs.update_one(
                {**key, f"attempts.{slot}": {"$exists": False}},
                {"$push": {"attempts": reservation}},
            )
            if not reserved.matched_count:
                return
            adapter = provider_for(job, self.provider)
            adapter.http.retry = False
            adapter.http.before_dispatch = partial(self._check_dispatch, ref)
            confirmed = []
            try:
                async with asyncio.timeout(60):
                    answers = await adapter.generate(
                        "[" + ",".join(c.case.model_dump_json() for c in batch) + "]",
                        sorted({e.id for c in batch for e in c.case.evidence}),
                        verification.TASK,
                        verification.Verdicts,
                        output_limit=2048,
                    )
                confirmed = verification.confirmations(
                    batch, answers, assessment.source, context.plan
                )
            except ProviderFailure, ValueError, TimeoutError:
                # A failed optional call must not invalidate fresh discovery.
                pass
            attempt = Attempt(
                stage="recheck",
                usage=adapter.usage,
                http_attempts=adapter.http.diagnostics,
            )
            changes: Record = {"verification": [c.model_dump() for c in confirmed]}
            if not _stage_attempt(row, slot, attempt.model_dump(), changes):
                changes.clear()
            changes["stageTimings.recheck.finishedAt"] = datetime.now(UTC)
            await runs.update_one(
                {
                    "_id": ref.run_id,
                    "interrupted": {"$ne": True},
                    f"attempts.{slot}.stage": "recheck",
                    f"attempts.{slot + 1}": {"$exists": False},
                },
                _attempt_update(adapter.http, slot, attempt, changes),
            )

    async def _private_input(
        self, context: VerifiedInput, journal: Journal
    ) -> tuple[Observations, str] | None:
        frozen = context.plan
        if frozen.threat_ref is None:
            if journal.assumptions is not None:
                raise ProviderFailure("Unexpected private context checkpoint")
            return None
        work = journal.work
        if (
            not isinstance(work, Reporting)
            or work.stage != "classify"
            or journal.assumptions is not None
        ):
            return None
        observations = Observations.model_validate(work.previous)
        if observations.assessment.source != context.source:
            raise ProviderFailure("Evidence changed before threat model assessment")
        if not observations.items:
            return None
        try:
            return observations, await load_threat_model(
                self.db, context.source.scan, frozen
            )
        except ValueError:
            raise ProviderFailure(
                "The saved threat model is missing or changed. No private text was sent."
            ) from None

    async def _advance(
        self,
        current: Execution,
        context: VerifiedInput,
        journal: Journal,
        worker: Record,
        pause_at: float | None,
    ) -> None:
        job = current.job
        plan = job.plan
        ref = context.source.scan
        stage = journal.work.stage
        runs = self.db.hosted_runs
        index = current.completed
        key = {"_id": ref.run_id, "completed": index, "interrupted": {"$ne": True}}
        attempts = current.attempts
        while journal.work.result is None:
            slot = len(attempts)
            correction = _correction(stage, attempts)
            if not await approved(self.db, ref, job):
                raise ProviderFailure("Hosted review approval changed")
            private = await self._private_input(context, journal)
            purpose: AttemptStage = "assumptions" if private else stage
            reservation = Attempt(stage=purpose).model_dump()
            worker_limit = f"{purpose}: {_WORKER_LIMIT}"
            if not _stage_attempt(worker, slot, reservation, {}):
                raise StorageLimit(worker_limit)
            async with AsyncExitStack() as request:
                await request.enter_async_context(
                    capacity.request_slot(self.db, ref, plan.selection.provider)
                )
                if private:
                    model = provider_for(job, self.provider)
                    http = model.http
                else:
                    window = Window(plan.context, plan.selection.provider == "openai")
                    model = await request.enter_async_context(
                        tool_provider.connection(
                            job,
                            self.provider,
                            preflight=window.preflight,
                            single_output=journal.work.output,
                        )
                    )
                    http = model.model.http
                http.before_dispatch = partial(self._check_dispatch, ref)
                # Only the holder of this reservation can acknowledge the turn.
                claim: Record = {"$push": {"attempts": reservation}}
                if private:
                    claim["$set"] = {
                        "stageTimings.assumptions.startedAt": datetime.now(UTC)
                    }
                reserved = await runs.update_one(
                    {**key, f"attempts.{slot}": {"$exists": False}}, claim
                )
                if not reserved.matched_count:
                    raise ProviderFailure("Attempt already reserved or stage advanced")
                rejection = None
                turn = None
                try:
                    if isinstance(model, tool_provider.Connection):
                        turn = await journal.propose(slot, model, window, correction)
                    else:
                        assert private
                        try:
                            links = await interpret(model, *private)
                            turn = journal.interpret(slot, links)
                        except ProviderFailure as exc:
                            raise ProviderFailure(f"assumptions: {exc}") from None
                        except ValueError:
                            raise ProviderFailure(
                                "The private assessment returned invalid references. No assumptions were saved."
                            ) from None
                except RejectedOutput as exc:
                    rejection = exc.rule
                except ValidationError as exc:
                    # Only send a domain rule back, never Pydantic's input or message.
                    error = (
                        exc.errors(include_input=False)[0].get("ctx", {}).get("error")
                    )
                    if model.usage is None or not isinstance(error, RejectedOutput):
                        raise
                    rejection = error.rule
                finally:
                    attempt = Attempt(
                        stage=purpose,
                        usage=model.usage,
                        http_attempts=http.diagnostics,
                        rejection=rejection,
                        turn_digest=turn.digest if turn else None,
                    )
                    changes: Record = {}
                    if turn:
                        changes.update(
                            completed=index + int(journal.work.result is not None),
                            assessmentProgress=journal.book.progress.model_dump(),
                        )
                        if journal.assumptions and (
                            private or isinstance(journal.work.result, Consolidated)
                        ):
                            changes["assumptions"] = journal.assumptions.model_dump()
                    if not _stage_attempt(worker, slot, attempt.model_dump(), changes):
                        changes = {"interrupted": True, "problem": worker_limit}
                        turn = None
                        attempt = attempt.model_copy(update={"turn_digest": None})
                    if private and turn:
                        finished = datetime.now(UTC)
                        changes["stageTimings.assumptions.finishedAt"] = finished
                        changes["stageTimings.classify.startedAt"] = finished
                    elif changes.get("completed") == index + 1:
                        changes[f"stageTimings.{stage}.finishedAt"] = datetime.now(UTC)
                    guard: Record = {
                        **key,
                        f"attempts.{slot}.stage": purpose,
                        f"attempts.{slot}.usage": None,
                        f"attempts.{slot + 1}": {"$exists": False},
                    }
                    update = _attempt_update(http, slot, attempt, changes)
                    if turn:
                        await turn.commit(self.db, guard, update)
                    else:
                        updated = await runs.update_one(guard, update)
                        if not updated.matched_count:
                            raise ProviderFailure("Stale or interrupted attempt")
            if "interrupted" in changes:
                raise StorageLimit(worker_limit)
            attempts += (attempt,)
            if pause_at is not None and monotonic() >= pause_at:
                return

    async def cwe_ids(self, ref: ScanRef) -> list[str]:
        row = await self.db.hosted_runs.find_one(
            {"_id": ref.run_id, "completed": STAGES.index("report")},
            {"session": 1},
        )
        if not row:
            return []
        current = await execution(self.db, ref)
        if not current or current.interrupted:
            return []
        journal = await self._journal(
            await load_scan(self.db, ref), current, row["session"], "consolidate"
        )
        stage = Consolidated.model_validate(journal.work.result)
        return [item.id for item in canonical_set(stage).items]

    async def cwe_turn(self, ref: ScanRef, observation_id: str) -> None:
        runs = self.db.hosted_runs.with_options(codec_options=_UTC)
        row = await runs.find_one({"_id": ref.run_id})
        if row is None:
            raise LookupError("Missing hosted run")
        state = _payload(row.copy())
        state.pop("session", None)
        state.pop("verification", None)
        mappings = state.pop("cwe", {})
        current = Execution.model_validate(state)
        job = current.job
        plan = job.plan
        if (
            current.interrupted
            or current.simulated != (self.provider is not None)
            or current.completed != STAGES.index("report")
            or not plan.cwe_mcp_endpoint
            or plan.cwe_mcp_endpoint != cwe_mcp.configuration().endpoint
            or observation_id in _mappings.validate_python(mappings)
        ):
            return
        scan = await load_scan(self.db, ref)
        journal = await self._journal(scan, current, row["session"], "consolidate")
        canonical = canonical_set(Consolidated.model_validate(journal.work.result))
        item = next((i for i in canonical.items if i.id == observation_id), None)
        if not item:
            return
        slot = len(current.attempts)
        assessment = canonical.assessment
        if (
            scan.state != "running"
            or scan.request != plan.request
            or assessment.source.scan != ref
            or assessment.source.request != scan.request
            or not await approved(self.db, ref, job)
        ):
            return
        refs = {
            eid
            for entry in assessment.register_entries
            if entry.id in item.register_ids
            for eid in entry.evidence_ids
        }
        context = "\n".join(
            f"{e.path}:{e.line}: {e.excerpt}"
            for e in assessment.source.evidence
            if e.id in refs
        )
        description = f"{item.title}\n{item.current}"
        if any(s in description or s in context for s in secrets()):
            return
        key = {
            "_id": ref.run_id,
            "completed": current.completed,
            "interrupted": {"$ne": True},
        }
        path = f"cwe.{item.id}"
        # Reserve before dispatch. MCP does not report model usage, and an
        # uncertain response must never trigger another classification.
        reservation = Attempt(stage="cwe").model_dump()
        available = {
            **key,
            f"attempts.{slot}": {"$exists": False},
            path: {"$exists": False},
        }
        pending: Record = {path: _unavailable.model_dump()}
        if not _stage_attempt(row, slot, reservation, pending):
            return
        # All serialized mapping turns share one row, from first to last.
        timing = current.stage_timings.get("cwe")
        if timing or not any(a.stage == "cwe" for a in current.attempts):
            pending["stageTimings.cwe"] = StageTiming(
                started_at=timing.started_at if timing else datetime.now(UTC)
            ).model_dump()
        reserved = await runs.update_one(
            available,
            {"$push": {"attempts": reservation}, "$set": pending},
        )
        if not reserved.matched_count:
            return
        await self._check_dispatch(ref)
        try:
            client = cwe_mcp.CweClient(plan.cwe_mcp_endpoint, self.provider)
            result = await client.classify(description, context)
        except cwe_mcp.Unavailable, ValueError:
            result = _unavailable
        changes: Record = {path: result.model_dump()}
        if not _stage_attempt(row, slot, reservation, changes):
            changes.clear()
        if "stageTimings.cwe" in pending:
            changes["stageTimings.cwe.finishedAt"] = datetime.now(UTC)
        if changes:
            await runs.update_one(
                {**key, f"attempts.{slot + 1}": {"$exists": False}},
                {"$set": changes},
            )

    async def interrupt(
        self, ref: ScanRef, job: ProjectJob, problem: str | None = None
    ) -> None:
        state = await execution(self.db, ref)
        if state is None:
            # Permission may have been revoked after dispatch but before the
            # first activity. Close only the exact queued job, without reading source.
            if not await self.db.manual_queue.find_one(
                {"runId": ref.run_id, "job": job.model_dump()}, {"_id": 1}
            ):
                return
        elif state.job != job or state.simulated != (self.provider is not None):
            return
        elif state.completed < len(STAGES):
            changes: Record = {"interrupted": True}
            if problem:
                changes["problem"] = problem
            await self.db.hosted_runs.update_one(
                {"_id": ref.run_id, "completed": {"$lt": len(STAGES)}},
                {"$set": changes},
            )
        await interrupt_scan(self.db, ref, job.plan.request, datetime.now(UTC))
        await capacity.leave_queue(self.db, ref)

    async def run(self, ref: ScanRef, job: ProjectJob) -> ScanRef:
        async def direct[T](work: Callable[[], Awaitable[T]]) -> T:
            while True:
                try:
                    return await work()
                except capacity.CapacityWait:
                    await asyncio.sleep(capacity.POLL_SECONDS)

        try:
            for stage in STAGES:
                await direct(partial(self.run_stage, ref, job, stage))
                if stage == "consolidate" and job.plan.cwe_mcp_endpoint:
                    for observation_id in await self.cwe_ids(ref):
                        await self.cwe_turn(ref, observation_id)
        except BaseException:
            await self.interrupt(ref, job)
            raise
        return ref
