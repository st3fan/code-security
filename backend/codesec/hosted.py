"""Run one approved V4 stage at a time, directly or inside a Temporal Activity."""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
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

from codesec import capacity, cwe_mcp, project_catalog, tool_provider, verification
from codesec.chat import HOMELAB_REQUEST_TIMEOUT
from codesec.citations import ReadContext
from codesec.cwe_result import CweResult
from codesec.debug import save_captures
from codesec.domain import Scan, ScanRef, ScanValue
from codesec.inference import HostedCall, provider_for
from codesec.inventory import inventory
from codesec.manual import approved, permission, sharing_allowed
from codesec.project_plan import approved_markdown, load_plan
from codesec.project_review import ProjectContext, VerifiedInput, read_project
from codesec.projects import (
    HOSTED,
    Assumptions,
    Attempt,
    AttemptStage,
    CombinedPlan,
    Execution,
    HostedPlan,
    Job,
    ProjectJob,
    ProviderFailure,
    ReaderUpdate,
    Stage,
    StageTiming,
    execution,
    reading_policy,
    whole_repository_plan,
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
from codesec.reader import DEFAULT_LIMITS, Limits, ReadLog, Scope, SourceReader
from codesec.report import Register, assessment_documents
from codesec.review import (
    Assessment,
    Consolidated,
    Observations,
    Origin,
    RejectedOutput,
    ReportProposal,
    canonical_set,
)
from codesec.review_contract import ReviewEngine
from codesec.review_inputs import (
    InputRef,
    StorageLimit,
    append_receipts,
    input_records,
    load_input,
    load_receipts,
)
from codesec.reviewer_v1.project import ProjectSession, answer
from codesec.reviewer_v1.reading import (
    AGENT_ENGINE,
    Move,
    ProjectMove,
    Session,
    View,
)
from codesec.reviewer_v2 import assessment as assessment_v2
from codesec.reviewer_v2 import conversation as v2
from codesec.reviewer_v2.reader import Reader
from codesec.reviewer_v3 import session as v3
from codesec.reviewer_v3.agent import explore
from codesec.reviewer_v3.provider import connection
from codesec.reviewer_v4 import ROUTE as V4
from codesec.reviewer_v4 import session as v4
from codesec.reviewer_v4.agent import explore as explore_v4
from codesec.reviewer_v4.context import ReaderContext
from codesec.reviewer_v4.provider import connection as connection_v4
from codesec.reviewer_v5 import ROUTE as V5
from codesec.reviewer_v5.evidence import Window
from codesec.reviewer_v5.journal import Journal
from codesec.reviewer_v5.reporting import Reporting
from codesec.snapshot import MAX_BYTES, RepositoryUnavailable, SnapshotLimit, snapshot
from codesec.stages import FIXED_ENGINE, agent
from codesec.storage import (
    _UTC,
    _VERSION,
    Database,
    Record,
    _payload,
    create_scan,
    interrupt_scan,
    load_scan,
)
from codesec.workspace import Scratch, workspace

_WORKER_LIMIT = "Review checkpoint exceeds the BSON storage limit"
_mappings = TypeAdapter(
    dict[str, CweResult | str]
)  # Old checkpoints can contain search queries.
_unavailable = CweResult(
    status="unavailable",
    id=None,
    name=None,
    version=None,
    rationale="CWE classification did not finish.",
)


def _cwe_results(
    stage: Consolidated, plan: HostedPlan | CombinedPlan, saved: object
) -> dict[str, CweResult] | None:
    if not plan.cwe_mcp_endpoint and not plan.cwe_version:
        return None
    progress = _mappings.validate_python(saved)
    version = plan.cwe_version
    results: dict[str, CweResult] = {}
    for item in canonical_set(stage).items:
        result = progress.get(item.id)
        # A server upgrade mid-run must not mix catalog releases or stop publication.
        if (
            isinstance(result, CweResult)
            and result.version
            and (version is None or version == result.version)
        ):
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
    job: Job | ProjectJob,
    http: ProviderHTTP,
    slot: int,
    attempt: Attempt,
    changes: Record,
) -> Record:
    # Only the holder of the last reservation can prove it never dispatched.
    # Diagnostics omit successful HTTP calls, so use the transport's raw log.
    if job.plan.engine in (V4, V5) and not http.attempts and attempt.usage is None:
        return {"$pop": {"attempts": 1}, **({"$set": changes} if changes else {})}
    return {"$set": {**changes, f"attempts.{slot}": attempt.model_dump()}}


def _assessment_record(checkpoint: object) -> Record:
    # Each successive result wraps the previous stage, ending at Assessment.
    for name in ("consolidated", "classified", "observations", "assessment"):
        if isinstance(checkpoint, dict) and name in checkpoint:
            checkpoint = checkpoint[name]
    if not isinstance(checkpoint, dict) or "register" not in checkpoint:
        raise ValueError("Missing assessment checkpoint")
    return checkpoint


def _check_policy(approved: v2.Policy | None, expected: v2.Policy | None) -> None:
    if approved == expected:
        return
    if expected and expected.file_backed:
        # Both generations of inline approvals must replay without changing
        # either their storage format or their context limits.
        inline = expected.model_copy(update={"profile": "full-1"})
        if approved == inline or (
            inline.expand_required
            and approved == inline.model_copy(update={"expand_required": False})
        ):
            return
    raise ProviderFailure("Review requires its original reading policy")


async def read_approved(
    ref: ScanRef,
    plan: HostedPlan,
    github: httpx2.AsyncBaseTransport | None = None,
    *,
    session: Session | None = None,
) -> ReadContext:
    tree = await snapshot(
        plan.pin.repository.name,
        plan.pin,
        rules=plan.rules,
        transport=github,
        complete=plan.engine == v2.ROUTE,
    )
    files = inventory(tree)
    scope = Scope(scan=ref, reader="assessment", pin=plan.pin)
    limits = DEFAULT_LIMITS
    if plan.whole_repository_digest is not None:
        expected = whole_repository_plan(
            tree,
            plan.budget,
            engine=plan.engine,
            selection=plan.selection,
            target=plan.target,
            reasoning_effort=plan.reasoning_effort,
            severity_scale=plan.severity_scale,
            cwe_mcp_endpoint=plan.cwe_mcp_endpoint,
            cwe_version=plan.cwe_version,
            cwe_model=plan.cwe_model,
        )
        _check_policy(plan.policy, expected.policy)
        if expected.model_copy(update={"policy": plan.policy}) != plan:
            raise ProviderFailure("Whole-repository manifest differs from approval")
        if "read" in plan.stages:
            log = session.log if session else ReadLog(scope=scope, spans=())
            if log.scope != scope:
                raise ValueError("Reading session belongs to another scan")
            return ReadContext(tree, files, scope, log)
        if plan.budget != "development":
            # Reject oversized input before allocating line-level provenance.
            paths = {part.path for part in plan.excerpts}
            size = sum(
                len(f.data) for f in tree.files if f.data and f.entry.path in paths
            )
            if size > plan.budget.input_tokens:
                raise ProviderFailure("Whole repository exceeds provider input budget")
        limits = Limits(
            calls=len(plan.excerpts),
            results=sum(part.end for part in plan.excerpts),
            bytes=MAX_BYTES,
        )
    reader = SourceReader(tree, files, scope, limits)
    for part in plan.excerpts:
        read = await reader.read_lines(part.path, part.start, part.end)
        if read.status != "ok":
            raise ValueError("An approved excerpt is incomplete")
    return ReadContext(tree, files, scope, reader.log)


def _correction(
    stage: Stage,
    attempts: tuple[Attempt, ...],
    plan: HostedPlan | CombinedPlan,
    turns: int,
) -> str | None:
    budget = plan.budget
    # A reservation after a rejection counts even if its worker disappeared.
    prior = [a for a in attempts if a.stage == stage]
    rejected = [a.rejection for a in prior if a.rejection is not None]
    if plan.engine == V5 or stage == "read" or (stage == "assess" and plan.policy):
        if (
            (stage == "read" and len(prior) != len(attempts))
            or len(prior) - len(rejected) != turns
            or any(a.usage is None for a in prior)
        ):
            raise ProviderFailure(
                "Reading attempt has no checkpoint"
                if stage == "read"
                else "Assessment attempt has no checkpoint"
            )
        if not prior or prior[-1].rejection is None:
            return None
        if plan.engine in (v2.ROUTE, V5):
            # Bound retries of this particular batch or recall. A corrected
            # response on an earlier batch cannot exhaust a later batch's retries.
            rejected = []
            for attempt in reversed(prior):
                if attempt.rejection is None:
                    break
                rejected.append(attempt.rejection)
            rejected.reverse()
    if not rejected:
        if prior and (budget == "development" or plan.policy):
            raise ProviderFailure(f"{stage}: Previous attempt has no checkpoint.")
        return None
    rule = rejected[-1]
    feedback = prior[-1].reading_issue or rule.feedback
    name = f"Reading turn {turns + 1}" if stage == "read" else stage
    detail = f"{name} [{rule}]: {feedback}."
    if prior[-1].rejection is None or (budget != "development" and len(rejected) > 1):
        raise ProviderFailure(f"{detail} Correction already attempted.")
    if budget == "development":
        if len(rejected) > 3:
            raise ProviderFailure(f"{detail} Three corrections exhausted.")
    elif budget.requests - len(attempts) < len(plan.stages) - plan.stages.index(stage):
        raise ProviderFailure(f"{detail} No spare request for correction.")
    return feedback


class HostedSteps:
    def __init__(
        self,
        db: Database,
        *,
        github: httpx2.AsyncBaseTransport | None = None,
        provider: httpx2.AsyncBaseTransport | None = None,
        engines: tuple[ReviewEngine, ...] = (
            FIXED_ENGINE,
            AGENT_ENGINE,
            assessment_v2.SAMPLED_ENGINE,
            assessment_v2.ENGINE,
        ),
    ) -> None:
        if (github is None) != (provider is None):
            raise ValueError("Simulate both GitHub and the provider or neither")
        self.db = db
        self.github = github
        self.provider = provider
        self.engines = {engine.pin: engine for engine in engines}
        if len(self.engines) != len(engines):
            raise ValueError("Duplicate engine pin")

    async def _approved(self, ref: ScanRef, job: Job | ProjectJob) -> bool:
        if (
            isinstance(job, Job)
            and job.plan.cwe_model is None
            and job.plan.cwe_mcp_endpoint is None
            and HOSTED.get(job.project) == job.plan
        ):
            return True
        return await approved(self.db, ref, job)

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
        job: Job | ProjectJob,
        session: Session | ProjectSession | None,
    ) -> ReadContext | ProjectContext:
        if isinstance(job, ProjectJob):
            if isinstance(session, Session):
                raise TypeError("Expected a project checkpoint")
            return await read_project(self.db, ref, job, self.github, session)
        if isinstance(session, ProjectSession):
            raise TypeError("Unexpected project checkpoint")
        return await read_approved(ref, job.plan, self.github, session=session)

    async def _agent_project(
        self,
        ref: ScanRef,
        current: Execution,
        saved: object,
        pause_at: float | None,
        row: Record,
    ) -> ProjectContext:
        job = current.job
        if not isinstance(job, ProjectJob):
            raise ProviderFailure("Agent requires an approved project")
        reading = current.completed == 0
        prior = [a for a in current.attempts if a.stage == "read"]
        paged = job.plan.engine == V5
        if job.plan.engine in (V4, V5):
            session = (
                v4.Session.model_validate(saved)
                if saved is not None
                else v4.Session(
                    version=5 if paged else 4, scan=ref, request=job.plan.request
                )
            )
        else:
            session = (
                v3.Session.model_validate(saved)
                if saved is not None
                else v3.Session(version=3, scan=ref, request=job.plan.request)
            )
        if (
            session.scan != ref
            or session.request != job.plan.request
            or session.finished == reading
            or session.calls != len(prior)
            or any(a.usage is None or a.rejection for a in prior)
            or current.attempts[: len(prior)] != tuple(prior)
            or (reading and len(prior) != len(current.attempts))
        ):
            raise ProviderFailure(
                f"Reading attempt has no matching V{session.version} checkpoint"
            )
        if paged:
            assert isinstance(session, v4.Session)
            if not reading or current.input_ref:
                raise ValueError("Unexpected early seal")
            await load_receipts(self.db, ref, await load_plan(self.db, ref), session)
            await self.db.review_input_files.create_index(
                [("_id.runId", 1), ("excerpts.id", 1)], unique=True
            )
            await self.db.review_turns.create_index(
                [("_id.runId", 1), ("_id.slot", 1)], unique=True
            )
        with workspace(ref if reading else None) as root:
            project = await read_project(
                self.db, ref, job, self.github, None, root=root
            )
            scratch = Scratch(root / "scratch") if reading else None
            if isinstance(session, v4.Session):
                review = v4.Review(project.plan, project.reads, session, scratch)
                review.check_active = partial(self._check_dispatch, ref)

                # Reserve the argument envelope for the final handoff, plus
                # reconsideration, remaining primary receipts and attempt metadata.
                def fits(saved: v4.Session) -> bool:
                    return _fits_worker(
                        {**row, "session": saved.model_dump()},
                        reserve=128 * 1024 + 8192 + len(project.reads) * 1024,
                    )

                review.fits_worker = fits
            else:
                review = v3.Review(
                    tuple(
                        v3.RepositoryInfo(
                            repository_id=r.source.repository_id,
                            name=r.source.repository,
                            mode=r.source.mode,
                            pin=r.pin,
                            problem=r.problem,
                        )
                        for r in project.plan.repositories
                    ),
                    project.reads,
                    session,
                    scratch,
                )
            if reading:
                await self._explore(ref, current, review, pause_at, row, project)
            project.reads = review.reads
            project.session = review.session
            return project

    async def _explore(
        self,
        ref: ScanRef,
        current: Execution,
        review: v3.Review | v4.Review,
        pause_at: float | None,
        row: Record,
        project: ProjectContext,
    ) -> None:
        job = current.job
        assert isinstance(job, ProjectJob)
        runs = self.db.hosted_runs
        key = {"_id": ref.run_id, "completed": 0, "interrupted": {"$ne": True}}
        slot = review.session.calls
        updates = current.reader_updates
        excerpts = len(review.session.receipts)
        reserved = False
        connect = connection_v4 if isinstance(review, v4.Review) else connection
        version = f"V{review.session.version}"
        async with connect(job, self.provider) as conn:
            conn.model.http.before_dispatch = partial(self._check_dispatch, ref)

            @asynccontextmanager
            async def reserve() -> AsyncGenerator[None]:
                nonlocal reserved
                if not await self._approved(ref, job):
                    raise ProviderFailure("Hosted review approval changed")
                async with capacity.request_slot(
                    self.db, ref, job.plan.selection.provider
                ):
                    reservation = Attempt(stage="read").model_dump()
                    if isinstance(review, v4.Review) and not _stage_attempt(
                        row, slot, reservation, {}
                    ):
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

            async def acknowledge(saved: v3.Session | v4.Session) -> bool:
                nonlocal slot, reserved, updates, excerpts
                if not reserved or saved.calls != slot + 1 or conn.usage is None:
                    raise ProviderFailure(f"Missing {version} request or usage")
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
                if saved.version == 5 and saved.finished:
                    source = replace(
                        project, session=saved, reads=review.reads
                    ).source()
                    seal = InputRef.for_source(source)
                    header, _ = input_records(source, seal)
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
                if isinstance(saved, v4.Session):
                    assert job.plan.context and conn.model.estimated_input is not None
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
                if saved.finished and "read" in current.stage_timings:
                    changes["stageTimings.read.finishedAt"] = datetime.now(UTC)

                async def commit(session: AsyncClientSession | None) -> None:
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
                        raise ProviderFailure(f"Stale or interrupted {version} request")
                    if session:
                        assert isinstance(review, v4.Review)
                        await append_receipts(self.db, review, previous, session)
                        if seal:
                            await self.db.review_inputs.insert_one(
                                header, session=session
                            )
                            await load_input(self.db, seal, session)

                if saved.version == 5:
                    async with self.db.client.start_session() as session:
                        await session.with_transaction(commit)
                else:
                    await commit(None)
                reserved = False
                slot += 1
                return pause_at is not None and monotonic() >= pause_at

            try:
                if isinstance(review, v4.Review):
                    await explore_v4(
                        review,
                        conn.model,
                        settings=conn.settings,
                        reserve=reserve,
                        acknowledge=acknowledge,
                    )
                    return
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
                    case PyMongoError() if job.plan.engine == V5 and (
                        isinstance(exc, ConnectionFailure)
                        or exc.has_error_label("UnknownTransactionCommitResult")
                    ):
                        # Let Temporal reload the receipts. A missing checkpoint
                        # still blocks replay of the reserved model request.
                        raise ConnectionError(
                            "Could not confirm the V5 reader checkpoint"
                        ) from None
                    case ModelRequestTimeout() | ModelTimeoutError():
                        problem = "Provider request timed out"
                    case OutputRetriesExceeded():
                        problem = f"{version} handoff validation corrections exhausted"
                    case ToolRetriesExceeded():
                        problem = f"{version} tool argument or execution corrections exhausted"
                    case UsageLimitExceeded():
                        problem = f"{version} request, token or tool-call limit reached"
                    case UnexpectedModelBehavior():
                        problem = f"{version} framework rejected the model response"
                    case _:
                        problem = f"{version} unexpected tool or framework failure"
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
                    if isinstance(review, v4.Review) and conn.usage:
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
                        _attempt_update(job, conn.model.http, slot, attempt, failed),
                    )

    async def _expand_checkpoint(
        self,
        scan: Scan,
        checkpoint: object,
        *,
        pending_save: Reader | ProjectContext | None = None,
    ) -> InputRef:
        assessment = _assessment_record(checkpoint)
        link = InputRef.model_validate(assessment.pop("inputRef", None))
        if link.run_id != scan.run_id or "source" in assessment:
            raise ValueError("Unexpected checkpoint input")
        if pending_save is not None and not scan.documents:
            # The response was acknowledged but the assessment transaction
            # never committed. save_assessment verifies the digest before writing.
            assessment["source"] = pending_save.source()
        else:
            if not scan.documents or scan.documents[-1].key != "observation-register":
                raise ValueError("Missing assessment register")
            doc = await read_record(self.db, scan.documents[-1], expected_input=link)
            if not isinstance(doc.content, Register):
                raise ValueError("Invalid assessment register")
            assessment["source"] = doc.content.source
            if (
                Assessment.model_validate(assessment).register_entries
                != doc.content.entries
            ):
                raise ValueError("Checkpoint differs from the saved register")
        return link

    async def _v5_journal(
        self, scan: Scan, current: Execution, saved_session: object, stage: Stage
    ) -> Journal:
        session = v4.Session.model_validate(saved_session)
        link = current.input_ref
        prior = [a for a in current.attempts if a.stage == "read"]
        if (
            not link
            or session.calls != len(prior)
            or current.attempts[: len(prior)] != tuple(prior)
            or any(a.usage is None or a.rejection for a in prior)
            or link.run_id != scan.run_id
            or session.version != 5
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
        job: Job | ProjectJob,
        stage: Stage,
        *,
        pause_at: float | None = None,
        prior_timeout: str | None = None,
    ) -> bool | None:
        """Return True only when another Activity must continue this stage."""
        if not await self._approved(ref, job):
            raise ValueError("No matching hosted review approval")
        plan = job.plan
        plan.check_selection()
        route = plan.engine or FIXED_ENGINE.route
        downstream = FIXED_ENGINE.route if route in (v3.ROUTE, V4, V5) else route
        engine = self.engines.get(downstream.pin)
        if engine is None or engine.route != downstream:
            raise ProviderFailure("Review requires its original engine build and route")
        _check_policy(plan.policy, reading_policy(route, plan.selection, plan.budget))
        index = route.stages.index(stage)
        simulated = self.provider is not None
        runs = self.db.hosted_runs.with_options(codec_options=_UTC)
        key = {"_id": ref.run_id}
        file_backed = route in (v3.ROUTE, V4, V5) or (
            plan.policy is not None and plan.policy.file_backed
        )
        if index == 0:
            initial = {
                "storageVersion": _VERSION,
                **Execution(job=job, simulated=simulated).model_dump(),
            }
            if isinstance(plan, CombinedPlan) and plan.context:
                initial["readerContext"] = ReaderContext(
                    window=plan.context.window
                ).model_dump()
            if file_backed and not _fits_worker({**key, **initial}):
                raise ProviderFailure(_WORKER_LIMIT)
            await runs.update_one(key, {"$setOnInsert": initial}, upsert=True)
        row = await runs.find_one(key)
        if row is None:
            raise LookupError("Missing hosted run")
        state = _payload(row.copy())
        checkpoint = state.pop("checkpoint", None)
        saved_session = state.pop("session", None)
        state.pop("verification", None)
        mappings = state.pop("cwe", {})
        current = Execution.model_validate(state)
        if current.job != job or current.simulated != simulated:
            raise ValueError("Conflicting hosted plan")
        if current.interrupted:
            raise ProviderFailure(current.problem or "Review was interrupted")
        if index == 0:
            await create_scan(
                self.db,
                ref,
                plan.request,
                datetime.now(UTC),
                project_id=await project_catalog.identity(self.db, job.project),
            )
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
        # A legacy stage already in flight has no reliable start to backfill.
        if (
            current.completed == index
            and stage not in current.stage_timings
            and not any(a.stage == stage for a in current.attempts)
        ):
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
            if route in (V4, V5):
                row["stageTimings"] = {
                    name: t.model_dump() for name, t in current.stage_timings.items()
                }
        remaining = None
        if plan.budget != "development":
            deadline = scan.requested_at + timedelta(seconds=plan.budget.seconds)
            remaining = (deadline - datetime.now(UTC)).total_seconds()
        try:
            if remaining is not None and remaining <= 0:
                raise TimeoutError
            async with asyncio.timeout(remaining), AsyncExitStack() as request:
                # Avoid reacquiring the source on every timer tick while queued.
                await capacity.check_wait(self.db, ref, plan.selection.provider)
                session = None
                reader = None
                input_ref = None
                project = None
                journal = None
                if route == V5 and stage != "read":
                    if checkpoint is not None or not isinstance(job, ProjectJob):
                        raise ValueError("Expected a V5 turn journal")
                    input_ref = current.input_ref
                    journal = await self._v5_journal(
                        scan, current, saved_session, stage
                    )
                    project = await VerifiedInput.restore(
                        self.db, job, journal.book.archive.source, self.github
                    )
                    checkpoint = journal.work.result
                    if checkpoint is None and isinstance(journal.work, Reporting):
                        checkpoint = journal.work.previous
                elif route in (v3.ROUTE, V4, V5):
                    project = await self._agent_project(
                        ref, current, saved_session, pause_at, row
                    )
                    if stage == "read":
                        return None if project.session.finished else True
                elif plan.policy:
                    reader = Reader(
                        await self._read(ref, job, None), plan.request, plan.policy
                    )
                    if saved_session is not None:
                        await assessment_v2.restore(
                            reader, v2.Session.model_validate(saved_session)
                        )
                    # Replaying the decisions must reproduce the exact acknowledged
                    # slots. Neither an outstanding reservation nor a rejection is a turn.
                    saved = reader.session
                    for name, records in (
                        ("read", saved.history),
                        ("assess", saved.assessment),
                    ):
                        prior = [a for a in current.attempts if a.stage == name]
                        accepted = [
                            i for i, a in enumerate(prior, 1) if not a.rejection
                        ]
                        if any(a.usage is None for a in prior) or accepted != [
                            t.call for t in records
                        ]:
                            raise ProviderFailure(
                                f"{name}: Attempt has no matching V2 checkpoint"
                            )
                    assessed = bool(
                        saved.assessment and saved.assessment[-1].recall is None
                    )
                    if saved.finished != (current.completed >= 1) or assessed != (
                        current.completed >= 2
                    ):
                        raise ValueError("V2 phase differs from completed stages")
                    if reader.full:
                        progress = reader.progress()
                        if saved_session is None:
                            # A preflight or first-call failure must leave all paths unread.
                            row["reading"] = progress.model_dump()
                            if file_backed and not _fits_worker(row):
                                raise StorageLimit(_WORKER_LIMIT)
                            await runs.update_one(
                                {**key, "session": {"$exists": False}},
                                {"$set": {"reading": row["reading"]}},
                            )
                        elif current.reading != progress:
                            raise ValueError(
                                "V2 progress differs from accepted deliveries"
                            )
                elif saved_session is not None:
                    session = (
                        ProjectSession if isinstance(job, ProjectJob) else Session
                    ).model_validate(saved_session)
                if not journal and file_backed and current.completed >= 2:
                    # Keep the exact compact row for sizing the next write.
                    checkpoint = deepcopy(checkpoint)
                    input_ref = await self._expand_checkpoint(
                        scan,
                        checkpoint,
                        pending_save=(
                            project if isinstance(project, ProjectContext) else reader
                        )
                        if stage == "assess" and current.completed == 2
                        else None,
                    )
                if (
                    reader is None
                    and project is None
                    and stage != "read"
                    and "read" in plan.stages
                    and not (session and session.finished)
                ):
                    raise ValueError("Missing final reading checkpoint")
                if current.completed == index:
                    advanced = await self._advance(
                        ref,
                        current,
                        request,
                        stage,
                        checkpoint,
                        engine,
                        session,
                        reader,
                        pause_at,
                        row if file_backed else None,
                        input_ref,
                        project,
                        journal,
                    )
                    if advanced is None:
                        return True
                    checkpoint, context, input_ref = advanced
                elif project:
                    context = project
                else:
                    context = (
                        reader.context
                        if reader
                        else await self._read(ref, job, session)
                    )
                # Repeat an interrupted write from its checkpoint without another call.
                if stage == "assess":
                    await save_assessment(
                        self.db,
                        ref,
                        Assessment.model_validate(checkpoint),
                        context=context,
                        input_ref=input_ref,
                    )
                elif stage == "report":
                    proposal = ReportProposal.model_validate(checkpoint)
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
        except (ProviderFailure, v2.LimitReached, SnapshotLimit, StorageLimit) as exc:
            problem = str(exc)
            if (
                route in (V4, V5)
                and stage != "read"
                and not problem.startswith((f"{stage}:", "assumptions:"))
            ):
                problem = f"{stage}: {problem}"
        except TimeoutError:
            problem = (
                "Source timeout reached"
                if remaining is None
                else "Review deadline or source timeout reached"
            )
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
        job: Job | ProjectJob,
        assessment: Assessment,
        context: ReadContext | ProjectContext | VerifiedInput,
    ) -> None:
        # Leave explicit CLI budgets alone. Only a catalog-approved project
        # has both a frozen destination and a comparable history.
        ref = scan.ref
        if (
            job.plan.target is None
            or job.plan.budget != "development"
            or not await self.db.fix_verifications.find_one(
                {"_id.runId": ref.run_id, "result": {"$exists": False}}, {"_id": 1}
            )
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
        job: Job | ProjectJob,
        assessment: Assessment,
        context: ReadContext | ProjectContext | VerifiedInput,
    ) -> None:
        ref = scan.ref
        runs = self.db.hosted_runs
        key: Record = {
            "_id": ref.run_id,
            "completed": len(job.plan.stages),
            "interrupted": {"$ne": True},
            "attempts.stage": {"$ne": "recheck"},
            "verification": {"$exists": False},
        }
        row = await runs.find_one(key)
        if not row or not isinstance(row["attempts"], list):
            return
        try:
            async with asyncio.timeout(20):
                plan = await load_plan(self.db, ref)
                if isinstance(job, Job) and not plan.matches(job):
                    return
                batch = await verification.candidates(
                    self.db, scan, assessment, context, plan, self.github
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
            if not await self._approved(ref, job):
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
                        agent,
                        "[" + ",".join(c.case.model_dump_json() for c in batch) + "]",
                        sorted({e.id for c in batch for e in c.case.evidence}),
                        verification.TASK,
                        verification.Verdicts,
                        selected=job.plan.selection,
                        private=True,
                        output_limit=2048,
                    )
                confirmed = verification.confirmations(
                    batch, answers, assessment.source, plan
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
                _attempt_update(job, adapter.http, slot, attempt, changes),
            )

    async def _private_input(
        self,
        context: ReadContext | ProjectContext | VerifiedInput,
        stage: Stage,
        previous: object,
        attempts: tuple[Attempt, ...],
        assumptions: Assumptions | None,
    ) -> tuple[Observations, str] | None:
        if (
            not isinstance(context, (ProjectContext, VerifiedInput))
            or not context.plan.approved_threat_digest
        ):
            if assumptions is not None:
                raise ProviderFailure("Unexpected private context checkpoint")
            return None
        frozen = context.plan
        sources = tuple(r.source for r in frozen.repositories)
        if not sharing_allowed(permission(frozen.project, frozen.project_id, sources)):
            raise ProviderFailure(
                "Private threat model sharing is disabled on the worker"
            )
        if stage != "classify" or assumptions is not None:
            return None
        if any(a.stage == "assumptions" for a in attempts):
            raise ProviderFailure(
                "Private request has no checkpoint. Refusing to resend."
            )
        observations = Observations.model_validate(previous)
        if not observations.items:
            return None
        try:
            return observations, await approved_markdown(
                self.db,
                context.source.scan
                if isinstance(context, VerifiedInput)
                else context.ref,
                frozen,
            )
        except ValueError:
            raise ProviderFailure(
                "The approved threat model is missing or changed. No private text was sent."
            ) from None

    async def _advance(
        self,
        ref: ScanRef,
        current: Execution,
        request: AsyncExitStack,
        stage: Stage,
        previous: object,
        engine: ReviewEngine,
        session: Session | ProjectSession | None,
        reader: Reader | None,
        pause_at: float | None,
        worker: Record | None,
        input_ref: InputRef | None,
        project: ProjectContext | VerifiedInput | None,
        journal: Journal | None,
    ) -> (
        tuple[ScanValue, ReadContext | ProjectContext | VerifiedInput, InputRef | None]
        | None
    ):
        job = current.job
        plan = job.plan
        runs = self.db.hosted_runs
        index = current.completed
        key = {"_id": ref.run_id, "completed": index, "interrupted": {"$ne": True}}
        attempts = current.attempts
        assumptions = current.assumptions
        context = None
        while True:
            slot = len(attempts)
            turns = len(session.history) if session else 0
            if reader:
                turns = len(
                    reader.session.history
                    if stage == "read"
                    else reader.session.assessment
                )
            if journal:
                turns = sum(
                    a.stage == stage and a.turn_digest is not None for a in attempts
                )
            correction = _correction(stage, attempts, plan, turns)
            read_limit = None
            if stage == "read" and reader is None:
                read_limit = plan.reading_turns
                if plan.budget != "development":
                    read_limit -= slot - turns
                if turns >= read_limit:
                    raise ProviderFailure(
                        "Reading turn limit reached before assessment"
                    )
            elif plan.budget != "development" and slot >= plan.budget.requests:
                raise ProviderFailure("Request budget exhausted")
            if project:
                context = project
            elif reader:
                context = reader.context
            elif context is None or correction:
                context = await self._read(ref, job, session)
            if stage == "read" and session is None and reader is None:
                if isinstance(context, ProjectContext):
                    if not isinstance(context.session, ProjectSession):
                        raise TypeError("Expected a fresh project checkpoint")
                    session = context.session
                else:
                    assert isinstance(context, ReadContext)
                    session = Session(log=context.log)
            if not await self._approved(ref, job):
                raise ProviderFailure("Hosted review approval changed")
            plan.check_selection()
            private = await self._private_input(
                context, stage, previous, attempts, assumptions
            )
            purpose: AttemptStage = "assumptions" if private else stage
            calls = sum(a.stage == stage for a in attempts)
            if journal and not private:
                assert isinstance(job, ProjectJob) and job.plan.context
                window = Window(job.plan.context, plan.selection.provider == "openai")
                model = await request.enter_async_context(
                    tool_provider.connection(
                        job,
                        self.provider,
                        reader="V5",
                        homelab_timeout=HOMELAB_REQUEST_TIMEOUT,
                        single_output=journal.work.output,
                        preflight=window.preflight,
                    )
                )
                http = model.model.http
            else:
                model = HostedCall(
                    job,
                    reader or context,
                    self.provider,
                    approved=partial(self._approved, ref, job),
                    correction=correction,
                    read_limit=read_limit,
                    session=session,
                    assumptions=assumptions,
                    calls=calls,
                )
                http = model.adapter.http
            http.before_dispatch = partial(self._check_dispatch, ref)
            if plan.engine == V4 and stage == "assess":
                # The immutable input is stored separately from the worker row.
                # Check its header and file records before paying for assessment.
                assert isinstance(model, HostedCall)
                input_ref = InputRef.for_source(model.source)
                input_records(model.source, input_ref)
            # Claim this exact slot before I/O, including on Activity redelivery.
            reservation = Attempt(stage=purpose).model_dump()
            worker_limit = (
                f"{purpose}: {_WORKER_LIMIT}"
                if plan.engine in (V4, V5)
                else _WORKER_LIMIT
            )
            if worker is not None and not _stage_attempt(worker, slot, reservation, {}):
                raise StorageLimit(worker_limit)
            await request.enter_async_context(
                capacity.request_slot(self.db, ref, plan.selection.provider)
            )
            claim: Record = {"$push": {"attempts": reservation}}
            if private:
                claim["$set"] = {
                    "stageTimings.assumptions.startedAt": datetime.now(UTC)
                }
            reserved = await runs.update_one(
                {**key, f"attempts.{slot}": {"$exists": False}},
                claim,
            )
            if not reserved.matched_count:
                raise ProviderFailure("Attempt already reserved or stage advanced")
            rejection = None
            result = None
            turn = None
            try:
                if isinstance(model, tool_provider.Connection):
                    assert journal
                    turn = await journal.propose(slot, model, window, correction)
                    result = journal.work.result
                elif private:
                    try:
                        links = await model.interpret(*private)
                        if journal:
                            turn = journal.interpret(slot, links)
                        result = links
                    except ProviderFailure as exc:
                        if plan.engine in (V4, V5):
                            raise ProviderFailure(f"assumptions: {exc}") from None
                        raise
                    except ValueError, RejectedOutput:
                        raise ProviderFailure(
                            "The private assessment returned invalid references. No assumptions were saved."
                        ) from None
                elif reader and stage == "read":
                    move = await engine.advance("read", model.view, model.infer)
                    await request.aclose()
                    assert isinstance(move, v2.Move)
                    result = await reader.answer(move, calls)
                elif reader and model.round:
                    proposal = await engine.advance("assess", model.round, model.infer)
                    recall = (
                        proposal.evidence_id
                        if isinstance(proposal, v2.Recall)
                        else None
                    )
                    assessment_v2.record_delivery(reader, model.round, calls, recall)
                    result = proposal
                elif stage == "read":
                    assert session is not None and isinstance(model.view, View)
                    move = await engine.advance("read", model.view, model.infer)
                    await request.aclose()
                    if isinstance(context, ProjectContext):
                        if not isinstance(move, ProjectMove):
                            raise TypeError("Expected a repository-qualified action")
                        result = await answer(context, move)
                    else:
                        assert isinstance(context, ReadContext)
                        assert isinstance(session, Session)
                        if not isinstance(move, Move):
                            raise TypeError("Expected a read proposal")
                        result = await session.answer(context, move)
                else:
                    result = await engine.advance(
                        stage,
                        model.source if stage == "assess" else previous,
                        model.infer,
                    )
            except RejectedOutput as exc:
                rejection = exc.rule
            except ValidationError as exc:
                # Pydantic wraps domain validators. Never forward its input or message.
                error = exc.errors(include_input=False)[0].get("ctx", {}).get("error")
                if model.usage is None or not isinstance(error, RejectedOutput):
                    raise
                rejection = error.rule
            finally:
                await request.aclose()
                attempt = Attempt(
                    stage=purpose,
                    usage=model.usage,
                    http_attempts=http.diagnostics,
                    rejection=rejection,
                    reading_issue=model.adapter.reading_issue
                    if isinstance(model, HostedCall)
                    else None,
                    turn_digest=turn.digest if turn else None,
                )
                changes: Record = {}
                if isinstance(result, Assumptions):
                    changes.update(assumptions=result.model_dump())
                elif turn:
                    assert journal
                    changes.update(
                        completed=index + int(result is not None),
                        assessmentProgress=journal.book.progress.model_dump(),
                    )
                elif isinstance(result, Session | ProjectSession | v2.Session):
                    changes.update(
                        completed=index + int(result.finished),
                        session=result.model_dump(),
                    )
                elif isinstance(result, v2.Recall):
                    assert reader is not None
                    changes.update(session=reader.session.model_dump())
                elif result is not None:
                    payload = result.model_dump()
                    if worker is not None:
                        if isinstance(result, Assessment) and input_ref is None:
                            input_ref = InputRef.for_source(result.source)
                        assert input_ref is not None
                        assessment = _assessment_record(payload)
                        del assessment["source"]
                        assessment["inputRef"] = input_ref.model_dump()
                    changes.update(completed=index + 1, checkpoint=payload)
                    if reader and isinstance(result, Assessment):
                        changes.update(session=reader.session.model_dump())
                if isinstance(result, Consolidated) and assumptions:
                    changes["assumptions"] = assumptions.canonical(
                        result.aliases
                    ).model_dump()
                if reader and reader.full and "session" in changes:
                    changes["reading"] = reader.progress().model_dump()
                acknowledged = attempt.model_dump()
                if worker is not None and not _stage_attempt(
                    worker, slot, acknowledged, changes
                ):
                    changes = {"interrupted": True, "problem": worker_limit}
                    if turn:
                        turn = None
                        attempt = attempt.model_copy(update={"turn_digest": None})
                if "assumptions" in changes and private:
                    # Private interpretation precedes classification in this Activity.
                    finished = datetime.now(UTC)
                    changes["stageTimings.assumptions.finishedAt"] = finished
                    changes["stageTimings.classify.startedAt"] = finished
                elif (
                    changes.get("completed") == index + 1
                    and stage in current.stage_timings
                ):
                    changes[f"stageTimings.{stage}.finishedAt"] = datetime.now(UTC)
                # Only the latest reservation may acknowledge work. Save its usage
                # and checkpoint together, even if the worker dies before publication.
                guard: Record = {
                    **key,
                    f"attempts.{slot}.stage": purpose,
                    f"attempts.{slot}.usage": None,
                    f"attempts.{slot + 1}": {"$exists": False},
                }
                update = _attempt_update(job, http, slot, attempt, changes)
                if turn:
                    await turn.commit(self.db, guard, update)
                else:
                    updated = await runs.update_one(guard, update)
                    if not updated.matched_count:
                        raise ProviderFailure("Stale or interrupted attempt")
                    if isinstance(model, HostedCall) and model.adapter.captures:
                        await save_captures(self.db, ref, slot, model.adapter.captures)
            if "interrupted" in changes:
                raise StorageLimit(worker_limit)
            if isinstance(result, Assumptions):
                assumptions = result
            elif isinstance(result, Session | ProjectSession) and not result.finished:
                session = result
                if isinstance(result, Session):
                    assert isinstance(context, ReadContext)
                    context = replace(context, log=result.log)
            elif reader and isinstance(result, v2.Session | v2.Recall):
                if isinstance(result, v2.Session) and result.finished:
                    return result, reader.context, None
            elif result is not None:
                return result, context, input_ref
            attempts += (attempt,)
            if pause_at is not None and monotonic() >= pause_at:
                return None

    async def cwe_ids(self, ref: ScanRef) -> list[str]:
        row = await self.db.hosted_runs.find_one(
            {
                "_id": ref.run_id,
                "$or": [
                    {"checkpoint.classified": {"$exists": True}},
                    {
                        "job.plan.engine.pin.id": V5.pin.id,
                        "completed": V5.stages.index("report"),
                    },
                ],
            },
            {"checkpoint": 1, "session": 1},
        )
        if not row:
            return []
        checkpoint = row.get("checkpoint")
        if checkpoint is None:
            current = await execution(self.db, ref)
            if not current or current.interrupted or current.job.plan.engine != V5:
                return []
            journal = await self._v5_journal(
                await load_scan(self.db, ref), current, row["session"], "consolidate"
            )
            checkpoint = journal.work.result
        elif "inputRef" in _assessment_record(checkpoint):
            await self._expand_checkpoint(await load_scan(self.db, ref), checkpoint)
        stage = Consolidated.model_validate(checkpoint)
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
        checkpoint = state.pop("checkpoint", None)
        current = Execution.model_validate(state)
        job = current.job
        plan = job.plan
        if (
            current.interrupted
            or current.simulated != (self.provider is not None)
            or current.completed != plan.stages.index("report")
            or not plan.cwe_mcp_endpoint
            or plan.cwe_mcp_endpoint != cwe_mcp.configuration().endpoint
            or observation_id in _mappings.validate_python(mappings)
        ):
            return
        scan = await load_scan(self.db, ref)
        file_backed = plan.engine in (v3.ROUTE, V4, V5) or (
            plan.policy is not None and plan.policy.file_backed
        )
        if plan.engine == V5:
            journal = await self._v5_journal(
                scan, current, row["session"], "consolidate"
            )
            checkpoint = journal.work.result
        elif file_backed:
            checkpoint = deepcopy(checkpoint)
            await self._expand_checkpoint(scan, checkpoint)
        canonical = canonical_set(Consolidated.model_validate(checkpoint))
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
            or not await self._approved(ref, job)
        ):
            return
        if not file_backed:
            register = await read_record(self.db, scan.documents[-1])
            if register.content != Register(
                source=assessment.source, entries=assessment.register_entries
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
        self, ref: ScanRef, job: Job | ProjectJob, problem: str | None = None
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
        elif state.completed < len(job.plan.stages):
            changes: Record = {"interrupted": True}
            if problem:
                changes["problem"] = problem
            await self.db.hosted_runs.update_one(
                {"_id": ref.run_id, "completed": {"$lt": len(job.plan.stages)}},
                {"$set": changes},
            )
        await interrupt_scan(self.db, ref, job.plan.request, datetime.now(UTC))
        await capacity.leave_queue(self.db, ref)

    async def run(self, ref: ScanRef, job: Job | ProjectJob) -> ScanRef:
        async def direct[T](work: Callable[[], Awaitable[T]]) -> T:
            while True:
                try:
                    return await work()
                except capacity.CapacityWait:
                    await asyncio.sleep(capacity.POLL_SECONDS)

        try:
            for stage in job.plan.stages:
                await direct(partial(self.run_stage, ref, job, stage))
                if stage == "consolidate" and job.plan.cwe_mcp_endpoint:
                    for observation_id in await self.cwe_ids(ref):
                        await self.cwe_turn(ref, observation_id)
        except BaseException:
            await self.interrupt(ref, job)
            raise
        return ref
