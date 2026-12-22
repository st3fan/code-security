"""Run one approved V4 stage at a time, directly or inside a Temporal Activity."""

import asyncio
from datetime import UTC, datetime, timedelta
from functools import partial

import httpx2
from pydantic import ValidationError

from codesec.citations import ReadContext
from codesec.debug import save_captures
from codesec.domain import ScanRef, ScanValue
from codesec.inference import HostedCall
from codesec.inventory import inventory
from codesec.manual import approved
from codesec.projects import (
    HOSTED,
    STAGES,
    Attempt,
    Execution,
    HostedPlan,
    Job,
    ProviderFailure,
    ReviewBudget,
    Stage,
    execution,
    whole_repository_plan,
)
from codesec.publication import load_report, publish_review, save_assessment
from codesec.reader import DEFAULT_LIMITS, Limits, Scope, SourceReader
from codesec.review import (
    Assessment,
    Classified,
    Consolidated,
    Observations,
    OutputRule,
    RejectedOutput,
    ReportProposal,
)
from codesec.snapshot import MAX_BYTES, snapshot
from codesec.stages import assess, classify, consolidate, observe, report
from codesec.storage import (
    _VERSION,
    Database,
    _payload,
    create_scan,
    interrupt_scan,
    load_scan,
    transition_scan,
)


async def read_approved(
    ref: ScanRef, plan: HostedPlan, github: httpx2.AsyncBaseTransport | None = None
) -> ReadContext:
    tree = await snapshot(plan.pin.repository.name, plan.pin, transport=github)
    files = inventory(tree)
    scope = Scope(scan=ref, reader="assessment", pin=plan.pin)
    limits = DEFAULT_LIMITS
    if plan.whole_repository_digest is not None:
        if whole_repository_plan(tree, plan.budget) != plan:
            raise ProviderFailure("Whole-repository manifest differs from approval")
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


async def _generate(stage: Stage, previous: object, model: HostedCall) -> ScanValue:
    match stage:
        case "assess":
            return await assess(model.source, model)
        case "observe":
            return await observe(Assessment.model_validate(previous), model)
        case "classify":
            return await classify(Observations.model_validate(previous), model)
        case "consolidate":
            return await consolidate(Classified.model_validate(previous), model)
        case "report":
            return await report(Consolidated.model_validate(previous), model)


def _correction(
    stage: Stage, attempts: tuple[Attempt, ...], budget: ReviewBudget
) -> OutputRule | None:
    # A reservation after a rejection counts even if its worker disappeared.
    prior = [a for a in attempts if a.stage == stage]
    rejected = [a.rejection for a in prior if a.rejection is not None]
    if not rejected:
        if prior and budget == "development":
            raise ProviderFailure(f"{stage}: Previous attempt has no checkpoint.")
        return None
    rule = rejected[-1]
    detail = f"{stage} [{rule}]: {rule.feedback}."
    if prior[-1].rejection is None or (budget != "development" and len(rejected) > 1):
        raise ProviderFailure(f"{detail} Correction already attempted.")
    if budget == "development":
        if len(rejected) > 3:
            raise ProviderFailure(f"{detail} Three corrections exhausted.")
    elif budget.requests - len(attempts) < len(STAGES) - STAGES.index(stage):
        raise ProviderFailure(f"{detail} No spare request for correction.")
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

    async def _approved(self, ref: ScanRef, job: Job) -> bool:
        return HOSTED.get(job.project) == job.plan or await approved(self.db, ref, job)

    async def run_stage(self, ref: ScanRef, job: Job, stage: Stage) -> None:
        if not await self._approved(ref, job):
            raise ValueError("No matching hosted review approval")
        plan = job.plan
        plan.check_selection()
        simulated = self.provider is not None
        runs = self.db.hosted_runs
        key = {"_id": ref.run_id}
        if stage == "assess":
            await runs.update_one(
                key,
                {
                    "$setOnInsert": {
                        "storageVersion": _VERSION,
                        **Execution(job=job, simulated=simulated).model_dump(),
                    }
                },
                upsert=True,
            )
        state = _payload(await runs.find_one(key))
        checkpoint = state.pop("checkpoint", None)
        current = Execution.model_validate(state)
        if current.job != job or current.simulated != simulated:
            raise ValueError("Conflicting hosted plan")
        if stage == "assess":
            await create_scan(self.db, ref, plan.request, datetime.now(UTC))
        scan = await load_scan(self.db, ref)
        if scan.request != plan.request:
            raise ValueError("Conflicting hosted scan")
        if scan.finished_at:
            if not any(doc.key == "13-validation" for doc in scan.documents):
                raise ProviderFailure(current.problem or "Review was interrupted")
            await load_report(self.db, ref)
            return
        if scan.state == "queued":
            await transition_scan(self.db, ref, "running", datetime.now(UTC))
        index = STAGES.index(stage)
        pending_write = stage == "report" or (stage == "assess" and not scan.documents)
        if current.completed > index and not pending_write:
            return
        if current.completed < index or (index > 0 and not scan.documents):
            raise ValueError("Missing prior stage")
        remaining = None
        if plan.budget != "development":
            deadline = scan.requested_at + timedelta(seconds=plan.budget.seconds)
            remaining = (deadline - datetime.now(UTC)).total_seconds()
        try:
            if remaining is not None and remaining <= 0:
                raise TimeoutError
            async with asyncio.timeout(remaining):
                if current.completed == index:
                    checkpoint, context = await self._advance(
                        ref, current, stage, checkpoint
                    )
                else:
                    context = await read_approved(ref, plan, self.github)
                # Repeat an interrupted write from its checkpoint without another call.
                if stage == "assess":
                    await save_assessment(
                        self.db,
                        ref,
                        Assessment.model_validate(checkpoint),
                        context=context,
                    )
                elif stage == "report":
                    await publish_review(
                        self.db,
                        ref,
                        ReportProposal.model_validate(checkpoint),
                        context=context,
                    )
        except ProviderFailure as exc:
            problem = str(exc)
        except TimeoutError:
            problem = (
                "Source timeout reached"
                if remaining is None
                else "Review deadline or source timeout reached"
            )
        except httpx2.HTTPError:
            problem = f"{stage}: GitHub source request failed"
        except ValueError:
            problem = f"{stage}: Source, checkpoint or publication validation failed"
        else:
            return
        await runs.update_one(key, {"$set": {"problem": problem}})
        raise ProviderFailure(problem)

    async def _advance(
        self,
        ref: ScanRef,
        current: Execution,
        stage: Stage,
        previous: object,
    ) -> tuple[ScanValue, ReadContext]:
        job = current.job
        plan = job.plan
        runs = self.db.hosted_runs
        index = STAGES.index(stage)
        key = {"_id": ref.run_id, "completed": index}
        attempts = current.attempts
        while True:
            correction = _correction(stage, attempts, plan.budget)
            slot = len(attempts)
            if plan.budget != "development" and slot >= plan.budget.requests:
                raise ProviderFailure("Request budget exhausted")
            context = await read_approved(ref, plan, self.github)
            if not await self._approved(ref, job):
                raise ProviderFailure("Hosted review approval changed")
            plan.check_selection()
            model = HostedCall(
                job,
                context,
                self.provider,
                approved=partial(self._approved, ref, job),
                correction=correction,
            )
            # Claim this exact slot before I/O, including on Activity redelivery.
            reserved = await runs.update_one(
                {**key, f"attempts.{slot}": {"$exists": False}},
                {"$push": {"attempts": Attempt(stage=stage).model_dump()}},
            )
            if not reserved.matched_count:
                raise ProviderFailure("Attempt already reserved or stage advanced")
            rejection = None
            try:
                result = await _generate(stage, previous, model)
            except RejectedOutput as exc:
                rejection = exc.rule
            except ValidationError as exc:
                # Pydantic wraps domain validators. Never forward its input or message.
                error = exc.errors(include_input=False)[0].get("ctx", {}).get("error")
                if model.usage is None or not isinstance(error, RejectedOutput):
                    raise
                rejection = error.rule
            finally:
                attempt = Attempt(stage=stage, usage=model.usage, rejection=rejection)
                await runs.update_one(
                    {"_id": ref.run_id},
                    {"$set": {f"attempts.{slot}": attempt.model_dump()}},
                )
                if model.adapter.captures:
                    await save_captures(self.db, ref, slot, model.adapter.captures)
            if rejection is None:
                break
            attempts += (attempt,)
        updated = await runs.update_one(
            key, {"$set": {"completed": index + 1, "checkpoint": result.model_dump()}}
        )
        if not updated.matched_count:
            raise ValueError("Stage advanced concurrently")
        return result, context

    async def interrupt(self, ref: ScanRef, job: Job) -> None:
        state = await execution(self.db, ref)
        if state is None:
            if not await approved(self.db, ref, job):
                return
        elif state.job != job or state.simulated != (self.provider is not None):
            return
        await interrupt_scan(self.db, ref, job.plan.request, datetime.now(UTC))

    async def run(self, ref: ScanRef, job: Job) -> ScanRef:
        try:
            for stage in STAGES:
                await self.run_stage(ref, job, stage)
        except BaseException:
            await self.interrupt(ref, job)
            raise
        return ref
