"""Run one approved V4 stage at a time, directly or inside a Temporal Activity."""

import asyncio
from datetime import UTC, datetime, timedelta

import httpx2
from pymongo import ReturnDocument

from codesec.citations import ReadContext
from codesec.deepseek import DeepSeekCall, ProviderFailure
from codesec.domain import ScanRef, ScanValue
from codesec.inventory import inventory
from codesec.projects import (
    HOSTED,
    STAGES,
    Attempt,
    Execution,
    HostedPlan,
    Job,
    Stage,
    execution,
)
from codesec.publication import load_report, publish_review, save_assessment
from codesec.reader import Scope, SourceReader
from codesec.review import (
    Assessment,
    Classified,
    Consolidated,
    Observations,
    ReportProposal,
)
from codesec.snapshot import snapshot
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
    reader = SourceReader(tree, files, scope)
    for part in plan.excerpts:
        read = await reader.read_lines(part.path, part.start, part.end)
        if read.status != "ok":
            raise ValueError("An approved excerpt is incomplete")
    return ReadContext(tree, files, scope, reader.log)


async def _generate(stage: Stage, previous: object, model: DeepSeekCall) -> ScanValue:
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

    async def run_stage(self, ref: ScanRef, job: Job, stage: Stage) -> None:
        if HOSTED.get(job.project) != job.plan:
            raise ValueError("No matching hosted review approval")
        plan = job.plan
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
        deadline = scan.requested_at + timedelta(seconds=plan.budget.seconds)
        remaining = (deadline - datetime.now(UTC)).total_seconds()
        try:
            if remaining <= 0:
                raise TimeoutError
            async with asyncio.timeout(remaining):
                context = await read_approved(ref, plan, self.github)
                if current.completed == index:
                    checkpoint = await self._advance(
                        ref, job, stage, context, checkpoint
                    )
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
            problem = "Review deadline or source timeout reached"
        except ValueError, httpx2.HTTPError:
            problem = "Invalid source, stage result or citation"
        else:
            return
        await runs.update_one(key, {"$set": {"problem": problem}})
        raise ProviderFailure(problem)

    async def _advance(
        self,
        ref: ScanRef,
        job: Job,
        stage: Stage,
        context: ReadContext,
        previous: object,
    ) -> object:
        plan = job.plan
        model = DeepSeekCall(plan, context, self.provider)
        runs = self.db.hosted_runs
        index = STAGES.index(stage)
        # Reserve before I/O. A crash or lost response never refunds an attempt.
        key = {"_id": ref.run_id, "completed": index}
        reserved = await runs.find_one_and_update(
            {**key, f"attempts.{plan.budget.requests - 1}": {"$exists": False}},
            {"$push": {"attempts": Attempt(stage=stage).model_dump()}},
            projection={"checkpoint": 0},
            return_document=ReturnDocument.AFTER,
        )
        if reserved is None:
            raise ProviderFailure("Request budget exhausted or stage already advanced")
        slot = len(Execution.model_validate(_payload(reserved)).attempts) - 1
        try:
            result = await _generate(stage, previous, model)
        finally:
            if model.usage is not None:
                await runs.update_one(
                    {"_id": ref.run_id},
                    {"$set": {f"attempts.{slot}.usage": model.usage.model_dump()}},
                )
        updated = await runs.update_one(
            key, {"$set": {"completed": index + 1, "checkpoint": result.model_dump()}}
        )
        if not updated.matched_count:
            raise ValueError("Stage advanced concurrently")
        return result

    async def interrupt(self, ref: ScanRef, job: Job) -> None:
        state = await execution(self.db, ref)
        if (
            state is None
            or state.job != job
            or state.simulated != (self.provider is not None)
        ):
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
