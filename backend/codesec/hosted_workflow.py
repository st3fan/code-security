"""Keep the provider, source text and checkpoints inside Activities."""

import asyncio
from collections.abc import Awaitable
from datetime import timedelta
from time import monotonic
from typing import Literal

from temporalio import activity, workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import (
    ActivityError,
    ApplicationError,
    ChildWorkflowError,
    TimeoutError,
    TimeoutType,
)
from temporalio.service import RPCError

with workflow.unsafe.imports_passed_through():
    from codesec.capacity import POLL_SECONDS, CapacityWait
    from codesec.domain import ScanRef
    from codesec.hosted import HostedSteps
    from codesec.projects import ProjectJob
    from codesec.review_contract import STAGES, Stage

TIMEOUT_PROBLEMS = {
    TimeoutType.HEARTBEAT: "Review activity heartbeat timed out",
    TimeoutType.START_TO_CLOSE: "Review activity execution deadline exceeded",
    TimeoutType.SCHEDULE_TO_CLOSE: "Review activity scheduling deadline exceeded",
    TimeoutType.SCHEDULE_TO_START: "Review activity was not picked up before its deadline",
}


class HostedActivities:
    def __init__(self, steps: HostedSteps) -> None:
        self.steps = steps

    async def _heartbeat[T](self, work: Awaitable[T]) -> T:
        async def pulse() -> None:
            while True:
                activity.heartbeat()
                await asyncio.sleep(1)

        heartbeat = asyncio.create_task(pulse())
        try:
            return await work
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)

    @activity.defn
    async def hosted_stage(
        self, ref: ScanRef, job: ProjectJob, stage: Stage
    ) -> bool | None | Literal["waiting"]:
        # Yield between acknowledged calls, leaving room for one slow request.
        seconds = 60 if job.plan.selection.provider == "deepseek" else 600
        pause_at = monotonic() + seconds

        async def run() -> bool | None:
            prior_timeout = None
            info = activity.info()
            if info.attempt > 1 and info.workflow_id:
                # Temporal's redelivery hides the first timeout behind the
                # checkpoint guard. Recover only its enum, never failure text.
                try:
                    handle = activity.client().get_workflow_handle(
                        info.workflow_id, run_id=info.workflow_run_id
                    )
                    description = await handle.describe()
                    for pending in description.raw_description.pending_activities:
                        if (
                            pending.activity_id == info.activity_id
                            and pending.attempt == info.attempt
                        ):
                            prior_timeout = TIMEOUT_PROBLEMS.get(
                                pending.last_failure.timeout_failure_info.timeout_type
                            )
                except RPCError:
                    activity.logger.warning(
                        "Earlier activity timeout category unavailable"
                    )
            return await self.steps.run_stage(
                ref, job, stage, pause_at=pause_at, prior_timeout=prior_timeout
            )

        try:
            return await self._heartbeat(run())
        except CapacityWait:
            return "waiting"

    @activity.defn
    async def cwe_ids(self, ref: ScanRef) -> list[str]:
        return await self.steps.cwe_ids(ref)

    @activity.defn
    async def cwe_turn(self, ref: ScanRef, observation_id: str) -> None:
        await self._heartbeat(self.steps.cwe_turn(ref, observation_id))

    @activity.defn
    async def interrupt_hosted(
        self, ref: ScanRef, job: ProjectJob, problem: str | None
    ) -> None:
        await self.steps.interrupt(ref, job, problem)


@workflow.defn
class MapCwe:
    @workflow.run
    async def run(self, ref: ScanRef, observation_id: str) -> None:
        await workflow.execute_activity_method(
            HostedActivities.cwe_turn,
            args=[ref, observation_id],
            start_to_close_timeout=timedelta(minutes=6),
            heartbeat_timeout=timedelta(seconds=10),
            cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
            retry_policy=RetryPolicy(maximum_attempts=2),
        )


async def _map_observations(ref: ScanRef) -> None:
    try:
        ids = await workflow.execute_activity_method(
            HostedActivities.cwe_ids,
            ref,
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )
    except ActivityError:
        if workflow.cancellation_reason() is not None:
            raise asyncio.CancelledError
        return
    # Serialize children so each paid turn owns the next slot in the run ledger.
    for observation_id in ids:
        try:
            await workflow.execute_child_workflow(
                MapCwe.run,
                args=[ref, observation_id],
                id=f"{workflow.info().workflow_id}:cwe:{observation_id}",
            )
        except ChildWorkflowError:
            # Publication fills missing decisions with 'unavailable'.
            if workflow.cancellation_reason() is not None:
                raise asyncio.CancelledError


@workflow.defn
class HostedScan:
    @workflow.run
    async def run(self, job: ProjectJob) -> ScanRef:
        workflow_id = workflow.info().workflow_id
        if not workflow_id.startswith("review:"):
            raise ApplicationError("Expected review:<runId>", non_retryable=True)
        ref = ScanRef(run_id=workflow_id.removeprefix("review:"))
        # Source checks, model requests and corrections share the stage deadline.
        stage_timeout = timedelta(
            minutes=3 if job.plan.selection.provider == "deepseek" else 30
        )
        try:
            for stage in STAGES:
                while result := await workflow.execute_activity_method(
                    HostedActivities.hosted_stage,
                    args=[ref, job, stage],
                    start_to_close_timeout=stage_timeout,
                    heartbeat_timeout=timedelta(seconds=10),
                    cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
                    retry_policy=RetryPolicy(
                        maximum_attempts=2,
                        non_retryable_error_types=[
                            "ValueError",
                            "ProviderFailure",
                            "ValidationError",
                        ],
                    ),
                ):
                    if result == "waiting":
                        await workflow.sleep(POLL_SECONDS)
                if stage == "consolidate" and job.plan.cwe_mcp_endpoint:
                    await _map_observations(ref)
        except (ActivityError, asyncio.CancelledError) as exc:
            problem = None
            if isinstance(exc, ActivityError) and isinstance(exc.cause, TimeoutError):
                problem = TIMEOUT_PROBLEMS.get(exc.cause.type)
            await workflow.execute_activity_method(
                HostedActivities.interrupt_hosted,
                args=[ref, job, problem],
                start_to_close_timeout=timedelta(seconds=10),
                retry_policy=RetryPolicy(maximum_attempts=3),
            )
            raise
        return ref
