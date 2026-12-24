"""Keep the provider, source text and checkpoints inside Activities."""

import asyncio
from datetime import timedelta

from temporalio import activity, workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError

with workflow.unsafe.imports_passed_through():
    from codesec.domain import ScanRef
    from codesec.hosted import HostedSteps
    from codesec.projects import Job, ProjectJob, Stage


class HostedActivities:
    def __init__(self, steps: HostedSteps) -> None:
        self.steps = steps

    @activity.defn
    async def hosted_stage(
        self, ref: ScanRef, job: Job | ProjectJob, stage: Stage
    ) -> None:
        async def pulse() -> None:
            while True:
                activity.heartbeat()
                await asyncio.sleep(1)

        heartbeat = asyncio.create_task(pulse())
        try:
            await self.steps.run_stage(ref, job, stage)
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)

    @activity.defn
    async def interrupt_hosted(self, ref: ScanRef, job: Job | ProjectJob) -> None:
        await self.steps.interrupt(ref, job)


@workflow.defn
class HostedScan:
    @workflow.run
    async def run(self, job: Job | ProjectJob) -> ScanRef:
        workflow_id = workflow.info().workflow_id
        if not workflow_id.startswith("review:"):
            raise ApplicationError("Expected review:<runId>", non_retryable=True)
        ref = ScanRef(run_id=workflow_id.removeprefix("review:"))
        budget = job.plan.budget
        # Allow time for multiple five-minute responses on the slower adapters.
        stage_timeout = timedelta(
            minutes=3 if job.plan.selection.provider == "deepseek" else 30
        )
        try:
            for stage in job.plan.stages:
                await workflow.execute_activity_method(
                    HostedActivities.hosted_stage,
                    args=[ref, job, stage],
                    start_to_close_timeout=stage_timeout,
                    schedule_to_close_timeout=(
                        None
                        if budget == "development"
                        else timedelta(seconds=budget.seconds)
                    ),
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
                )
        except ActivityError, asyncio.CancelledError:
            await workflow.execute_activity_method(
                HostedActivities.interrupt_hosted,
                args=[ref, job],
                start_to_close_timeout=timedelta(seconds=10),
                retry_policy=RetryPolicy(maximum_attempts=3),
            )
            raise
        return ref
