"""Deterministic orchestration for a scripted scan. No live inference."""

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError

with workflow.unsafe.imports_passed_through():
    from pydantic import ValidationError
    from pydantic_ai import AgentRunError, UserError
    from pydantic_ai.durable_exec.temporal import PydanticAIWorkflow

    from codesec.activities import ScanActivities
    from codesec.domain import ScanRef, ScanRequest
    from codesec.scripted import MODELS, source_for
    from codesec.stages import agent, assess, propose


_OPTIONS: workflow.ActivityConfig = {
    "start_to_close_timeout": timedelta(seconds=10),
    "schedule_to_close_timeout": timedelta(minutes=5),
    "retry_policy": RetryPolicy(
        maximum_attempts=4,
        initial_interval=timedelta(seconds=30),
        maximum_interval=timedelta(minutes=10),
        non_retryable_error_types=["ValueError", "ValidationError", "LookupError"],
    ),
    "cancellation_type": workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
}


def _check_cancellation() -> None:
    # An in-flight write may commit or time out before it receives the cancel.
    if workflow.cancellation_reason() is not None:
        raise asyncio.CancelledError


@workflow.defn(failure_exception_types=[ValidationError, ValueError])
class FixtureScan(PydanticAIWorkflow):
    __pydantic_ai_agents__ = (agent,)

    @workflow.run
    async def run(self, request: ScanRequest) -> ScanRef:
        if request.config.provider != "fixture" or request.config.model != "scripted":
            raise ApplicationError("Expected fixture/scripted", non_retryable=True)
        workflow_id = workflow.info().workflow_id
        if not workflow_id.startswith("review:"):
            raise ApplicationError("Expected review:<runId>", non_retryable=True)
        ref = ScanRef(run_id=workflow_id.removeprefix("review:"))
        try:
            await workflow.execute_activity_method(
                ScanActivities.begin_scan, args=[ref, request], **_OPTIONS
            )
            _check_cancellation()
            assessment = await assess(source_for(ref, request), MODELS["assess"])
            _check_cancellation()
            await workflow.execute_activity_method(
                ScanActivities.save_assessment, args=[ref, assessment], **_OPTIONS
            )
            _check_cancellation()
            proposal = await propose(assessment)
            _check_cancellation()
            return await workflow.execute_activity_method(
                ScanActivities.publish_review, args=[ref, proposal], **_OPTIONS
            )
        except (
            ActivityError,
            asyncio.CancelledError,
            AgentRunError,
            UserError,
            ValueError,
        ):
            await workflow.execute_activity_method(
                ScanActivities.record_interruption, args=[ref, request], **_OPTIONS
            )
            _check_cancellation()
            raise
