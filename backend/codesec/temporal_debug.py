"""Read one scan's execution metadata without exposing Temporal payloads."""

import asyncio
from datetime import UTC

from pydantic import AwareDatetime
from temporalio.api.failure.v1 import Failure
from temporalio.api.history.v1 import HistoryEvent
from temporalio.client import Client
from temporalio.service import RPCError, RPCStatusCode

from codesec.discovery import TEMPORAL_ADDRESS
from codesec.domain import ScanValue


class Workflow(ScanValue):
    workflow_id: str
    run_id: str
    name: str
    status: str
    started_at: AwareDatetime
    closed_at: AwareDatetime | None = None
    failure: str | None = None


class History(ScanValue):
    parent: Workflow | None = None
    children: tuple[Workflow, ...] = ()
    problems: tuple[str, ...] = ()
    partial: bool = False


def _category(failure: Failure) -> str | None:
    # Only the protobuf variant is safe. Messages and application types are user data.
    kind = failure.WhichOneof("failure_info")
    return kind.removesuffix("_info").replace("_", " ").capitalize() if kind else None


def summarize(parent: Workflow, events: list[HistoryEvent], partial: bool) -> History:
    # The parent records child outcomes even when the workflow handles the error.
    # Correlate by event ID rather than listing unrelated namespace executions.
    children: dict[int, Workflow] = {}
    activities: dict[int, str] = {}
    problems: list[str] = []
    for event in events:
        kind = (event.WhichOneof("attributes") or "").removesuffix("_event_attributes")
        if kind == "workflow_execution_failed":
            failure = _category(
                event.workflow_execution_failed_event_attributes.failure
            )
            parent = parent.model_copy(update={"failure": failure})
        elif kind == "activity_task_scheduled":
            activities[event.event_id] = (
                event.activity_task_scheduled_event_attributes.activity_type.name
            )
        elif kind in (
            "activity_task_failed",
            "activity_task_timed_out",
            "activity_task_canceled",
        ):
            activity = (
                event.activity_task_failed_event_attributes.scheduled_event_id
                or event.activity_task_timed_out_event_attributes.scheduled_event_id
                or event.activity_task_canceled_event_attributes.scheduled_event_id
            )
            status = kind.removeprefix("activity_task_").replace("_", " ")
            category = _category(event.activity_task_failed_event_attributes.failure)
            if category:
                status += f" ({category})"
            problems.append(f"{activities.get(activity, 'Activity')} {status}")
        elif kind == "start_child_workflow_execution_failed":
            problems.append(
                f"{event.start_child_workflow_execution_failed_event_attributes.workflow_id} failed to start"
            )
        elif kind == "child_workflow_execution_started":
            start = event.child_workflow_execution_started_event_attributes
            children[event.event_id] = Workflow(
                workflow_id=start.workflow_execution.workflow_id,
                run_id=start.workflow_execution.run_id,
                name=start.workflow_type.name,
                started_at=event.event_time.ToDatetime(UTC),
                status="unknown" if partial or parent.closed_at else "running",
            )
        elif kind.startswith("child_workflow_execution_"):
            started = (
                event.child_workflow_execution_completed_event_attributes.started_event_id
                or event.child_workflow_execution_failed_event_attributes.started_event_id
                or event.child_workflow_execution_timed_out_event_attributes.started_event_id
                or event.child_workflow_execution_canceled_event_attributes.started_event_id
                or event.child_workflow_execution_terminated_event_attributes.started_event_id
            )
            if started not in children:
                partial = True
                continue
            children[started] = children[started].model_copy(
                update={
                    "status": kind.removeprefix("child_workflow_execution_").replace(
                        "_", "-"
                    ),
                    "closed_at": event.event_time.ToDatetime(UTC),
                    "failure": _category(
                        event.child_workflow_execution_failed_event_attributes.failure
                    ),
                }
            )
    return History(
        parent=parent,
        children=tuple(children.values()),
        problems=tuple(problems),
        partial=partial,
    )


async def workflow_history(run_id: str) -> History:
    workflow_id = f"review:{run_id}"
    async with asyncio.timeout(6):
        client = await Client.connect(TEMPORAL_ADDRESS)
        try:
            info = await client.get_workflow_handle(workflow_id).describe()
        except RPCError as exc:
            if exc.status == RPCStatusCode.NOT_FOUND:
                return History()
            raise
        parent = Workflow(
            workflow_id=workflow_id,
            run_id=info.run_id,
            name=info.workflow_type,
            started_at=info.start_time,
            closed_at=info.close_time,
            status=info.status.name.lower().replace("_", "-")
            if info.status
            else "unknown",
        )
        handle = client.get_workflow_handle(workflow_id, run_id=info.run_id)
        pages = handle.fetch_history_events(page_size=256)
        events: list[HistoryEvent] = []
        try:
            for _ in range(4):
                await pages.fetch_next_page()
                events.extend(pages.current_page or ())
                if not pages.next_page_token:
                    break
        except RPCError:
            return summarize(parent, events, partial=True)
        return summarize(
            parent, events, partial=bool(pages.next_page_token) or not events
        )
