from datetime import UTC, datetime, timedelta

from temporalio.api.history.v1 import HistoryEvent

from codesec.temporal_debug import Workflow, summarize

START = datetime(2026, 12, 1, tzinfo=UTC)


def test_parent_success_does_not_hide_child_or_activity_failures() -> None:
    parent = Workflow(
        workflow_id="review:demo",
        run_id="parent",
        name="HostedScan",
        status="completed",
        started_at=START,
        closed_at=START + timedelta(seconds=10),
    )
    start = HistoryEvent(event_id=7)
    start.event_time.FromDatetime(START)
    child = start.child_workflow_execution_started_event_attributes
    child.workflow_type.name = "MapCwe"
    child.workflow_execution.workflow_id = "review:demo:cwe:OBS-001"
    child.workflow_execution.run_id = "child"
    end = HistoryEvent(event_id=9)
    end.event_time.FromDatetime(START + timedelta(seconds=3))
    failed = end.child_workflow_execution_failed_event_attributes
    failed.started_event_id = 7
    failed.failure.message = "private message"
    failed.failure.application_failure_info.type = "private type"
    scheduled = HistoryEvent(event_id=11)
    scheduled.activity_task_scheduled_event_attributes.activity_type.name = (
        "hosted_stage"
    )
    timeout = HistoryEvent(event_id=13)
    timeout.activity_task_timed_out_event_attributes.scheduled_event_id = 11
    result = summarize(parent, [start, end, scheduled, timeout], partial=False)
    assert result.parent == parent
    assert result.problems == ("hosted_stage timed out",)
    assert "private" not in result.model_dump_json()
    (execution,) = result.children
    assert execution.run_id == "child" and execution.status == "failed"
    assert execution.failure == "Application failure"
    assert execution.closed_at == START + timedelta(seconds=3)
    active = parent.model_copy(update={"closed_at": None, "status": "running"})
    assert summarize(active, [start], partial=True).children[0].status == "unknown"
    assert summarize(active, [start], partial=False).children[0].status == "running"
