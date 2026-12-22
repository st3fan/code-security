from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from codesec.domain import (
    DocumentRef,
    Outcome,
    Repository,
    Scan,
    ScanConfig,
    ScanRef,
    ScanRequest,
    interrupt,
    link_document,
    transition,
)
from codesec.fixtures import inventory, register

REQUESTED = datetime(2026, 12, 20, 3, tzinfo=UTC)
STARTED = REQUESTED + timedelta(seconds=3)
FINISHED = STARTED + timedelta(seconds=7)


@pytest.fixture
def queued() -> Scan:
    request = ScanRequest(
        repository=Repository(name="demo/orders", commit="abcde123" * 5),
        config=ScanConfig(scope="changed", provider="fixture", model="scripted"),
    )
    return Scan(run_id="R-92", request=request, requested_at=REQUESTED)


def test_compose_steps_without_embedding_outputs(queued: Scan) -> None:
    original = queued.model_dump_json()
    running = transition(queued, "running", STARTED)
    files = inventory(running.run_id, "D-7", ("orders.py", "README.md"))
    assert files.entries == ("README.md", "orders.py")
    with_files = link_document(running, files.ref)
    assert (
        link_document(transition(queued, "running", STARTED), files.ref) == with_files
    )

    empty = register(running.run_id, "D-8", ())
    assert not empty.entries
    assert empty.ref not in with_files.documents
    linked = link_document(with_files, empty.ref)
    finished = transition(linked, "complete", FINISHED)

    assert queued.model_dump_json() == original
    assert running.documents == ()
    assert finished.state == "complete"
    assert (finished.started_at, finished.finished_at) == (STARTED, FINISHED)
    assert finished.model_dump()["documents"] == (
        {"runId": "R-92", "key": "02-source-inventory", "documentId": "D-7"},
        {"runId": "R-92", "key": "observation-register", "documentId": "D-8"},
    )
    assert "orders.py" not in finished.model_dump_json()
    assert Scan.model_validate_json(finished.model_dump_json()) == finished
    assert finished.ref.model_dump_json() == '{"runId":"R-92"}'
    with pytest.raises(ValidationError):
        ScanRef.model_validate({"runId": "R-92", "documents": []})


def test_link_retries_conflicts_and_ownership(queued: Scan) -> None:
    running = transition(queued, "running", STARTED)
    ref = inventory(running.run_id, "D-1", ()).ref
    linked = link_document(running, ref)
    assert link_document(linked, ref) == linked
    with pytest.raises(ValueError, match="Conflicting document key"):
        link_document(linked, inventory(running.run_id, "D-2", ()).ref)
    with pytest.raises(ValueError, match="Conflicting document ID"):
        link_document(linked, register(running.run_id, "D-1", ()).ref)

    other = Scan(run_id="R-93", request=queued.request, requested_at=REQUESTED)
    assert other.ref != queued.ref
    with pytest.raises(ValueError, match="another scan"):
        link_document(transition(other, "running", STARTED), ref)


@pytest.mark.parametrize("outcome", ["complete", "partial", "failed", "skipped"])
def test_terminal_scans_preserve_links_and_reject_changes(
    queued: Scan, outcome: Outcome
) -> None:
    before = queued
    if outcome != "skipped":
        before = link_document(
            transition(queued, "running", STARTED),
            inventory(queued.run_id, "D-1", ()).ref,
        )
    terminal = transition(before, outcome, FINISHED)
    assert terminal.documents == before.documents
    assert terminal.state == outcome
    assert interrupt(terminal, FINISHED + timedelta(seconds=1)) == terminal
    with pytest.raises(ValueError, match="Cannot transition"):
        transition(terminal, "running", FINISHED)
    with pytest.raises(ValueError, match="Only a running scan"):
        link_document(terminal, register(queued.run_id, "D-2", ()).ref)


def test_interruption_uses_committed_links(queued: Scan) -> None:
    assert interrupt(queued, FINISHED).state == "skipped"
    running = transition(queued, "running", STARTED)
    assert interrupt(running, FINISHED).state == "failed"
    saved = register(queued.run_id, "D-1", ()).ref
    partial = interrupt(link_document(running, saved), FINISHED)
    assert partial.state == "partial" and partial.documents == (saved,)


def test_scan_must_start_before_producing_output(queued: Scan) -> None:
    with pytest.raises(ValueError, match="Only a running scan"):
        link_document(queued, register(queued.run_id, "D-1", ()).ref)
    with pytest.raises(ValueError, match="Cannot transition"):
        transition(queued, "complete", FINISHED)
    running = transition(queued, "running", STARTED)
    with pytest.raises(ValueError, match="Cannot transition"):
        transition(running, "skipped", FINISHED)
    with pytest.raises(ValueError, match="must link"):
        transition(running, "complete", FINISHED)
    assert transition(running, "failed", FINISHED).documents == ()


def test_timestamps_must_be_aware_and_ordered(queued: Scan) -> None:
    with pytest.raises(ValidationError):
        transition(queued, "running", STARTED.replace(tzinfo=None))
    with pytest.raises(ValidationError):
        transition(queued, "running", REQUESTED - timedelta(seconds=1))
    with pytest.raises(ValidationError):
        transition(transition(queued, "running", STARTED), "failed", REQUESTED)


def test_reject_invalid_inputs(queued: Scan) -> None:
    with pytest.raises(ValidationError):
        Repository(name="demo/../orders", commit="a" * 40)
    with pytest.raises(ValidationError):
        Repository(name="demo/orders", commit="main")
    with pytest.raises(ValidationError):
        ScanConfig.model_validate(
            {**queued.request.config.model_dump(), "scope": "unknown"}
        )
    with pytest.raises(ValidationError):
        DocumentRef(run_id=queued.run_id, key="", document_id="D-1")
    with pytest.raises(ValidationError):
        Scan.model_validate({**queued.model_dump(), "results": ["unexpected"]})
