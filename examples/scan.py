"""Exercise the scan lifecycle with synthetic inputs and no external services."""

from datetime import UTC, datetime, timedelta

from codesec.domain import (
    DocumentRef,
    Repository,
    Scan,
    ScanConfig,
    ScanRequest,
    ScanValue,
    link_document,
    transition,
)


class FixtureDocument(ScanValue):
    ref: DocumentRef
    entries: tuple[str, ...]


def inventory(run_id: str, document_id: str, paths: tuple[str, ...]) -> FixtureDocument:
    return FixtureDocument(
        ref=DocumentRef(
            run_id=run_id, key="02-source-inventory", document_id=document_id
        ),
        entries=tuple(sorted(paths)),
    )


def register(
    run_id: str, document_id: str, concerns: tuple[str, ...]
) -> FixtureDocument:
    return FixtureDocument(
        ref=DocumentRef(
            run_id=run_id, key="observation-register", document_id=document_id
        ),
        entries=concerns,
    )


def main() -> None:
    request = ScanRequest(
        repository=Repository(name="demo/orders", commit="a" * 40),
        config=ScanConfig(scope="full", provider="fixture", model="scripted"),
    )
    now = datetime(2026, 12, 20, 3, tzinfo=UTC)
    queued = Scan(run_id="example", request=request, requested_at=now)
    running = transition(queued, "running", now)
    files = inventory(running.run_id, "D-1", ("orders.py", "README.md"))
    with_files = link_document(running, files.ref)
    concerns = register(running.run_id, "D-2", ())
    linked = link_document(with_files, concerns.ref)
    finished = transition(linked, "complete", now + timedelta(seconds=1))
    print(finished.ref.model_dump_json())


if __name__ == "__main__":
    main()
