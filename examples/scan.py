"""Exercise the scan lifecycle with synthetic inputs and no external services."""

from datetime import UTC, datetime, timedelta

from codesec.domain import Scan, link_document, transition
from codesec.fixtures import REQUEST, STEPS, fixture_document


def main() -> None:
    now = datetime(2026, 12, 20, 3, tzinfo=UTC)
    queued = Scan(run_id="example", request=REQUEST, requested_at=now)
    scan = transition(queued, "running", now)
    for step in STEPS:
        scan = link_document(scan, fixture_document(scan.ref, step).ref)
    finished = transition(scan, "complete", now + timedelta(seconds=1))
    print(finished.ref.model_dump_json())


if __name__ == "__main__":
    main()
