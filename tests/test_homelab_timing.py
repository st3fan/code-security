"""Exercise the timing probe on real loopback sockets without a gateway binary."""

import pytest

from examples.homelab_timing import probe


@pytest.mark.parametrize("case", ["json", "sse-parallel", "sse-gap"])
def test_keepalives_precede_complete_tool_data(case: str) -> None:
    row = probe(case, duration=0.18, interval=0.01)
    assert row["posts"] == 1 and row["status"] == 200 and row["outcome"] == "complete"
    for side in ("origin", "client"):
        times = row[side]
        assert isinstance(times, dict)
        assert times["chunked"] is True
        assert times["upload_ms"] <= times["headers_ms"] <= times["first_body_ms"]
        assert times["first_body_ms"] < times["first_tool_ms"] <= times["end_ms"]
        assert (times["first_event_ms"] is None) == (case == "json")
        # The scaled gap sends events at 0, 10, 20, 30, 165 and 175 ms.
        assert times["keepalives"] == (6 if case == "sse-gap" else 18)


@pytest.mark.parametrize(
    "case,outcome",
    [
        ("sse-error", "late-error"),
        ("sse-truncated", "missing-done"),
        ("sse-no-usage", "missing-usage"),
    ],
)
def test_http_200_and_tool_data_do_not_imply_success(case: str, outcome: str) -> None:
    row = probe(case, duration=0.1, interval=0.03)
    assert row["posts"] == 1 and row["status"] == 200 and row["outcome"] == outcome
    client = row["client"]
    assert isinstance(client, dict) and client["first_tool_ms"] is not None


def test_cancellation_reaches_the_origin_before_the_tool_reply() -> None:
    row = probe("sse-cancel", duration=2, interval=1)
    assert row["outcome"] == "cancelled" and row["posts"] == 1
    origin = row["origin"]
    assert isinstance(origin, dict) and origin["disconnected"] is True
    assert origin["first_tool_ms"] is None
