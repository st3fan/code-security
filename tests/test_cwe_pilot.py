import asyncio
import json
import socket
from collections import Counter
from pathlib import Path

import httpx2
import pytest
from pydantic import TypeAdapter

from codesec import cwe, cwe_catalog
from codesec.cwe_result import CweResult
from examples.evaluation import cwe_pilot as pilot
from examples.evaluation.cwe_score import Attempt, Label, Shortlist, proportion, score


def result(label: Label) -> CweResult:
    return CweResult(
        status="matched" if isinstance(label, int) else label,
        id=label if isinstance(label, int) else None,
        name="Example" if isinstance(label, int) else None,
        version=cwe_catalog.VERSION,
        rationale="Example rationale.",
    )


def test_seven_case_comparison() -> None:
    a, b = 862, 863
    gold: dict[str, Label] = {
        "gain": a,
        "lost": a,
        "wrong": a,
        "declined": a,
        "interrupted": a,
        "test": "not-applicable",
        "gap": "insufficient-evidence",
    }
    first: dict[str, Shortlist] = {
        "gain": (b,),
        "lost": (a,),
        "wrong": (a, b),
        "declined": (b, a),
        "interrupted": (b,),
        "test": (b,),
        "gap": (b,),
    }
    attempts = [
        Attempt(case="gain", query=None, candidates=(b,), answer="retry search"),
        Attempt(case="gain", query="retry search", candidates=(a,), answer=result(a)),
        Attempt(case="lost", query=None, candidates=(a,), answer="other"),
        Attempt(case="lost", query="other", candidates=(b,), answer=result(b)),
        Attempt(case="wrong", query=None, candidates=(a, b), answer=result(b)),
        Attempt(
            case="declined",
            query=None,
            candidates=(b, a),
            answer=result("insufficient-evidence"),
        ),
        Attempt(case="interrupted", query=None, candidates=(b,)),
        Attempt(
            case="test", query=None, candidates=(b,), answer=result("not-applicable")
        ),
        Attempt(case="gap", query=None, candidates=(b,), answer=result(b)),
    ]
    report = score(gold, first, attempts)
    assert report.mapper == {
        "exact": proportion(1, 5),
        "overall": proportion(2, 7),
        "firstRecall": proportion(3, 5),
        "finalRecall": proportion(3, 5),
        "precision": proportion(1, 4),
        "assignmentRate": proportion(4, 7),
        "falseAssignments": proportion(1, 2),
        "not-applicable": proportion(1, 1),
        "insufficient-evidence": proportion(0, 1),
    }
    assert report.mapper["exact"].wilson95 == pytest.approx(
        (0.0362241, 0.6244654), abs=1e-6
    )
    assert report.lost_on_refinement == 1 and report.cases["lost"].lost_on_refinement
    assert report.paired == {"wins": 2, "losses": 2, "bothCorrect": 0, "bothWrong": 3}
    assert report.positive_errors == {
        "retrieval": 1,
        "selection": 1,
        "abstention": 1,
        "operational": 1,
    }
    assert report.control_errors == {"assignment": 1}
    assert report.baseline["exact"] == proportion(2, 5)


def test_failures_never_earn_abstention_credit() -> None:
    gold: dict[str, Label] = dict.fromkeys(
        ("invalid", "unavailable", "missing", "other"), "not-applicable"
    )
    report = score(
        gold,
        dict.fromkeys(gold, ()),
        [
            Attempt(case="invalid", query=None, candidates=(), answer=result(862)),
            Attempt(
                case="unavailable",
                query=None,
                candidates=(),
                answer=cwe.unavailable("5.0"),
            ),
            Attempt(
                case="other",
                query=None,
                candidates=(),
                answer=result("insufficient-evidence"),
            ),
        ],
    )
    assert report.control_errors == {"operational": 3, "wrongReason": 1}
    for scores in (report.baseline, report.mapper):
        assert scores["precision"].wilson95 is None
        assert scores["not-applicable"] == proportion(0, 4)
        assert scores["falseAssignments"] == proportion(0, 4)


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        pytest.fail("Unexpected network operation")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setenv("PYDANTIC_AI_NO_VERSION_CHECK", "1")
    monkeypatch.setenv("LLM_BASE_URL_DEEPSEEK", "https://api.deepseek.com")
    monkeypatch.setenv("LLM_MODEL_DEEPSEEK", "deepseek-flash")
    monkeypatch.setenv("LLM_API_KEY_DEEPSEEK", "unit-test-credential")


def reply(decision: cwe.Decision, tokens: int = 100) -> httpx2.Response:
    tool = {
        "type": "function",
        "id": "call",
        "function": {"name": "Decision", "arguments": decision.model_dump_json()},
    }
    return httpx2.Response(
        200,
        json={
            "id": "test",
            "object": "chat.completion",
            "created": 1797966000,
            "model": "deepseek-flash",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [tool],
                    },
                }
            ],
            "usage": {
                "prompt_tokens": tokens,
                "completion_tokens": 10,
                "total_tokens": tokens + 10,
                "prompt_cache_hit_tokens": 0,
                "prompt_cache_miss_tokens": tokens,
            },
        },
    )


SEARCH = cwe.Decision(
    status="search", query="CWE-862", id=None, rationale="Compare terms."
)


@pytest.mark.asyncio
async def test_frozen_plan_and_interrupted_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = TypeAdapter(dict[str, Label]).validate_json(pilot.KEY.read_bytes())
    assert Counter(value for value in key.values() if isinstance(value, str)) == {
        "not-applicable": 10,
        "insufficient-evidence": 10,
    }
    for label in key.values():
        if isinstance(label, int):
            assert cwe_catalog.search(str(label))[0].id == label
    batch, samples = await pilot.prepare()
    assert len(samples) == 60 and samples.keys() == key.keys()
    assert batch.max_calls == 120 and batch.maximum_usd == 0.663552 < batch.ceiling_usd
    assert batch.endpoint == "https://api.deepseek.com/beta/chat/completions"
    assert b"unit-test-credential" not in batch.serialized()
    path = tmp_path / "batch.json"
    path.write_bytes(batch.serialized())
    approval = pilot.digest(path)
    log = pilot.journal(path, approval)
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        pending = Attempt.model_validate_json(log.read_bytes().splitlines()[-1])
        assert pending.seconds is None
        if len(requests) == 1:
            return reply(SEARCH)
        if len(requests) == 2:
            return reply(
                cwe.Decision(
                    status="matched", id=862, query=None, rationale="Selected."
                )
            )
        raise asyncio.CancelledError

    transport = httpx2.MockTransport(respond)
    with pytest.raises(ValueError, match="Approval"):
        await pilot.run(path, "wrong", transport)
    with monkeypatch.context() as patch:
        changed = tmp_path / "key.json"
        changed.write_bytes(pilot.KEY.read_bytes() + b"\n")
        patch.setattr(pilot, "KEY", changed)
        with pytest.raises(ValueError, match="Plan changed"):
            await pilot.run(path, approval, transport)
    assert not log.exists() and not requests
    with pytest.raises(asyncio.CancelledError):
        await pilot.run(path, approval, transport)
    first = next(iter(batch.requests))
    assert json.loads(requests[0].content) == batch.requests[first]
    with log.open("ab") as output:
        output.write(b'{"case":')
    report = pilot.read_score(path)
    assert report.cases[first].mapper == 862
    assert report.reserved_calls == 3 and report.missing_usage == 1
    assert report.estimated_usd is report.input_tokens is report.output_tokens is None
    assert len(report.cases) == 60 and report.mapper["overall"].denominator == 60
    assert report == pilot.read_score(path)
    with pytest.raises(FileExistsError):
        await pilot.run(path, approval, transport)
    assert len(requests) == 3


@pytest.mark.asyncio
async def test_only_synthetic_inputs_reach_both_calls_and_token_exhaustion_stops_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "private.json"
    key.write_text('{"private-label-sentinel": 862}')
    monkeypatch.setattr(pilot, "KEY", key)
    batch, _ = await pilot.prepare()
    assert b"private-label-sentinel" not in batch.serialized()
    path = tmp_path / "plan.json"
    path.write_bytes(batch.serialized())
    approval = pilot.digest(path)
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) == 1:
            return reply(SEARCH)
        if len(requests) == 2:
            return reply(
                cwe.Decision(
                    status="matched", id=1004, query=None, rationale="Old candidate."
                )
            )
        return reply(SEARCH, tokens=16_385)

    await pilot.run(path, approval, httpx2.MockTransport(respond))
    assert len(requests) == 3
    for index, request in enumerate(requests):
        assert str(request.url) == batch.endpoint
        assert b"private-label-sentinel" not in request.content
        body = json.loads(request.content)
        assert body["thinking"] == {"type": "disabled"} and body["max_tokens"] == 512
        data = json.loads(body["messages"][-1]["content"])
        assert set(data) == {"observation", "evidence", "query", "candidates"}
        assert set(data["evidence"][0]) == {"id", "path", "line", "excerpt"}
        assert data["query"] == ("CWE-862" if index == 1 else None)
    log = pilot.journal(path, approval).read_bytes().splitlines()
    old, refined, exhausted = [Attempt.model_validate_json(line) for line in log[2::2]]
    assert 1004 in old.candidates and 1004 not in refined.candidates
    assert refined.problem == "invalid decision" and refined.answer is None
    assert exhausted.problem and exhausted.answer is None
    monkeypatch.setattr(pilot, "MAX_USD", 0.66)
    with pytest.raises(ValueError, match="cost"):
        await pilot.prepare()
