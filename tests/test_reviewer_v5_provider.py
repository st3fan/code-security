"""Offline V5 Agent runs through the real SDK and checked HTTP transport."""

import asyncio
import json
import logging
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import pytest
from jsonschema import Draft202012Validator
from pydantic_ai import Agent
from pydantic_ai.exceptions import ModelRequestTimeout

from codesec import provider_http, tool_provider
from codesec.capacity import CapacityWait
from codesec.domain import (
    DEEPSEEK_FLASH,
    DEEPSEEK_PRO,
    OPENAI_SOL,
    XAI,
    ModelSelection,
    ProjectRequest,
    ReasoningEffort,
    ScanConfig,
    ScanValue,
)
from codesec.projects import CombinedPlan, ProjectJob, ProviderFailure, Usage
from codesec.review import OutputRule, RejectedOutput
from codesec.reviewer_v5.agent import explore
from codesec.reviewer_v5.assessment import Assess, Edit, Support
from codesec.reviewer_v5.context import Context
from codesec.reviewer_v5.evidence import Open, Window
from codesec.reviewer_v5.journal import Journal
from codesec.reviewer_v5.provider import connection
from codesec.reviewer_v5.session import Handoff, Session
from codesec.scripted import DRAFT
from codesec.snapshot import Snapshot
from examples.inventory import mixed_tree, regular
from examples.provider_contracts import pages
from tests.test_provider_adapters import (
    DONE,
    HOME,
    LOCAL,
    START,
    TARGETS,
    USAGE,
    delta,
    frame,
    stream,
)
from tests.test_reviewer_v5_reader import fixture

KIMI = ModelSelection("kimi", "kimi-k3", "chat-strict")


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, KIMI, OPENAI_SOL, DEEPSEEK_FLASH])
@pytest.mark.parametrize("failures", [1, 2, 3])
@pytest.mark.parametrize("status", [500, 502, 503, 504, 599])
async def test_5xx_backoff_is_bounded_and_keeps_safe_details(
    selection: ModelSelection,
    failures: int,
    status: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[httpx2.Request] = []
    delays: list[float] = []

    async def backoff(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(provider_http, "sleep", backoff)

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) <= failures:
            return httpx2.Response(
                status,
                headers={"cf-ray": "123abc-AMS", "x-request-id": "secret-homelab"},
                text="private gateway body with secret-github",
            )
        body = reply(
            selection, name="final_result", arguments='{"evidence":"E1"}'
        ).json()
        return tool_response(request, body)

    async with connection(job(selection), httpx2.MockTransport(respond)) as conn:
        review = Agent(output_type=Answer)
        if failures == 3:
            with pytest.raises(
                ProviderFailure, match=f"HTTP {status} after 3 HTTP attempts"
            ):
                await review.run(
                    "review", model=conn.model, model_settings=conn.settings
                )
            assert conn.usage is None
        else:
            result = await review.run(
                "review", model=conn.model, model_settings=conn.settings
            )
            assert result.output == Answer(evidence="E1") and conn.usage is not None
        saved = conn.model.http.diagnostics
        assert [a.status for a in saved] == [status] * failures + (
            [200] if failures < 3 else []
        )
        assert all(
            a.cf_ray == "123abc-AMS" and a.request_id is None for a in saved[:failures]
        )
        assert "secret-" not in str(saved) and "private gateway" not in str(saved)
    assert len(requests) == min(failures + 1, 3)
    assert delays == [2, 4][: min(failures, 2)]
    assert all(r.content == requests[0].content for r in requests)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,kind,after,delays",
    [
        (KIMI, "rate_limit_reached_error", "9", [9, 4]),
        (KIMI, "engine_overloaded_error", "invalid", [2, 4]),
        (KIMI, "rate_limit_reached_error", "86400", []),
        (KIMI, "exceeded_current_quota_error", "9", []),
        (KIMI, "unknown", "9", []),
        (LOCAL, "rate_limit_reached_error", "9", []),
    ],
)
async def test_kimi_throttling_shares_the_5xx_limit_and_request_deadline(
    selection: ModelSelection,
    kind: str,
    after: str,
    delays: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sent: list[bytes] = []
    waits: list[float] = []

    async def backoff(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(provider_http, "sleep", backoff)

    def respond(request: httpx2.Request) -> httpx2.Response:
        sent.append(request.content)
        if len(sent) == 2:
            return httpx2.Response(503)
        return httpx2.Response(
            429,
            headers={"Retry-After": after},
            json={"error": {"type": kind, "message": "secret-kimi"}},
        )

    async with connection(job(selection), httpx2.MockTransport(respond)) as conn:
        with pytest.raises(ProviderFailure, match="HTTP 429") as error:
            await Agent(output_type=Answer).run(
                "review", model=conn.model, model_settings=conn.settings
            )
        assert waits == delays
        assert sent == [sent[0]] * (len(delays) + 1)
        saved = conn.model.http.diagnostics
        assert [a.status for a in saved] == ([429, 503, 429] if delays else [429])
        assert conn.usage is None
        assert "secret-kimi" not in str(error.value) + str(saved) + caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, KIMI, OPENAI_SOL, DEEPSEEK_FLASH])
@pytest.mark.parametrize(
    "fault", ["timeout", "cancel", "deadline", "redirect", "rate", "client-error"]
)
async def test_5xx_retry_stops_on_uncertainty_or_an_unapproved_response(
    selection: ModelSelection, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[httpx2.Request] = []

    async def backoff(seconds: float) -> None:
        if fault == "cancel":
            raise asyncio.CancelledError
        if fault == "deadline":
            await asyncio.Event().wait()

    monkeypatch.setattr(provider_http, "sleep", backoff)

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx2.Response(502)
        if fault == "timeout":
            raise httpx2.ReadTimeout("private upstream error")
        return httpx2.Response(
            {"redirect": 307, "rate": 429}.get(fault, 499),
            headers={"location": "https://unapproved.invalid"},
        )

    async with connection(job(selection), httpx2.MockTransport(respond)) as conn:
        if fault == "deadline":
            conn.settings["request_timeout"] = 0.05
        with pytest.raises(
            asyncio.CancelledError
            if fault == "cancel"
            else ModelRequestTimeout
            if fault == "deadline"
            else ProviderFailure
        ):
            await Agent(output_type=Answer).run(
                "review", model=conn.model, model_settings=conn.settings
            )
    assert len(requests) == (1 if fault in ("cancel", "deadline") else 2)


@pytest.fixture(autouse=True)
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for provider, target in TARGETS.items():
        monkeypatch.setenv(target.token_env, f"secret-{provider}")
    monkeypatch.setenv("LLM_API_KEY_TEST", "secret-reader")
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", "secret-github")
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "ambient-org")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "ambient-project")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://ambient.invalid")


def job(
    selection: ModelSelection,
    context: Context | None = None,
    *,
    effort: ReasoningEffort = None,
) -> ProjectJob:
    return ProjectJob(
        plan=CombinedPlan(
            request=ProjectRequest(
                version=2,
                project_id="a" * 24,
                project="fixture",
                project_revision=1,
                plan_digest="b" * 64,
                config=ScanConfig(
                    scope="full",
                    provider=selection.provider,
                    model=selection.model,
                    reasoning_effort=effort,
                ),
            ),
            context=context or Context.resolve(selection),
            selection=selection,
            target=TARGETS[selection.provider],
        )
    )


class Answer(ScanValue):
    evidence: str


def read_lines(path: str) -> str:
    return f"E1: {path}"


def reply(
    selection: ModelSelection,
    turn: int = 1,
    *,
    name: str = "read_lines",
    arguments: str = '{"path":"README.md"}',
) -> httpx2.Response:
    details = {"cached_tokens": 1, "cache_write_tokens": 2}
    function = {"name": name, "arguments": arguments}
    if selection == OPENAI_SOL:
        return httpx2.Response(
            200,
            json={
                "id": f"resp_{turn}",
                "object": "response",
                "model": selection.model,
                "status": "completed",
                "created_at": 1797966000,
                "service_tier": "default",
                "output": [
                    {"type": "reasoning", "id": f"rs_{turn}", "summary": []},
                    {
                        "type": "function_call",
                        "status": "completed",
                        "id": f"fc_{turn}",
                        "call_id": f"call_{turn}",
                        **function,
                    },
                ],
                "usage": {
                    "input_tokens": 4,
                    "output_tokens": turn,
                    "total_tokens": 4 + turn,
                    "input_tokens_details": details,
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            },
        )
    return httpx2.Response(
        200,
        json={
            "id": f"chatcmpl_{turn}",
            "object": "chat.completion",
            "model": selection.model,
            "created": 1797966000,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"call_{turn}",
                                "type": "function",
                                "function": function,
                            }
                        ],
                    },
                }
            ],
            "usage": {
                "prompt_tokens": 4,
                "completion_tokens": turn,
                "total_tokens": 4 + turn,
                "prompt_tokens_details": details,
                "prompt_cache_hit_tokens": 1,
                "prompt_cache_miss_tokens": 3,
            },
        },
    )


def tool_response(request: httpx2.Request, body: dict[str, object]) -> httpx2.Response:
    """Stream only Homelab replies, with keepalives and interleaved arguments."""
    if str(request.url) not in (
        HOME.endpoint + "/chat/completions",
        "https://reader.invalid/chat/completions",
    ):
        return httpx2.Response(200, json=body)
    assert json.loads(request.content)["stream"] is True
    identity = {"model": body["model"], "id": body["id"]}
    choices = body["choices"]
    assert isinstance(choices, list)
    (choice,) = choices
    message = choice["message"].copy()
    calls = message.pop("tool_calls")

    def chunk(delta: dict[str, object], finish: str | None = None) -> bytes:
        return frame(
            **identity, choices=[{"index": 0, "delta": delta, "finish_reason": finish}]
        )

    pulse = chunk({"role": "assistant", "content": ""})
    frames = [pulse, pulse, chunk(message)]
    tails = []
    for index, call in enumerate(calls):
        function = call["function"]
        args = function["arguments"]
        cut = len(args) // 2
        first = {
            **call,
            "index": index,
            "function": {**function, "arguments": args[:cut]},
        }
        frames.append(chunk({"tool_calls": [first]}))
        tails.append({"index": index, "function": {"arguments": args[cut:]}})
    if tails:
        frames.append(chunk({"tool_calls": tails[::-1]}))
    return stream(
        *frames,
        chunk({}, choice["finish_reason"]),
        frame(**identity, choices=[], usage=body["usage"]),
        DONE,
    )


async def catalog_prompts(
    root: Path, selection: ModelSelection, *, resume: bool
) -> list[str]:
    books = tuple(regular(f"books/{i:03}.txt", b"Book title\n") for i in range(1, 154))
    tree = Snapshot(mixed_tree().pin, books)
    # Repeat the first page twice, with the final three books in between.
    calls: list[tuple[str, dict[str, object]]] = [
        ("list_files", {"repository_id": 7, "offset": offset})
        for offset in (0, 50, 100, 0, 150, 0)
    ]
    calls.extend(
        [
            (
                "read_lines",
                {"repository_id": 7, "path": "books/152.txt", "start": 1, "end": 1},
            ),
            ("recall", {"evidence_id": "E1"}),
        ]
    )
    prompts: list[str] = []
    checkpoints: list[Session] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        field = "input" if selection == OPENAI_SOL else "messages"
        latest = json.loads(request.content)[field][-1]
        assert latest["role"] == "user" and isinstance(latest["content"], str)
        name, args = calls[len(prompts)]
        prompts.append(latest["content"])
        body = reply(selection, len(prompts), name=name, arguments=json.dumps(args))
        return tool_response(request, body.json())

    @asynccontextmanager
    async def reserve() -> AsyncGenerator[None]:
        if len(prompts) == 3:
            raise CapacityWait
        yield

    async def acknowledge(session: Session) -> bool:
        assert session.calls == len(prompts)
        encoded = session.model_dump_json()
        assert "Book title" not in encoded
        if not session.receipts:
            assert "books/" not in encoded
        checkpoints.append(Session.model_validate_json(encoded))
        return session.calls == len(calls) or (resume and session.calls > 3)

    while len(prompts) < len(calls):
        saved = checkpoints[-1] if checkpoints else None
        scratch = root / (str(len(prompts)) if resume else "continuous")
        review = fixture(scratch, saved=saved, trees=(tree,), selection=selection)
        async with connection(
            review.plan.combined_job(), httpx2.MockTransport(respond)
        ) as conn:
            if resume and saved is None:
                with pytest.raises(CapacityWait):
                    await explore(
                        review,
                        conn.model,
                        settings=conn.settings,
                        reserve=reserve,
                        acknowledge=acknowledge,
                    )
                assert len(prompts) == len(checkpoints) == 3
            else:
                await explore(
                    review, conn.model, settings=conn.settings, acknowledge=acknowledge
                )

    assert [s.repeats for s in checkpoints] == [0, 0, 0, 1, 1, 2, 0, 0]
    assert [len(s.receipts) for s in checkpoints] == [0, 0, 0, 0, 0, 0, 1, 1]
    return prompts


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, OPENAI_SOL], ids=["chat", "responses"])
async def test_listing_position_before_the_first_repeat_and_at_the_end(
    tmp_path: Path, selection: ModelSelection
) -> None:
    prompts = await catalog_prompts(tmp_path, selection, resume=True)
    before = json.loads(prompts[3])
    assert before["repeatedResults"] == 0 and "Results repeated" not in prompts[3]
    (third,) = before["lastTurn"]["navigation"]
    (final,) = json.loads(prompts[5])["lastTurn"]["navigation"]
    assert third["paths"] == [f"books/{i:03}.txt" for i in range(101, 151)]
    assert final["paths"] == ["books/151.txt", "books/152.txt", "books/153.txt"]
    assert third["truncated"] and not final["truncated"]
    assert (third["offset"], third["count"], third["nextOffset"]) == (100, 50, 150)
    assert (final["offset"], final["count"]) == (150, 3) and "nextOffset" not in final


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, OPENAI_SOL], ids=["chat", "responses"])
async def test_repeat_feedback_survives_resume_until_new_coverage(
    tmp_path: Path, selection: ModelSelection
) -> None:
    live = await catalog_prompts(tmp_path, selection, resume=False)
    resumed = await catalog_prompts(tmp_path, selection, resume=True)
    # Only inspect the latest feedback. Older warnings remain in the live transcript.
    assert [json.loads(p)["repeatedResults"] for p in resumed[3:]] == [0, 1, 1, 2, 0]
    warnings = ["Results repeated" in p for p in live[3:]]
    assert warnings == [False, True, True, True, False]
    assert ["Results repeated" in p for p in resumed[3:]] == warnings


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,path,price",
    [
        (OPENAI_SOL, "/responses", 17100),
        (DEEPSEEK_FLASH, "/beta/chat/completions", 1053),
        (DEEPSEEK_PRO, "/beta/chat/completions", 3982),
        (KIMI, "/chat/completions", 24300),
        (XAI, "/chat/completions", 12500),
        (KIMI._replace(model="kimi-k3.1-pro"), "/chat/completions", 16200),
        (KIMI._replace(model="kimi-k3.2-flash"), "/chat/completions", 2106),
        (LOCAL, "/chat/completions", 0),
    ],
)
async def test_agent_tools_correction_and_per_request_usage(
    selection: ModelSelection, path: str, price: int
) -> None:
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) == 1:
            body = reply(selection).json()
            second = reply(selection, 4, arguments='{"path":"other.md"}').json()
            if selection == OPENAI_SOL:
                body["output"].insert(
                    1,
                    {
                        "type": "message",
                        "id": "msg_1",
                        "role": "assistant",
                        "status": "completed",
                        "content": [
                            {
                                "type": "output_text",
                                "text": "Comparing files.",
                                "annotations": [],
                            }
                        ],
                    },
                )
                body["output"].append(second["output"][-1])
            else:
                body["choices"][0]["message"]["content"] = "Comparing files."
                body["choices"][0]["message"]["tool_calls"].extend(
                    second["choices"][0]["message"]["tool_calls"]
                )
        else:
            body = reply(
                selection,
                len(requests),
                name="final_result",
                arguments="{}" if len(requests) == 2 else '{"evidence":"E1"}',
            ).json()
        return tool_response(request, body)

    agent = Agent(output_type=Answer, tools=[read_lines])
    attempts: list[Usage] = []
    effort = "max" if selection == KIMI else None
    async with connection(
        job(selection, effort=effort), httpx2.MockTransport(respond)
    ) as conn:
        assert conn.usage is None
        async with agent.iter(
            "review", model=conn.model, model_settings=conn.settings
        ) as run:
            async for node in run:
                if agent.is_call_tools_node(node):
                    assert conn.usage is not None
                    attempts.append(conn.usage)
            assert run.result and run.result.output == Answer(evidence="E1")
    assert len(requests) == 3
    assert [attempt.completion_tokens for attempt in attempts] == [1, 2, 3]
    assert attempts[0].estimate and attempts[0].estimate.nanodollars == price
    followup = json.loads(requests[1].content)
    if selection == OPENAI_SOL:
        results = [
            (p["call_id"], p["output"])
            for p in followup["input"]
            if p.get("type") == "function_call_output"
        ]
    else:
        results = [
            (p["tool_call_id"], p["content"])
            for p in followup["messages"]
            if p["role"] == "tool"
        ]
    assert [key for key, _ in results] == ["call_1", "call_4"]
    assert "E1: README.md" in results[0][1] and "E1: other.md" in results[1][1]
    for request in requests:
        assert str(request.url) == TARGETS[selection.provider].endpoint + path
        assert request.headers["authorization"] == f"Bearer secret-{selection.provider}"
        assert not any("ambient" in value for value in request.headers.values())
        assert b"secret-" not in request.content
        body = json.loads(request.content)
        assert body["model"] == selection.model
        if selection == KIMI:
            assert body["reasoning_effort"] == "max"
        else:
            assert "reasoning_effort" not in body
        assert "effort" not in body.get("reasoning", {})
        assert body["parallel_tool_calls"] is True
        if selection == LOCAL:
            assert body["stream"] is True and body["stream_options"] == {
                "include_usage": True
            }
            assert request.headers["accept-encoding"] == "identity"
        else:
            assert not body.get("stream") and "stream_options" not in body
        if selection == OPENAI_SOL:
            assert body["store"] is False and "previous_response_id" not in body
            names = {tool["name"] for tool in body["tools"]}
        else:
            names = {tool["function"]["name"] for tool in body["tools"]}
            assert "response_format" not in body
            if selection.provider == "deepseek":
                assert body["thinking"] == {"type": "disabled"}
        assert names == {"read_lines", "final_result"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [
        {"context": None},
        {"selection": KIMI._replace(protocol="responses-strict")},
        {"selection": KIMI._replace(model="kimi-k3.1-pro")},
    ],
)
async def test_reader_requires_frozen_approval(changes: dict[str, object]) -> None:
    other = ProjectJob(plan=job(KIMI).plan.model_copy(update=changes))
    with pytest.raises(ProviderFailure):
        async with connection(other, None):
            pytest.fail("Opened a connection without the pinned V5 approval")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,seconds",
    [
        (LOCAL, 0.25),
        (DEEPSEEK_FLASH, 60),
        (OPENAI_SOL, 300),
        (KIMI, 300),
        (KIMI._replace(model="kimi-k3.1-pro"), 900),
        (KIMI._replace(model="kimi-k3.2-flash"), 900),
    ],
)
async def test_reader_request_timeout(
    selection: ModelSelection, seconds: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("codesec.tool_provider.HOMELAB_REQUEST_TIMEOUT", 0.25)
    async with connection(job(selection), None) as conn:
        assert conn.settings["request_timeout"] == seconds


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault", ["key", "debug", "prompt", "tool_result", "model", "store"]
)
async def test_unsafe_dispatch_never_reaches_transport(
    fault: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return reply(OPENAI_SOL)

    def read_lines(path: str) -> str:
        return "secret-deepseek" if fault == "tool_result" else path

    if fault == "key":
        monkeypatch.setenv("LLM_API_KEY_OPENAI", "secret-github")
    if fault == "debug":
        caplog.set_level(logging.DEBUG, logger="openai._base_client")
    agent = Agent(output_type=Answer, tools=[read_lines])
    with pytest.raises(ProviderFailure) as exc:
        async with connection(job(OPENAI_SOL), httpx2.MockTransport(respond)) as conn:
            if fault in ("model", "store"):
                conn.settings["extra_body"] = {
                    fault: "other" if fault == "model" else True
                }
            prompt = "secret-github" if fault == "prompt" else "review"
            await agent.run(prompt, model=conn.model, model_settings=conn.settings)
    assert len(requests) == (1 if fault == "tool_result" else 0)
    assert "secret-" not in str(exc.value) + caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    ["redirect", "rate_limit", "timeout", "usage", "tokens", "model", "echo", "finish"],
)
async def test_later_failure_does_not_retry_leak_or_reuse_usage(
    fault: str, caplog: pytest.LogCaptureFixture
) -> None:
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) == 1:
            return reply(KIMI)
        if fault == "redirect":
            return httpx2.Response(307, headers={"location": "https://other.invalid/"})
        if fault == "rate_limit":
            return httpx2.Response(429, text="secret-kimi")
        if fault == "timeout":
            raise httpx2.ReadTimeout("secret-kimi")
        body = reply(KIMI, 2).json()
        if fault == "usage":
            del body["usage"]
        if fault == "tokens":
            body["usage"]["completion_tokens"] = True
        if fault == "model":
            body["model"] = "other"
        if fault == "echo":
            body["choices"][0]["message"]["reasoning_content"] = "secret-github"
        if fault == "finish":
            body["choices"][0]["finish_reason"] = "private-provider-text"
        return httpx2.Response(200, json=body)

    agent = Agent(output_type=Answer, tools=[read_lines])
    async with connection(job(KIMI), httpx2.MockTransport(respond)) as conn:
        with pytest.raises(ProviderFailure) as exc:
            await agent.run("review", model=conn.model, model_settings=conn.settings)
        assert len(requests) == 2
        assert "secret-" not in str(exc.value) + caplog.text
        assert exc.value.__context__ is None
        if fault == "model":
            assert conn.usage and conn.usage.completion_tokens == 2
            assert conn.usage.estimate is None
        elif fault == "finish":
            assert conn.usage and conn.usage.completion_tokens == 2
            assert "finish_reason=unknown" in str(exc.value)
            assert "private-provider-text" not in str(exc.value) + caplog.text
        else:
            assert conn.usage is None


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [OPENAI_SOL, DEEPSEEK_FLASH, LOCAL])
@pytest.mark.parametrize(
    "fault",
    [
        "incomplete",
        "refusal",
        "malformed_content",
        "duplicate",
        "id",
        "name",
        "json",
        "keys",
        "secret",
        "handoff",
        "oversize",
        "empty",
    ],
)
async def test_invalid_tool_call_stops_before_execution(
    selection: ModelSelection, fault: str
) -> None:
    executed: list[str] = []

    def read_lines(path: str) -> str:
        executed.append(path)
        return path

    body = reply(selection).json()
    if selection == OPENAI_SOL:
        calls = body["output"]
        function = calls[-1]
        if fault == "incomplete":
            function["status"] = "in_progress"
        if fault in ("refusal", "malformed_content"):
            calls.append(
                {
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {"type": "output_text", "text": "additional answer"},
                        {"type": "refusal", "refusal": "No"}
                        if fault == "refusal"
                        else {"type": "output_text", "text": 1},
                    ],
                }
            )
        if fault == "id":
            function["call_id"] = " "
    else:
        choice = body["choices"][0]
        calls = choice["message"]["tool_calls"]
        function = calls[0]["function"]
        if fault == "incomplete":
            choice["finish_reason"] = "length"
        if fault == "refusal":
            choice["message"]["content"] = "additional answer"
            choice["message"]["refusal"] = "No"
        if fault == "malformed_content":
            choice["message"]["content"] = {"text": "additional answer"}
        if fault == "id":
            del calls[0]["id"]
    if fault == "duplicate":
        calls.append(calls[-1])
    if fault == "empty":
        calls.clear()
    if fault in ("handoff", "oversize", "json", "name", "secret"):
        # A valid first call must not execute if a later one fails validation.
        other = reply(selection, 2).json()
        if selection == OPENAI_SOL:
            calls.insert(1, other["output"][-1])
        else:
            calls.insert(0, other["choices"][0]["message"]["tool_calls"][0])
    if fault == "handoff":
        function.update(name="final_result", arguments='{"evidence":"E1"}')
    if fault == "oversize":
        function["arguments"] = json.dumps({"path": "x" * (128 * 1024 - 16)})
    if fault == "name":
        function["name"] = "unavailable"
    if fault == "json":
        function["arguments"] = "{"
    if fault == "keys":
        function["arguments"] = '{"path":"one","path":"two"}'
    if fault == "secret":
        function["arguments"] = r'{"path":"secret\u002dgithub"}'
    agent = Agent(output_type=Answer, tools=[read_lines])
    transport = httpx2.MockTransport(lambda request: tool_response(request, body))
    async with connection(job(selection), transport) as conn:
        with pytest.raises(ProviderFailure) as exc:
            await agent.run("review", model=conn.model, model_settings=conn.settings)
        assert conn.usage and conn.usage.estimate
    assert not executed
    problem = str(exc.value)
    assert exc.value.__context__ is None
    assert not any(
        s in problem for s in ("additional answer", "unavailable", "secret-")
    )
    if selection != OPENAI_SOL:
        expected = {
            "incomplete": "finish_reason=length",
            "refusal": "refused",
            "malformed_content": "assistant content",
            "duplicate": "duplicate tool call ID",
            "handoff": "handoff",
            "oversize": "128 KiB",
            "empty": "0 tool calls",
            "id": "malformed function call",
            "name": "unknown tool",
            "json": "arguments",
            "keys": "arguments",
            "secret": "arguments",
        }
        assert expected[fault] in problem


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, OPENAI_SOL])
@pytest.mark.parametrize("malformed", [False, True])
async def test_checks_all_six_calls_before_execution(
    selection: ModelSelection, malformed: bool
) -> None:
    executed: list[str] = []
    requests: list[httpx2.Request] = []

    async def read_lines(path: str) -> str:
        executed.append(path)
        return path

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if len(requests) > 1:
            body = reply(
                selection, 7, name="final_result", arguments='{"evidence":"E1"}'
            ).json()
            return tool_response(request, body)
        body = reply(selection, arguments='{"path":"1"}').json()
        for i in range(2, 7):
            arguments = "{" if malformed and i == 6 else json.dumps({"path": str(i)})
            other = reply(selection, i, arguments=arguments).json()
            if selection == OPENAI_SOL:
                body["output"].append(other["output"][-1])
            else:
                body["choices"][0]["message"]["tool_calls"].extend(
                    other["choices"][0]["message"]["tool_calls"]
                )
        return tool_response(request, body)

    agent = Agent(output_type=Answer, tools=[read_lines])
    async with connection(job(selection), httpx2.MockTransport(respond)) as conn:
        if malformed:
            with pytest.raises(ProviderFailure, match="arguments"):
                await agent.run(
                    "review", model=conn.model, model_settings=conn.settings
                )
            assert conn.usage and conn.usage.completion_tokens == 1
            assert not executed and len(requests) == 1
            return
        result = await agent.run(
            "review", model=conn.model, model_settings=conn.settings
        )
        assert result.output == Answer(evidence="E1")
        assert conn.usage and conn.usage.completion_tokens == 7
    assert len(requests) == 2
    assert executed == [str(i) for i in range(1, 7)]
    followup = json.loads(requests[-1].content)
    if selection == OPENAI_SOL:
        ids = [
            p["call_id"]
            for p in followup["input"]
            if p.get("type") == "function_call_output"
        ]
    else:
        ids = [p["tool_call_id"] for p in followup["messages"] if p["role"] == "tool"]
    assert ids == [f"call_{i}" for i in range(1, 7)]


def mixed_reread(approved: ProjectJob) -> Journal:
    journal = next(pages(approved.plan.request))
    # Deliver both originals, then reread E2. Only E1 is on its first reread now.
    for slot, ids in enumerate((("E2",), ("E1", "E2")), 1):
        rows = journal.book.rows()
        journal.accept(slot, rows, len(rows), Assess(next=Open(ids=ids)))
    return journal


async def assess_page(
    approved: ProjectJob, journal: Journal, slot: int, response: httpx2.Response
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        response.request = request
        return tool_response(request, response.json())

    window = Window(approved.plan.context, approved.plan.selection.provider == "openai")
    async with tool_provider.connection(
        approved,
        httpx2.MockTransport(respond),
        preflight=window.preflight,
        single_output=journal.work.output,
    ) as conn:
        await journal.propose(slot, conn, window, None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,flagged",
    [
        (LOCAL, False),
        (LOCAL, True),
        (KIMI._replace(model="kimi-k3.2-flash"), True),
        (OPENAI_SOL, True),
    ],
    ids=["selection-only", "homelab", "kimi", "responses"],
)
async def test_only_explicit_reader_questions_block_confirmation(
    selection: ModelSelection, flagged: bool
) -> None:
    approved = job(selection)
    example = next(pages(approved.plan.request)).book
    lead = {
        "question": "Does the checklist omit column order?",
        "evidenceIds": ["E2", "E1"],
    }
    handoff = {**example.handoff.model_dump(), "summary": lead["question"]}
    if flagged:
        handoff["leads"] = [lead]
    journal = Journal(example.archive.source, Handoff.model_validate(handoff))
    overview = journal.book.rows()
    journal.accept(0, overview, len(overview), Assess(next=Open(ids=("E1", "E2"))))
    strength = Edit(
        kind="strength",
        statement="The policy names the omitted field.",
        chapters=(Support(chapter="04-security-controls", supporting=("E1",)),),
    )
    limits = Edit(
        kind="limitation",
        statement="No runtime results supplied.",
        chapters=tuple(Support(chapter=gap.chapter) for gap in DRAFT.limitations),
    )
    journal.accept(
        1, journal.book.rows(), 2, Assess(next=None, edits=(strength, limits))
    )
    assert journal.book.delivered == {"E1", "E2"} and not journal.book.unaddressed
    close = '{"decision":"finish","reconsidered":true}'
    dismissal = {"kind": "dismissed", "reason": "E2 explicitly lists column order."}
    if flagged:
        before = journal.book
        with pytest.raises(RejectedOutput) as rejected:
            await assess_page(
                approved, journal, 2, reply(selection, name="assess", arguments=close)
            )
        assert rejected.value.rule == "lead_decision" and journal.book is before
        args = {"leadId": "L1", "outcome": dismissal}
        response = reply(selection, name="assess", arguments=json.dumps(args))
        await assess_page(approved, journal, 3, response)
        body = json.loads(response.request.content)
        (tool,) = body["tools"]
        schema = Draft202012Validator(tool.get("function", tool)["parameters"])
        assert schema.is_valid(args) and not schema.is_valid(json.loads(close))
        assert not journal.book.result and journal.book.progress.cited == 1
        assert journal.book.header()["view"] == "review"
        assert any("leadDecision" in row for row in journal.book.rows())
    await assess_page(
        approved,
        journal,
        4 if flagged else 2,
        reply(selection, name="assess", arguments=close),
    )
    assessment = journal.book.result
    assert assessment and not assessment.register_entries
    assert assessment.model_dump(mode="json").get("leadDecisions", []) == (
        [{"id": "L1", **lead, "outcome": dismissal}] if flagged else []
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, OPENAI_SOL], ids=["chat", "responses"])
@pytest.mark.parametrize(
    "arguments,expected",
    [
        ({}, "assess_next_missing"),
        ({"next": "index"}, "assess_next_shape"),
        ({"next": ["E1"]}, "assess_next_shape"),
        ({"next": {"view": "unknown"}}, "assess_next_choice"),
        ({"next": {"ids": ["E1"], "view": "gaps"}}, "assess_next_choice"),
        ({"next": {"ids": [2]}}, "assess_ids"),
        ({"next": "index", "edits": [{}]}, "assess_edit"),
        ({"question": " "}, "assess_question"),
        ({"next": "more"}, "page"),
    ],
)
async def test_first_reread_distinguishes_navigation_rejections(
    selection: ModelSelection, arguments: dict[str, object], expected: str
) -> None:
    approved = job(selection)
    journal = mixed_reread(approved)
    response = reply(selection, name="assess", arguments=json.dumps(arguments))
    with pytest.raises(RejectedOutput) as rejected:
        await assess_page(approved, journal, 3, response)
    assert rejected.value.rule == expected


@pytest.mark.asyncio
async def test_first_comparison_still_allows_navigation_without_a_note() -> None:
    approved = job(LOCAL)
    journal = mixed_reread(approved)
    response = reply(LOCAL, name="assess", arguments='{"next":{}}')
    await assess_page(approved, journal, 3, response)
    (tool,) = json.loads(response.request.content)["tools"]
    assert Draft202012Validator(tool["function"]["parameters"]).is_valid({"next": {}})
    assert not journal.book.notes
    assert [row["state"] for row in journal.book.rows()] == ["delivered", "delivered"]


@pytest.mark.asyncio
async def test_first_note_schema_rules_out_browsing_on_the_remaining_page() -> None:
    approved = job(LOCAL)
    journal = mixed_reread(approved)
    # Only E1 fits. The remaining E2 has already been delivered twice.
    journal.accept(3, journal.book.rows(), 1, Assess(next="more"))
    response = reply(LOCAL, name="assess", arguments='{"next":{}}')
    with pytest.raises(RejectedOutput) as rejected:
        await assess_page(approved, journal, 4, response)
    assert rejected.value.rule == OutputRule.FIRST_NOTE
    body = json.loads(response.request.content)
    page = json.loads(body["messages"][-1]["content"])
    assert [row["id"] for row in page["rows"]] == ["E2"]
    assert journal.book.rows() == page["rows"] and not journal.book.notes
    (tool,) = body["tools"]
    schema = Draft202012Validator(tool["function"]["parameters"])
    assert not schema.is_valid({"next": {}})
    assert not schema.is_valid({})
    assert not schema.is_valid({"edits": []})
    question = {
        "kind": "question",
        "statement": "Which columns are checked?",
        "chapters": [{"chapter": "07-test-coverage"}],
    }
    assert not schema.is_valid({"edits": [question]})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,edit",
    [
        (
            LOCAL,
            Edit(
                kind="limitation",
                statement="No test results were supplied.",
                chapters=(Support(chapter="07-test-coverage"),),
            ),
        ),
        (
            KIMI._replace(model="kimi-k3.2-flash"),
            Edit(
                kind="strength",
                statement="The checklist covers column order.",
                chapters=(Support(chapter="07-test-coverage", supporting=("E2",)),),
            ),
        ),
        (
            OPENAI_SOL,
            Edit(
                kind="concern",
                statement="The checklist only mentions column order.",
                chapters=(Support(chapter="07-test-coverage", supporting=("E2",)),),
            ),
        ),
    ],
    ids=["homelab-limitation", "kimi-strength", "responses-concern"],
)
async def test_first_note_accepts_a_conclusion_without_navigation(
    selection: ModelSelection, edit: Edit
) -> None:
    approved = job(selection)
    journal = mixed_reread(approved)
    journal.accept(3, journal.book.rows(), 1, Assess(next="more"))
    args = {"edits": [edit.model_dump(mode="json", exclude_defaults=True)]}
    response = reply(selection, name="assess", arguments=json.dumps(args))
    await assess_page(approved, journal, 4, response)
    (tool,) = json.loads(response.request.content)["tools"]
    schema = Draft202012Validator(tool.get("function", tool)["parameters"])
    assert schema.is_valid(args) and not schema.is_valid({**args, "next": {}})
    (saved,) = journal.book.notes.values()
    assert saved.kind == edit.kind and saved.statement == edit.statement
    assert saved.chapters == edit.chapters
    assert journal.book.header()["view"] == "index"
    assert not journal.stalls and not journal.book.result


READ = {
    "id": "call_1",
    "index": 0,
    "type": "function",
    "function": {"name": "read_lines", "arguments": '{"path":"README.md"}'},
}
CALL = delta(tool_calls=[READ])
FINISH = delta("tool_calls")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "parts",
    [
        (CALL, FINISH, DONE),
        (CALL, USAGE, DONE),
        (CALL, FINISH, USAGE, USAGE, DONE),
        (CALL, FINISH, USAGE, DONE, CALL),
        (CALL, FINISH, USAGE, b'data: {"error":{"message":"private error"}}\n\n', DONE),
        (CALL, FINISH, USAGE, b"data: [DONE]\n"),
        (CALL, FINISH, USAGE.replace(LOCAL.model.encode(), b"other"), DONE),
        (CALL, FINISH, USAGE.replace(b"chatcmpl_test", b"other"), DONE),
        (delta(tool_calls=[{**READ, "index": 1}]), FINISH, USAGE, DONE),
        (delta(tool_calls=[{**READ, "index": False}]), FINISH, USAGE, DONE),
        (
            CALL,
            delta(
                tool_calls=[{"index": 0, "id": "other", "function": {"arguments": ""}}]
            ),
            FINISH,
            USAGE,
            DONE,
        ),
        (delta(content="secret-"), delta(content="github"), CALL, FINISH, USAGE, DONE),
    ],
)
async def test_invalid_homelab_stream_never_dispatches_or_replays_tools(
    parts: tuple[bytes, ...], caplog: pytest.LogCaptureFixture
) -> None:
    executed: list[str] = []
    requests: list[httpx2.Request] = []

    def read_lines(path: str) -> str:
        executed.append(path)
        return path

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return stream(START, *parts)

    async with connection(job(LOCAL), httpx2.MockTransport(respond)) as conn:
        with pytest.raises(ProviderFailure) as error:
            await Agent(output_type=Answer, tools=[read_lines]).run(
                "review", model=conn.model, model_settings=conn.settings
            )
        if USAGE in parts:
            assert conn.usage and conn.usage.prompt_tokens == 17
        assert not executed and len(requests) == 1
        assert error.value.__context__ is None
        assert all(
            s not in str(error.value) + caplog.text for s in ("private", "secret-")
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["cancel", "deadline", "disconnect", "timeout"])
async def test_homelab_waits_for_stream_end_even_after_usage(fault: str) -> None:
    reading = asyncio.Event()
    closed = asyncio.Event()
    executed: list[str] = []
    requests: list[httpx2.Request] = []

    def read_lines(path: str) -> str:
        executed.append(path)
        return path

    class Paused(httpx2.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield START + CALL + FINISH + USAGE
            reading.set()
            if fault == "disconnect":
                raise httpx2.ReadError("secret-homelab")
            if fault == "timeout":
                raise httpx2.ReadTimeout("secret-homelab")
            while True:
                await asyncio.sleep(0.01)
                yield b": keepalive\n\n"

        async def aclose(self) -> None:
            closed.set()

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Paused()
        )

    async with (
        asyncio.timeout(5),
        connection(job(LOCAL), httpx2.MockTransport(respond)) as conn,
    ):
        if fault == "deadline":
            conn.settings["request_timeout"] = 0.25
        agent = Agent(output_type=Answer, tools=[read_lines])
        task = asyncio.create_task(
            agent.run("review", model=conn.model, model_settings=conn.settings)
        )
        await reading.wait()
        assert conn.usage and conn.usage.completion_tokens == 9
        if fault == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif fault == "deadline":
            with pytest.raises(ModelRequestTimeout):
                await task
        else:
            with pytest.raises(
                ProviderFailure,
                match="timed out" if fault == "timeout" else "interrupted",
            ):
                await task
    assert closed.is_set() and not executed and len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [OPENAI_SOL, LOCAL])
@pytest.mark.parametrize("malformed", [False, True])
async def test_single_output_checks_every_call_before_rejecting_the_page(
    selection: ModelSelection,
    malformed: bool,
) -> None:
    approved = job(selection)
    window = Window(approved.plan.context, selection == OPENAI_SOL)
    body = reply(selection, name="final_result", arguments='{"evidence":"E1"}').json()
    second = reply(
        selection,
        2,
        name="final_result",
        arguments="{}" if malformed else '{"evidence":"E2"}',
    ).json()
    if selection == OPENAI_SOL:
        body["output"].append(second["output"][-1])
    else:
        body["choices"][0]["message"]["tool_calls"].extend(
            second["choices"][0]["message"]["tool_calls"]
        )
    transport = httpx2.MockTransport(lambda request: tool_response(request, body))
    async with tool_provider.connection(
        approved, transport, preflight=window.preflight, single_output=Answer
    ) as conn:
        assert conn.settings["parallel_tool_calls"] is False
        with pytest.raises(ProviderFailure if malformed else RejectedOutput) as error:
            await Agent(output_type=Answer).run(
                "review", model=conn.model, model_settings=conn.settings
            )
        assert conn.model.estimated_input and conn.usage
        if isinstance(error.value, RejectedOutput):
            assert error.value.rule == OutputRule.MULTIPLE_CALLS
        else:
            assert "output schema" in str(error.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("selection", [LOCAL, OPENAI_SOL])
@pytest.mark.parametrize("window", [64, 4096])
async def test_context_preflight_includes_framing_and_reported_prefix(
    selection: ModelSelection, window: int
) -> None:
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        body = reply(selection).json()
        key = "input_tokens" if selection == OPENAI_SOL else "prompt_tokens"
        # The reported prefix alone fits; adding the call and tool result does not.
        body["usage"][key] = 3584
        body["usage"]["total_tokens"] = 3585
        return tool_response(request, body)

    approved = job(selection, Context(source="discovered", window=window))
    async with connection(approved, httpx2.MockTransport(respond)) as conn:
        with pytest.raises(ProviderFailure, match="context limit"):
            await Agent(output_type=Answer, tools=[read_lines]).run(
                "review", model=conn.model, model_settings=conn.settings
            )
        assert conn.usage is None and not conn.model.http.attempts
    assert len(requests) == (0 if window == 64 else 1)


@pytest.mark.asyncio
async def test_new_prompt_ignores_previous_reported_count() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        body = reply(LOCAL, name="final_result", arguments='{"evidence":"E1"}').json()
        body["usage"].update(prompt_tokens=3584, total_tokens=3585)
        return tool_response(request, body)

    approved = job(LOCAL, Context.resolve(LOCAL, 4096))
    async with connection(approved, httpx2.MockTransport(respond)) as conn:
        agent = Agent(output_type=Answer)
        for prompt in ("review", "new conversation with a different prefix"):
            await agent.run(prompt, model=conn.model, model_settings=conn.settings)
            assert conn.usage and conn.usage.prompt_tokens == 3584


@pytest.mark.asyncio
async def test_provider_context_rejection_is_safe_when_window_unknown() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            400,
            json={
                "error": {
                    "code": "context_length_exceeded",
                    "message": "private secret-github",
                }
            },
        )

    async with connection(job(LOCAL), httpx2.MockTransport(respond)) as conn:
        with pytest.raises(ProviderFailure, match="context window exceeded") as exc:
            await Agent(output_type=Answer).run(
                "review", model=conn.model, model_settings=conn.settings
            )
        assert "private" not in str(exc.value) and exc.value.__context__ is None
        assert conn.usage is None
