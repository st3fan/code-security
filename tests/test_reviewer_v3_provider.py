"""Offline V3 Agent runs through the real SDK and checked HTTP transport."""

import asyncio
import json
import logging

import httpx2
import pytest
from pydantic_ai import Agent
from pydantic_ai.exceptions import ModelRequestTimeout

from codesec import provider_http
from codesec.domain import (
    DEEPSEEK_FLASH,
    DEEPSEEK_PRO,
    OPENAI_SOL,
    TRUSTED_TARGETS,
    ModelSelection,
    ProjectRequest,
    ScanConfig,
    ScanValue,
)
from codesec.projects import CombinedPlan, ProjectJob, ProviderFailure, Usage
from codesec.reviewer_v3.provider import connection
from codesec.reviewer_v3.session import ROUTE

KIMI = ModelSelection("kimi", "kimi-k3", "chat-strict")
LOCAL = ModelSelection("homelab", "Example/Local-Q4", "chat-strict")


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
        return reply(selection, name="final_result", arguments='{"evidence":"E1"}')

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
    for provider, target in TRUSTED_TARGETS.items():
        monkeypatch.setenv(target.token_env, f"secret-{provider}")
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", "secret-github")
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "ambient-org")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "ambient-project")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://ambient.invalid")
    monkeypatch.setenv("CODESEC_DEBUG", "1")


def job(selection: ModelSelection) -> ProjectJob:
    return ProjectJob(
        plan=CombinedPlan(
            request=ProjectRequest(
                version=2,
                project_id="a" * 24,
                project="fixture",
                project_revision=1,
                plan_digest="b" * 64,
                config=ScanConfig(
                    scope="full", provider=selection.provider, model=selection.model
                ),
            ),
            engine=ROUTE,
            selection=selection,
            target=TRUSTED_TARGETS[selection.provider],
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


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,path,price",
    [
        (OPENAI_SOL, "/responses", 17100),
        (DEEPSEEK_FLASH, "/beta/chat/completions", 1053),
        (DEEPSEEK_PRO, "/beta/chat/completions", 3982),
        (KIMI, "/chat/completions", 24300),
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
            return httpx2.Response(200, json=body)
        return reply(
            selection,
            len(requests),
            name="final_result",
            arguments="{}" if len(requests) == 2 else '{"evidence":"E1"}',
        )

    agent = Agent(output_type=Answer, tools=[read_lines])
    attempts: list[Usage] = []
    async with connection(job(selection), httpx2.MockTransport(respond)) as conn:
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
        assert str(request.url) == TRUSTED_TARGETS[selection.provider].endpoint + path
        assert request.headers["authorization"] == f"Bearer secret-{selection.provider}"
        assert not any("ambient" in value for value in request.headers.values())
        assert b"secret-" not in request.content
        body = json.loads(request.content)
        assert body["model"] == selection.model
        assert body["parallel_tool_calls"] is True
        assert not body.get("stream")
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
        {
            "engine": ROUTE.model_copy(
                update={"pin": ROUTE.pin.model_copy(update={"build": "other"})}
            )
        },
        {"target": TRUSTED_TARGETS["homelab"]},
        {"selection": KIMI._replace(protocol="responses-strict")},
        {"selection": KIMI._replace(model="kimi-k3.1-pro")},
    ],
)
async def test_only_frozen_v3_selection(changes: dict[str, object]) -> None:
    other = ProjectJob(plan=job(KIMI).plan.model_copy(update=changes))
    with pytest.raises(ProviderFailure):
        async with connection(other, None):
            pytest.fail("Opened a connection without the pinned V3 selection")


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
        "too_many",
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
    if fault in ("handoff", "oversize", "too_many", "json", "name", "secret"):
        # A valid first call must not execute if a later one fails validation.
        for i in range(5 if fault == "too_many" else 1):
            other = reply(selection, i + 2).json()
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
    transport = httpx2.MockTransport(lambda _: httpx2.Response(200, json=body))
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
            "too_many": "6 tool calls",
            "id": "malformed function call",
            "name": "unknown tool",
            "json": "arguments",
            "keys": "arguments",
            "secret": "arguments",
        }
        assert expected[fault] in problem
