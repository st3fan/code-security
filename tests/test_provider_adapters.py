"""Offline checks at the SDK's HTTP boundary for catalog-backed inference."""

import asyncio
import json
from collections.abc import AsyncIterator
from email.utils import formatdate
from time import time

import anyio
import httpx2
import pytest
from jsonschema import Draft202012Validator

from codesec import provider_http
from codesec.catalog import Provider, SavedProvider
from codesec.chat import ChatCall
from codesec.citations import ReadContext
from codesec.discovery import fetch_models
from codesec.domain import (
    DEEPSEEK_FLASH,
    DEEPSEEK_PRO,
    OPENAI_SOL,
    TRUSTED_TARGETS,
    ModelSelection,
    ProviderTarget,
    ReasoningEffort,
    ScanRef,
    ScanValue,
)
from codesec.inference import HostedCall
from codesec.inventory import inventory
from codesec.projects import (
    HELLO_WEB,
    Assumptions,
    Budget,
    Excerpt,
    HostedPlan,
    Job,
    ProviderFailure,
)
from codesec.provider import credential, secrets
from codesec.reader import ReadLog, Scope, span_for
from codesec.review import (
    AssessmentDraft,
    ClassificationDraft,
    ConsolidationDraft,
    FiveLevelClassificationDraft,
    ObservationDraft,
    RejectedOutput,
    ReportDraft,
)
from codesec.reviewer_v1.reading import Move, ProjectMove
from codesec.scripted import MODELS
from codesec.snapshot import Snapshot
from codesec.stages import agent
from examples.inventory import regular

KIMI = ModelSelection("kimi", "kimi-k3", "chat-strict")
LOCAL = ModelSelection("homelab", "My-Org/Qwen.3.5-Q4_K_M", "chat-strict")
DRAFT = AssessmentDraft(strengths=(), limitations=(), concerns=())


@pytest.fixture(autouse=True)
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for provider, target in TRUSTED_TARGETS.items():
        monkeypatch.setenv(target.token_env, f"secret-{provider}")
        monkeypatch.setenv(f"LLM_BASE_URL_{provider.upper()}", "https://other.invalid")
        monkeypatch.setenv(f"LLM_MODEL_{provider.upper()}", "wrong")
    monkeypatch.setenv("LLM_PROVIDER", "wrong")
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", "secret-github")
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "ambient-org")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "ambient-project")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://other.invalid")
    monkeypatch.setenv("CODESEC_DEBUG", "1")


HOME = Provider(
    name="Homelab",
    endpoint="https://omlx.sateh.cloud/v1",
    token_env="LLM_API_KEY_HOMELAB",
    flavour="openai",
    source="dynamic",
)


@pytest.mark.parametrize("source", ["static", "dynamic"])
@pytest.mark.parametrize(
    "changes,free",
    [
        ({}, True),
        ({"name": "HOMELAB"}, True),
        ({"name": "Homelab-lookalike"}, False),
        ({"endpoint": "https://other.invalid/v1"}, False),
        ({"endpoint": "https://omlx.sateh.cloud.evil.invalid/v1"}, False),
        ({"endpoint": "https://omlx.sateh.cloud/v2"}, False),
        ({"token_env": "LLM_API_KEY_KIMI"}, False),
        ({"flavour": "anthropic"}, False),
        (
            {"name": "Kimi", **TRUSTED_TARGETS["kimi"].model_dump(by_alias=False)},
            False,
        ),
    ],
)
def test_catalog_no_api_charge_is_a_trusted_provider_property(
    source: str, changes: dict[str, object], free: bool
) -> None:
    provider = SavedProvider.model_validate(
        {
            **HOME.model_dump(by_alias=False),
            "id": "local",
            "revision": "one",
            "source": source,
            "models": [{"id": LOCAL.model}] if source == "static" else [],
            **changes,
        }
    )
    view = provider.view()
    assert view["noApiCharge"] is free
    rates = view["rates"]
    assert isinstance(rates, dict)
    if source == "dynamic":
        assert rates == {}
    elif free:
        assert rates == {LOCAL.model: "No API charge"}
    else:
        assert "No API charge" not in rates.values()


@pytest.mark.asyncio
async def test_discovery_checks_permission_and_key_before_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(request: httpx2.Request) -> httpx2.Response:
        pytest.fail("No outbound requests expected")

    transport = httpx2.MockTransport(unexpected)
    for change in (
        {"source": "static"},
        {"flavour": "anthropic"},
        {"token_env": "LLM_API_KEY_KIMI"},
        {"endpoint": "https://other.invalid"},
    ):
        result = await fetch_models(HOME.model_copy(update=change), transport)
        assert result.problem and not result.models
    monkeypatch.delenv(HOME.token_env)
    missing = await fetch_models(HOME, transport)
    assert missing.problem and HOME.token_env in missing.problem


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reply,reason",
    [
        (httpx2.Response(307, headers={"location": "https://other.invalid"}), "307"),
        (httpx2.Response(200, json={"data": [{"id": "ok"}, {}]}), "invalid"),
        (httpx2.Response(200, json={"data": [{"id": "secret-homelab"}]}), "invalid"),
        (httpx2.Response(200, content=b'{"data":[]}' + b" " * 1024**2), "invalid"),
        (httpx2.ReadTimeout("secret-homelab"), "reach"),
    ],
)
async def test_discovery_fails_closed_without_leaking_or_following_redirects(
    reply: httpx2.Response | httpx2.ReadTimeout, reason: str
) -> None:
    requests: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if isinstance(reply, httpx2.ReadTimeout):
            raise reply
        return reply

    result = await fetch_models(HOME, httpx2.MockTransport(respond))
    assert result.problem and reason in result.problem and not result.models
    assert len(requests) == 1 and "secret-" not in result.model_dump_json()


def call(
    selection: ModelSelection,
    requests: list[httpx2.Request],
    response: httpx2.Response,
    *,
    approved: bool = True,
    legacy: bool = False,
    effort: ReasoningEffort = None,
) -> HostedCall:
    tree = Snapshot(HELLO_WEB, (regular("README.md", b"approved excerpt"),))
    scope = Scope(scan=ScanRef(run_id="review"), reader="test", pin=HELLO_WEB)
    span = span_for(scope, 1, "README.md", 1, 1, b"approved excerpt")
    log = ReadLog(scope=scope, spans=(span,))
    plan = HostedPlan(
        pin=HELLO_WEB,
        provider=selection.provider,
        model=selection.model,
        reasoning_effort=effort,
        protocol=selection.protocol,
        target=None if legacy else TRUSTED_TARGETS[selection.provider],
        excerpts=(Excerpt(path=span.path, start=1, end=1),),
        budget=Budget(requests=5, input_tokens=32_768, output_tokens=1024, seconds=30),
    )

    async def approval() -> bool:
        return approved

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return response

    return HostedCall(
        Job(project="test", plan=plan),
        ReadContext(tree, inventory(tree), scope, log),
        httpx2.MockTransport(respond),
        approved=approval,
    )


def completion(
    model: str, *, reason: str = "stop", **message: object
) -> httpx2.Response:
    return httpx2.Response(
        200,
        json={
            "id": "chatcmpl_test",
            "object": "chat.completion",
            "model": model,
            "created": 1797966000,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": reason,
                    "message": {
                        "role": "assistant",
                        "reasoning_content": "not the final answer",
                        "content": DRAFT.model_dump_json(),
                        **message,
                    },
                }
            ],
            "usage": {
                "prompt_tokens": 4,
                "completion_tokens": 1,
                "total_tokens": 5,
                "prompt_tokens_details": {"cached_tokens": 1, "cache_write_tokens": 2},
                "prompt_cache_hit_tokens": 1,
                "prompt_cache_miss_tokens": 3,
            },
        },
    )


def frame(**fields: object) -> bytes:
    body = {
        "id": "chatcmpl_test",
        "created": 1797966000,
        "object": "chat.completion.chunk",
        "model": LOCAL.model,
        **fields,
    }
    return f"data: {json.dumps(body, ensure_ascii=False)}\r\n\r\n".encode()


def delta(reason: str | None = None, **fields: object) -> bytes:
    return frame(choices=[{"index": 0, "delta": fields, "finish_reason": reason}])


START = delta(role="assistant", reasoning_content="private reasoning")
ANSWER = delta(content=DRAFT.model_dump_json())
STOP = delta("stop")
USAGE = frame(
    choices=[],
    usage={
        "prompt_tokens": 17,
        "completion_tokens": 9,
        "total_tokens": 26,
        "prompt_tokens_details": {"cached_tokens": 3, "cache_write_tokens": 2},
        "completion_tokens_details": {"reasoning_tokens": 4},
    },
)
DONE = b"data: [DONE]\n\n"


def stream(*frames: bytes) -> httpx2.Response:
    async def fragmented() -> AsyncIterator[bytes]:
        yield b": keepalive\n\n"
        for part in frames:
            for byte in part:
                yield bytes([byte])

    return httpx2.Response(
        200,
        headers={"content-type": "text/event-stream; charset=utf-8"},
        content=fragmented(),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("development", [False, True])
async def test_homelab_stream_retries_only_explicit_5xx_within_development_budget(
    development: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0

    async def backoff(seconds: float) -> None:
        assert seconds in (2, 4)

    monkeypatch.setattr(provider_http, "sleep", backoff)

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if calls <= 2:
            return httpx2.Response(
                500 if calls == 1 else 503, text="private gateway body"
            )
        return stream(START, ANSWER, STOP, USAGE, DONE)

    adapter = ChatCall(
        "development"
        if development
        else Budget(requests=5, input_tokens=32768, output_tokens=1024, seconds=30),
        httpx2.MockTransport(respond),
        selection=LOCAL,
        target=TRUSTED_TARGETS["homelab"],
    )
    if development:
        assert (
            await adapter.generate(
                agent, "{}", ["E1"], "Assess", AssessmentDraft, selected=LOCAL
            )
            == DRAFT
        )
        assert adapter.usage and adapter.usage.prompt_tokens == 17
        assert [a.status for a in adapter.http.diagnostics] == [500, 503, 200]
    else:
        with pytest.raises(ProviderFailure, match="HTTP 500"):
            await adapter.generate(
                agent, "{}", ["E1"], "Assess", AssessmentDraft, selected=LOCAL
            )
    assert calls == (3 if development else 1)


@pytest.mark.asyncio
async def test_kimi_development_request_honours_retry_after_and_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[bytes] = []
    delays: list[float] = []
    retry_at = int(time()) + 30

    async def backoff(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(provider_http, "sleep", backoff)

    async def overload() -> AsyncIterator[bytes]:
        yield b'{"error":{"type":"engine_'
        yield b'overloaded_error","message":"secret-github"}}'

    def respond(request: httpx2.Request) -> httpx2.Response:
        sent.append(request.content)
        if len(sent) < 3:
            after = formatdate(retry_at, usegmt=True) if len(sent) == 1 else "1"
            return httpx2.Response(
                429, headers={"retry-after": after}, content=overload()
            )
        return completion(KIMI.model)

    adapter = ChatCall(
        "development",
        httpx2.MockTransport(respond),
        selection=KIMI,
        target=TRUSTED_TARGETS["kimi"],
    )
    result = await adapter.generate(
        agent, "{}", ["E1"], "Assess", AssessmentDraft, selected=KIMI
    )
    assert result == DRAFT and adapter.usage and adapter.usage.prompt_tokens == 4
    assert sent == [sent[0]] * 3
    assert [a.status for a in adapter.http.diagnostics] == [429, 429, 200]
    assert retry_at - time() <= delays[0] <= 30 and delays[1:] == [4]
    assert "secret-github" not in str(adapter.captures) + str(adapter.http.diagnostics)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,read,total",
    [
        (KIMI, 300, 300),
        (KIMI._replace(model="kimi-k3.1-pro"), 900, 900),
        (KIMI._replace(model="kimi-k3.2-flash"), 900, 900),
        (LOCAL._replace(model="kimi-k3.1-pro"), 300, 900),
    ],
)
async def test_chat_deadlines_apply_to_one_dispatch(
    selection: ModelSelection, read: int, total: int
) -> None:
    requests: list[httpx2.Request] = []
    deadlines: list[float] = []

    def stall(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        deadlines.append(anyio.current_effective_deadline() - anyio.current_time())
        raise httpx2.ReadTimeout("no response")

    adapter = ChatCall(
        "development",
        httpx2.MockTransport(stall),
        selection=selection,
        target=TRUSTED_TARGETS[selection.provider],
    )
    with pytest.raises(ProviderFailure, match="timed out") as error:
        await adapter.generate(
            agent, "{}", ["E1"], "Assess", AssessmentDraft, selected=selection
        )
    (request,) = requests
    assert deadlines == [pytest.approx(total, abs=2)]
    assert request.extensions["timeout"] == {
        "connect": 60,
        "read": read,
        "write": 60,
        "pool": 60,
    }
    if selection.provider == "homelab":
        assert "transport" in str(error.value) and "no stream events" in str(
            error.value
        )
    else:
        assert str(error.value) == "Provider request timed out"
    assert adapter.usage is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection",
    [
        KIMI,
        KIMI._replace(model="kimi-k3.1-pro"),
        KIMI._replace(model="kimi-k3.2-flash"),
        LOCAL,
    ],
)
async def test_catalog_chat_uses_exact_model_native_schema_and_only_its_key(
    selection: ModelSelection,
) -> None:
    requests: list[httpx2.Request] = []
    reply = (
        stream(START, ANSWER, STOP, USAGE, DONE)
        if selection == LOCAL
        else completion(selection.model)
    )
    effort = "xhigh" if selection.model == "kimi-k3.2-flash" else None
    model = call(selection, requests, reply, effort=effort)
    assert await model.infer(model.source, "Assess", AssessmentDraft) == DRAFT
    (request,) = requests
    endpoint = (
        "https://api.moonshot.ai"
        if selection.provider == "kimi"
        else "https://omlx.sateh.cloud"
    )
    assert str(request.url) == endpoint + "/v1/chat/completions"
    assert request.headers["authorization"] == f"Bearer secret-{selection.provider}"
    assert "ambient-" not in str(request.headers)
    assert all(s.encode() not in request.content for s in secrets())
    body = json.loads(request.content)
    assert body["model"] == selection.model and body["max_completion_tokens"] == 1024
    if effort:
        assert body["reasoning_effort"] == "xhigh"
    else:
        assert "reasoning_effort" not in body
    assert "tools" not in body and "prompt_cache_options" not in body
    assert "approved excerpt" in str(body["messages"])
    assert body["response_format"]["type"] == "json_schema"
    schema = body["response_format"]["json_schema"]
    assert schema["strict"] is True and schema["name"] == "AssessmentDraft"
    assert schema["schema"]["additionalProperties"] is False
    assert schema["schema"]["$defs"]["Identifier"]["enum"] == ["E1"]
    assert model.usage and model.usage.cache_write_tokens == 2
    assert model.usage.estimate is not None
    assert body["stream"] is (selection == LOCAL)
    if selection == LOCAL:
        assert model.usage.estimate.nanodollars == 0
        assert body["stream_options"] == {"include_usage": True}
        assert request.headers["accept-encoding"] == "identity"
        assert (model.usage.prompt_tokens, model.usage.completion_tokens) == (17, 9)
        assert (model.usage.cached_tokens, model.usage.reasoning_tokens) == (3, 4)
        assert model.adapter.captures["response"].body == DRAFT.model_dump_json()


@pytest.mark.asyncio
async def test_discovery_keeps_only_unambiguous_windows() -> None:
    rows = [
        {"id": name, "max_model_len": size}
        for name, size in (
            ("a", 8192),
            ("b", 32768),
            ("c", True),
            ("a", 16384),
            ("d", None),
            ("e", -1),
        )
    ]
    result = await fetch_models(
        HOME, httpx2.MockTransport(lambda _: httpx2.Response(200, json={"data": rows}))
    )
    assert [(m.id, m.max_model_len) for m in result.models] == [
        ("a", None),
        ("b", 32768),
        ("c", None),
        ("d", None),
        ("e", None),
    ]
    with pytest.raises(ValueError, match="discovery metadata"):
        Provider.model_validate(
            {**HOME.model_dump(), "source": "static", "models": [result.models[1]]}
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("model_id", [LOCAL.model, "MacStudio/Qwen3.5-Q4_K_M"])
async def test_discovered_homelab_models_have_no_api_charge_without_cache_details(
    model_id: str,
) -> None:
    def discover(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"data": [{"id": model_id}]})

    discovered = await fetch_models(HOME, httpx2.MockTransport(discover))
    assert discovered.problem is None and discovered.models[0].id == model_id
    reported = frame(
        choices=[],
        usage={"prompt_tokens": 17, "completion_tokens": 9, "total_tokens": 26},
    )
    reply = stream(
        *(
            part.replace(LOCAL.model.encode(), model_id.encode())
            for part in (START, ANSWER, STOP, reported, DONE)
        )
    )
    model = call(LOCAL._replace(model=model_id), [], reply)
    assert await model.infer(model.source, "Assess", AssessmentDraft) == DRAFT
    assert model.usage and model.usage.estimate
    assert model.usage.estimate.nanodollars == 0
    assert (model.usage.prompt_tokens, model.usage.completion_tokens) == (17, 9)
    assert model.usage.cached_tokens is None and model.usage.cache_write_tokens is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "output,values,ids",
    [
        (Move, {"register": "Checked README", "action": {"kind": "finish"}}, []),
        (
            ProjectMove,
            {
                "register": "Checked README",
                "action": {"kind": "finish"},
                "repositoryId": None,
            },
            [],
        ),
        (AssessmentDraft, MODELS["assess"].custom_output_args, ["E1", "E2"]),
        (ObservationDraft, MODELS["observe"].custom_output_args, ["REG-001"]),
        (ClassificationDraft, MODELS["classify"].custom_output_args, ["OBS-001"]),
        (
            FiveLevelClassificationDraft,
            MODELS["classify"].custom_output_args,
            ["OBS-001"],
        ),
        (ConsolidationDraft, MODELS["consolidate"].custom_output_args, ["OBS-001"]),
        (ReportDraft, MODELS["report"].custom_output_args, ["OBS-001"]),
        (AssessmentDraft, DRAFT.model_dump(), []),
        (FiveLevelClassificationDraft, {"ratings": {}}, []),
        (
            ReportDraft,
            {"summary": "No supported observations", "recommendations": {}},
            [],
        ),
        (Assumptions, {"links": []}, []),
    ],
)
async def test_kimi_all_output_shapes_use_mfjs_without_weakening_local_validation(
    output: type[ScanValue], values: object, ids: list[str]
) -> None:
    expected = output.model_validate(values)
    requests: list[httpx2.Request] = []
    model = call(
        KIMI, requests, completion(KIMI.model, content=expected.model_dump_json())
    )
    result = await model.adapter.generate(
        agent, "{}", ids, "Review supplied evidence", output, selected=KIMI
    )
    assert result == expected and len(requests) == 1
    schema = json.loads(requests[0].content)["response_format"]["json_schema"]["schema"]
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert validator.is_valid(expected.model_dump(mode="json"))

    def check(node: dict[str, object]) -> None:
        # Independent list from the provider's published MFJS specification.
        assert not node.keys() - {
            "$defs",
            "$ref",
            "type",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "anyOf",
            "enum",
            "description",
            "default",
        }
        for field in ("$defs", "properties"):
            children = node.get(field, {})
            assert isinstance(children, dict)
            for child in children.values():
                check(child)
        for field in ("items", "additionalProperties"):
            if isinstance(child := node.get(field), dict):
                check(child)
        children = node.get("anyOf", [])
        assert isinstance(children, list)
        for child in children:
            check(child)

    check(schema)
    if issubclass(output, Move):
        assert not validator.is_valid(
            {**expected.model_dump(), "action": {"kind": "Lines"}}
        )
        assert "2048" in schema["properties"]["register"]["description"]
    if "ratings" in schema["properties"] and ids:
        wrong = {
            "ratings": {"OTHER": next(iter(expected.model_dump()["ratings"].values()))}
        }
        assert not validator.is_valid(wrong)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        '{"register":"ok","action":{"kind":"Lines","path":"README.md","start":1,"end":2}}',
        '{"register":"unterminated',
        json.dumps({"register": "x" * 2049, "action": {"kind": "finish"}}),
    ],
)
async def test_kimi_invalid_reading_output_still_requires_a_host_correction(
    content: str,
) -> None:
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, completion(KIMI.model, content=content))
    with pytest.raises(RejectedOutput):
        await model.adapter.generate(agent, "{}", [], "Read", Move, selected=KIMI)
    assert len(requests) == 1 and model.adapter.reading_issue is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "parts",
    [
        (START, ANSWER, STOP, USAGE),
        (START, ANSWER, STOP, USAGE, b"data: [DONE]\n"),
        (START, ANSWER, STOP, DONE),
        (START, ANSWER, USAGE, DONE),
        (START, STOP, USAGE, DONE),
        (ANSWER, STOP, USAGE, DONE),
        (delta(role="user"), ANSWER, STOP, USAGE, DONE),
        (START, ANSWER, STOP, ANSWER, USAGE, DONE),
        (START, ANSWER, STOP, USAGE, USAGE, DONE),
        (START, ANSWER, STOP, USAGE, DONE, DONE),
        (
            START,
            ANSWER,
            STOP,
            USAGE,
            b'data: {"error":{"message":"secret-kimi"}}\n\n',
            DONE,
        ),
        (START, ANSWER, STOP, USAGE, b"event: error\ndata: [DONE]\n\n"),
        (START, ANSWER, b"data: {broken}\n\n", STOP, USAGE, DONE),
        (START, ANSWER, frame(choices=[{"index": 1, "delta": {}}]), STOP, USAGE, DONE),
        (
            START,
            ANSWER,
            frame(choices=[{"index": 0, "delta": {}}, {}]),
            STOP,
            USAGE,
            DONE,
        ),
        (START, ANSWER, STOP, frame(choices=[], usage={"prompt_tokens": 10}), DONE),
    ],
)
async def test_invalid_stream_is_not_a_correction_or_a_partial_result(
    parts: tuple[bytes, ...], caplog: pytest.LogCaptureFixture
) -> None:
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, stream(*parts))
    with pytest.raises(ProviderFailure) as failure:
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert len(requests) == 1 and "response" not in model.adapter.captures
    if USAGE not in parts:
        assert model.usage is None
    assert "secret-" not in str(failure.value) + caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "end,problem",
    [
        (delta("length"), "token limit"),
        (delta("content_filter"), "refused"),
        (delta("stop", refusal="private refusal"), "refused"),
        (delta("stop", tool_calls=[{}]), "final message"),
        (delta("stop", function_call={}), "final message"),
        (delta("stop", server_tool_calls=[{}]), "final message"),
        (
            STOP.replace(LOCAL.model.encode(), b"another-model"),
            "Unexpected provider model",
        ),
    ],
)
async def test_stream_rejection_keeps_usage_without_publishing(
    end: bytes, problem: str
) -> None:
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, stream(START, ANSWER, end, USAGE, DONE))
    with pytest.raises(ProviderFailure, match=problem):
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert model.usage and model.usage.completion_tokens == 9 and len(requests) == 1
    assert model.usage.estimate and model.usage.estimate.nanodollars == 0
    assert "response" not in model.adapter.captures


@pytest.mark.asyncio
async def test_only_completed_streams_can_request_a_schema_correction() -> None:
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, stream(START, delta(content="{"), STOP, USAGE, DONE))
    with pytest.raises(RejectedOutput):
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert (
        model.usage and len(requests) == 1 and "response" not in model.adapter.captures
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["debug", "off", "secret", "private", "oversize"])
async def test_rejected_stream_captures_only_safe_assistant_json(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODESEC_DEBUG", "0" if mode == "off" else "1")
    if mode == "oversize":
        monkeypatch.setattr("codesec.debug.MAX_BODY", 10)
    raw = (
        r'{"register":"secr\u0065t-github"}'
        if mode == "secret"
        else '{"register":"notes"}'
    )
    model = call(
        LOCAL,
        [],
        stream(
            START, delta(content=raw[:8]), delta(content=raw[8:]), STOP, USAGE, DONE
        ),
    )
    with pytest.raises(RejectedOutput):
        await model.adapter.generate(
            agent, "{}", [], "Read", Move, selected=LOCAL, private=mode == "private"
        )
    captures = model.adapter.captures
    if mode in ("private", "off"):
        assert not captures
    elif mode == "debug":
        assert captures["response"].body == raw
    else:
        assert captures["response"].body is None and captures["response"].reason


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text", ["secret-homelab", r"secr\u0065t-github", "<think>café</think>"]
)
async def test_stream_checks_assembled_content_and_preserves_literal_tags(
    text: str,
) -> None:
    prefix = '{"strengths":[],"concerns":[],"limitations":[{"chapter":"05-dependencies","reason":"'
    reply = stream(
        START,
        delta(content=prefix + text[:5]),
        delta(content=text[5:] + '"}]}'),
        STOP,
        USAGE,
        DONE,
    )
    model = call(LOCAL, [], reply)
    if text.startswith("secr"):
        with pytest.raises(ProviderFailure):
            await model.infer(model.source, "Assess", AssessmentDraft)
        assert "response" not in model.adapter.captures
    else:
        draft = await model.infer(model.source, "Assess", AssessmentDraft)
        assert draft.limitations[0].reason == text
        assert model.adapter.captures["response"].body == draft.model_dump_json()


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["disconnect", "cancel", "deadline", "timeout"])
async def test_interruption_closes_stream_even_after_valid_json(
    fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reading = asyncio.Event()
    closed = asyncio.Event()

    class Paused(httpx2.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield START + ANSWER + STOP + USAGE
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

    requests: list[httpx2.Request] = []
    reply = httpx2.Response(
        200, headers={"content-type": "text/event-stream"}, stream=Paused()
    )
    model = call(LOCAL, requests, reply)
    if fault == "deadline":
        monkeypatch.setattr("codesec.chat.HOMELAB_REQUEST_TIMEOUT", 0.25)
    async with asyncio.timeout(5):
        task = asyncio.create_task(model.infer(model.source, "Assess", AssessmentDraft))
        await reading.wait()
        assert model.usage and model.usage.prompt_tokens == 17
        if fault == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif fault == "disconnect":
            with pytest.raises(ProviderFailure, match="interrupted"):
                await task
        else:
            kind = "total deadline" if fault == "deadline" else "transport"
            with pytest.raises(ProviderFailure, match=kind) as error:
                await task
            message = str(error.value)
            assert "first event" in message and "last event" in message
            assert (
                "secret-homelab" not in message and "private reasoning" not in message
            )
    assert (
        closed.is_set()
        and len(requests) == 1
        and "response" not in model.adapter.captures
    )


@pytest.mark.asyncio
async def test_stream_respects_wire_and_token_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oversized = frame(
        choices=[],
        usage={"prompt_tokens": 17, "completion_tokens": 1025, "total_tokens": 1042},
    )
    model = call(LOCAL, [], stream(START, ANSWER, STOP, oversized, DONE))
    with pytest.raises(ProviderFailure, match="token limit"):
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert model.usage and model.usage.completion_tokens == 1025
    assert model.usage.estimate and model.usage.estimate.nanodollars == 0
    for limit in ("MAX_EVENT_BYTES", "MAX_STREAM_BYTES"):
        with monkeypatch.context() as context:
            context.setattr(f"codesec.homelab.{limit}", len(ANSWER) // 2)
            model = call(LOCAL, [], stream(START, ANSWER, STOP, USAGE, DONE))
            with pytest.raises(ProviderFailure, match="stream"):
                await model.infer(model.source, "Assess", AssessmentDraft)
            assert not model.usage and "response" not in model.adapter.captures


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,price", [(DEEPSEEK_FLASH, 1053), (DEEPSEEK_PRO, 3982)]
)
async def test_catalog_deepseek_keeps_one_strict_named_tool(
    selection: ModelSelection, price: int
) -> None:
    requests: list[httpx2.Request] = []
    response = completion(
        selection.model,
        reason="tool_calls",
        content=None,
        tool_calls=[
            {
                "type": "function",
                "id": "call_1",
                "function": {
                    "name": "AssessmentDraft",
                    "arguments": DRAFT.model_dump_json(),
                },
            }
        ],
    )
    model = call(selection, requests, response)
    assert await model.infer(model.source, "Assess", AssessmentDraft) == DRAFT
    (request,) = requests
    assert str(request.url) == "https://api.deepseek.com/beta/chat/completions"
    assert request.headers["authorization"] == "Bearer secret-deepseek"
    body = json.loads(request.content)
    assert body["model"] == selection.model
    (tool,) = body["tools"]
    assert tool["function"]["strict"] is True
    assert body["tool_choice"]["function"]["name"] == "AssessmentDraft"
    assert (
        model.usage
        and model.usage.estimate
        and model.usage.estimate.nanodollars == price
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "name",
        "id",
        "arguments",
        "json",
        "duplicate",
        "text",
        "refusal",
        "length",
        "usage",
        "tokens",
    ],
)
async def test_multiple_reader_calls_must_be_complete_and_accounted_for(
    fault: str,
) -> None:
    args = '{"register":"Review docs","action":{"kind":"list"}}'
    first = {
        "id": "call_1",
        "type": "function",
        "function": {"name": "Move", "arguments": args},
    }
    second = {
        "id": "call_1" if fault == "id" else "call_2",
        "type": "function",
        "function": {
            "name": "ProjectMove" if fault == "name" else "Move",
            "arguments": {
                "arguments": {},
                "json": "{}",
                "duplicate": '{"register":"ignored",' + args[1:],
            }.get(fault, args),
        },
    }
    body = completion(
        DEEPSEEK_FLASH.model,
        reason="length" if fault == "length" else "tool_calls",
        content="more" if fault == "text" else None,
        refusal="no" if fault == "refusal" else None,
        tool_calls=[first, second],
    ).json()
    if fault == "usage":
        del body["usage"]
    if fault == "tokens":
        body["usage"].update(completion_tokens=1025, total_tokens=1029)
    requests: list[httpx2.Request] = []
    model = call(DEEPSEEK_FLASH, requests, httpx2.Response(200, json=body))
    with pytest.raises(ProviderFailure):
        await model.adapter.generate(
            agent, "{}", [], "Read", Move, selected=DEEPSEEK_FLASH
        )
    assert len(requests) == 1 and model.adapter.reading_issue is None
    assert (model.usage is None) == (fault == "usage")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,problem",
    [
        (completion("kimi-k3.1-pro"), "Unexpected provider model"),
        (
            completion(
                KIMI.model, content=None, reasoning_content=DRAFT.model_dump_json()
            ),
            "final message",
        ),
        (completion(KIMI.model, tool_calls=[{}]), "final message"),
        (completion(KIMI.model, refusal="no"), "refused"),
        (completion(KIMI.model, reason="length"), "token limit"),
        (completion(KIMI.model, content="secret-homelab"), "invalid output"),
        (
            httpx2.Response(307, headers={"location": "https://other.invalid"}),
            "HTTP 307",
        ),
        (
            httpx2.Response(429, json={"error": {"type": "rate_limit_reached_error"}}),
            "HTTP 429",
        ),
        (
            httpx2.Response(
                400,
                json={"error": {"param": "response_format", "message": "secret-kimi"}},
            ),
            "output schema",
        ),
    ],
)
async def test_chat_does_not_fall_back_retry_or_leak_credentials(
    response: httpx2.Response, problem: str, caplog: pytest.LogCaptureFixture
) -> None:
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, response)
    with pytest.raises(ProviderFailure, match=problem) as exc:
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert len(requests) == 1
    if problem == "Unexpected provider model":
        assert model.usage and model.usage.estimate is None
    assert "secret-" not in str(exc.value) + caplog.text + str(model.adapter.captures)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content", ["{}", "<think>note</think>" + DRAFT.model_dump_json()]
)
async def test_chat_validates_final_json_not_reasoning(content: str) -> None:
    response = completion(
        KIMI.model, content=content, reasoning_content=DRAFT.model_dump_json()
    )
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, response)
    with pytest.raises(RejectedOutput):
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert len(requests) == 1 and model.usage


@pytest.mark.asyncio
async def test_kimi_does_not_price_unexpected_cache_ttl() -> None:
    response = completion(KIMI.model)
    response.headers["Msh-Usage-Cache-Write-Tokens-1h"] = "2"
    model = call(KIMI, [], response)
    assert await model.infer(model.source, "Assess", AssessmentDraft) == DRAFT
    assert model.usage and model.usage.cache_write_tokens == 2
    assert model.usage.estimate is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "key",
    [None, " ", "secret-kimi", "secret-github", "secret-deepseek", "secret-openai"],
)
async def test_unsafe_keys_never_dispatch(
    key: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if key is None:
        monkeypatch.delenv("LLM_API_KEY_HOMELAB")
    else:
        monkeypatch.setenv("LLM_API_KEY_HOMELAB", key)
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, completion(LOCAL.model))
    with pytest.raises(ProviderFailure, match="credential"):
        await model.infer(model.source, "Assess", AssessmentDraft)
    assert not requests


def test_only_trusted_target_and_model_pairs_are_accepted() -> None:
    for field in ("CODESEC_GITHUB_TOKEN", "OPENAI_API_KEY"):
        with pytest.raises(ProviderFailure, match="credential"):
            credential(field)
    for target in (
        TRUSTED_TARGETS["kimi"],
        ProviderTarget(
            endpoint="https://omlx.sateh.cloud.evil.invalid/v1",
            token_env="LLM_API_KEY_HOMELAB",
        ),
        ProviderTarget(
            endpoint=TRUSTED_TARGETS["homelab"].endpoint,
            token_env="LLM_API_KEY_KIMI",
        ),
    ):
        with pytest.raises(ProviderFailure, match="mismatch"):
            ChatCall("development", None, selection=LOCAL, target=target)
    for target in (
        TRUSTED_TARGETS["homelab"],
        ProviderTarget(endpoint="https://other.invalid", token_env="LLM_API_KEY_KIMI"),
        ProviderTarget(
            endpoint=TRUSTED_TARGETS["kimi"].endpoint, token_env="LLM_API_KEY_OPENAI"
        ),
    ):
        with pytest.raises(ProviderFailure, match="mismatch"):
            ChatCall("development", None, selection=KIMI, target=target)
    with pytest.raises(ProviderFailure, match="Unsupported"):
        ChatCall(
            "development",
            None,
            selection=KIMI._replace(model="kimi-unknown"),
            target=TRUSTED_TARGETS["kimi"],
        )


@pytest.mark.asyncio
async def test_approval_and_legacy_cli_configuration_are_still_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, completion(KIMI.model), approved=False)
    with pytest.raises(ProviderFailure, match="approval"):
        await model.infer(model.source, "Assess", AssessmentDraft)
    monkeypatch.setenv("LLM_PROVIDER", "OPENAI")
    monkeypatch.setenv("LLM_MODEL_OPENAI", OPENAI_SOL.model)
    legacy = call(OPENAI_SOL, requests, httpx2.Response(400), legacy=True)
    with pytest.raises(ProviderFailure, match="configuration mismatch"):
        await legacy.infer(legacy.source, "Assess", AssessmentDraft)
    assert not requests
    pinned = call(OPENAI_SOL, requests, httpx2.Response(429))
    with pytest.raises(ProviderFailure, match="HTTP 429"):
        await pinned.infer(pinned.source, "Assess", AssessmentDraft)
    (request,) = requests
    assert str(request.url) == "https://api.openai.com/v1/responses"
    assert request.headers["authorization"] == "Bearer secret-openai"
    assert json.loads(request.content)["text"]["format"]["strict"] is True
