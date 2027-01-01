"""Offline SDK checks for private assumptions and repair verification."""

import asyncio
import json
from collections.abc import AsyncIterator
from email.utils import formatdate
from time import time

import anyio
import httpx2
import pytest
from jsonschema import Draft202012Validator

from codesec import provider_http, verification
from codesec.catalog import Provider, SavedProvider
from codesec.chat import ChatCall
from codesec.discovery import fetch_models
from codesec.domain import (
    DEEPSEEK_FLASH,
    DEEPSEEK_PRO,
    OPENAI_SOL,
    XAI,
    ModelSelection,
    ProjectRequest,
    ProviderTarget,
    ReasoningEffort,
    ScanConfig,
)
from codesec.inference import provider_for
from codesec.projects import (
    Assumption,
    Assumptions,
    CombinedPlan,
    ProjectJob,
    ProviderFailure,
)
from codesec.provider import ProviderCall, credential, secrets
from codesec.review import RejectedOutput
from codesec.reviewer_v5.context import Context

KIMI = ModelSelection("kimi", "kimi-k3", "chat-strict")
LOCAL = ModelSelection("homelab", "My-Org/Qwen.3.5-Q4_K_M", "chat-strict")
DEPLOYMENT = json.dumps(
    {
        "observations": [{"id": "OBS-001"}],
        "sections": [{"number": 1, "markdown": "Private deployment assumptions"}],
    }
)
ASSUMPTIONS = Assumptions(
    links=(Assumption(observation_id="OBS-001", section=1, effect="uncertain"),)
)
CASES = json.dumps(
    [
        {
            "slot": 1,
            "concern": "Exports include email addresses.",
            "expected": "Omit email addresses.",
            "evidence": [{"id": "E1", "excerpt": "return user.name"}],
        }
    ]
)
VERDICTS = verification.Verdicts(
    confirmations=(
        verification.Decision(
            slot=1,
            reason="fixed",
            explanation="Only the name is exported.",
            citations=(
                verification.Citation(evidence_id="E1", quote="return user.name"),
            ),
        ),
    )
)


@pytest.fixture(autouse=True)
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for provider, target in TARGETS.items():
        monkeypatch.setenv(target.token_env, f"secret-{provider}")
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", "secret-github")
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "ambient-org")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "ambient-project")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://other.invalid")


HOME = Provider(
    name="Homelab",
    endpoint="https://lab.example.org:8443/v1",
    token_env="LLM_API_KEY_STUDIO",
    flavour="openai",
    source="dynamic",
)
TARGETS = {
    "deepseek": ProviderTarget(
        endpoint="https://api.deepseek.com", token_env="LLM_API_KEY_DEEPSEEK"
    ),
    "openai": ProviderTarget(
        endpoint="https://api.openai.com/v1", token_env="LLM_API_KEY_OPENAI"
    ),
    "homelab": HOME.target,
    "xai": ProviderTarget(endpoint="https://api.x.ai/v1", token_env="LLM_API_KEY_XAI"),
    "kimi": ProviderTarget(
        endpoint="https://api.moonshot.ai/v1", token_env="LLM_API_KEY_KIMI"
    ),
}


@pytest.mark.parametrize("source", ["static", "dynamic"])
@pytest.mark.parametrize(
    "changes,free",
    [
        ({}, True),
        ({"name": "HOMELAB"}, True),
        ({"name": "Homelab-lookalike"}, False),
        ({"endpoint": "https://other.invalid/v1"}, True),
        ({"token_env": "LLM_API_KEY_LAB"}, True),
        ({"token_env": "CODESEC_GITHUB_TOKEN"}, False),
        ({"flavour": "anthropic"}, False),
        (
            {"name": "Kimi", **TARGETS["kimi"].model_dump(by_alias=False)},
            False,
        ),
    ],
)
def test_catalog_no_api_charge_for_configured_homelab(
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
        {"token_env": "CODESEC_GITHUB_TOKEN"},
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
    effort: ReasoningEffort = None,
) -> ProviderCall:
    plan = CombinedPlan(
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
        selection=selection,
        context=Context.resolve(selection),
        target=TARGETS[selection.provider],
    )

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return response

    return provider_for(ProjectJob(plan=plan), httpx2.MockTransport(respond))


async def link(adapter: ProviderCall) -> Assumptions:
    return await adapter.generate(
        DEPLOYMENT, ["OBS-001"], "Link the deployment assumptions", Assumptions
    )


async def verify(adapter: ProviderCall) -> verification.Verdicts:
    adapter.http.retry = False
    return await adapter.generate(
        CASES, ["E1"], verification.TASK, verification.Verdicts, output_limit=2048
    )


def check_credentials(request: httpx2.Request, selection: ModelSelection) -> None:
    assert request.method == "POST"
    assert request.headers["authorization"] == f"Bearer secret-{selection.provider}"
    assert "openai-organization" not in request.headers
    assert "openai-project" not in request.headers
    assert not any("ambient-" in value for value in request.headers.values())
    assert all(s.encode() not in request.content for s in secrets())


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
                        "content": ASSUMPTIONS.model_dump_json(),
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
ANSWER = delta(content=ASSUMPTIONS.model_dump_json())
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
@pytest.mark.parametrize("repair", [False, True])
async def test_homelab_stream_retries_explicit_5xx_only_for_assumptions(
    repair: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0
    delays: list[float] = []

    async def backoff(seconds: float) -> None:
        delays.append(seconds)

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
        httpx2.MockTransport(respond),
        selection=LOCAL,
        target=TARGETS["homelab"],
        context=Context.resolve(LOCAL),
    )
    if repair:
        with pytest.raises(ProviderFailure, match="HTTP 500"):
            await verify(adapter)
        assert adapter.usage is None and calls == 1 and not delays
    else:
        assert await link(adapter) == ASSUMPTIONS
        assert adapter.usage and adapter.usage.prompt_tokens == 17
        assert [a.status for a in adapter.http.diagnostics] == [500, 503, 200]
        assert calls == 3 and delays == [2, 4]


@pytest.mark.asyncio
async def test_kimi_request_honours_retry_after_and_backoff(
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
        httpx2.MockTransport(respond),
        selection=KIMI,
        target=TARGETS["kimi"],
        context=Context.resolve(KIMI),
    )
    assert await link(adapter) == ASSUMPTIONS
    assert adapter.usage and adapter.usage.prompt_tokens == 4
    assert sent == [sent[0]] * 3
    assert [a.status for a in adapter.http.diagnostics] == [429, 429, 200]
    assert retry_at - time() <= delays[0] <= 30 and delays[1:] == [4]
    assert "secret-github" not in str(adapter.http.diagnostics)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,read,total",
    [
        (XAI, 300, 300),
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
        httpx2.MockTransport(stall),
        selection=selection,
        target=TARGETS[selection.provider],
        context=Context.resolve(selection),
    )
    with pytest.raises(ProviderFailure, match="timed out") as error:
        await link(adapter)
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
    "selection,price",
    [
        (KIMI, 24300),
        (KIMI._replace(model="kimi-k3.1-pro"), 16200),
        (KIMI._replace(model="kimi-k3.2-flash"), 2106),
        (XAI, 12500),
        (LOCAL, 0),
    ],
)
async def test_catalog_chat_uses_exact_model_native_schema_and_only_its_key(
    selection: ModelSelection, price: int
) -> None:
    requests: list[httpx2.Request] = []
    content = VERDICTS.model_dump_json()
    reply = (
        stream(START, delta(content=content), STOP, USAGE, DONE)
        if selection == LOCAL
        else completion(selection.model, content=content)
    )
    effort = "xhigh" if selection.model == "kimi-k3.2-flash" else None
    model = call(selection, requests, reply, effort=effort)
    assert await verify(model) == VERDICTS
    (request,) = requests
    endpoint = {
        "kimi": "https://api.moonshot.ai",
        "xai": "https://api.x.ai",
        "homelab": "https://lab.example.org:8443",
    }[selection.provider]
    assert str(request.url) == endpoint + "/v1/chat/completions"
    check_credentials(request, selection)
    body = json.loads(request.content)
    assert body["model"] == selection.model and body["max_completion_tokens"] == 2048
    if effort:
        assert body["reasoning_effort"] == "xhigh"
    else:
        assert "reasoning_effort" not in body
    assert "tools" not in body and "prompt_cache_options" not in body
    assert body["messages"][-1]["content"] == CASES
    assert body["response_format"]["type"] == "json_schema"
    schema = body["response_format"]["json_schema"]
    assert schema["strict"] is True and schema["name"] == "Verdicts"
    assert schema["schema"]["additionalProperties"] is False
    assert schema["schema"]["$defs"]["Identifier"]["enum"] == ["E1"]
    assert model.usage and model.usage.cache_write_tokens == (
        None if selection == XAI else 2
    )
    assert model.usage.estimate and model.usage.estimate.nanodollars == price
    assert body["stream"] is (selection == LOCAL)
    if selection == LOCAL:
        assert body["stream_options"] == {"include_usage": True}
        assert request.headers["accept-encoding"] == "identity"
        assert (model.usage.prompt_tokens, model.usage.completion_tokens) == (17, 9)
        assert (model.usage.cached_tokens, model.usage.reasoning_tokens) == (3, 4)
    else:
        assert (model.usage.prompt_tokens, model.usage.completion_tokens) == (4, 1)
        assert model.usage.cached_tokens == 1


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
        assert str(request.url) == "https://lab.example.org:8443/v1/models"
        assert request.headers["authorization"] == "Bearer secret-homelab"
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
    assert await link(model) == ASSUMPTIONS
    assert model.usage and model.usage.estimate
    assert model.usage.estimate.nanodollars == 0
    assert (model.usage.prompt_tokens, model.usage.completion_tokens) == (17, 9)
    assert model.usage.cached_tokens is None and model.usage.cache_write_tokens is None


@pytest.mark.asyncio
@pytest.mark.parametrize("expected", [ASSUMPTIONS, VERDICTS])
async def test_kimi_uses_mfjs_and_binds_only_supplied_ids(
    expected: Assumptions | verification.Verdicts,
) -> None:
    requests: list[httpx2.Request] = []
    content = expected.model_dump_json()
    model = call(KIMI, requests, completion(KIMI.model, content=content))
    if isinstance(expected, Assumptions):
        assert await link(model) == expected
        identifier = "OBS-001"
    else:
        assert await verify(model) == expected
        identifier = "E1"
    (request,) = requests
    schema = json.loads(request.content)["response_format"]["json_schema"]["schema"]
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert validator.is_valid(expected.model_dump(mode="json"))
    assert not validator.is_valid(json.loads(content.replace(identifier, "OTHER")))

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
    if isinstance(expected, Assumptions):
        assert validator.is_valid({"links": []})
        section = schema["$defs"]["Assumption"]["properties"]["section"]
        assert "exclusiveMinimum=0" in section["description"]
    else:
        assert validator.is_valid({"confirmations": []})
        explanation = schema["$defs"]["Decision"]["properties"]["explanation"]
        text = schema["$defs"][explanation["$ref"].removeprefix("#/$defs/")]
        assert "maxLength=1024" in text["description"]


@pytest.mark.asyncio
@pytest.mark.parametrize("repair", [False, True])
async def test_kimi_locally_enforces_constraints_omitted_from_mfjs(
    repair: bool,
) -> None:
    if repair:
        data = VERDICTS.model_dump(mode="json")
        data["confirmations"][0]["explanation"] = "x" * 1025
    else:
        data = ASSUMPTIONS.model_dump(mode="json")
        data["links"][0]["section"] = 0
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, completion(KIMI.model, content=json.dumps(data)))
    with pytest.raises(RejectedOutput):
        if repair:
            await verify(model)
        else:
            await link(model)
    assert len(requests) == 1 and model.usage
    schema = json.loads(requests[0].content)["response_format"]["json_schema"]["schema"]
    assert Draft202012Validator(schema).is_valid(data)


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
        await link(model)
    assert len(requests) == 1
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
async def test_stream_rejection_keeps_usage(end: bytes, problem: str) -> None:
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, stream(START, ANSWER, end, USAGE, DONE))
    with pytest.raises(ProviderFailure, match=problem):
        await link(model)
    assert model.usage and model.usage.completion_tokens == 9 and len(requests) == 1
    assert model.usage.estimate and model.usage.estimate.nanodollars == 0


@pytest.mark.asyncio
async def test_malformed_json_in_a_completed_stream_is_rejected_without_retry() -> None:
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, stream(START, delta(content="{"), STOP, USAGE, DONE))
    with pytest.raises(RejectedOutput):
        await link(model)
    assert model.usage and len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text", ["secret-homelab", r"secr\u0065t-github", "<think>café</think>"]
)
async def test_stream_checks_assembled_content_and_preserves_literal_tags(
    text: str,
) -> None:
    prefix, suffix = VERDICTS.model_dump_json().split(
        VERDICTS.confirmations[0].explanation
    )
    reply = stream(
        START,
        delta(content=prefix + text[:5]),
        delta(content=text[5:] + suffix),
        STOP,
        USAGE,
        DONE,
    )
    model = call(LOCAL, [], reply)
    if text.startswith("secr"):
        with pytest.raises(ProviderFailure):
            await verify(model)
    else:
        result = await verify(model)
        assert result.confirmations[0].explanation == text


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
        task = asyncio.create_task(link(model))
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
    assert closed.is_set() and len(requests) == 1


@pytest.mark.asyncio
async def test_stream_rejects_repairs_above_the_requested_output_limit() -> None:
    oversized = frame(
        choices=[],
        usage={"prompt_tokens": 17, "completion_tokens": 2049, "total_tokens": 2066},
    )
    answer = delta(content=VERDICTS.model_dump_json())
    model = call(LOCAL, [], stream(START, answer, STOP, oversized, DONE))
    with pytest.raises(ProviderFailure):
        await verify(model)
    assert model.usage and model.usage.completion_tokens == 2049
    assert model.usage.estimate and model.usage.estimate.nanodollars == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", ["MAX_EVENT_BYTES", "MAX_STREAM_BYTES"])
async def test_stream_respects_wire_limits(
    limit: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(f"codesec.homelab.{limit}", len(ANSWER) // 2)
    model = call(LOCAL, [], stream(START, ANSWER, STOP, USAGE, DONE))
    with pytest.raises(ProviderFailure, match="stream"):
        await link(model)
    assert model.usage is None


def deepseek_reply(model: str) -> httpx2.Response:
    return completion(
        model,
        reason="tool_calls",
        content=None,
        tool_calls=[
            {
                "type": "function",
                "id": "call_1",
                "function": {
                    "name": "Assumptions",
                    "arguments": ASSUMPTIONS.model_dump_json(),
                },
            }
        ],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection,price", [(DEEPSEEK_FLASH, 1053), (DEEPSEEK_PRO, 3982)]
)
async def test_catalog_deepseek_keeps_one_strict_named_tool(
    selection: ModelSelection, price: int
) -> None:
    requests: list[httpx2.Request] = []
    model = call(selection, requests, deepseek_reply(selection.model))
    assert await link(model) == ASSUMPTIONS
    (request,) = requests
    assert str(request.url) == "https://api.deepseek.com/beta/chat/completions"
    check_credentials(request, selection)
    body = json.loads(request.content)
    assert body["model"] == selection.model
    assert body["messages"][-1]["content"] == DEPLOYMENT
    assert body["thinking"] == {"type": "disabled"}
    assert "response_format" not in body and "reasoning_effort" not in body
    assert "max_tokens" not in body and "max_completion_tokens" not in body
    assert body["parallel_tool_calls"] is False
    (tool,) = body["tools"]
    assert tool["type"] == "function" and tool["function"]["strict"] is True
    assert tool["function"]["name"] == "Assumptions"
    schema = tool["function"]["parameters"]
    assert schema["additionalProperties"] is False
    assert schema["$defs"]["Identifier"]["enum"] == ["OBS-001"]
    assert body["tool_choice"] == {
        "type": "function",
        "function": {"name": "Assumptions"},
    }
    assert (
        model.usage
        and model.usage.estimate
        and model.usage.estimate.nanodollars == price
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "model",
        "multiple",
        "missing",
        "name",
        "id",
        "arguments",
        "json",
        "duplicate",
        "text",
        "refusal",
        "length",
        "usage",
    ],
)
async def test_deepseek_rejects_ambiguous_or_invalid_tool_output(fault: str) -> None:
    body = deepseek_reply(DEEPSEEK_FLASH.model).json()
    choice = body["choices"][0]
    message = choice["message"]
    tool = message["tool_calls"][0]
    match fault:
        case "model":
            body["model"] = DEEPSEEK_PRO.model
        case "multiple":
            message["tool_calls"].append({**tool, "id": "call_2"})
        case "missing":
            message["tool_calls"] = []
        case "name":
            tool["function"]["name"] = "Verdicts"
        case "id":
            tool["id"] = " "
        case "arguments":
            tool["function"]["arguments"] = {}
        case "json":
            tool["function"]["arguments"] = "{}"
        case "duplicate":
            tool["function"]["arguments"] = '{"links":[],"links":[]}'
        case "text":
            message["content"] = "more"
        case "refusal":
            message["refusal"] = "no"
        case "length":
            choice["finish_reason"] = "length"
        case "usage":
            del body["usage"]
    requests: list[httpx2.Request] = []
    model = call(DEEPSEEK_FLASH, requests, httpx2.Response(200, json=body))
    with pytest.raises(
        RejectedOutput if fault in ("json", "duplicate") else ProviderFailure
    ):
        await link(model)
    assert len(requests) == 1
    assert (model.usage is None) == (fault == "usage")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,problem",
    [
        (completion("kimi-k3.1-pro"), "Unexpected provider model"),
        (
            completion(
                KIMI.model,
                content=None,
                reasoning_content=ASSUMPTIONS.model_dump_json(),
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
            httpx2.Response(
                429, json={"error": {"type": "exceeded_current_quota_error"}}
            ),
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
        await link(model)
    assert len(requests) == 1
    if problem == "Unexpected provider model":
        assert model.usage and model.usage.estimate is None
    assert "secret-" not in str(exc.value) + caplog.text + str(model.http.diagnostics)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        "{}",
        '{"links":',
        '{"links":[],"links":[]}',
        "<think>note</think>" + ASSUMPTIONS.model_dump_json(),
    ],
)
async def test_chat_validates_final_json_not_reasoning(content: str) -> None:
    response = completion(
        KIMI.model, content=content, reasoning_content=ASSUMPTIONS.model_dump_json()
    )
    requests: list[httpx2.Request] = []
    model = call(KIMI, requests, response)
    with pytest.raises(RejectedOutput):
        await link(model)
    assert len(requests) == 1 and model.usage


@pytest.mark.asyncio
async def test_kimi_does_not_price_unexpected_cache_ttl() -> None:
    response = completion(KIMI.model)
    response.headers["Msh-Usage-Cache-Write-Tokens-1h"] = "2"
    model = call(KIMI, [], response)
    assert await link(model) == ASSUMPTIONS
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
        monkeypatch.delenv(HOME.token_env)
    else:
        monkeypatch.setenv(HOME.token_env, key)
    requests: list[httpx2.Request] = []
    model = call(LOCAL, requests, completion(LOCAL.model))
    with pytest.raises(ProviderFailure, match="credential"):
        await link(model)
    assert not requests


def test_only_llm_credentials_and_supported_models_are_accepted() -> None:
    for field in ("CODESEC_GITHUB_TOKEN", "OPENAI_API_KEY"):
        with pytest.raises(ProviderFailure, match="credential"):
            credential(field)
    with pytest.raises(ValueError, match="HTTPS"):
        ProviderTarget(endpoint="http://lab.invalid", token_env=HOME.token_env)
    with pytest.raises(ProviderFailure, match="Unsupported"):
        ChatCall(
            None,
            selection=KIMI._replace(model="kimi-unknown"),
            target=TARGETS["kimi"],
            context=Context.resolve(KIMI),
        )


def sol_reply() -> httpx2.Response:
    return httpx2.Response(
        200,
        json={
            "id": "resp_1",
            "object": "response",
            "model": OPENAI_SOL.model,
            "status": "completed",
            "created_at": 1797966000,
            "service_tier": "default",
            "output": [
                {"type": "reasoning", "id": "rs_1", "summary": []},
                {
                    "type": "message",
                    "id": "msg_1",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {
                            "type": "output_text",
                            "text": VERDICTS.model_dump_json(),
                            "annotations": [],
                        }
                    ],
                },
            ],
            "usage": {
                "input_tokens": 4,
                "output_tokens": 1,
                "total_tokens": 5,
                "input_tokens_details": {"cached_tokens": 1, "cache_write_tokens": 2},
                "output_tokens_details": {"reasoning_tokens": 0},
            },
        },
    )


@pytest.mark.asyncio
async def test_catalog_sol_uses_stateless_responses_and_a_strict_schema() -> None:
    requests: list[httpx2.Request] = []
    model = call(OPENAI_SOL, requests, sol_reply(), effort="high")
    assert await verify(model) == VERDICTS
    (request,) = requests
    assert str(request.url) == "https://api.openai.com/v1/responses"
    check_credentials(request, OPENAI_SOL)
    body = json.loads(request.content)
    assert body["model"] == OPENAI_SOL.model and body["reasoning"]["effort"] == "high"
    assert body["store"] is False and "previous_response_id" not in body
    assert not body.get("tools") and "tool_choice" not in body
    assert body["max_output_tokens"] == 2048
    assert body["input"][-1]["content"] == CASES
    fmt = body["text"]["format"]
    assert fmt["type"] == "json_schema" and fmt["strict"] is True
    assert fmt["name"] == "Verdicts" and fmt["schema"]["additionalProperties"] is False
    assert fmt["schema"]["$defs"]["Identifier"]["enum"] == ["E1"]
    assert model.usage and model.usage.estimate
    assert model.usage.estimate.nanodollars == 17100


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault", ["model", "incomplete", "multiple", "tool", "refusal", "usage", "json"]
)
async def test_sol_requires_one_completed_structured_message(fault: str) -> None:
    body = sol_reply().json()
    message = body["output"][-1]
    match fault:
        case "model":
            body["model"] = "another-model"
        case "incomplete":
            body["status"] = "incomplete"
            body["incomplete_details"] = {"reason": "max_output_tokens"}
        case "multiple":
            body["output"].append(message)
        case "tool":
            body["output"].append({"type": "function_call", "name": "unexpected"})
        case "refusal":
            message["content"] = [{"type": "refusal", "refusal": "no"}]
        case "usage":
            del body["usage"]
        case "json":
            message["content"][0]["text"] = "{}"
    requests: list[httpx2.Request] = []
    model = call(OPENAI_SOL, requests, httpx2.Response(200, json=body))
    with pytest.raises(RejectedOutput if fault == "json" else ProviderFailure):
        await verify(model)
    assert len(requests) == 1
    assert (model.usage is None) == (fault == "usage")
