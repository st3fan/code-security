"""Offline checks at the SDK's HTTP boundary for catalog-backed inference."""

import json

import httpx2
import pytest

from codesec.catalog import Provider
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
    ScanRef,
)
from codesec.inference import HostedCall
from codesec.inventory import inventory
from codesec.projects import (
    HELLO_WEB,
    Budget,
    Excerpt,
    HostedPlan,
    Job,
    ProviderFailure,
)
from codesec.provider import credential, secrets
from codesec.reader import ReadLog, Scope, span_for
from codesec.review import AssessmentDraft, RejectedOutput
from codesec.snapshot import Snapshot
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
    monkeypatch.setenv("CODESEC_DEVELOPMENT", "1")


HOME = Provider(
    name="Homelab",
    endpoint="https://omlx.sateh.cloud/v1",
    token_env="LLM_API_KEY_HOMELAB",
    flavour="openai",
    source="dynamic",
)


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
) -> HostedCall:
    tree = Snapshot(HELLO_WEB, (regular("README.md", b"approved excerpt"),))
    scope = Scope(scan=ScanRef(run_id="review"), reader="test", pin=HELLO_WEB)
    span = span_for(scope, 1, "README.md", 1, 1, b"approved excerpt")
    log = ReadLog(scope=scope, spans=(span,))
    plan = HostedPlan(
        pin=HELLO_WEB,
        provider=selection.provider,
        model=selection.model,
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


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selection", [KIMI, KIMI._replace(model="kimi-k3.1-pro"), LOCAL]
)
async def test_catalog_chat_uses_exact_model_native_schema_and_only_its_key(
    selection: ModelSelection,
) -> None:
    requests: list[httpx2.Request] = []
    model = call(selection, requests, completion(selection.model))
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
    assert "tools" not in body and "prompt_cache_options" not in body
    assert "approved excerpt" in str(body["messages"])
    assert body["response_format"]["type"] == "json_schema"
    schema = body["response_format"]["json_schema"]
    assert schema["strict"] is True and schema["name"] == "AssessmentDraft"
    assert schema["schema"]["additionalProperties"] is False
    assert schema["schema"]["$defs"]["Identifier"]["enum"] == ["E1"]
    assert model.usage and model.usage.cache_write_tokens == 2
    assert (model.usage.estimate is not None) == (selection.provider == "kimi")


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
            selection=KIMI._replace(model="kimi-k3.2-flash"),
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
