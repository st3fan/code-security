"""Real SDK, MongoDB and Temporal. Only the two remote HTTPS services are doubles."""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from pydantic_ai.durable_exec.temporal import PydanticAIPlugin
from temporalio import activity
from temporalio.client import Client, WorkflowFailureError

from codesec.api import Review, app, database
from codesec.deepseek import ProviderFailure
from codesec.domain import Repository, ScanRef
from codesec.hosted import HostedSteps
from codesec.projects import (
    HOSTED,
    STAGES,
    Budget,
    Excerpt,
    HostedPlan,
    Job,
    Stage,
    Usage,
    execution,
)
from codesec.publication import load_report
from codesec.report import Register
from codesec.scripted import MODELS, RATING
from codesec.snapshot import Pin
from codesec.storage import Database, create_scan, load_scan
from examples.hosted import submit, worker
from examples.inventory import regular

pytestmark = pytest.mark.asyncio
SECRET = "fake-credential-for-local-tests"
GITHUB_SECRET = "fake-github-token-for-tests"
REF = ScanRef(run_id="private-run-id")
PIN = Pin(
    repository=Repository(name="example/handbook", commit="d" * 40),
    repository_id=17,
    tree="b" * 40,
)
PLAN = HostedPlan(
    pin=PIN,
    provider="deepseek",
    model="deepseek-flash",
    excerpts=(
        Excerpt(path="policy.txt", start=2, end=2),
        Excerpt(path="checks.txt", start=1, end=1),
    ),
    budget=Budget(
        requests=5,
        input_tokens=32000,
        output_tokens=4096,
        seconds=90,
        nanodollars_per_token=1000,
        max_microusd=180480,
    ),
)
JOB = Job(project="handbook", plan=PLAN)
FILES = (
    regular("policy.txt", b"Unapproved line\nExports omit email addresses.\n"),
    regular("checks.txt", b"Export checks: column order only."),
    regular("not-approved.txt", b"Private marker"),
)


def github(request: httpx2.Request) -> httpx2.Response:
    if request.url.host == "api.github.com":
        assert request.headers.get("authorization") == f"Bearer {GITHUB_SECRET}"
    else:
        assert "authorization" not in request.headers
    repo = PIN.repository
    base = f"https://api.github.com/repos/{repo.name}"
    url = str(request.url)
    if url == base:
        return httpx2.Response(
            200,
            json={
                "visibility": "public",
                "private": False,
                "id": 17,
                "full_name": repo.name,
            },
        )
    if url == f"{base}/commits/{repo.commit}":
        return httpx2.Response(
            200, json={"sha": repo.commit, "commit": {"tree": {"sha": PIN.tree}}}
        )
    if url == f"{base}/git/trees/{PIN.tree}?recursive=1":
        return httpx2.Response(
            200,
            json={
                "sha": PIN.tree,
                "tree": [f.entry.model_dump() for f in FILES],
                "truncated": False,
            },
        )
    for file in FILES:
        if (
            url
            == f"https://raw.githubusercontent.com/{repo.name}/{repo.commit}/{file.entry.path}"
        ):
            return httpx2.Response(200, content=file.data)
    raise AssertionError(url)


class Double:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.blocked = asyncio.Event()
        self.failure: str | None = None

    async def respond(self, request: httpx2.Request) -> httpx2.Response:
        assert GITHUB_SECRET.encode() not in request.content
        assert all(GITHUB_SECRET not in value for value in request.headers.values())
        self.requests.append(request)
        body = json.loads(request.content)
        (tool,) = body["tools"]
        name = tool["function"]["name"]
        if self.failure == "http":
            return httpx2.Response(503, text=SECRET)
        if self.failure == "echo":
            return httpx2.Response(200, json={"error": SECRET})
        if self.failure == "block":
            self.blocked.set()
            await asyncio.Event().wait()
        args = MODELS[STAGES[(len(self.requests) - 1) % 5]].custom_output_args
        message = {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call-1",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
            ],
        }
        if self.failure == "refuse":
            message["refusal"] = "No"
        return httpx2.Response(
            200,
            json={
                "id": "test",
                "object": "chat.completion",
                "model": "deepseek-flash",
                "created": 1,
                "choices": [
                    {"index": 0, "finish_reason": "tool_calls", "message": message}
                ],
                "usage": {
                    "prompt_tokens": 321,
                    "completion_tokens": 4097 if self.failure == "tokens" else 123,
                    "total_tokens": 444,
                },
            },
        )

    def steps(self, db: Database) -> HostedSteps:
        return HostedSteps(
            db,
            github=httpx2.MockTransport(github),
            provider=httpx2.MockTransport(self.respond),
        )


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> Double:
    monkeypatch.setitem(HOSTED, JOB.project, PLAN)
    monkeypatch.setenv("CODESEC_GITHUB_TOKEN", GITHUB_SECRET)
    monkeypatch.setenv("LLM_BASE_URL", "https://api.deepseek.com")
    monkeypatch.setenv("LLM_PROVIDER", PLAN.provider)
    monkeypatch.setenv("LLM_MODEL", PLAN.model)
    monkeypatch.setenv("LLM_API_KEY", SECRET)
    return Double()


async def test_offline_provider_and_api(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_ORG_ID", "unrelated-organization")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "unrelated-project")
    steps = provider.steps(db)
    assert await steps.run(REF, JOB) == REF
    assert len(provider.requests) == 5
    for stage, request in zip(STAGES, provider.requests, strict=True):
        assert request.headers["authorization"] == "Bearer " + SECRET
        assert "openai-organization" not in request.headers
        assert "openai-project" not in request.headers
        assert str(request.url) == "https://api.deepseek.com/chat/completions"
        text = request.content.decode()
        for local in (
            SECRET,
            REF.run_id,
            "Unapproved line",
            "not-approved.txt",
            "Private marker",
            "repositoryId",
        ):
            assert local not in text
        assert "Exports omit email addresses." in text
        data = json.loads(text)
        payload = json.loads(data["messages"][-1]["content"])
        if stage in ("classify", "consolidate", "report"):
            decisions = payload["observations"] if stage == "consolidate" else payload
            assessment = decisions["assessment"]
            assert ("sections" in assessment) == (stage == "report")
            assert assessment["register"][0]["evidenceIds"] == ["E1", "E2"]
            assert decisions["items"][0]["registerIds"] == ["REG-001"]
            assert decisions["items"][0]["verification"]
        if stage in ("consolidate", "report"):
            assert payload["ratings"] == [RATING.model_dump(exclude={"rationale"})]
        assert data["max_tokens"] == PLAN.budget.output_tokens
        assert data["model"] == PLAN.model
        assert [tool["type"] for tool in data["tools"]] == ["function"]
    monkeypatch.delenv("LLM_API_KEY")
    monkeypatch.setitem(app.dependency_overrides, database, lambda: db)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
    ) as client:
        assert (await client.get("/v1/projects")).json()[-1] == {
            "id": JOB.project,
            "repository": PIN.repository.name,
        }
        assert (await client.get("/v1/projects/handbook/runs")).json()[0][
            "runId"
        ] == REF.run_id
        response = await client.get(f"/v1/runs/{REF.run_id}")
    assert SECRET not in response.text
    assert RATING.rationale in response.text
    review = Review.model_validate_json(response.content)
    assert review.report and len(review.report) == 15 and review.scan.state == "partial"
    register = review.report[7].content
    assert isinstance(register, Register) and register.source.provenance
    assert register.source.provenance.reads.scope.pin == PIN
    assert review.execution and review.execution.simulated
    assert review.execution.completed == 5
    assert [a.stage for a in review.execution.attempts] == list(STAGES)
    assert all(
        a.usage == Usage(prompt_tokens=321, completion_tokens=123)
        for a in review.execution.attempts
    )


async def test_worker_replay_after_checkpoint(db: Database, provider: Double) -> None:
    saved = asyncio.Event()

    class LostAcknowledgement(HostedSteps):
        async def run_stage(self, ref: ScanRef, job: Job, stage: Stage) -> None:
            await super().run_stage(ref, job, stage)
            saved.set()
            activity.raise_complete_async()

    client = await Client.connect("127.0.0.1:7233", plugins=[PydanticAIPlugin()])
    first = LostAcknowledgement(
        db,
        github=httpx2.MockTransport(github),
        provider=httpx2.MockTransport(provider.respond),
    )
    async with asyncio.timeout(45):
        async with worker(client, first, db.name):
            handle = await submit(client, JOB, db.name)
            await saved.wait()
        ref = ScanRef(run_id=handle.id.removeprefix("review:"))
        assert len((await load_scan(db, ref)).documents) == 8
        async with worker(client, provider.steps(db), db.name):
            assert await handle.result() == ref
    assert await provider.steps(db).run(ref, JOB) == ref
    assert len(provider.requests) == 5
    assert len(await load_report(db, ref)) == 15
    state = await execution(db, ref)
    assert state and state.job == JOB and len(state.attempts) == 5


async def test_no_request_without_exact_approval(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps = provider.steps(db)
    changed = PLAN.model_copy(update={"excerpts": PLAN.excerpts[:1]})
    other = Job(project=JOB.project, plan=changed)
    with pytest.raises(ValueError, match="approval"):
        await steps.run(REF, other)
    assert await db.runs.count_documents({}) == 0
    await steps.run_stage(REF, JOB, "assess")
    monkeypatch.setitem(HOSTED, JOB.project, changed)
    with pytest.raises(ValueError, match="Conflicting hosted plan"):
        await steps.run(REF, other)
    assert (await load_scan(db, REF)).state == "running"
    assert len(provider.requests) == 1


@pytest.mark.parametrize("case", ["url", "credential", "input", "deadline"])
async def test_preflight_limits(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    job = JOB
    if case == "url":
        monkeypatch.setenv("LLM_BASE_URL", "https://api.deepseek.com.invalid")
        expected = "configuration mismatch"
    elif case == "credential":
        monkeypatch.delenv("LLM_API_KEY")
        monkeypatch.setenv("DEEPSEEK_API_KEY", "no-fallback")
        expected = "credential"
    elif case == "input":
        budget = PLAN.budget.model_copy(update={"input_tokens": 1024})
        plan = PLAN.model_copy(update={"budget": budget})
        monkeypatch.setitem(HOSTED, JOB.project, plan)
        job = Job(project=JOB.project, plan=plan)
        expected = "input budget"
    else:
        await create_scan(
            db, REF, PLAN.request, datetime.now(UTC) - timedelta(seconds=91)
        )
        expected = "deadline"
    with pytest.raises(ProviderFailure, match=expected):
        await provider.steps(db).run(REF, job)
    assert not provider.requests
    assert (await load_scan(db, REF)).state == "failed"


async def test_interrupted_requests_stay_charged(
    db: Database, provider: Double
) -> None:
    with pytest.raises(ValueError, match="spend ceiling"):
        Budget.model_validate({**PLAN.budget.model_dump(), "maxMicrousd": 180479})
    provider.failure = "block"
    for _ in range(5):
        provider.blocked.clear()
        task = asyncio.create_task(provider.steps(db).run_stage(REF, JOB, "assess"))
        await asyncio.wait_for(provider.blocked.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    provider.failure = None
    with pytest.raises(ProviderFailure, match="budget exhausted"):
        await provider.steps(db).run(REF, JOB)
    state = await execution(db, REF)
    assert state and len(state.attempts) == len(provider.requests) == 5
    assert all(a.usage is None for a in state.attempts)
    assert (await load_scan(db, REF)).state == "failed"


@pytest.mark.parametrize(
    "failure,expected",
    [
        ("refuse", "refused"),
        ("http", "HTTP 503"),
        ("echo", "invalid output"),
        ("tokens", "token limit"),
    ],
)
async def test_failure_never_retries_sdk_or_leaks_key(
    db: Database,
    provider: Double,
    failure: str,
    expected: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await provider.steps(db).run_stage(REF, JOB, "assess")
    provider.failure = failure
    with pytest.raises(ProviderFailure, match=expected) as error:
        await provider.steps(db).run(REF, JOB)
    assert len(provider.requests) == 2 and SECRET not in str(error.value) + caplog.text
    scan = await load_scan(db, REF)
    assert scan.state == "partial" and len(scan.documents) == 8
    metadata = await execution(db, REF)
    assert metadata and metadata.problem and expected in metadata.problem
    for collection in await db.list_collection_names():
        async for record in db[collection].find({}):
            assert SECRET not in str(record)
            assert GITHUB_SECRET not in str(record)


async def test_temporal_history_and_cancellation(
    db: Database, provider: Double
) -> None:
    client = await Client.connect("127.0.0.1:7233", plugins=[PydanticAIPlugin()])
    async with asyncio.timeout(40), worker(client, provider.steps(db), db.name):
        handle = await submit(client, JOB, db.name)
        ref = await handle.result()
        assert len(await load_report(db, ref)) == 15 and len(provider.requests) == 5
        provider.failure = "http"
        failed = await submit(client, JOB, db.name)
        with pytest.raises(WorkflowFailureError):
            await failed.result()
        for run in (handle, failed):
            events = (await run.fetch_history()).events
            history = b"".join(event.SerializeToString() for event in events)
            assert SECRET.encode() not in history
            assert GITHUB_SECRET.encode() not in history
            assert b"Exports omit email addresses." not in history
        provider.failure = "block"
        blocked = await submit(client, JOB, db.name)
        await provider.blocked.wait()
        await blocked.cancel()
        with pytest.raises(WorkflowFailureError):
            await blocked.result()
        stopped = ScanRef(run_id=blocked.id.removeprefix("review:"))
        assert (await load_scan(db, stopped)).state == "failed"
        assert len(provider.requests) == 7
