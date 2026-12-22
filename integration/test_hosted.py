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
from codesec.review import OutputRule
from codesec.scripted import DRAFT, MODELS, RATING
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
        self.outputs: list[object] = [MODELS[s].custom_output_args for s in STAGES]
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
        args = self.outputs[(len(self.requests) - 1) % len(self.outputs)]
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


def with_spares(monkeypatch: pytest.MonkeyPatch, count: int = 1) -> Job:
    budget = Budget.model_validate(
        {**PLAN.budget.model_dump(), "requests": 5 + count, "inputTokens": 21000}
    )
    plan = PLAN.model_copy(update={"budget": budget})
    monkeypatch.setitem(HOSTED, JOB.project, plan)
    return Job(project=JOB.project, plan=plan)


def invalid_assessment(evidence: str) -> dict[str, object]:
    draft = DRAFT.model_dump(mode="json")
    draft["sections"][3]["evidenceIds"] = [evidence]
    draft["sections"][3]["strengths"] = ["Rejected private text"]
    return draft


@pytest.mark.parametrize(
    "output,code",
    [
        (invalid_assessment("untrusted-id"), "unknown_evidence"),
        (invalid_assessment("E2"), "chapter_evidence"),
        ({"untrusted-id": "Rejected private text"}, "schema"),
    ],
)
async def test_no_spare_reports_safe_rule(
    db: Database,
    provider: Double,
    output: object,
    code: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider.outputs[0] = output
    with pytest.raises(ProviderFailure, match=rf"assess \[{code}\].*No spare") as error:
        await provider.steps(db).run(REF, JOB)
    state = await execution(db, REF)
    assert state and state.completed == 0 and state.problem == str(error.value)
    assert len(provider.requests) == len(state.attempts) == 1
    assert state.attempts[0].rejection is OutputRule(code)
    assert state.attempts[0].usage == Usage(prompt_tokens=321, completion_tokens=123)
    record = await db.hosted_runs.find_one({"_id": REF.run_id})
    assert record and "checkpoint" not in record
    for marker in ("untrusted-id", "Rejected private text"):
        assert marker not in str(record) + caplog.text


async def test_lost_correction_is_not_repeated_on_redelivery(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = with_spares(monkeypatch, 2)
    provider.outputs.insert(0, invalid_assessment("unknown"))

    async def block_second(request: httpx2.Request) -> httpx2.Response:
        if provider.requests:
            provider.failure = "block"
        return await provider.respond(request)

    steps = HostedSteps(
        db,
        github=httpx2.MockTransport(github),
        provider=httpx2.MockTransport(block_second),
    )
    task = asyncio.create_task(steps.run_stage(REF, job, "assess"))
    await asyncio.wait_for(provider.blocked.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    provider.failure = None
    with pytest.raises(ProviderFailure, match="unknown_evidence.*already attempted"):
        await provider.steps(db).run(REF, job)
    state = await execution(db, REF)
    assert state and len(state.attempts) == len(provider.requests) == 2
    assert state.attempts[0].rejection is OutputRule.UNKNOWN_EVIDENCE
    assert state.attempts[1].usage is None and state.completed == 0


@pytest.mark.parametrize("change", ["private", "revoked"])
async def test_correction_rechecks_source_and_approval(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    job = with_spares(monkeypatch)
    provider.outputs.insert(0, {})

    def changed(request: httpx2.Request) -> httpx2.Response:
        response = github(request)
        if provider.requests and request.url.path == f"/repos/{PIN.repository.name}":
            if change == "private":
                return httpx2.Response(200, json={**response.json(), "private": True})
            monkeypatch.delitem(HOSTED, JOB.project)
        return response

    steps = HostedSteps(
        db,
        github=httpx2.MockTransport(changed),
        provider=httpx2.MockTransport(provider.respond),
    )
    reason = "Source" if change == "private" else "approval changed"
    with pytest.raises(ProviderFailure, match=reason):
        await steps.run(REF, job)
    state = await execution(db, REF)
    assert state and len(state.attempts) == len(provider.requests) == 1
    assert state.attempts[0].rejection is OutputRule.SCHEMA


async def test_invalid_checkpoint_is_not_a_rejected_proposal(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = with_spares(monkeypatch)
    steps = provider.steps(db)
    await steps.run_stage(REF, job, "assess")
    await db.hosted_runs.update_one(
        {"_id": REF.run_id},
        {"$set": {"checkpoint.sections.3.evidenceIds": ["unknown"]}},
    )
    with pytest.raises(ProviderFailure, match="observe: .*checkpoint"):
        await steps.run(REF, job)
    state = await execution(db, REF)
    assert state and state.completed == 1 and len(provider.requests) == 1
    assert all(a.rejection is None for a in state.attempts)


async def test_bad_replacement_stops_even_with_extra_budget(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = with_spares(monkeypatch, 2)
    provider.outputs[1:2] = [{"decisions": [], "exclusions": []}, {}]
    with pytest.raises(ProviderFailure, match=r"observe \[schema\].*already attempted"):
        await provider.steps(db).run(REF, job)
    state = await execution(db, REF)
    assert state and state.completed == 1 and len(provider.requests) == 3
    assert [a.rejection for a in state.attempts] == [
        None,
        OutputRule.REGISTER,
        OutputRule.SCHEMA,
    ]
    scan = await load_scan(db, REF)
    assert scan.state == "partial" and len(scan.documents) == 8


async def test_worker_replay_after_checkpoint(
    db: Database, provider: Double, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = with_spares(monkeypatch)
    provider.outputs.insert(0, invalid_assessment("untrusted-id"))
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
            handle = await submit(client, job, db.name)
            await saved.wait()
        ref = ScanRef(run_id=handle.id.removeprefix("review:"))
        assert len((await load_scan(db, ref)).documents) == 8
        async with worker(client, provider.steps(db), db.name):
            assert await handle.result() == ref
    assert await provider.steps(db).run(ref, job) == ref
    assert len(provider.requests) == 6
    original, retry, *rest = provider.requests
    assert OutputRule.UNKNOWN_EVIDENCE.feedback.encode() in retry.content
    assert (
        json.loads(original.content)["messages"][-1]
        == json.loads(retry.content)["messages"][-1]
    )
    assert all(b"Previous proposal rejected" not in r.content for r in rest)
    assert len(await load_report(db, ref)) == 15
    state = await execution(db, ref)
    assert state and state.job == job and state.problem is None
    assert [a.stage for a in state.attempts] == ["assess", *STAGES]
    assert state.attempts[0].rejection is OutputRule.UNKNOWN_EVIDENCE
    assert all(a.usage for a in state.attempts)
    history = b"".join(
        e.SerializeToString() for e in (await handle.fetch_history()).events
    )
    for marker in (b"untrusted-id", b"Rejected private text"):
        assert marker not in history
        assert all(marker not in r.content for r in provider.requests)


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
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = with_spares(monkeypatch)
    await provider.steps(db).run_stage(REF, job, "assess")
    provider.failure = failure
    with pytest.raises(ProviderFailure, match=expected) as error:
        await provider.steps(db).run(REF, job)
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
