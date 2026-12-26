import pytest

from codesec.domain import OPENAI_SOL
from codesec.file_rules import FileRules
from codesec.projects import (
    HELLO_WEB,
    Budget,
    Excerpt,
    HostedPlan,
    ProviderFailure,
    reading_policy,
    whole_repository_plan,
)
from codesec.reviewer_v1.reading import AGENT_ENGINE
from codesec.reviewer_v2.conversation import ROUTE, SAMPLED_ROUTE
from codesec.snapshot import File, Snapshot
from codesec.stages import FIXED_ENGINE
from examples.hosted import hosted_queue
from examples.inventory import regular


def test_hosted_budget_only_checks_cost_with_an_explicit_ceiling() -> None:
    budget = Budget(requests=6, input_tokens=36000, output_tokens=4096, seconds=600)
    assert budget.max_microusd is None
    capped = {**budget.model_dump(), "maxMicrousd": 288692}
    with pytest.raises(ValueError, match="requires a token price"):
        Budget.model_validate(capped)

    # Six requests at $1.20 per million tokens reserve 288,691.2 microdollars.
    priced = {**capped, "nanodollarsPerToken": 1200}
    assert Budget.model_validate(priced).model_dump() == priced
    with pytest.raises(ValueError, match="exceed the spend ceiling"):
        Budget.model_validate({**priced, "maxMicrousd": 288691})


def test_plan_freezes_local_model_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.setenv("LLM_MODEL_OPENAI", "gpt-6.2-sol")
    monkeypatch.setenv("LLM_MODEL_DEEPSEEK", "deepseek-flash")
    tree = Snapshot(HELLO_WEB, (regular("README.md", b"test"),))
    plan = whole_repository_plan(tree, "development")
    assert plan.selection == ("openai", "gpt-6.2-sol", "responses-strict")
    assert hosted_queue() == "codesec-hosted-v4-sol"
    saved = plan.model_dump_json()
    monkeypatch.setenv("LLM_PROVIDER", "DEEPSEEK")
    other = whole_repository_plan(tree, "development")
    assert hosted_queue() == "codesec-hosted-v4-strict"
    assert other.selection == ("deepseek", "deepseek-flash", "beta-strict")
    monkeypatch.setenv("LLM_PROVIDER", "UNKNOWN")
    with pytest.raises(ProviderFailure, match="LLM_PROVIDER"):
        whole_repository_plan(tree, "development")
    assert HostedPlan.model_validate_json(saved).selection == plan.selection
    assert HostedPlan.model_validate_json(other.model_dump_json()) == other
    for field in ("provider", "model", "protocol"):
        with pytest.raises(ValueError, match="combination"):
            HostedPlan.model_validate(
                {**plan.model_dump(), field: other.model_dump()[field]}
            )
    with pytest.raises(ValueError, match="combination"):
        HostedPlan.model_validate(plan.model_dump(exclude={"protocol"}))
    for field in ("provider", "model", "protocol", "baseUrl", "fallback"):
        with pytest.raises(ValueError, match=field):
            HostedPlan.model_validate({**plan.model_dump(), field: "unapproved"})


def test_development_requires_an_explicit_choice() -> None:
    tree = Snapshot(HELLO_WEB, (regular("README.md", b"test"),))
    plan = whole_repository_plan(tree, "development")
    assert HostedPlan.model_validate_json(plan.model_dump_json()) == plan
    missing = plan.model_dump(exclude={"budget"})
    for data in (missing, {**missing, "budget": None}, {**missing, "budget": {}}):
        with pytest.raises(ValueError, match="budget"):
            HostedPlan.model_validate(data)


def test_whole_repository_is_sorted_and_preserves_git_line_boundaries() -> None:
    budget = Budget(requests=8, input_tokens=262144, output_tokens=8192, seconds=600)
    files = (
        regular("tests/checks.txt", "å\r\n\nβ\u2028γ".encode()),
        regular("empty", b""),
        regular("logo", b"\0"),
        regular("Cargo.lock", b"first\nlast\n"),
    )
    plan = whole_repository_plan(Snapshot(HELLO_WEB, files), budget)
    assert plan.engine == ROUTE and plan.policy and plan.policy.ceiling == 3
    assert plan == whole_repository_plan(Snapshot(HELLO_WEB, files[::-1]), budget)
    assert plan.excerpts == (
        Excerpt(path="Cargo.lock", start=1, end=2),
        Excerpt(path="tests/checks.txt", start=1, end=3),
    )
    assert HostedPlan.model_validate_json(plan.model_dump_json()) == plan
    with pytest.raises(ValueError, match="nonblank"):
        whole_repository_plan(Snapshot(HELLO_WEB, files[1:3]), budget)
    with pytest.raises(ValueError, match="inputTokens"):
        Budget.model_validate({**budget.model_dump(), "inputTokens": 262145})


def test_approval_freezes_rules_even_when_selected_paths_match() -> None:
    files = (regular("a.py", b"source"), regular("b.txt", b"notes"))
    legacy = whole_repository_plan(Snapshot(HELLO_WEB, files), "development")
    assert {"rules", "filteredCount"}.isdisjoint(legacy.model_dump())
    include = FileRules(include=("*.py",))
    exclude = FileRules(exclude=("b.txt",))
    a, b = (
        whole_repository_plan(Snapshot(HELLO_WEB, files, rules=rules), "development")
        for rules in (include, exclude)
    )
    assert a.excerpts == b.excerpts == legacy.excerpts[:1]
    assert a.filtered_count == b.filtered_count == 1
    assert a.whole_repository_digest != b.whole_repository_digest
    assert HostedPlan.model_validate_json(a.model_dump_json()) == a
    with pytest.raises(ValueError, match="outside the file rules"):
        HostedPlan.model_validate({**a.model_dump(), "excerpts": legacy.excerpts})
    with pytest.raises(ValueError, match="whole-repository approval"):
        HostedPlan.model_validate(a.model_dump(exclude={"whole_repository_digest"}))


def test_more_than_32_files_requires_a_whole_repository_plan() -> None:
    files = tuple(regular(f"{i}.txt", b"content") for i in range(33))
    budget = Budget(requests=5, input_tokens=32000, output_tokens=4096, seconds=90)
    plan = whole_repository_plan(
        Snapshot(HELLO_WEB, files), budget, engine=FIXED_ENGINE.route
    )
    assert len(plan.excerpts) == 33
    manual = plan.model_dump(exclude={"whole_repository_digest"})
    with pytest.raises(ValueError, match="manual excerpts"):
        HostedPlan.model_validate(manual)
    manual["excerpts"] = manual["excerpts"][:32]
    assert HostedPlan.model_validate(manual).model_dump() == manual


def test_only_complete_v2_can_approve_resumed_ranges() -> None:
    files = tuple(regular(f"{i:03}.txt", b"one\ntwo\n") for i in range(129))
    pending = File(files[-1].entry, None, deferred="requests")
    first = Snapshot(HELLO_WEB, (*files[:-1], pending))
    resumed = Snapshot(HELLO_WEB, files, resumed=True)
    with pytest.raises(ValueError, match="deferred"):
        whole_repository_plan(first, "development", selection=OPENAI_SOL)
    full = whole_repository_plan(resumed, "development", selection=OPENAI_SOL)
    assert full.engine == ROUTE and full.policy and full.policy.full
    assert len(full.excerpts) == 129
    assert full.excerpts[-1] == Excerpt(path="128.txt", start=1, end=2)
    assert HostedPlan.model_validate_json(full.model_dump_json()) == full
    with pytest.raises(ValueError, match="whole-repository approval"):
        HostedPlan.model_validate(full.model_dump(exclude={"whole_repository_digest"}))
    for route in (None, FIXED_ENGINE.route, AGENT_ENGINE.route, SAMPLED_ROUTE):
        old = whole_repository_plan(
            first, "development", engine=route, selection=OPENAI_SOL
        )
        assert old.excerpts == full.excerpts[:128]
        assert old.whole_repository_digest != full.whole_repository_digest
        with pytest.raises(ValueError, match="first snapshot batch"):
            whole_repository_plan(
                resumed, "development", engine=route, selection=OPENAI_SOL
            )
        with pytest.raises(ValueError, match="Too many excerpts"):
            HostedPlan.model_validate({**old.model_dump(), "excerpts": full.excerpts})


def test_v2_reading_policy_preserves_build_one_and_capped_plans() -> None:
    sampled = reading_policy(SAMPLED_ROUTE, OPENAI_SOL, "development")
    assert sampled and sampled.model_dump_json() == (
        '{"profile":"standard-1","inputBytes":196608,"ceiling":36}'
    )
    full = reading_policy(ROUTE, OPENAI_SOL, "development")
    assert full and full.profile == "full-2" and full.ceiling is None
    budget = Budget(requests=8, input_tokens=32000, output_tokens=4096, seconds=90)
    for route, policy in ((SAMPLED_ROUTE, sampled), (ROUTE, full)):
        capped = reading_policy(route, OPENAI_SOL, budget)
        assert capped and capped.profile == policy.profile
        assert capped.ceiling == 3 and capped.input_bytes == 32000 - 16384
