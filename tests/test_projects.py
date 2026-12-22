import pytest

from codesec import projects
from codesec.projects import (
    HELLO_WEB,
    Budget,
    Excerpt,
    HostedPlan,
    whole_repository_plan,
)
from codesec.snapshot import Snapshot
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
    tree = Snapshot(HELLO_WEB, (regular("README.md", b"test"),))
    plan = whole_repository_plan(tree, "development")
    assert plan.selection == ("deepseek", "deepseek-flash", "beta-strict")
    saved = plan.model_dump_json()
    changed = plan.selection._replace(protocol="responses")
    monkeypatch.setattr(projects, "DEVELOPMENT_MODEL", changed)
    assert whole_repository_plan(tree, "development").selection == changed
    assert HostedPlan.model_validate_json(saved).selection == plan.selection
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
    budget = Budget(requests=6, input_tokens=262144, output_tokens=8192, seconds=600)
    files = (
        regular("tests/checks.txt", "å\r\n\nβ\u2028γ".encode()),
        regular("empty", b""),
        regular("logo", b"\0"),
        regular("Cargo.lock", b"first\nlast\n"),
    )
    plan = whole_repository_plan(Snapshot(HELLO_WEB, files), budget)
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


def test_more_than_32_files_requires_a_whole_repository_plan() -> None:
    files = tuple(regular(f"{i}.txt", b"content") for i in range(33))
    budget = Budget(requests=5, input_tokens=32000, output_tokens=4096, seconds=90)
    plan = whole_repository_plan(Snapshot(HELLO_WEB, files), budget)
    assert len(plan.excerpts) == 33
    manual = plan.model_dump(exclude={"whole_repository_digest"})
    with pytest.raises(ValueError, match="manual excerpts"):
        HostedPlan.model_validate(manual)
    manual["excerpts"] = manual["excerpts"][:32]
    assert HostedPlan.model_validate(manual).model_dump() == manual
