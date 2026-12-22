import pytest

from codesec.projects import Budget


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
