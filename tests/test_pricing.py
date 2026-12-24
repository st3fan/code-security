from datetime import UTC, datetime

import pytest

from codesec.domain import DEEPSEEK_FLASH, DEEPSEEK_PRO, ModelSelection
from codesec.pricing import chat_usage, deepseek_usage, sol_usage
from codesec.projects import Attempt, AttemptLog, Usage
from codesec.usage import summarize


@pytest.mark.parametrize(
    "inputs,tier,expected",
    [
        (272_000, "default", 544_030_000),
        (272_001, "default", 1_088_049_000),
        (272_001, "priority", 2_176_098_000),
        (1, "ultrafast", 96_000),
    ],
)
def test_sol_context_band_applies_to_the_whole_request(
    inputs: int, tier: str, expected: int
) -> None:
    usage = sol_usage(
        {
            "input_tokens": inputs,
            "output_tokens": 3,
            "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 2},
        },
        tier,
    )
    assert usage.reasoning_tokens == 2
    assert usage.estimate and usage.estimate.nanodollars == expected


def test_sol_reads_and_both_write_lifetimes_are_disjoint() -> None:
    raw = {
        "input_tokens": 12_000,
        "output_tokens": 10,
        "input_tokens_details": {
            "cached_tokens": 4000,
            "cache_write_tokens": 7000,
            "cache_write_tokens_details": {
                "ttl_30m_tokens": 3000,
                "ttl_12h_tokens": 4000,
            },
        },
    }
    usage = sol_usage(raw, "default")
    # 1k ordinary, 4k reads, 3k short and 4k long writes plus 10 output tokens.
    assert usage.estimate and usage.estimate.nanodollars == 30_000_000
    assert usage.cache_write_12h_tokens == 4000
    assert sol_usage(raw, "auto").estimate is None
    # Cached tokens push the whole request into the long-context band.
    large = sol_usage({**raw, "input_tokens": 273_000}, "default")
    assert large.estimate and large.estimate.nanodollars == 1_103_950_000


@pytest.mark.parametrize(
    "details",
    [
        None,
        {},
        {"cached_tokens": 2},
        {"cached_tokens": True, "cache_write_tokens": 0},
        {"cached_tokens": 9, "cache_write_tokens": 2},
        {
            "cached_tokens": 1,
            "cache_write_tokens": 2,
            "cache_write_tokens_details": {"ttl_30m_tokens": 2, "ttl_12h_tokens": 1},
        },
    ],
)
def test_bad_optional_details_keep_usage_without_a_price(details: object) -> None:
    usage = sol_usage(
        {"input_tokens": 10, "output_tokens": 3, "input_tokens_details": details},
        "default",
    )
    assert (usage.prompt_tokens, usage.completion_tokens) == (10, 3)
    assert usage.estimate is None


@pytest.mark.parametrize(
    "when,flash,pro",
    [
        ("2026-12-22T00:59", 1053, 3982),
        ("2026-12-22T01:00", 2106, 7964),
        ("2026-12-22T04:00", 1053, 3982),
        ("2026-12-22T06:00", 2106, 7964),
        ("2026-12-22T10:00", 1053, 3982),
        ("2026-12-26T07:00", 1053, 3982),
        ("2026-10-01T07:00", 1053, 3982),
        ("2027-02-12T03:00", 1053, 3982),
        ("2028-01-04T07:00", None, None),
    ],
)
def test_deepseek_uses_provider_time_and_chinese_holidays(
    when: str, flash: int | None, pro: int | None
) -> None:
    created = int(datetime.fromisoformat(when).replace(tzinfo=UTC).timestamp())
    raw = {
        "prompt_tokens": 4,
        "completion_tokens": 1,
        "prompt_cache_hit_tokens": 1,
        "prompt_cache_miss_tokens": 3,
    }
    for model, expected in ((DEEPSEEK_FLASH, flash), (DEEPSEEK_PRO, pro)):
        usage = deepseek_usage(raw, created, model)
        assert (usage.estimate.nanodollars if usage.estimate else None) == expected


@pytest.mark.parametrize(
    "model,price", [("kimi-k3", 54_600), ("kimi-k3.1-pro", 36_400)]
)
def test_kimi_prices_disjoint_cache_reads_writes_and_ordinary_input(
    model: str, price: int
) -> None:
    raw = {
        "prompt_tokens": 10,
        "completion_tokens": 2,
        "prompt_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 5},
        "completion_tokens_details": {"reasoning_tokens": 1},
    }
    usage = chat_usage(raw, ModelSelection("kimi", model, "chat-strict"))
    assert usage.estimate and usage.estimate.nanodollars == price
    assert usage.estimate.basis == f"{model}-5m"
    assert (usage.cached_tokens, usage.cache_write_tokens, usage.reasoning_tokens) == (
        2,
        5,
        1,
    )
    local = chat_usage(raw, ModelSelection("homelab", model, "chat-strict"))
    assert local.estimate is None and local.cached_tokens == 2
    assert chat_usage(raw, None).estimate is None


@pytest.mark.parametrize("writes", [0, 5])
def test_kimi_documented_no_hit_usage_omits_only_cached_tokens(writes: int) -> None:
    raw = {
        "prompt_tokens": 10,
        "completion_tokens": 2,
        "prompt_tokens_details": {"cache_write_tokens": writes},
    }
    usage = chat_usage(raw, ModelSelection("kimi", "kimi-k3", "chat-strict"))
    assert usage.cached_tokens == 0 and usage.cache_write_tokens == writes
    assert usage.estimate and usage.estimate.nanodollars == 60_000
    for selection in (None, ModelSelection("homelab", "local", "chat-strict")):
        unknown = chat_usage(raw, selection)
        assert unknown.cached_tokens is None and unknown.estimate is None


@pytest.mark.parametrize(
    "details",
    [
        None,
        {"cached_tokens": 2},
        {},
        {"cached_tokens": None, "cache_write_tokens": 0},
        {"cached_tokens": True, "cache_write_tokens": 0},
        {"cached_tokens": 7, "cache_write_tokens": 4},
    ],
)
def test_incomplete_kimi_cache_breakdown_keeps_usage_unpriced(details: object) -> None:
    usage = chat_usage(
        {"prompt_tokens": 10, "completion_tokens": 2, "prompt_tokens_details": details},
        ModelSelection("kimi", "kimi-k3", "chat-strict"),
    )
    assert (usage.prompt_tokens, usage.completion_tokens) == (10, 2)
    assert usage.estimate is None


def test_missing_prices_and_usage_are_not_zero() -> None:
    raw = {
        "prompt_tokens": 1,
        "completion_tokens": 0,
        "prompt_cache_hit_tokens": 1,
        "prompt_cache_miss_tokens": 0,
    }
    priced = deepseek_usage(raw, 1797966000, DEEPSEEK_FLASH)
    assert priced.estimate and priced.estimate.nanodollars == 3
    assert (
        deepseek_usage(
            {**raw, "prompt_cache_miss_tokens": 1}, 1797966000, DEEPSEEK_FLASH
        ).estimate
        is None
    )
    assert deepseek_usage(raw, None, DEEPSEEK_FLASH).estimate is None
    older = Usage(prompt_tokens=12, completion_tokens=2)
    log = AttemptLog(
        simulated=False,
        attempts=(
            Attempt(stage="assess", usage=priced),
            Attempt(stage="assess", usage=older),
            Attempt(stage="observe"),
        ),
    )
    summary = summarize(log)
    assert summary.totals.cost.estimated_nanodollars == 3
    assert summary.totals.cost.priced_attempts == 1
    assert summary.totals.reported_attempts == 2
    assert summary.totals.total_tokens == 15
    assert summary.stages["assess"].cached_tokens is None
    assert summary.stages["observe"].total_tokens is None
    assert summary.stages["observe"].cost.estimated_nanodollars is None
    assert summary.stages["observe"].cached_tokens is None
    free = deepseek_usage(
        {**raw, "prompt_tokens": 0, "prompt_cache_hit_tokens": 0},
        1797966000,
        DEEPSEEK_FLASH,
    )
    assert free.estimate and free.estimate.nanodollars == 0
    zero = AttemptLog(simulated=False, attempts=(Attempt(stage="assess", usage=free),))
    assert summarize(zero).totals.cost.estimated_nanodollars == 0
