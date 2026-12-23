"""Normalize inference usage at dispatch. Never reprice a stored attempt."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import NamedTuple

from codesec.projects import Estimate, Usage

# Published USD per million tokens × 1,000 gives integer nanodollars per token.
RATE_REVISION = "2026-12-22"


class _SolRates(NamedTuple):
    ordinary: int
    cached: int
    write_30m: int
    write_12h: int
    output: int


# https://developers.openai.com/api/docs/pricing#text-tokens
_SHORT = _SolRates(2000, 100, 2500, 5000, 10_000)
_LONG = _SolRates(4000, 200, 5000, 10_000, 15_000)
_TIERS = {"default": 1, "priority": 2, "fast": 2, "ultrafast": 3}
_FLASH_MISS = 150
_FLASH_OUTPUT = 600


def pilot_estimate(
    sol_input: int, sol_output: int, flash_input: int, flash_output: int
) -> float:
    """USD at full allowances, default short-context Sol and peak uncached Flash."""
    sol = sol_input * _SHORT.write_12h + sol_output * _SHORT.output
    flash = 2 * (flash_input * _FLASH_MISS + flash_output * _FLASH_OUTPUT)
    return (sol + flash) / 1_000_000_000


def _count(details: object, key: str, limit: int) -> int | None:
    value = details.get(key) if isinstance(details, dict) else None
    return value if type(value) is int and 0 <= value <= limit else None


def sol_usage(raw: Mapping[str, object], tier: object) -> Usage:
    totals = Usage.model_validate(
        {
            "prompt_tokens": raw["input_tokens"],
            "completion_tokens": raw["output_tokens"],
        },
        strict=True,
    )
    inputs = raw.get("input_tokens_details")
    cached = _count(inputs, "cached_tokens", totals.prompt_tokens)
    writes = _count(inputs, "cache_write_tokens", totals.prompt_tokens)
    split = (
        inputs.get("cache_write_tokens_details") if isinstance(inputs, dict) else None
    )
    # This adapter requests the default 30-minute retention. Older responses
    # report only the aggregate number of writes.
    long_writes = 0 if split is None and writes is not None else None
    if split is not None and writes is not None:
        short = _count(split, "ttl_30m_tokens", writes)
        long = _count(split, "ttl_12h_tokens", writes)
        if short is not None and long is not None and short + long == writes:
            long_writes = long
    if (
        cached is not None
        and writes is not None
        and cached + writes > totals.prompt_tokens
    ):
        cached = writes = long_writes = None
    reasoning = _count(
        raw.get("output_tokens_details"), "reasoning_tokens", totals.completion_tokens
    )
    estimate = None
    multiplier = _TIERS.get(tier) if isinstance(tier, str) else None
    if (
        multiplier
        and cached is not None
        and writes is not None
        and long_writes is not None
    ):
        large = totals.prompt_tokens > 272_000
        rates = _LONG if large else _SHORT
        ordinary = totals.prompt_tokens - cached - writes
        standard_cost = (
            ordinary * rates.ordinary
            + cached * rates.cached
            + (writes - long_writes) * rates.write_30m
            + long_writes * rates.write_12h
            + totals.completion_tokens * rates.output
        )
        estimate = Estimate(
            nanodollars=multiplier * standard_cost,
            rate_revision=RATE_REVISION,
            basis=f"sol-{tier}-{'long' if large else 'short'}",
        )
    return Usage(
        prompt_tokens=totals.prompt_tokens,
        completion_tokens=totals.completion_tokens,
        cached_tokens=cached,
        cache_write_tokens=writes,
        cache_write_12h_tokens=long_writes,
        reasoning_tokens=reasoning,
        estimate=estimate,
    )


# Inclusive MMDD ranges from China's State Council holiday notices. Peak hours
# fall on the same calendar date in UTC and China. Unknown calendars cannot
# establish a weekday peak rate.
_HOLIDAYS = {
    2026: (
        (101, 103),
        (215, 223),
        (404, 406),
        (501, 505),
        (619, 621),
        (925, 927),
        (1001, 1007),
    ),
    2027: (
        (101, 103),
        (205, 213),
        (403, 405),
        (501, 505),
        (609, 609),
        (915, 915),
        (1001, 1007),
    ),
}


def _peak(created: object) -> bool | None:
    if type(created) is not int or not 0 < created < 253402300800:
        return None
    at = datetime.fromtimestamp(created, UTC)
    if at.weekday() >= 5 or not (1 <= at.hour < 4 or 6 <= at.hour < 10):
        return False
    if at.year not in _HOLIDAYS:
        return None
    day = at.month * 100 + at.day
    return not any(start <= day <= end for start, end in _HOLIDAYS[at.year])


def flash_usage(raw: Mapping[str, object], created: object) -> Usage:
    totals = Usage.model_validate(
        {
            "prompt_tokens": raw["prompt_tokens"],
            "completion_tokens": raw["completion_tokens"],
        },
        strict=True,
    )
    hits = _count(raw, "prompt_cache_hit_tokens", totals.prompt_tokens)
    misses = _count(raw, "prompt_cache_miss_tokens", totals.prompt_tokens)
    reasoning = _count(
        raw.get("completion_tokens_details"),
        "reasoning_tokens",
        totals.completion_tokens,
    )
    peak = _peak(created)
    estimate = None
    if hits is not None and misses is not None:
        if hits + misses != totals.prompt_tokens:
            hits = None
        elif peak is not None:
            # https://api-docs.deepseek.com/quick_start/pricing
            estimate = Estimate(
                nanodollars=(
                    hits * 3
                    + misses * _FLASH_MISS
                    + totals.completion_tokens * _FLASH_OUTPUT
                )
                * (2 if peak else 1),
                rate_revision=RATE_REVISION,
                basis="flash-peak" if peak else "flash-off-peak",
            )
    return Usage(
        prompt_tokens=totals.prompt_tokens,
        completion_tokens=totals.completion_tokens,
        cached_tokens=hits,
        reasoning_tokens=reasoning,
        estimate=estimate,
    )
