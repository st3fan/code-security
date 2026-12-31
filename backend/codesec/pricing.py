"""Normalize inference usage at dispatch. Never reprice a stored attempt."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import NamedTuple

from codesec.domain import DEEPSEEK_FLASH, DEEPSEEK_PRO, OPENAI_SOL, XAI, ModelSelection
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


class _DeepSeekRates(NamedTuple):
    basis: str
    hit: int
    miss: int
    output: int


# https://api-docs.deepseek.com/quick_start/pricing (off-peak)
_DEEPSEEK = {
    DEEPSEEK_FLASH: _DeepSeekRates("flash", 3, 150, 600),
    DEEPSEEK_PRO: _DeepSeekRates("pro", 22, 660, 1980),
}


class _KimiRates(NamedTuple):
    ordinary: int
    cached: int
    write_5m: int
    output: int


# https://platform.kimi.ai/docs/pricing/chat (the adapter uses the default 5m TTL)
_KIMI = {
    "kimi-k3": _KimiRates(3000, 300, 3000, 15_000),
    "kimi-k3.1-pro": _KimiRates(2000, 200, 2000, 10_000),
    "kimi-k3.2-flash": _KimiRates(300, 6, 300, 1200),
}


# https://docs.grok.com/developers/models/grok-4.7
_XAI_INPUT, _XAI_CACHED, _XAI_OUTPUT = 2000, 500, 6000


def rate_label(selection: ModelSelection) -> str:
    """Indicative uncached prices, using the same tables as attempt estimates."""
    if selection.provider == "homelab":
        return "No API charge"
    if selection == OPENAI_SOL:
        ordinary, output = _SHORT.ordinary, _SHORT.output
        qualifier = " (default short context)"
    elif selection == XAI:
        ordinary, output = _XAI_INPUT, _XAI_OUTPUT
        qualifier = " (rates double at 200k prompt tokens)"
    elif rates := _DEEPSEEK.get(selection):
        ordinary, output = rates.miss, rates.output
        qualifier = " (off-peak; peak rates double)"
    elif selection.provider == "kimi" and (kimi := _KIMI.get(selection.model)):
        ordinary, output = kimi.ordinary, kimi.output
        qualifier = ""
    else:
        return "Price unavailable"
    return f"${ordinary / 1000:g} uncached input / ${output / 1000:g} output per million tokens{qualifier}"


def pilot_estimate(
    sol_input: int, sol_output: int, flash_input: int, flash_output: int
) -> float:
    """USD at full allowances, default short-context Sol and peak uncached Flash."""
    sol = sol_input * _SHORT.write_12h + sol_output * _SHORT.output
    rates = _DEEPSEEK[DEEPSEEK_FLASH]
    flash = 2 * (flash_input * rates.miss + flash_output * rates.output)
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


def _chat_totals(raw: Mapping[str, object]) -> Usage:
    totals = Usage.model_validate(
        {
            "prompt_tokens": raw["prompt_tokens"],
            "completion_tokens": raw["completion_tokens"],
        },
        strict=True,
    )
    reasoning = _count(
        raw.get("completion_tokens_details"),
        "reasoning_tokens",
        totals.completion_tokens,
    )
    return totals.model_copy(update={"reasoning_tokens": reasoning})


def deepseek_usage(
    raw: Mapping[str, object], created: object, selection: ModelSelection
) -> Usage:
    totals = _chat_totals(raw)
    hits = _count(raw, "prompt_cache_hit_tokens", totals.prompt_tokens)
    misses = _count(raw, "prompt_cache_miss_tokens", totals.prompt_tokens)
    peak = _peak(created)
    rates = _DEEPSEEK.get(selection)
    estimate = None
    if hits is not None and misses is not None:
        if hits + misses != totals.prompt_tokens:
            hits = None
        elif peak is not None and rates:
            estimate = Estimate(
                nanodollars=(
                    hits * rates.hit
                    + misses * rates.miss
                    + totals.completion_tokens * rates.output
                )
                * (2 if peak else 1),
                rate_revision=RATE_REVISION,
                basis=f"{rates.basis}-{'peak' if peak else 'off-peak'}",
            )
    return totals.model_copy(update={"cached_tokens": hits, "estimate": estimate})


def chat_usage(raw: Mapping[str, object], selection: ModelSelection | None) -> Usage:
    totals = _chat_totals(raw)
    inputs = raw.get("prompt_tokens_details")
    cached = _count(inputs, "cached_tokens", totals.prompt_tokens)
    if selection == XAI:
        # Account for separately reported reasoning only when the total confirms it.
        total = raw.get("total_tokens")
        if (
            type(total) is not int
            or total < totals.prompt_tokens + totals.completion_tokens
        ):
            return totals
        output = total - totals.prompt_tokens
        reasoning = _count(
            raw.get("completion_tokens_details"), "reasoning_tokens", output
        )
        if output - totals.completion_tokens not in (0, reasoning):
            return totals
        estimate = None
        if cached is not None:
            long = totals.prompt_tokens >= 200_000
            estimate = Estimate(
                nanodollars=(
                    (totals.prompt_tokens - cached) * _XAI_INPUT
                    + cached * _XAI_CACHED
                    + output * _XAI_OUTPUT
                )
                * (2 if long else 1),
                rate_revision="2026-12-31",
                basis="grok-4.7-long" if long else "grok-4.7-short",
            )
        return Usage(
            prompt_tokens=totals.prompt_tokens,
            completion_tokens=output,
            cached_tokens=cached,
            reasoning_tokens=reasoning,
            estimate=estimate,
        )
    writes = _count(inputs, "cache_write_tokens", totals.prompt_tokens)
    # K3's documented no-hit response reports writes but omits cached_tokens.
    # Do not infer zero from a missing breakdown or an explicitly invalid value.
    # https://platform.kimi.ai/docs/api/chat
    if (
        selection
        and selection.provider == "kimi"
        and isinstance(inputs, dict)
        and "cached_tokens" not in inputs
        and writes is not None
    ):
        cached = 0
    estimate = None
    if cached is not None and writes is not None:
        # Reads, writes and ordinary input are disjoint, not extra input tokens.
        # https://platform.kimi.ai/docs/guide/context-caching
        ordinary = totals.prompt_tokens - cached - writes
        if ordinary < 0:
            cached = writes = None
        elif (
            selection
            and selection.provider == "kimi"
            and (rates := _KIMI.get(selection.model))
        ):
            estimate = Estimate(
                nanodollars=(
                    ordinary * rates.ordinary
                    + cached * rates.cached
                    + writes * rates.write_5m
                    + totals.completion_tokens * rates.output
                ),
                rate_revision="2026-12-29",
                basis=f"{selection.model}-5m",
            )
    # The trusted Homelab destination has no API fee for any model. This is
    # independent of optional token breakdowns, not a claim of zero compute cost.
    if selection and selection.provider == "homelab":
        estimate = Estimate(
            nanodollars=0,
            rate_revision="2026-12-25",
            basis="homelab-no-api-charge",
        )
    return totals.model_copy(
        update={
            "cached_tokens": cached,
            "cache_write_tokens": writes,
            "estimate": estimate,
        }
    )
