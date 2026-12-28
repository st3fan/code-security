"""Read-only totals over reserved attempts, including corrections and lost calls."""

from collections.abc import Iterable

from codesec.domain import ScanValue
from codesec.projects import Attempt, AttemptLog, AttemptStage


class Cost(ScanValue):
    attempts: int
    priced_attempts: int
    estimated_nanodollars: int | None
    simulated: bool


class Totals(ScanValue):
    cost: Cost
    reported_attempts: int
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    cached_tokens: int | None
    cache_write_tokens: int | None
    reasoning_tokens: int | None


class UsageSummary(ScanValue):
    totals: Totals
    stages: dict[AttemptStage, Totals]


def cost(attempts: tuple[Attempt, ...], simulated: bool) -> Cost:
    amounts = [
        a.usage.estimate.nanodollars
        for a in attempts
        if not simulated and a.usage and a.usage.estimate
    ]
    return Cost(
        attempts=sum(max(1, len(a.http_attempts)) for a in attempts),
        priced_attempts=len(amounts),
        estimated_nanodollars=sum(amounts) if amounts else None,
        simulated=simulated,
    )


def _known_sum(counts: Iterable[int | None]) -> int | None:
    total = None
    for value in counts:
        if value is None:
            return None
        total = value if total is None else total + value
    return total


def _totals(attempts: tuple[Attempt, ...], simulated: bool) -> Totals:
    reported = [a.usage for a in attempts if a.usage]
    inputs = sum(u.prompt_tokens for u in reported)
    outputs = sum(u.completion_tokens for u in reported)
    return Totals(
        cost=cost(attempts, simulated),
        reported_attempts=len(reported),
        input_tokens=inputs if reported else None,
        output_tokens=outputs if reported else None,
        total_tokens=inputs + outputs if reported else None,
        cached_tokens=_known_sum(u.cached_tokens for u in reported),
        cache_write_tokens=_known_sum(u.cache_write_tokens for u in reported),
        reasoning_tokens=_known_sum(u.reasoning_tokens for u in reported),
    )


def summarize(log: AttemptLog) -> UsageSummary:
    return UsageSummary(
        totals=_totals(log.attempts, log.simulated),
        stages={
            stage: _totals(group, log.simulated)
            for stage in dict.fromkeys(a.stage for a in log.attempts)
            if (group := tuple(a for a in log.attempts if a.stage == stage))
        },
    )
