"""Paired, offline contract checks. Only the assessment strategy changes."""

from collections import defaultdict
from typing import Literal

from codesec.assessment import FIXED_V4
from codesec.domain import ScanValue
from codesec.reader import DEFAULT_LIMITS, Limits
from codesec.stages import (
    SCRIPTED_INPUT_BYTES,
    SCRIPTED_OUTPUT_TOKENS,
    SCRIPTED_REQUESTS,
)
from examples.assessment import STAND_IN
from examples.evaluation.cases import CASES, REVISION, source_for
from examples.evaluation.replay import recordings, replay
from examples.evaluation.scoring import Count, Grade, Scores, grade

STRATEGIES = (FIXED_V4, STAND_IN)


class Result(ScanValue):
    simulated_calls: tuple[str, ...]
    last_completed: Literal["assess", "reconcile"]
    report_outcome: str | None
    grade: Grade | None


class Pair(ScanValue):
    input_digest: str
    prompt_revision: str
    missing: tuple[str, ...]
    results: dict[str, Result]
    differences: tuple[str, ...]


class Comparison(ScanValue):
    fixture_revision: str = REVISION
    mode: str = "scripted-replay"
    model_profile: str = "fixture/scripted"
    reader_limits: Limits = DEFAULT_LIMITS
    stage_input_bytes: int = SCRIPTED_INPUT_BYTES
    requests_per_stage: int = SCRIPTED_REQUESTS
    output_tokens_per_request: int = SCRIPTED_OUTPUT_TOKENS
    usage: str = "simulated"
    measured_tokens: None = None
    cost_usd: None = None
    elapsed_seconds: None = None
    human_review: str = "Not performed. Blind review is required for real-world relevance and usefulness."
    cases: dict[str, Pair]
    totals: dict[str, Scores]


def _totals(cases: dict[str, Pair], strategy: str) -> Scores:
    measures: dict[str, list[Count]] = defaultdict(list)
    for pair in cases.values():
        result = pair.results[strategy]
        if result.grade:
            for key, count in result.grade.scores.items():
                measures[key].append(count)
    return {
        "completed": Count(
            numerator=sum(
                p.results[strategy].grade is not None for p in cases.values()
            ),
            denominator=len(cases),
        ),
        **{
            key: Count(
                numerator=sum(c.numerator for c in counts),
                denominator=sum(c.denominator for c in counts),
            )
            for key, counts in measures.items()
        },
    }


async def compare() -> Comparison:
    records = recordings()
    cases: dict[str, Pair] = {}
    for case in CASES:
        source = await source_for(case)
        results: dict[str, Result] = {}
        for strategy in STRATEGIES:
            steps = records.get(case.id, {}).get(strategy.id, {})
            trial = await replay(case, source, strategy, steps)
            results[strategy.id] = Result(
                simulated_calls=trial.calls,
                last_completed="reconcile" if trial.progress else "assess",
                report_outcome=trial.progress.outcome if trial.progress else None,
                grade=grade(case.id, trial),
            )
        a, b = (r.grade for r in results.values())
        cases[case.id] = Pair(
            input_digest=records[case.id][FIXED_V4.id]["input"],
            prompt_revision=source.prompt_revision,
            missing=source.missing,
            results=results,
            differences=tuple(k for k in a.scores if a.scores[k] != b.scores[k])
            if a and b
            else (),
        )
    return Comparison(
        cases=cases, totals={s.id: _totals(cases, s.id) for s in STRATEGIES}
    )
