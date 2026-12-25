"""Grade saved CWE attempts without dispatching a model request."""

from collections import Counter
from math import ceil, sqrt
from statistics import median
from typing import Literal

from pydantic import StrictInt

from codesec.cwe_result import CweResult
from codesec.domain import Identifier, ScanValue
from codesec.projects import Usage
from examples.evaluation.scoring import Count

type Label = StrictInt | Literal["not-applicable", "insufficient-evidence"]
type Shortlist = tuple[int, ...]


class Attempt(ScanValue):
    case: Identifier
    query: str | None
    candidates: Shortlist
    answer: CweResult | str | None = None
    problem: str | None = None
    seconds: float | None = None
    usage: Usage | None = None


class Proportion(Count):
    wilson95: tuple[float, float] | None


def proportion(hits: int, total: int) -> Proportion:
    interval = None
    if total:
        z = 1.959963984540054
        center = hits + z * z / 2
        radius = z * sqrt(hits * (1 - hits / total) + z * z / 4)
        scale = total + z * z
        interval = (
            max(0.0, (center - radius) / scale),
            min(1.0, (center + radius) / scale),
        )
    return Proportion(numerator=hits, denominator=total, wilson95=interval)


def measures(
    gold: dict[str, Label], predictions: dict[str, Label | None]
) -> dict[str, Proportion]:
    positives = sum(isinstance(label, int) for label in gold.values())
    assigned = sum(isinstance(value, int) for value in predictions.values())
    correct = Counter(
        label for case, label in gold.items() if predictions[case] == label
    )
    hits = sum(count for label, count in correct.items() if isinstance(label, int))
    false = sum(
        isinstance(predictions[case], int)
        for case, label in gold.items()
        if isinstance(label, str)
    )
    return {
        "exact": proportion(hits, positives),
        "overall": proportion(correct.total(), len(gold)),
        "falseAssignments": proportion(false, len(gold) - positives),
        "precision": proportion(hits, assigned),
        "assignmentRate": proportion(assigned, len(gold)),
        **{
            reason: proportion(correct[reason], list(gold.values()).count(reason))
            for reason in ("not-applicable", "insufficient-evidence")
        },
    }


class Outcome(ScanValue):
    gold: Label
    baseline: int | None
    mapper: Label | None
    error: str | None
    lost_on_refinement: bool
    rationale: str | None


class Report(ScanValue):
    mapper: dict[str, Proportion]
    baseline: dict[str, Proportion]
    paired: dict[str, int]
    positive_errors: dict[str, int]
    control_errors: dict[str, int]
    lost_on_refinement: int
    reserved_calls: int
    missing_usage: int
    input_tokens: int | None
    output_tokens: int | None
    estimated_usd: float | None
    median_seconds: float | None
    p95_seconds: float | None
    timed_cases: int
    cases: dict[str, Outcome]


def score(
    gold: dict[str, Label], first: dict[str, Shortlist], attempts: list[Attempt]
) -> Report:
    by_case: dict[str, list[Attempt]] = {case: [] for case in gold}
    for attempt in attempts:
        by_case[attempt.case].append(attempt)
    rows: dict[str, Outcome] = {}
    paired = dict.fromkeys(("wins", "losses", "bothCorrect", "bothWrong"), 0)
    positive_errors: Counter[str] = Counter()
    control_errors: Counter[str] = Counter()
    initial_hits = final_hits = positives = 0
    durations: list[float] = []
    for case, label in gold.items():
        baseline = first[case][0] if first[case] else None
        calls = by_case[case]
        answer = calls[-1].answer if calls else None
        initial = calls[0].candidates if calls else ()
        final = calls[-1].candidates if calls and not isinstance(answer, str) else ()
        if (
            calls
            and all(a.seconds is not None for a in calls)
            and not isinstance(answer, str)
        ):
            durations.append(sum(a.seconds for a in calls if a.seconds is not None))
        prediction: Label | None = None
        if isinstance(answer, CweResult):
            if answer.status == "matched" and answer.id in final:
                prediction = answer.id
            elif answer.status in ("not-applicable", "insufficient-evidence"):
                prediction = answer.status
        positive = isinstance(label, int)
        if positive:
            positives += 1
            initial_hits += label in initial
            final_hits += label in final
        error = None
        if prediction != label:
            if prediction is None:
                error = "operational"
            elif not positive:
                error = "assignment" if isinstance(prediction, int) else "wrongReason"
            elif label not in final:
                error = "retrieval"
            elif isinstance(prediction, str):
                error = "abstention"
            else:
                error = "selection"
            (positive_errors if positive else control_errors)[error] += 1
        if prediction == label:
            paired["bothCorrect" if baseline == label else "wins"] += 1
        else:
            paired["losses" if baseline == label else "bothWrong"] += 1
        rows[case] = Outcome(
            gold=label,
            baseline=baseline,
            mapper=prediction,
            error=error,
            lost_on_refinement=len(calls) == 2
            and label in initial
            and label not in final,
            rationale=answer.rationale if isinstance(answer, CweResult) else None,
        )

    durations.sort()
    usage = [a.usage for a in attempts if a.usage is not None]
    prices = [u.estimate.nanodollars for u in usage if u.estimate]
    missing = len(attempts) - len(usage)
    return Report(
        mapper={
            **measures(gold, {k: r.mapper for k, r in rows.items()}),
            "firstRecall": proportion(initial_hits, positives),
            "finalRecall": proportion(final_hits, positives),
        },
        baseline=measures(gold, {k: r.baseline for k, r in rows.items()}),
        paired=paired,
        positive_errors=dict(positive_errors),
        control_errors=dict(control_errors),
        lost_on_refinement=sum(r.lost_on_refinement for r in rows.values()),
        reserved_calls=len(attempts),
        missing_usage=missing,
        input_tokens=None if missing else sum(u.prompt_tokens for u in usage),
        output_tokens=None if missing else sum(u.completion_tokens for u in usage),
        estimated_usd=sum(prices) / 1e9 if len(prices) == len(attempts) else None,
        median_seconds=median(durations) if durations else None,
        p95_seconds=durations[ceil(len(durations) * 0.95) - 1] if durations else None,
        timed_cases=len(durations),
        cases=rows,
    )
