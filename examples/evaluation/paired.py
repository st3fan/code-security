"""Score the same initial statements under three retention policies."""

from collections.abc import Sequence
from math import ceil
from typing import Literal, Protocol

from codesec.domain import ScanValue
from codesec.projects import Usage
from codesec.review import AssessmentDraft, Text
from examples.evaluation.checks import Question, Verdict
from examples.evaluation.judge import Attempt
from examples.evaluation.verification import METHODS, Method


class Decision(ScanValue):
    verdict: Verdict
    explanation: Text


class Call[T: ScanValue](ScanValue):
    answer: T | None
    problem: str | None
    usage: Usage | None
    seconds: float


class Checks(ScanValue):
    sample: Question
    extended: Call[Decision]
    independent: Call[Decision]


class Pair(ScanValue):
    initial: Call[AssessmentDraft]
    checks: dict[str, Checks]


class UsageSummary(ScanValue):
    calls: int
    input_tokens: int | None
    output_tokens: int | None
    estimated_nanodollars: int | None
    seconds: float
    p95_call_seconds: float | None


class Metered(Protocol):
    @property
    def usage(self) -> Usage | None: ...

    @property
    def seconds(self) -> float: ...


def usage(calls: Sequence[Metered]) -> UsageSummary:
    reported = [call.usage for call in calls if call.usage]
    known = len(reported) == len(calls)
    prices = [u.estimate.nanodollars for u in reported if u.estimate]
    times = sorted(call.seconds for call in calls)
    return UsageSummary(
        calls=len(calls),
        input_tokens=sum(u.prompt_tokens for u in reported) if known else None,
        output_tokens=sum(u.completion_tokens for u in reported) if known else None,
        estimated_nanodollars=sum(prices) if len(prices) == len(calls) else None,
        seconds=sum(times),
        p95_call_seconds=times[ceil(0.95 * len(times)) - 1] if times else None,
    )


class Score(ScanValue):
    supported: int
    contradicted: int
    irrelevant: int
    insufficient: int
    supported_lost: int
    abstained: int
    refuted: int


class Summary(ScanValue):
    paired_cases: int
    unscored: tuple[str, ...]
    scores: dict[Method, Score]
    disagreements: tuple[str, ...]
    costs: dict[Literal["shared", "extended", "independent", "judge"], UsageSummary]


def summarize(pairs: dict[str, Pair], labels: dict[str, Attempt]) -> Summary:
    # Exclude the whole pair if any required call failed. Keep its usage below.
    unscored: list[str] = []
    disagreements: list[str] = []
    rows: list[tuple[Verdict, Verdict, Verdict]] = []
    for name, pair in pairs.items():
        completed: list[tuple[Verdict, Verdict, Verdict]] = []
        for key, checks in pair.checks.items():
            b, c = checks.extended.answer, checks.independent.answer
            label = labels.get(key)
            if not b or not c or not label or not label.judgment:
                continue
            actual = label.judgment.verdict
            completed.append((actual, b.verdict, c.verdict))
            if actual != b.verdict or actual != c.verdict:
                disagreements.append(key)
        if (
            not completed
            or not pair.initial.answer
            or len(completed) != len(pair.initial.answer.strengths)
        ):
            unscored.append(name)
        else:
            rows.extend(completed)

    scores: dict[Method, Score] = {}
    for index, method in enumerate(METHODS):
        retained: list[Verdict] = []
        held: list[Verdict] = []
        lost = 0
        for row in rows:
            if method == "normal" or row[index] == "supported":
                retained.append(row[0])
            else:
                held.append(row[index])
                lost += row[0] == "supported"
        scores[method] = Score(
            supported=retained.count("supported"),
            contradicted=retained.count("contradicted"),
            irrelevant=retained.count("irrelevant"),
            insufficient=retained.count("insufficient"),
            supported_lost=lost,
            abstained=held.count("irrelevant") + held.count("insufficient"),
            refuted=held.count("contradicted"),
        )
    checks_done = [check for pair in pairs.values() for check in pair.checks.values()]
    return Summary(
        paired_cases=len(pairs) - len(unscored),
        unscored=tuple(unscored),
        scores=scores,
        disagreements=tuple(disagreements),
        costs={
            "shared": usage([pair.initial for pair in pairs.values()]),
            "extended": usage([c.extended for c in checks_done]),
            "independent": usage([c.independent for c in checks_done]),
            "judge": usage(list(labels.values())),
        },
    )
