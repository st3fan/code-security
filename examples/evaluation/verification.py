"""Offline comparison of the original reader, more reader time and a fresh check."""

from math import ceil
from time import perf_counter
from typing import Literal
from uuid import uuid4

from codesec.assessment import FIXED_V4
from codesec.domain import ScanValue
from examples.evaluation import Result, Settings, totals
from examples.evaluation.cases import CASES, source_for
from examples.evaluation.checks import (
    Check,
    Checks,
    Question,
    Verdict,
    check,
    question,
    self_review,
)
from examples.evaluation.readers import Change, change
from examples.evaluation.replay import Trial, recordings, replay
from examples.evaluation.scoring import Count, Scores, grade

type Method = Literal["normal", "extended", "independent"]
METHODS: tuple[Method, ...] = ("normal", "extended", "independent")


class Allowance(ScanValue):
    tokens: int
    seconds: int


NORMAL = Allowance(tokens=8192, seconds=30)
EXTRA = Allowance(tokens=2 * NORMAL.tokens, seconds=2 * NORMAL.seconds)


def lost_qualifications(trial: Trial) -> dict[str, tuple[str, ...]]:
    """Trace the two known qualifications separately from claim verification."""
    notes = {item.reason: item.chapter for item in trial.draft.limitations}
    entries = trial.assessment.register_entries
    gaps: dict[str, tuple[str, ...]] = {}
    for note, short in (
        ("Production settings unknown.", "deployment"),
        ("No test results supplied.", "execution"),
    ):
        if note not in notes:
            continue
        phrases = (
            note,
            "Runtime settings and results remain unknown.",
            "Test results and production settings are unknown.",
        )
        missing = [
            e.id
            for e in entries
            if notes[note] in e.chapters
            and not any(text in f"{e.concern} {e.limitation}" for text in phrases)
        ]
        if trial.proposal and not any(
            text in trial.proposal.summary for text in phrases
        ):
            missing.append("summary")
        if missing:
            gaps[short] = tuple(missing)
    return gaps


class Run(Result):
    local_seconds: float
    simulated_tokens: int
    independent_status: Literal["skipped", "finished", "incomplete"]
    checks: tuple[Check, ...]
    lost_qualifications: dict[str, tuple[str, ...]]
    outcome: Literal["retain", "needs-review", "unfinished"]
    sample: str | None
    statements: tuple[Question, ...]


class Pair(ScanValue):
    input_digest: str
    prompt_revision: str
    missing: tuple[str, ...]
    runs: dict[Method, Run]
    independent_vs_extended: Change | None


class Summary(ScanValue):
    allowance: Allowance
    scores: Scores
    retained: Count
    unsupported: int
    abstentions: int
    independent_checks: Count
    retries: int
    simulated_calls: int
    simulated_tokens: int
    local_p95_ms: float


class Verification(Settings):
    strategy: str = FIXED_V4.id
    revision: str = "check-v1"
    reviewer_seconds: None = None
    provider_p95_ms: None = None
    cases: dict[str, Pair]
    totals: dict[Method, Summary]
    decision: str = "Keep verification off. Scripted checks cannot establish live quality or justify cost."

    def blinded(self) -> dict[str, tuple[Question, ...]]:
        # Random IDs shuffle display order and join back only via the private export.
        return dict(
            sorted(
                (run.sample, run.statements)
                for case in self.cases.values()
                for run in case.runs.values()
                if run.sample
            )
        )


def _independent(trial: Trial, *, retry: bool) -> Checks:
    work = Checks(
        byte_limit=4 * NORMAL.tokens, deadline=perf_counter() + NORMAL.seconds
    )
    # Faults belong to the host, not to the checker request. One successful retry
    # and an interrupted case with an exhausted check and remaining work unstarted.
    interrupted = trial.proposal is None
    failures = 2 if interrupted else int(retry)

    def deliver(item: Question) -> Verdict:
        nonlocal failures
        if failures:
            failures -= 1
            raise TimeoutError
        return check(item)

    for claim in trial.draft.strengths:
        item = question(trial.assessment.source, claim)
        if interrupted and work.results:
            work.results.setdefault(item, Check(item=item, attempts=0, verdict=None))
        else:
            work.run(item, deliver)
    return work


def evaluate(case_id: str, trial: Trial, method: Method, start: float) -> Run:
    source = trial.assessment.source
    claims = trial.draft.strengths
    calls = list(trial.calls)
    used = trial.replay_bytes
    checks: tuple[Check, ...] = ()
    status: Literal["skipped", "finished", "incomplete"] = "skipped"
    if method == "extended" and trial.proposal:
        checks = self_review(source, trial.draft)
        calls.append("self-review")
        used += len(source.model_dump_json().encode()) + len(
            trial.draft.model_dump_json().encode()
        )
        used += sum(len(c.verdict) for c in checks if c.verdict)
    elif method == "independent":
        work = _independent(trial, retry=case_id == "documented")
        checks = tuple(work.results.values())
        used += work.used_bytes
        calls.extend(["check"] * sum(c.attempts for c in checks))
        status = "finished" if all(c.verdict for c in checks) else "incomplete"

    elapsed = perf_counter() - start
    limit = NORMAL if method == "normal" else EXTRA
    if used > 4 * limit.tokens or elapsed > limit.seconds:
        raise ValueError("Scripted run exceeded its allowance")
    held = {c.item for c in checks if c.route != "retain"}
    retained = tuple(c for c in claims if question(source, c) not in held)
    gaps = lost_qualifications(trial)
    finished = trial.progress is not None and status != "incomplete"
    outcome: Literal["retain", "needs-review", "unfinished"] = "retain"
    if not finished:
        outcome = "unfinished"
    elif held or gaps or source.missing:
        outcome = "needs-review"
    return Run(
        simulated_calls=tuple(calls),
        simulated_tokens=ceil(used / 4),
        local_seconds=elapsed,
        last_completed="reconcile" if trial.progress else "assess",
        report_outcome=trial.progress.outcome if trial.progress else None,
        grade=grade(case_id, trial, retained=retained) if finished else None,
        independent_status=status,
        checks=checks,
        lost_qualifications=gaps,
        outcome=outcome,
        sample=uuid4().hex if finished else None,
        statements=tuple(question(source, c) for c in retained) if finished else (),
    )


def _summary(cases: dict[str, Pair], method: Method) -> Summary:
    runs = [case.runs[method] for case in cases.values()]
    original = kept = 0
    for case_id, case in cases.items():
        before = case.runs["normal"].grade
        after = case.runs[method].grade
        if before:
            facts = before.supported_facts(case_id)
            original += len(facts)
            if after:
                kept += len(facts & after.supported_facts(case_id))
    checks = [c for run in runs for c in run.checks]
    required = checks if method == "independent" else []
    times = sorted(r.local_seconds for r in runs)
    return Summary(
        allowance=NORMAL if method == "normal" else EXTRA,
        scores=totals(list(runs)),
        retained=Count(numerator=kept, denominator=original),
        unsupported=sum(len(r.grade.unsupported) for r in runs if r.grade),
        abstentions=sum(c.verdict in ("insufficient", "irrelevant") for c in checks),
        independent_checks=Count(
            numerator=sum(c.state == "finished" for c in required),
            denominator=len(required),
        ),
        retries=sum(max(0, c.attempts - 1) for c in required),
        simulated_calls=sum(len(r.simulated_calls) for r in runs),
        simulated_tokens=sum(r.simulated_tokens for r in runs),
        local_p95_ms=1000 * times[ceil(0.95 * len(times)) - 1],
    )


async def compare_verification() -> Verification:
    records = recordings()
    cases: dict[str, Pair] = {}
    for case in CASES:
        source = await source_for(case)
        steps = records[case.id][FIXED_V4.id]
        runs: dict[Method, Run] = {}
        for method in METHODS:
            start = perf_counter()
            trial = await replay(case, source, FIXED_V4, steps)
            if method == "independent" and (
                trial.replay_bytes > 4 * NORMAL.tokens
                or perf_counter() - start > NORMAL.seconds
            ):
                raise ValueError("Reader consumed the checker allowance")
            runs[method] = evaluate(case.id, trial, method, start)
        cases[case.id] = Pair(
            input_digest=steps["input"],
            prompt_revision=source.prompt_revision,
            missing=source.missing,
            runs=runs,
            independent_vs_extended=change(
                case.id, runs["extended"], runs["independent"]
            ),
        )
    return Verification(
        cases=cases, totals={method: _summary(cases, method) for method in METHODS}
    )
