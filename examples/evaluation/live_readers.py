"""Plan or run a blinded comparison of three readers on private synthetic cases."""

import argparse
import asyncio
import json
import os
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import SystemRandom
from typing import Literal, TextIO
from uuid import uuid4

import httpx2
from pydantic import computed_field

from codesec.assessment import ASSESS_TASK
from codesec.deepseek import DeepSeekCall
from codesec.domain import DEEPSEEK_FLASH, OPENAI_SOL, Identifier, ScanValue
from codesec.inference import outbound
from codesec.pricing import RATE_REVISION, pilot_estimate
from codesec.projects import ProviderFailure
from codesec.reader import Limits
from codesec.review import (
    AssessmentDraft,
    ReviewInput,
    Text,
    assemble_assessment,
    check_json_keys,
)
from codesec.sol import SolCall
from codesec.stages import REVIEW_RULES
from examples.evaluation import pilot
from examples.evaluation.checks import Question, question
from examples.evaluation.interactive import FixtureReader
from examples.evaluation.judge import (
    RECOGNITION,
    RUBRIC,
    Judgment,
    Label,
    Recognition,
    Reference,
    judge,
    recognize,
)
from examples.evaluation.paired import Call, UsageSummary, usage
from examples.evaluation.pilot import DraftBudget

type Reader = Literal["fixed", "staged", "on-demand"]
READERS: tuple[Reader, ...] = ("fixed", "staged", "on-demand")
NOTE_TASK = """Review the focused component. Record what the supplied excerpts establish and update the open question that matters most across components. Select the next file ID from the inventory to resolve it, or revisit a file if needed. Only the excerpts are evidence. Paths and earlier notes are not evidence."""
STAGED_TASK = (
    ASSESS_TASK
    + " Use the component notes as leads only. Check each conclusion against the supplied excerpts."
)


class Note(ScanValue):
    observation: Text
    open_question: Text | None
    next_id: Identifier


class References(ScanValue):
    manifest_sha256: str
    scope: Text
    cases: dict[str, Text]


class Plan(ScanValue):
    revision: str = "paired-readers-v1"
    methods: tuple[Reader, ...] = READERS
    reviewer: str = OPENAI_SOL.model
    reviewer_endpoint: str = SolCall.endpoint
    judge: str = DEEPSEEK_FLASH.model
    judge_endpoint: str = DeepSeekCall.endpoint
    instructions: str = REVIEW_RULES
    fixed_task: str = ASSESS_TASK
    note_task: str = NOTE_TASK
    staged_task: str = STAGED_TASK
    support_rubric: str = RUBRIC
    recognition_rubric: str = RECOGNITION
    schemas: dict[str, dict[str, object]]
    cases: dict[str, str]
    families: dict[str, tuple[str, ...]]
    references: References
    repetitions: int = 1
    retries: int = 0
    notes: DraftBudget = DraftBudget(
        requests=2, input_tokens=6144, output_tokens=512, seconds=30
    )
    staged: DraftBudget = DraftBudget(
        requests=1, input_tokens=12288, output_tokens=3072, seconds=120
    )
    support: DraftBudget = DraftBudget(
        requests=8, input_tokens=6144, output_tokens=512, seconds=60
    )
    recognition: DraftBudget = DraftBudget(
        requests=1, input_tokens=16384, output_tokens=1024, seconds=60
    )
    rate_revision: str = RATE_REVISION

    @computed_field
    @property
    def fixed(self) -> DraftBudget:
        n = self.notes.requests
        return DraftBudget(
            requests=1,
            input_tokens=self.staged.input_tokens + n * self.notes.input_tokens,
            output_tokens=self.staged.output_tokens + n * self.notes.output_tokens,
            seconds=self.staged.seconds + n * self.notes.seconds,
        )

    @computed_field
    @property
    def sol_calls(self) -> int:
        return len(self.cases) * (len(self.methods) + 2 * self.notes.requests)

    @computed_field
    @property
    def judge_calls(self) -> int:
        return len(self.cases) * len(self.methods) * (self.support.requests + 1)

    @computed_field
    @property
    def estimated_max_usd_default_tier(self) -> float:
        n = len(self.cases) * len(self.methods)
        return pilot_estimate(
            n * self.fixed.input_tokens,
            n * self.fixed.output_tokens,
            n
            * (
                self.support.requests * self.support.input_tokens
                + self.recognition.input_tokens
            ),
            n
            * (
                self.support.requests * self.support.output_tokens
                + self.recognition.output_tokens
            ),
        )


async def prepare(directory: Path) -> tuple[Plan, dict[str, ReviewInput]]:
    prior, sources = await pilot.prepare(directory / "cases.json")
    raw = (directory / "spot-checks.json").read_text(encoding="utf-8")
    check_json_keys(raw)
    references = References.model_validate_json(raw)
    digest = sha256((prior.model_dump_json(indent=2) + "\n").encode()).hexdigest()
    if (
        references.manifest_sha256 != digest
        or references.cases.keys() != sources.keys()
    ):
        raise ValueError("References do not match the frozen verification cases")
    return Plan(
        cases=prior.cases,
        families=prior.families,
        references=references,
        schemas={
            s.__name__: s.model_json_schema()
            for s in (Note, AssessmentDraft, Judgment, Recognition)
        },
    ), sources


class Trial(ScanValue):
    calls: tuple[Call[Note] | Call[AssessmentDraft], ...]
    delivered: tuple[tuple[str, ...], ...]
    problem: str | None
    samples: dict[str, Question | Reference]


async def read(
    method: Reader,
    source: ReviewInput,
    plan: Plan,
    log: TextIO,
    transport: httpx2.AsyncBaseTransport | None,
) -> Trial:
    name = source.scan.run_id
    files = {e.id: e.path for e in source.evidence}
    calls: list[Call[Note] | Call[AssessmentDraft]] = []
    delivered: list[tuple[str, ...]] = []
    notes: list[Note] = []
    current = source

    def record(call: Call[Note] | Call[AssessmentDraft]) -> None:
        calls.append(call)
        # Without provider usage, delivery is unknown. Never infer it from a local read.
        ids = tuple(e.id for e in current.evidence) if call.usage else ()
        delivered.append(ids)
        print(
            json.dumps(
                {
                    "case": name,
                    "method": method,
                    "delivered": ids,
                    "call": call.model_dump(mode="json"),
                }
            ),
            file=log,
            flush=True,
        )

    try:
        task, limits = plan.fixed_task, plan.fixed
        payload = plan.cases[name]
        if method != "fixed":
            focus = source.evidence[0].id
            reader = None
            if method == "on-demand":
                tree = pilot.fixture_tree({e.path: e.excerpt for e in source.evidence})
                reader = FixtureReader(
                    tree,
                    source,
                    Limits(calls=1 + plan.notes.requests, seconds=plan.fixed.seconds),
                )
                await reader.read(files[focus])
                current = reader.supplied()
            for _ in range(plan.notes.requests):
                context = {
                    "inventory": files,
                    "focus": focus,
                    "notes": [n.model_dump() for n in notes],
                    "source": json.loads(outbound(current, current)),
                }
                step = await pilot.sol(
                    json.dumps(context),
                    list(files),
                    plan.note_task,
                    Note,
                    plan.notes,
                    transport,
                )
                record(step)
                if not step.answer:
                    raise ValueError(step.problem)
                notes.append(step.answer)
                focus = step.answer.next_id
                if focus not in files:
                    raise ValueError("Requested file outside approved pool")
                if reader:
                    await reader.read(files[focus])
                    current = reader.supplied()
            payload = json.dumps(
                {
                    "source": json.loads(outbound(current, current)),
                    "notes": [n.model_dump() for n in notes],
                    "focus": focus,
                }
            )
            task, limits = plan.staged_task, plan.staged
        final = await pilot.sol(
            payload,
            [e.id for e in current.evidence],
            task,
            AssessmentDraft,
            limits,
            transport,
        )
        record(final)
        draft = final.answer
        if not draft:
            raise ValueError(final.problem)
        assemble_assessment(current, draft)
        claims = [question(current, s) for s in draft.strengths]
        if len(claims) > plan.support.requests or len(set(claims)) != len(claims):
            raise ValueError("Too many or duplicate claims")
    except (ValueError, TimeoutError) as exc:
        return Trial(
            calls=tuple(calls), delivered=tuple(delivered), problem=str(exc), samples={}
        )
    samples: dict[str, Question | Reference] = {uuid4().hex: q for q in claims}
    samples[uuid4().hex] = Reference.from_draft(plan.references.cases[name], draft)
    return Trial(
        calls=tuple(calls), delivered=tuple(delivered), problem=None, samples=samples
    )


type Verdicts = dict[str, Label[Judgment] | Label[Recognition]]
type Trials = dict[str, dict[Reader, Trial]]


class Score(ScanValue):
    recognition: dict[str, int]
    claims: dict[str, int]
    distinct_lines: int
    line_deliveries: int


class Summary(ScanValue):
    paired_cases: int
    unscored: tuple[str, ...]
    scores: dict[Reader, Score]
    staging: dict[str, int]
    on_demand: dict[str, int]
    costs: dict[str, UsageSummary]


def summarize(trials: Trials, labels: Verdicts) -> Summary:
    # All three assessments and their judgments must finish for a matched comparison.
    unscored = tuple(
        name
        for name, runs in trials.items()
        if any(
            run.problem or any(not labels[key].judgment for key in run.samples)
            for run in runs.values()
        )
    )
    scores: dict[Reader, Score] = {}
    costs: dict[str, UsageSummary] = {}
    recognition: dict[Reader, list[str]] = {}
    for method in READERS:
        runs = [arms[method] for name, arms in trials.items() if name not in unscored]
        votes = [labels[key].judgment for run in runs for key in run.samples]
        recognition[method] = [v.verdict for v in votes if isinstance(v, Recognition)]
        scores[method] = Score(
            recognition=Counter(recognition[method]),
            claims=Counter(v.verdict for v in votes if isinstance(v, Judgment)),
            distinct_lines=sum(
                len({k for ids in run.delivered for k in ids}) for run in runs
            ),
            line_deliveries=sum(len(ids) for run in runs for ids in run.delivered),
        )
        costs[method] = usage(
            [c for arms in trials.values() for c in arms[method].calls]
        )
    costs["judge"] = usage(
        [
            labels[k]
            for arms in trials.values()
            for run in arms.values()
            for k in run.samples
        ]
    )

    def transitions(before: Reader, after: Reader) -> dict[str, int]:
        return Counter(
            f"{a}-to-{b}"
            for a, b in zip(recognition[before], recognition[after], strict=True)
        )

    return Summary(
        paired_cases=len(trials) - len(unscored),
        unscored=unscored,
        scores=scores,
        staging=transitions("fixed", "staged"),
        on_demand=transitions("staged", "on-demand"),
        costs=costs,
    )


async def run(
    directory: Path, approved: Path, transport: httpx2.AsyncBaseTransport | None = None
) -> Summary:
    plan, sources = await prepare(directory)
    if approved.read_bytes() != (plan.model_dump_json(indent=2) + "\n").encode():
        raise ValueError("Plan changed. Review a new reader manifest.")
    SolCall(plan.fixed, transport).check_configuration(OPENAI_SOL)
    DeepSeekCall(plan.support, transport).check_configuration(DEEPSEEK_FLASH)
    results = approved.with_name(approved.name + ".results")
    results.mkdir(mode=0o700)
    random = SystemRandom()
    trials: Trials = {}
    with (results / "attempts.jsonl").open("x") as log:
        for name, source in sources.items():
            trials[name] = {}
            for method in random.sample(READERS, len(READERS)):
                trials[name][method] = await read(method, source, plan, log, transport)
    samples = {
        key: q
        for arms in trials.values()
        for run in arms.values()
        for key, q in run.samples.items()
    }
    labels: Verdicts = {}
    with (results / "labels.jsonl").open("x") as log:
        for key in random.sample(list(samples), len(samples)):
            sample = samples[key]
            if isinstance(sample, Question):
                labels[key] = await judge(sample, plan.support, transport)
            else:
                labels[key] = await recognize(sample, plan.recognition, transport)
            print(
                json.dumps({key: labels[key].model_dump(mode="json")}),
                file=log,
                flush=True,
            )
    summary = summarize(trials, labels)
    with (results / "private.json").open("x") as output:
        json.dump(
            {
                "summary": summary.model_dump(),
                "families": {
                    f: summarize({n: trials[n] for n in names}, labels).model_dump()
                    for f, names in plan.families.items()
                },
                "trials": {
                    name: {m: t.model_dump(mode="json") for m, t in arms.items()}
                    for name, arms in trials.items()
                },
            },
            output,
            indent=2,
        )
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--fixtures",
        type=Path,
        required=True,
        help="Directory with cases.json and spot-checks.json",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, help="Write a private reader plan offline")
    mode.add_argument("--approve", type=Path, help="Spend on one approved comparison")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.plan:
            manifest, _ = asyncio.run(prepare(args.fixtures))
            with args.plan.open("x", encoding="utf-8") as output:
                print(manifest.model_dump_json(indent=2), file=output)
            print(
                f"Dry run: {len(manifest.cases)} cases. Up to {manifest.sol_calls} Sol and {manifest.judge_calls} Flash calls. No retries."
            )
            print(
                f"Estimated maximum at default rates: ${manifest.estimated_max_usd_default_tier:.5f}"
            )
        else:
            result = asyncio.run(run(args.fixtures, args.approve))
            print(result.model_dump_json(indent=2))
            if result.unscored:
                raise SystemExit(1)
    except (ValueError, OSError, ProviderFailure) as exc:
        parser.error(str(exc))
