"""Plan an offline calibration or explicitly approve one frozen DeepSeek batch."""

import argparse
import asyncio
import json
import os
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import SystemRandom

import httpx2
from pydantic_evals import Case, Dataset
from pydantic_evals.evaluators import EqualsExpected

from codesec.deepseek import DeepSeekCall
from codesec.domain import DEEPSEEK_FLASH, OPENAI_SOL, ScanValue
from codesec.pricing import RATE_REVISION
from codesec.projects import Budget, ProviderFailure, development_model
from examples.evaluation.cases import CASES, ORDER, REVISION, source_for
from examples.evaluation.checks import Question, Verdict, question
from examples.evaluation.judge import RUBRIC, Attempt, Judgment, judge


class Control(ScanValue):
    sample: Question
    expected: Verdict


def digest(sample: Question) -> str:
    return sha256(sample.model_dump_json().encode()).hexdigest()


class Manifest(ScanValue):
    revision: str = "judge-calibration-v1"
    fixtures: str = REVISION
    future_reviewer: str = OPENAI_SOL.model
    reviewer_calls: int = 0
    judge_model: str = DEEPSEEK_FLASH.model
    endpoint: str = DeepSeekCall.endpoint
    rubric: str = RUBRIC
    output_schema: dict[str, object]
    repetitions: int = 1
    rate_revision: str = RATE_REVISION
    budget: Budget
    controls: dict[str, Control]


async def plan() -> Manifest:
    cases = {case.id: case for case in CASES}
    normal = await source_for(cases["documented"])
    conflict = await source_for(cases["conflict"])
    policy, config, _ = cases["documented"].assessment.strengths
    _, deployed, passed = cases["missing"].assessment.strengths
    miscited = cases["miscited"].assessment.strengths[0]
    opposite = config.model_copy(update={"statement": "The example enables email."})
    wrong_file = ORDER.model_copy(update={"evidence_ids": ("E3",)})
    # The expected labels are independent of the scripted checker in #90.
    controls = (
        Control(sample=question(normal, policy), expected="supported"),
        Control(sample=question(normal, config), expected="supported"),
        Control(sample=question(conflict, config), expected="contradicted"),
        Control(sample=question(normal, opposite), expected="contradicted"),
        Control(sample=question(normal, deployed), expected="insufficient"),
        Control(sample=question(normal, passed), expected="insufficient"),
        Control(sample=question(normal, miscited), expected="irrelevant"),
        Control(sample=question(normal, wrong_file), expected="irrelevant"),
    )
    return Manifest(
        output_schema=Judgment.model_json_schema(),
        budget=Budget(
            requests=len(controls),
            input_tokens=4096,
            output_tokens=512,
            seconds=60,
            # Reserve even input tokens at the peak Flash output price.
            nanodollars_per_token=1200,
            max_microusd=45_000,
        ),
        controls={digest(c.sample): c for c in controls},
    )


class Summary(ScanValue):
    matched: dict[Verdict, int]
    wrong: int
    incomplete: int
    input_tokens: int | None
    output_tokens: int | None
    estimated_nanodollars: int | None
    needs_review: bool


async def calibrate(
    approved: Path, transport: httpx2.AsyncBaseTransport | None = None
) -> Summary:
    manifest = await plan()
    if approved.read_text() != manifest.model_dump_json(indent=2) + "\n":
        raise ValueError("Plan changed. Prepare and review a new manifest.")
    if (
        development_model() != DEEPSEEK_FLASH
        or os.getenv("LLM_MODEL_DEEPSEEK") != DEEPSEEK_FLASH.model
        or os.getenv("LLM_BASE_URL_DEEPSEEK") != DeepSeekCall.base_url
        or not os.getenv("LLM_API_KEY_DEEPSEEK", "").strip()
    ):
        raise ValueError("Explicit DeepSeek Flash configuration required")

    cases = [
        Case[Question, Verdict | None, None](
            name=key, inputs=c.sample, expected_output=c.expected
        )
        for key, c in manifest.controls.items()
    ]
    SystemRandom().shuffle(cases)
    dataset = Dataset[Question, Verdict | None, None](
        name=manifest.revision,
        cases=cases,
        evaluators=[EqualsExpected(evaluation_name="match")],
    )
    attempts: list[Attempt] = []
    # Reserve this path before dispatch. Even a partial batch needs fresh approval.
    results = approved.with_name(approved.name + ".results.jsonl")
    with results.open("x", encoding="utf-8") as output:

        async def run(sample: Question) -> Verdict | None:
            attempt = await judge(sample, manifest.budget, transport)
            attempts.append(attempt)
            print(
                json.dumps({digest(sample): attempt.model_dump(mode="json")}),
                file=output,
                flush=True,
            )
            return attempt.judgment.verdict if attempt.judgment else None

        report = await dataset.evaluate(run, max_concurrency=1, progress=False)
        matched: Counter[Verdict] = Counter(
            {c.expected: 0 for c in manifest.controls.values()}
        )
        for result in report.cases:
            if result.output and result.assertions["match"].value:
                matched[result.output] += 1
        completed = sum(result.output is not None for result in report.cases)
        usage = [a.usage for a in attempts if a.usage]
        known = len(usage) == len(cases)
        prices = [u.estimate.nanodollars for u in usage if u.estimate]
        summary = Summary(
            matched=dict(matched),
            wrong=completed - matched.total(),
            incomplete=len(cases) - completed,
            input_tokens=sum(u.prompt_tokens for u in usage) if known else None,
            output_tokens=sum(u.completion_tokens for u in usage) if known else None,
            estimated_nanodollars=sum(prices) if len(prices) == len(cases) else None,
            needs_review=matched.total() != len(cases),
        )
        print(summary.model_dump_json(), file=output)
        return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, help="Write a new private manifest offline")
    mode.add_argument(
        "--approve", type=Path, help="Spend on one live calibration using this plan"
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.plan:
            manifest = asyncio.run(plan())
            with args.plan.open("x", encoding="utf-8") as output:
                print(manifest.model_dump_json(indent=2), file=output)
            limits = manifest.budget
            print(
                f"Dry run: {len(manifest.controls)} synthetic controls. No requests sent.\n"
                f"Proposed batch: {limits.requests} {manifest.judge_model} calls, no Sol calls.\n"
                f"Per call: {limits.input_tokens} input tokens, {limits.output_tokens} output tokens, "
                f"{limits.seconds} seconds. No retries."
            )
            if limits.max_microusd is not None:
                print(
                    f"Proposed allowance: ${limits.max_microusd / 1_000_000:.3f} USD."
                )
        else:
            result = asyncio.run(calibrate(args.approve))
            print(result.model_dump_json(indent=2))
            if result.needs_review:
                raise SystemExit(1)
    except (OSError, ValueError, ProviderFailure) as exc:
        parser.error(str(exc))
