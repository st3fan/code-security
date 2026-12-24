"""Scripted control: compare reading mechanics separately from summary wording."""

import asyncio
from math import ceil
from time import perf_counter

from pydantic_ai.models import override_allow_model_requests

from codesec.citations import ReadContext
from codesec.domain import ScanRequest, ScanValue
from codesec.inventory import inventory
from codesec.pricing import sol_usage
from codesec.reader import ReadLog, Scope
from codesec.reading import (
    AGENT_ENGINE,
    Finish,
    Lines,
    ListFiles,
    Move,
    Search,
    View,
)
from codesec.report import Progress, reconcile
from codesec.review import AssessmentDraft, ReportProposal, Strength
from codesec.review_contract import Infer, ReviewEngine, Stage
from codesec.scripted import scripted
from codesec.stages import FIXED_ENGINE, scripted_call
from codesec.standalone import ReadingInput, proposals
from examples.evaluation.cases import (
    CASES,
    GROUPING,
    ORDER,
    POLICY,
    source_for,
    tree_for,
)
from examples.evaluation.paired import UsageSummary, usage
from examples.evaluation.product import Attempt
from examples.evaluation.replay import Trial
from examples.evaluation.scoring import Grade, grade

CONFLICT = next(case for case in CASES if case.id == "conflict")


def read(path: str) -> Lines:
    return Lines(kind="read", path=path, start=1, end=1)


MOVES = (
    Move(notes="Check the export documentation.", action=ListFiles(kind="list")),
    Move(notes="Find the default.", action=read("README.md")),
    Move(
        notes="E1: email appears disabled. Check the test.",
        action=read("test_exports.py"),
    ),
    Move(
        notes="E2 checks order only. Locate the setting.",
        action=Search(kind="search", literal="include_email"),
    ),
    Move(notes="Compare the example.", action=read("export.example.toml")),
    Move(
        notes="E3 enables email. Recheck the documented default.",
        action=read("README.md"),
    ),
    Move(notes="Check deployment separately.", action=read("production.toml")),
    Move(
        notes="Revision: E1 describes omission, but E3 opts in. E2 checks order. Deployment and test results unknown.",
        action=Finish(kind="finish"),
    ),
)


class Result(ScanValue):
    engine: str
    reads: tuple[str, ...]
    missing: tuple[str, ...]
    metrics: Grade
    next_step: str
    verification: str
    simulated_usage: UsageSummary


class Comparison(ScanValue):
    fixed: Result
    conversation: Result
    original_summary: str
    same_assessment_reworded: str


async def run(engine: ReviewEngine) -> tuple[Result, ReportProposal]:
    source = await source_for(CONFLICT)
    calls: list[Attempt] = []
    replay_bytes = 0
    replies: dict[Stage, ScanValue] = {
        "assess": CONFLICT.assessment,
        "observe": CONFLICT.observation,
        "classify": CONFLICT.classification,
        "consolidate": GROUPING,
        "report": CONFLICT.report,
    }

    def inference(stage: Stage) -> Infer:
        async def infer[T: ScanValue](
            inputs: ScanValue, task: str, output: type[T]
        ) -> T:
            nonlocal replay_bytes
            if isinstance(inputs, View):
                reply = MOVES[len(inputs.history)]
            else:
                reply = replies[stage]
            start = perf_counter()
            answer = await scripted_call(scripted(reply), inputs, task, output)
            seconds = perf_counter() - start
            size = len((task + inputs.model_dump_json()).encode())
            replay_bytes += size + len(answer.model_dump_json().encode())
            simulated = sol_usage(
                {
                    "input_tokens": ceil(size / 4),
                    "output_tokens": ceil(len(answer.model_dump_json().encode()) / 4),
                    "input_tokens_details": {
                        "cached_tokens": 0,
                        "cache_write_tokens": 0,
                    },
                },
                "default",
            )
            calls.append(
                Attempt(
                    step=stage, files=(), seconds=seconds, usage=simulated, problem=None
                )
            )
            return answer

        return infer

    if "read" in engine.stages:
        tree = tree_for(CONFLICT)
        scope = Scope(scan=source.scan, reader="assessment", pin=tree.pin)
        context = ReadContext(
            tree, inventory(tree), scope, ReadLog(scope=scope, spans=())
        )
        assert isinstance(source.request, ScanRequest)
        source = ReadingInput(context, source.request)
        example = Strength(
            chapter="06-deployment",
            statement="The example sets `include_email = true`.",
            evidence_ids=("E3",),
        )
        replies["assess"] = CONFLICT.assessment.model_copy(
            update={"strengths": (POLICY, example, ORDER)}
        )

    draft = replies["assess"]
    assert isinstance(draft, AssessmentDraft)
    assessment, proposal = await proposals(engine, source, inference)
    source = assessment.source
    docs = reconcile(assessment, proposal)
    progress = next(doc.content for doc in docs if isinstance(doc.content, Progress))
    trial = Trial(
        draft,
        assessment,
        tuple(c.step for c in calls),
        proposal,
        progress,
        replay_bytes,
    )
    metrics = grade(CONFLICT.id, trial)
    assert metrics and source.provenance
    return Result(
        engine=engine.pin.id,
        reads=tuple(
            f"{s.path}:{s.start}-{s.end}" for s in source.provenance.reads.spans
        ),
        missing=progress.missing,
        metrics=metrics,
        next_step=proposal.recommendations[0].next_step,
        verification=proposal.consolidated.classified.observations.items[
            0
        ].verification,
        simulated_usage=usage(calls),
    ), proposal


async def compare() -> Comparison:
    with override_allow_model_requests(False):
        fixed, _ = await run(FIXED_ENGINE)
        conversation, report = await run(AGENT_ENGINE)
        saved = ReportProposal.model_validate_json(report.model_dump_json())
        revised = saved.model_copy(
            update={
                "summary": (
                    "**Confirm the intended default.** The README describes omission, but "
                    "the example enables email. The test checks column order only.\n\n"
                    "If omission is intended, set `include_email = false` in the example and "
                    "verify it matches the README. Deployment and test results are unknown."
                )
            }
        )
        reconcile(saved.consolidated.classified.observations.assessment, revised)
        return Comparison(
            fixed=fixed,
            conversation=conversation,
            original_summary=saved.summary,
            same_assessment_reworded=revised.summary,
        )


if __name__ == "__main__":
    print(asyncio.run(compare()).model_dump_json(indent=2))
