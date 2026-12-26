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
from codesec.report import Progress, reconcile
from codesec.review import (
    AssessmentDraft,
    ChapterSupport,
    ConcernDraft,
    ReportProposal,
    Strength,
)
from codesec.review_contract import Infer, ReviewEngine, Stage
from codesec.reviewer_v1.reading import (
    AGENT_ENGINE,
    Finish,
    Lines,
    ListFiles,
    Move,
    Search,
    View,
)
from codesec.reviewer_v2 import assessment as assessment_v2
from codesec.reviewer_v2 import conversation as v2
from codesec.reviewer_v2 import reader as reader_v2
from codesec.scripted import scripted
from codesec.stages import FIXED_ENGINE, scripted_call
from codesec.standalone import ReadingInput, proposals
from examples.evaluation.cases import (
    CASES,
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

V2_MOVES = (
    reader_v2.Changes(
        edits=(
            v2.Edit(
                operation="add",
                note_id=None,
                kind="question",
                text="Does the example match the documented default?",
                evidence_ids=("E1", "E2"),
            ),
        ),
    ),
    reader_v2.BeginPass(
        edits=(),
        action=v2.Reconsider(kind="reconsider", gaps="No production configuration."),
    ),
    reader_v2.Curate(
        edits=(
            v2.Edit(
                operation="revise",
                note_id="N1",
                kind="statement",
                text="The example opts in to email despite the documented default.",
                evidence_ids=("E1", "E2"),
            ),
        ),
        # Deliberately withhold the contrary example. The note cannot stand in for it.
        action=v2.Finish(
            kind="finish",
            evidence_ids=("E1", "E3"),
            limitations=("Deployment and test results remain unknown.",),
        ),
    ),
)


class Result(ScanValue):
    engine: str
    records: int
    reads: tuple[str, ...]
    assessment_recalls: tuple[str, ...]
    missing: tuple[str, ...]
    metrics: Grade
    next_step: str
    verification: str
    simulated_usage: UsageSummary


class Comparison(ScanValue):
    fixed: Result
    conversation: Result
    conversation_v2: Result
    original_summary: str
    same_assessment_reworded: str


async def run(engine: ReviewEngine) -> tuple[Result, ReportProposal]:
    source = await source_for(CONFLICT)
    calls: list[Attempt] = []
    recalls: list[str] = []
    replay_bytes = 0
    replies: dict[Stage, ScanValue] = {
        "assess": CONFLICT.assessment,
        "observe": CONFLICT.observation,
        "classify": CONFLICT.classification,
        "consolidate": CONFLICT.grouping,
        "report": CONFLICT.report,
    }

    def inference(stage: Stage) -> Infer:
        async def infer[T: ScanValue](
            inputs: ScanValue, task: str, output: type[T]
        ) -> T:
            nonlocal replay_bytes
            if isinstance(inputs, View):
                reply = MOVES[len(inputs.history)]
            elif isinstance(inputs, reader_v2.View):
                reply = V2_MOVES[inputs.calls_made]
            elif isinstance(inputs, assessment_v2.AssessmentView) and inputs.can_recall:
                (omitted,) = inputs.ranges[7]["export.example.toml"]
                recalls.append(omitted)
                reply = assessment_v2.AssessmentReply(
                    proposal=v2.Recall(kind="recall", evidence_id=omitted)
                )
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
        check = ORDER
        concerns = CONFLICT.assessment.concerns
        if engine == assessment_v2.ENGINE:
            # V2 delivers the example before the test. Cite the recalled example
            # in the register without changing the original V1 scripted reply.
            example = example.model_copy(update={"evidence_ids": ("E2",)})
            check = ORDER.model_copy(update={"evidence_ids": ("E3",)})
            concerns = (
                ConcernDraft(
                    support=tuple(
                        ChapterSupport(chapter=s.chapter, evidence_ids=s.evidence_ids)
                        for s in (POLICY, example)
                    ),
                    concern="The README and example disagree on email omission.",
                    limitation="Production settings unknown.",
                ),
            )
        replies["assess"] = CONFLICT.assessment.model_copy(
            update={"strengths": (POLICY, example, check), "concerns": concerns}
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
        records=len(docs),
        reads=tuple(
            f"{s.path}:{s.start}-{s.end}" for s in source.provenance.reads.spans
        ),
        assessment_recalls=tuple(recalls),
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
        second, _ = await run(assessment_v2.ENGINE)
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
            conversation_v2=second,
            original_summary=saved.summary,
            same_assessment_reworded=revised.summary,
        )


if __name__ == "__main__":
    print(asyncio.run(compare()).model_dump_json(indent=2))
