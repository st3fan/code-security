"""Replay only the approved synthetic requests and reconcile each finished report."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    ToolCallPart,
    UserPromptPart,
)
from pydantic_ai.models import override_allow_model_requests
from pydantic_ai.models.function import AgentInfo, FunctionModel

from codesec.assessment import AssessmentStrategy, InferAssessment
from codesec.domain import ScanValue
from codesec.report import Progress, reconcile
from codesec.review import Assessment, AssessmentDraft, ReportProposal, ReviewInput
from codesec.stages import assess, classify, consolidate, observe, report
from examples.evaluation.cases import GROUPING, REVISION, Case

type Steps = dict[str, str]


def recordings(revision: str = REVISION) -> dict[str, dict[str, Steps]]:
    path = Path(__file__).with_name(f"{revision}.json")
    return TypeAdapter(dict[str, dict[str, Steps]]).validate_json(path.read_bytes())


@dataclass(frozen=True)
class Trial:
    draft: AssessmentDraft
    assessment: Assessment
    calls: tuple[str, ...]
    proposal: ReportProposal | None
    progress: Progress | None
    replay_bytes: int


async def replay(
    case: Case, source: ReviewInput, strategy: AssessmentStrategy, steps: Steps
) -> Trial:
    name = f"{case.id}/{strategy.id}"
    remaining = steps.copy()

    def check(stage: str, digest: str) -> None:
        if stage not in remaining:
            raise ValueError(f"Missing replay step: {name}/{stage}")
        if remaining.pop(stage) != digest:
            raise ValueError(f"Replay mismatch: {name}/{stage}")

    trial = await scripted_trial(case, source, strategy, check)
    if remaining:
        raise ValueError(f"Unused replay steps: {name} {sorted(remaining)}")
    return trial


async def scripted_trial(
    case: Case,
    source: ReviewInput,
    strategy: AssessmentStrategy,
    on_step: Callable[[str, str], None],
) -> Trial:
    calls: list[str] = []
    replay_bytes = 0

    def model(stage: str, reply: ScanValue) -> FunctionModel:
        async def respond(
            messages: list[ModelMessage], info: AgentInfo
        ) -> ModelResponse:
            nonlocal replay_bytes
            match messages:
                case [ModelRequest(parts=[UserPromptPart(content=str(data))])] if (
                    not info.function_tools
                ):
                    step = f"{info.instructions}\0{data}\0{reply.model_dump_json()}".encode()
                    on_step(stage, sha256(step).hexdigest())
                    replay_bytes += len(step)
                case _:
                    raise ValueError(f"Unexpected request: {case.id}/{stage}")
            calls.append(stage)
            (tool,) = info.output_tools
            return ModelResponse(
                parts=[ToolCallPart(tool.name, reply.model_dump_json())]
            )

        return FunctionModel(respond)

    # Sections merge citations across claims. Retain the individual links for scoring.
    drafts: list[AssessmentDraft] = []

    async def capture(inputs: ReviewInput, infer: InferAssessment) -> AssessmentDraft:
        draft = await strategy.propose(inputs, infer)
        drafts.append(draft)
        return draft

    on_step("input", sha256(source.model_dump_json().encode()).hexdigest())
    proposal = None
    progress = None
    with override_allow_model_requests(False):
        assessment = await assess(
            source,
            model("assess", case.assessment),
            strategy=AssessmentStrategy(strategy.id, capture),
        )
        if not case.interrupted:
            observed = await observe(assessment, model("observe", case.observation))
            classified = await classify(
                observed, model("classify", case.classification)
            )
            grouped = await consolidate(classified, model("consolidate", GROUPING))
            proposal = await report(grouped, model("report", case.report))
            docs = reconcile(assessment, proposal)
            progress = next(d.content for d in docs if isinstance(d.content, Progress))
    (draft,) = drafts
    return Trial(draft, assessment, tuple(calls), proposal, progress, replay_bytes)
