"""Local approvals. A queue message cannot select arbitrary files or a provider URL."""

from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, Field, NonNegativeInt

from codesec.domain import (
    Identifier,
    ModelSelection,
    ProjectRequest,
    ProviderTarget,
    Repository,
    ScanRef,
    ScanValue,
    supported_model,
)
from codesec.provider_http import HttpAttempt
from codesec.review import OutputRule
from codesec.review_contract import ReadingFocus, Stage
from codesec.review_inputs import InputRef
from codesec.reviewer_v5.context import Context, ReaderContext
from codesec.snapshot import Pin
from codesec.storage import _UTC, Database, _payload

HELLO_WEB = Pin(
    repository=Repository(
        name="st3fan/hello-web", commit="8882f748f98dc126e0edcb43728b332f2d532358"
    ),
    repository_id=672085194,
    tree="56c5a8cb4cc73e57b9212d25c02f60da4d7ad747",
)
OMLX_GATEWAY = Pin(
    repository=Repository(
        name="st3fan/omlx-gateway", commit="15392743e577298bfee8a47f785a8095bd0e44bb"
    ),
    repository_id=1503344359,
    tree="e4c7f903b7e66c5f1b3b00713195fa503d080596",
)
EERO_MCP = Pin(
    repository=Repository(
        name="st3fan/eero-mcp", commit="a0e314fd758ff823a4a43ab64450a9eb34301b76"
    ),
    repository_id=1494184622,
    tree="0b069b9d649fafa0cedd9592fd87e96b874c056d",
)
SOLOID = Pin(
    repository=Repository(
        name="st3fan/SoloID", commit="b1c24f2d7c869aebbcd98fc16f8f2efa1560d2d8"
    ),
    repository_id=1474530860,
    tree="70a1c19e62e8b65d7796ee0dea5418b8011de1c2",
)
WEBGOAT = Pin(
    repository=Repository(
        name="WebGoat/WebGoat", commit="06a8609b3bc8c2a1fb302e9534fc5de5f14288e9"
    ),
    repository_id=31771754,
    tree="1385825b4dec27373d907e15ad4afc9d2ebdd12c",
)
JUICE_SHOP = Pin(
    repository=Repository(
        name="juice-shop/juice-shop", commit="2ce4a9b3f6eabb27affe2cdb80cee71958142ac2"
    ),
    repository_id=24233689,
    tree="9276311124c4450fe3e0186f7862585abb6b1da2",
)


class ProviderFailure(Exception):
    pass


class CombinedPlan(ScanValue):
    context: Context
    cwe_mcp_endpoint: str | None = None
    request: ProjectRequest
    selection: ModelSelection
    target: ProviderTarget

    def check_selection(self) -> None:
        config = self.request.config
        if self.selection != supported_model(config.provider, config.model):
            raise ProviderFailure("Unexpected project provider or model")


class ProjectJob(ScanValue):
    plan: CombinedPlan

    @property
    def project(self) -> str:
        return self.plan.request.project


class Estimate(ScanValue):
    nanodollars: NonNegativeInt
    rate_revision: str
    basis: str


class Usage(BaseModel, frozen=True):
    prompt_tokens: NonNegativeInt
    completion_tokens: NonNegativeInt
    cached_tokens: NonNegativeInt | None = None
    cache_write_tokens: NonNegativeInt | None = None
    cache_write_12h_tokens: NonNegativeInt | None = None
    reasoning_tokens: NonNegativeInt | None = None
    estimate: Estimate | None = None


class Assumption(ScanValue):
    observation_id: Identifier
    section: int = Field(strict=True, gt=0)
    effect: Literal["higher-impact", "lower-impact", "uncertain"]


class Assumptions(ScanValue):
    links: tuple[Assumption, ...]

    def canonical(self, aliases: dict[str, str]) -> Self:
        # Duplicate observations share one report page. Keep conflicting impacts uncertain.
        merged: dict[tuple[str, int], Assumption] = {}
        for link in self.links:
            target = aliases.get(link.observation_id, link.observation_id)
            key = target, link.section
            effect = link.effect
            if key in merged and merged[key].effect != effect:
                effect = "uncertain"
            merged[key] = Assumption(
                observation_id=target, section=link.section, effect=effect
            )
        return type(self)(links=tuple(merged.values()))


type AttemptStage = Stage | Literal["assumptions", "cwe", "recheck"]


class Attempt(ScanValue):
    stage: AttemptStage
    usage: Usage | None = None
    turn_digest: str | None = Field(
        default=None, pattern="^[0-9a-f]{64}$", exclude_if=lambda v: v is None
    )
    http_attempts: tuple[HttpAttempt, ...] = Field(
        default=(), max_length=3, exclude_if=lambda v: not v
    )
    rejection: OutputRule | None = Field(default=None, exclude_if=lambda v: v is None)


class AttemptLog(ScanValue):
    simulated: bool
    attempts: tuple[Attempt, ...] = ()


class StageTiming(ScanValue):
    started_at: AwareDatetime
    finished_at: AwareDatetime | None = None


class ReaderUpdate(ScanValue):
    at: AwareDatetime
    focus: ReadingFocus | None
    excerpts: NonNegativeInt


class AssessmentProgress(ScanValue):
    delivered: NonNegativeInt
    skipped: NonNegativeInt
    pending: NonNegativeInt
    cited: NonNegativeInt
    notes: NonNegativeInt


class Execution(AttemptLog):
    job: ProjectJob
    input_ref: InputRef | None = Field(default=None, exclude_if=lambda v: v is None)
    assessment_progress: AssessmentProgress | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    reader_updates: tuple[ReaderUpdate, ...] = Field(
        default=(), max_length=3, exclude=True
    )
    reader_context: ReaderContext | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    stage_timings: dict[AttemptStage, StageTiming] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )
    assumptions: Assumptions | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    completed: int = 0
    interrupted: bool = Field(default=False, exclude_if=lambda v: not v)
    problem: str | None = None


async def execution(db: Database, ref: ScanRef) -> Execution | None:
    state = await db.hosted_runs.with_options(codec_options=_UTC).find_one(
        {"_id": ref.run_id},
        {"session": 0, "cwe": 0, "verification": 0},
    )
    return Execution.model_validate(_payload(state)) if state else None


# Repository identities for manual source approval.
# Application settings live in MongoDB and cannot extend these permissions.
CATALOG: dict[str, Pin] = {
    "hello-web": HELLO_WEB,
    "omlx-gateway": OMLX_GATEWAY,
    "eero-mcp": EERO_MCP,
    "soloid": SOLOID,
    "webgoat": WEBGOAT,
    "juice-shop": JUICE_SHOP,
}
