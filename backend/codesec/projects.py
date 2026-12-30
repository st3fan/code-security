"""Local approvals. A queue message cannot select arbitrary files or a provider URL."""

import os
from typing import ClassVar, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    NonNegativeInt,
    PositiveInt,
    model_validator,
)

from codesec.domain import (
    CURRENT_SEVERITY_SCALE,
    DEEPSEEK_FLASH,
    OPENAI_SOL,
    TRUSTED_TARGETS,
    HostedModel,
    HostedProtocol,
    HostedProvider,
    Identifier,
    ModelSelection,
    ProjectRequest,
    ProviderTarget,
    ReasoningEffort,
    Repository,
    ScanConfig,
    ScanRef,
    ScanRequest,
    ScanValue,
    SeverityScale,
    supported_model,
)
from codesec.file_rules import FileRules
from codesec.fixtures import REQUEST
from codesec.inventory import Inventory, inventory
from codesec.provider_http import HttpAttempt
from codesec.reader import DEFAULT_LIMITS, lines, source_files
from codesec.review import OutputRule
from codesec.review_contract import EngineRoute, ReadingFocus, Stage
from codesec.review_inputs import InputRef
from codesec.reviewer_v1.reading import MAX_TURNS, ReadingIssue
from codesec.reviewer_v2.conversation import (
    ROUTE,
    SAMPLED_ROUTE,
    Policy,
    ReadingProgress,
    policy_for,
)
from codesec.reviewer_v4 import ROUTE as V4
from codesec.reviewer_v4.context import Context, ReaderContext
from codesec.reviewer_v5 import ROUTE as V5
from codesec.snapshot import MAX_READS, MAX_TREE_ENTRIES, Pin, Snapshot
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


class Excerpt(ScanValue):
    path: str
    start: PositiveInt
    end: PositiveInt


class Budget(ScanValue):
    requests: int = Field(ge=5, le=10)
    input_tokens: PositiveInt = Field(le=262_144)
    output_tokens: PositiveInt = Field(le=8192)
    seconds: PositiveInt = Field(le=1800)
    # Operator-supplied upper price for either token direction, in $0.001/M tokens.
    nanodollars_per_token: PositiveInt | None = None
    max_microusd: PositiveInt | None = None

    @model_validator(mode="after")
    def check_cost(self) -> Self:
        if self.max_microusd is None:
            return self
        if self.nanodollars_per_token is None:
            raise ValueError("A spend ceiling requires a token price")
        tokens = self.requests * (self.input_tokens + self.output_tokens)
        if tokens * self.nanodollars_per_token > self.max_microusd * 1000:
            raise ValueError("Worst-case token reservations exceed the spend ceiling")
        return self


type ReviewBudget = Budget | Literal["development"]


def reading_policy(
    engine: EngineRoute | None, selection: ModelSelection, budget: ReviewBudget
) -> Policy | None:
    if engine is None or engine not in (ROUTE, SAMPLED_ROUTE):
        return None
    config = ScanConfig(
        scope="full", provider=selection.provider, model=selection.model
    )
    if budget == "development":
        return policy_for(config, route=engine)
    return policy_for(
        config, route=engine, requests=budget.requests, input_tokens=budget.input_tokens
    )


class ProviderFailure(Exception):
    pass


def development_model() -> ModelSelection:
    provider = os.getenv("LLM_PROVIDER", "OPENAI")
    match provider:
        case "OPENAI":
            selection = OPENAI_SOL
        case "DEEPSEEK":
            selection = DEEPSEEK_FLASH
        case _:
            raise ProviderFailure("Expected LLM_PROVIDER=OPENAI or DEEPSEEK")
    if os.getenv(f"LLM_MODEL_{provider}", selection.model) != selection.model:
        raise ProviderFailure("Hosted model configuration mismatch")
    return selection


class CweModel(ScanValue):
    """Read historical plans without changing their serialized approval digest."""

    preference_revision: Identifier
    provider_id: Identifier
    provider_revision: Identifier
    selection: ModelSelection
    target: ProviderTarget


class HostedPlan(ScanValue):
    pin: Pin
    severity_scale: SeverityScale = "four-level"
    cwe_mcp_endpoint: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_version: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_model: CweModel | None = Field(default=None, exclude_if=lambda v: v is None)
    # Missing only on the original five-stage wire format.
    engine: EngineRoute | None = Field(default=None, exclude_if=lambda v: v is None)
    policy: Policy | None = Field(default=None, exclude_if=lambda v: v is None)
    provider: HostedProvider
    model: HostedModel
    reasoning_effort: ReasoningEffort = None
    # Catalog plans freeze the trusted destination. Older CLI plans use local settings.
    target: ProviderTarget | None = Field(default=None, exclude_if=lambda v: v is None)
    # Saved and queued plans without a protocol predate strict tool calling.
    protocol: HostedProtocol = Field(
        default="responses", exclude_if=lambda value: value == "responses"
    )
    excerpts: tuple[Excerpt, ...] = Field(min_length=1, max_length=MAX_TREE_ENTRIES)
    whole_repository_digest: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", exclude_if=lambda value: value is None
    )
    rules: FileRules = Field(default=FileRules(), exclude_if=FileRules.empty)
    filtered_count: NonNegativeInt = Field(default=0, exclude_if=lambda n: n == 0)
    budget: ReviewBudget

    @property
    def stages(self) -> tuple[Stage, ...]:
        return self.engine.stages if self.engine else STAGES

    @property
    def reading_turns(self) -> int:
        if self.budget == "development":
            return MAX_TURNS
        return min(MAX_TURNS, self.budget.requests - len(self.stages) + 1)

    @property
    def selection(self) -> ModelSelection:
        return ModelSelection(self.provider, self.model, self.protocol)

    def check_selection(self) -> None:
        if self.target is None and self.selection != development_model():
            raise ProviderFailure(
                "Model selection changed. Review requires its original worker"
            )

    @property
    def request(self) -> ScanRequest:
        return ScanRequest(
            repository=self.pin.repository,
            config=ScanConfig(
                scope="full",
                provider=self.provider,
                model=self.model,
                reasoning_effort=self.reasoning_effort,
                severity_scale=self.severity_scale,
            ),
        )

    @model_validator(mode="after")
    def check_approval(self) -> Self:
        if self.cwe_mcp_endpoint is not None and (
            self.cwe_version or self.target is None or self.budget != "development"
        ):
            raise ValueError("CWE MCP requires a manual development plan")
        if self.cwe_model is not None and (
            not self.cwe_version or self.target is None or self.budget != "development"
        ):
            raise ValueError(
                "Dedicated CWE classification requires a manual development plan"
            )
        if not self.rules.empty() or self.filtered_count:
            if self.whole_repository_digest is None:
                raise ValueError("File rules require a whole-repository approval")
            if any(not self.rules.selects(e.path) for e in self.excerpts):
                raise ValueError("Approved excerpt outside the file rules")
        if "read" in self.stages and self.whole_repository_digest is None:
            raise ValueError("Interactive reading requires a whole-repository approval")
        if self.engine != ROUTE and len(self.excerpts) > MAX_READS:
            raise ValueError("Too many excerpts for a first-batch approval")
        if self.engine in (ROUTE, SAMPLED_ROUTE) and self.budget != "development":
            if self.budget.requests < len(self.stages) + 2:
                raise ValueError(
                    "Reserve a read, reconsideration and finish before assessment"
                )
        elif "read" in self.stages and self.reading_turns < 2:
            raise ValueError("Reserve at least one read and a finish before assessment")
        if self.target is not None:
            if self.target != TRUSTED_TARGETS[
                self.provider
            ] or self.selection != supported_model(self.provider, self.model):
                raise ValueError("Unapproved provider target or model combination")
        elif self.selection not in (
            OPENAI_SOL,
            DEEPSEEK_FLASH,
            DEEPSEEK_FLASH._replace(protocol="responses"),
        ):
            raise ValueError("Invalid provider, model or protocol combination")
        if self.pin.repository.name.lower() == REQUEST.repository.name:
            raise ValueError("Cannot use the scripted fixture for hosted inference")
        if (
            self.whole_repository_digest is None
            and len(self.excerpts) > DEFAULT_LIMITS.calls
        ):
            raise ValueError("Too many manual excerpts")
        return self


def whole_excerpts(source: Snapshot, files: Inventory) -> tuple[Excerpt, ...]:
    eligible = source_files(source, files)
    excerpts = tuple(
        Excerpt(path=path, start=1, end=len(lines(data)))
        for path, data in sorted(eligible.items())
        if data.decode().strip()
    )
    if not excerpts:
        raise ValueError("No nonblank source evidence")
    return excerpts


def whole_repository_plan(
    source: Snapshot,
    budget: ReviewBudget,
    *,
    engine: EngineRoute | None = ROUTE,
    selection: ModelSelection | None = None,
    target: ProviderTarget | None = None,
    reasoning_effort: ReasoningEffort = None,
    severity_scale: SeverityScale = CURRENT_SEVERITY_SCALE,
    cwe_mcp_endpoint: str | None = None,
    cwe_version: str | None = None,
    cwe_model: CweModel | None = None,
) -> HostedPlan:
    """Freeze exact ranges and the entire inventory, including gaps, for approval."""
    if engine == ROUTE:
        source.require_complete()
    elif source.resumed:
        raise ValueError("Hosted workers can only reproduce the first snapshot batch")
    selection = selection or development_model()
    files = inventory(source)
    return HostedPlan(
        pin=source.pin,
        severity_scale=severity_scale,
        cwe_mcp_endpoint=cwe_mcp_endpoint,
        cwe_version=cwe_version,
        cwe_model=cwe_model,
        engine=engine,
        policy=reading_policy(engine, selection, budget),
        provider=selection.provider,
        model=selection.model,
        reasoning_effort=reasoning_effort,
        protocol=selection.protocol,
        target=target,
        excerpts=whole_excerpts(source, files),
        whole_repository_digest=files.digest,
        rules=files.rules,
        filtered_count=sum(item.disposition == "filtered" for item in files.files),
        budget=budget,
    )


# Populated only after the operator chooses a pin, exact ranges and budget mode.
HOSTED: dict[str, HostedPlan] = {}


STAGES: tuple[Stage, ...] = ("assess", "observe", "classify", "consolidate", "report")


class Job(ScanValue):
    project: Identifier
    plan: HostedPlan


class CombinedPlan(ScanValue):
    context: Context | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_mcp_endpoint: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_version: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cwe_model: CweModel | None = Field(default=None, exclude_if=lambda v: v is None)
    request: ProjectRequest
    engine: EngineRoute
    policy: Policy | None = Field(default=None, exclude_if=lambda v: v is None)
    selection: ModelSelection
    target: ProviderTarget
    budget: ClassVar[Literal["development"]] = "development"
    reading_turns: ClassVar[int] = MAX_TURNS

    @model_validator(mode="after")
    def check_cwe(self) -> Self:
        if (self.engine in (V4, V5)) != (self.context is not None):
            raise ValueError("Only Conversational V4 and V5 require a context profile")
        if self.cwe_mcp_endpoint is not None and self.cwe_version is not None:
            raise ValueError("Cannot combine legacy CWE classification with MCP")
        if self.cwe_model is not None and not self.cwe_version:
            raise ValueError("Dedicated CWE classification requires a catalog version")
        return self

    @property
    def stages(self) -> tuple[Stage, ...]:
        return self.engine.stages

    def check_selection(self) -> None:
        config = self.request.config
        if (
            self.selection != supported_model(config.provider, config.model)
            or self.target != TRUSTED_TARGETS[self.selection.provider]
        ):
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
    reading_issue: ReadingIssue | None = Field(
        default=None, exclude_if=lambda v: v is None
    )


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
    job: Job | ProjectJob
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
    reading: ReadingProgress | None = Field(
        default=None, exclude_if=lambda v: v is None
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
        {"checkpoint": 0, "session": 0, "cwe": 0, "verification": 0},
    )
    return Execution.model_validate(_payload(state)) if state else None


# Original repository identities for legacy history and manual source approval.
# Application settings live in MongoDB and cannot extend these permissions.
CATALOG: dict[str, Pin] = {
    "hello-web": HELLO_WEB,
    "omlx-gateway": OMLX_GATEWAY,
    "eero-mcp": EERO_MCP,
    "soloid": SOLOID,
    "webgoat": WEBGOAT,
    "juice-shop": JUICE_SHOP,
}
