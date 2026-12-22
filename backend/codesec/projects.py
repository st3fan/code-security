"""Local approvals. A queue message cannot select arbitrary files or a provider URL."""

from typing import Literal, Self

from pydantic import BaseModel, Field, NonNegativeInt, PositiveInt, model_validator

from codesec.domain import (
    Identifier,
    Repository,
    ScanConfig,
    ScanRef,
    ScanRequest,
    ScanValue,
)
from codesec.fixtures import REQUEST
from codesec.review import OutputRule
from codesec.snapshot import Pin
from codesec.storage import Database, _payload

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


class Excerpt(ScanValue):
    path: str
    start: PositiveInt
    end: PositiveInt


class Budget(ScanValue):
    requests: int = Field(ge=5, le=10)
    input_tokens: PositiveInt = Field(le=100_000)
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


class HostedPlan(ScanValue):
    pin: Pin
    provider: Literal["deepseek"]
    model: Literal["deepseek-flash"]
    excerpts: tuple[Excerpt, ...] = Field(min_length=1, max_length=32)
    budget: Budget

    @property
    def request(self) -> ScanRequest:
        return ScanRequest(
            repository=self.pin.repository,
            config=ScanConfig(scope="full", provider=self.provider, model=self.model),
        )

    @model_validator(mode="after")
    def reject_fixture(self) -> Self:
        if self.pin.repository.name.lower() == REQUEST.repository.name:
            raise ValueError("Cannot use the scripted fixture for hosted inference")
        return self


# Populated only after the operator chooses a pin, exact ranges and a budget.
HOSTED: dict[str, HostedPlan] = {}


type Stage = Literal["assess", "observe", "classify", "consolidate", "report"]
STAGES: tuple[Stage, ...] = ("assess", "observe", "classify", "consolidate", "report")


class Job(ScanValue):
    project: Identifier
    plan: HostedPlan


class Usage(BaseModel, frozen=True):
    prompt_tokens: NonNegativeInt
    completion_tokens: NonNegativeInt


class Attempt(ScanValue):
    stage: Stage
    usage: Usage | None = None
    rejection: OutputRule | None = Field(default=None, exclude_if=lambda v: v is None)


class Execution(ScanValue):
    job: Job
    simulated: bool
    attempts: tuple[Attempt, ...] = ()
    completed: int = 0
    problem: str | None = None


async def execution(db: Database, ref: ScanRef) -> Execution | None:
    state = await db.hosted_runs.find_one({"_id": ref.run_id}, {"checkpoint": 0})
    return Execution.model_validate(_payload(state)) if state else None


def projects() -> dict[str, str]:
    return {
        "orders": REQUEST.repository.name,
        "hello-web": HELLO_WEB.repository.name,
        "omlx-gateway": OMLX_GATEWAY.repository.name,
        **{key: plan.pin.repository.name for key, plan in HOSTED.items()},
    }
