"""Immutable inputs, references and lifecycle rules for one scan."""

from datetime import datetime
from typing import Annotated, Literal, NamedTuple, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    field_validator,
    model_validator,
)
from pydantic.alias_generators import to_camel

type Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")]
type Outcome = Literal["complete", "failed", "skipped"]


class ScanValue(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        alias_generator=to_camel,
        validate_by_name=True,
        serialize_by_alias=True,
    )


type RepositoryName = Annotated[
    str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9-]*/\.*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$")
]
type GitId = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]


class Repository(ScanValue):
    name: RepositoryName
    commit: GitId


# Unmarked plans and requests must still serialize to their original sealed bytes.
SeverityScale = Annotated[
    Literal["four-level", "five-level"], Field(exclude_if=lambda v: v == "four-level")
]
CURRENT_SEVERITY_SCALE: SeverityScale = "five-level"
ReasoningEffort = Annotated[
    Literal["low", "medium", "high", "xhigh", "max"] | None,
    Field(exclude_if=lambda v: v is None),
]
_ALL_LEVELS = ("low", "medium", "high", "xhigh", "max")
REASONING_LEVELS: dict[str, dict[str, tuple[str, ...]]] = {
    "openai": {"gpt-6.2-sol": _ALL_LEVELS},
    "kimi": {
        "kimi-k3": ("low", "high", "max"),
        "kimi-k3.1-pro": ("low", "high", "max"),
        "kimi-k3.2-flash": _ALL_LEVELS,
    },
}


class ScanConfig(ScanValue):
    scope: Literal["full", "changed"]
    provider: Identifier
    model: str = Field(pattern=r"^\S+$")
    severity_scale: SeverityScale = "four-level"
    reasoning_effort: ReasoningEffort = None

    @model_validator(mode="after")
    def check_effort(self) -> Self:
        if self.reasoning_effort and self.reasoning_effort not in REASONING_LEVELS.get(
            self.provider, {}
        ).get(self.model, ()):
            raise ValueError("Unsupported reasoning effort for this model")
        return self


type HostedProvider = Literal["deepseek", "openai", "kimi", "homelab", "xai"]
type HostedModel = Annotated[str, Field(pattern=r"^[^\s\p{Cc}]+$", max_length=512)]
type HostedProtocol = Literal[
    "responses", "beta-strict", "responses-strict", "chat-strict"
]


class ProviderTarget(ScanValue):
    endpoint: str
    token_env: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

    @field_validator("endpoint")
    @classmethod
    def base_url(cls, value: str) -> str:
        url = HttpUrl(value)
        if (
            url.scheme != "https"
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise ValueError(
                "Use an HTTPS base URL without credentials, query or fragment"
            )
        return str(url).rstrip("/")


# Legacy CLI plans predate saved provider targets.
LEGACY_TARGETS: dict[str, ProviderTarget] = {
    "openai": ProviderTarget(
        endpoint="https://api.openai.com/v1", token_env="LLM_API_KEY_OPENAI"
    ),
    "deepseek": ProviderTarget(
        endpoint="https://api.deepseek.com", token_env="LLM_API_KEY_DEEPSEEK"
    ),
}


class ModelSelection(NamedTuple):
    provider: HostedProvider
    model: HostedModel
    protocol: HostedProtocol


DEEPSEEK_FLASH = ModelSelection("deepseek", "deepseek-flash", "beta-strict")
DEEPSEEK_PRO = ModelSelection("deepseek", "deepseek-v4-pro", "beta-strict")
OPENAI_SOL = ModelSelection("openai", "gpt-6.2-sol", "responses-strict")
XAI = ModelSelection("xai", "grok-4.7", "chat-strict")


def supported_model(provider: str, model: str) -> ModelSelection | None:
    if provider == "homelab":
        return ModelSelection("homelab", model, "chat-strict")
    if provider == "kimi" and model in ("kimi-k3", "kimi-k3.1-pro", "kimi-k3.2-flash"):
        return ModelSelection("kimi", model, "chat-strict")
    for selection in (OPENAI_SOL, DEEPSEEK_FLASH, DEEPSEEK_PRO, XAI):
        if (provider, model) == (selection.provider, selection.model):
            return selection
    return None


class ScanRequest(ScanValue):
    repository: Repository
    config: ScanConfig


class ProjectRequest(ScanValue):
    version: Literal[2]
    project_id: str = Field(pattern=r"^[0-9a-f]{24}$")
    project: Identifier
    project_revision: int = Field(gt=0)
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    config: ScanConfig


type Request = ScanRequest | ProjectRequest


class ScanRef(ScanValue):
    run_id: Identifier


class DocumentRef(ScanValue):
    run_id: Identifier
    key: Identifier
    document_id: Identifier


class ScanDocument(ScanValue):
    ref: DocumentRef
    entries: tuple[str, ...]


class Scan(ScanValue):
    run_id: Identifier
    kind: Literal["scan"] = "scan"
    request: Request
    # Historical records retain their original state, including on retry.
    state: Literal["queued", "running", "partial"] | Outcome = "queued"
    requested_at: AwareDatetime
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    cancel_requested_at: AwareDatetime | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    documents: tuple[DocumentRef, ...] = ()

    @model_validator(mode="after")
    def check_state(self) -> Self:
        if self.state in ("queued", "skipped"):
            if self.started_at is not None or self.documents:
                raise ValueError(
                    "An unstarted scan cannot have a start time or documents"
                )
        elif self.started_at is None or self.started_at < self.requested_at:
            raise ValueError("A scan must start at or after its request time")

        if self.state in ("queued", "running"):
            if self.finished_at is not None:
                raise ValueError("An unfinished scan cannot have a finish time")
        elif self.finished_at is None or self.finished_at < (
            self.started_at or self.requested_at
        ):
            raise ValueError("A scan cannot finish before it starts")

        if self.state in ("complete", "partial") and not self.documents:
            raise ValueError("A complete or partial scan must link to its output")
        if self.cancel_requested_at and self.state not in (
            "running",
            "failed",
            "skipped",
        ):
            raise ValueError("A cancelled scan cannot be queued or published")
        return self

    @model_validator(mode="after")
    def check_links(self) -> Self:
        if any(ref.run_id != self.run_id for ref in self.documents):
            raise ValueError("Document belongs to another scan")
        if len({ref.key for ref in self.documents}) != len(self.documents):
            raise ValueError("Conflicting document key")
        if len({ref.document_id for ref in self.documents}) != len(self.documents):
            raise ValueError("Conflicting document ID")
        return self

    @property
    def ref(self) -> ScanRef:
        return ScanRef(run_id=self.run_id)


def transition(scan: Scan, state: Literal["running"] | Outcome, at: datetime) -> Scan:
    """Start or skip a queued scan, or finish a running scan."""
    if not (
        (scan.state == "queued" and state in ("running", "skipped"))
        or (scan.state == "running" and state in ("complete", "failed"))
    ):
        raise ValueError(f"Cannot transition from {scan.state} to {state}")
    return Scan(
        run_id=scan.run_id,
        request=scan.request,
        state=state,
        requested_at=scan.requested_at,
        started_at=at if state == "running" else scan.started_at,
        finished_at=None if state == "running" else at,
        cancel_requested_at=scan.cancel_requested_at,
        documents=scan.documents,
    )


def interrupt(scan: Scan, at: datetime) -> Scan:
    """Close unfinished work according to what actually committed."""
    if scan.state == "queued":
        return transition(scan, "skipped", at)
    if scan.state == "running":
        return transition(scan, "failed", at)
    return scan


def link_document(scan: Scan, document: DocumentRef) -> Scan:
    """Link a saved output once, even if its acknowledgment was lost."""
    if document in scan.documents:
        return scan
    if scan.state != "running":
        raise ValueError("Only a running scan can link new documents")
    if scan.cancel_requested_at:
        raise ValueError("Cannot add documents after cancellation")
    return Scan(
        run_id=scan.run_id,
        request=scan.request,
        state=scan.state,
        requested_at=scan.requested_at,
        started_at=scan.started_at,
        documents=(*scan.documents, document),
    )
