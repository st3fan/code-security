"""Immutable inputs, references and lifecycle rules for one scan."""

from datetime import datetime
from typing import Annotated, Literal, NamedTuple, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from pydantic.alias_generators import to_camel

type Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")]
type Outcome = Literal["complete", "partial", "failed", "skipped"]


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


class ScanConfig(ScanValue):
    scope: Literal["full", "changed"]
    provider: Identifier
    model: str = Field(pattern=r"^\S+$")


type HostedProvider = Literal["deepseek", "openai"]
type HostedModel = Literal["deepseek-flash", "gpt-6.2-sol"]
type HostedProtocol = Literal["responses", "beta-strict", "responses-strict"]


class ModelSelection(NamedTuple):
    provider: HostedProvider
    model: HostedModel
    protocol: HostedProtocol


DEEPSEEK_FLASH = ModelSelection("deepseek", "deepseek-flash", "beta-strict")
OPENAI_SOL = ModelSelection("openai", "gpt-6.2-sol", "responses-strict")


class ScanRequest(ScanValue):
    repository: Repository
    config: ScanConfig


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
    request: ScanRequest
    state: Literal["queued", "running"] | Outcome = "queued"
    requested_at: AwareDatetime
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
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
        or (scan.state == "running" and state in ("complete", "partial", "failed"))
    ):
        raise ValueError(f"Cannot transition from {scan.state} to {state}")
    return Scan(
        run_id=scan.run_id,
        request=scan.request,
        state=state,
        requested_at=scan.requested_at,
        started_at=at if state == "running" else scan.started_at,
        finished_at=None if state == "running" else at,
        documents=scan.documents,
    )


def interrupt(scan: Scan, at: datetime) -> Scan:
    """Close unfinished work according to what actually committed."""
    if scan.state == "queued":
        return transition(scan, "skipped", at)
    if scan.state == "running":
        return transition(scan, "partial" if scan.documents else "failed", at)
    return scan


def link_document(scan: Scan, document: DocumentRef) -> Scan:
    """Link a saved output once, even if its acknowledgment was lost."""
    if document in scan.documents:
        return scan
    if scan.state != "running":
        raise ValueError("Only a running scan can link new documents")
    return Scan(
        run_id=scan.run_id,
        request=scan.request,
        state=scan.state,
        requested_at=scan.requested_at,
        started_at=scan.started_at,
        documents=(*scan.documents, document),
    )
