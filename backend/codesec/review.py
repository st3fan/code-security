"""Immutable V4 proposals. A saved stage includes its validated inputs, not a chat."""

import graphlib
import json
from enum import StrEnum, auto
from typing import Annotated, Literal, Self, get_args

from pydantic import Field, PositiveInt, field_validator, model_validator

from codesec.domain import (
    Identifier,
    ProjectRequest,
    RepositoryName,
    Request,
    ScanRef,
    ScanValue,
    supported_model,
)
from codesec.inventory import PathRecord
from codesec.reader import ReadLog, Scope, Span, span_for
from codesec.snapshot import Pin

type Text = Annotated[str, Field(pattern=r"\S")]
type Chapter = Literal[
    "01-project-overview",
    "02-source-inventory",
    "03-security-architecture",
    "04-security-controls",
    "05-dependencies",
    "06-deployment",
    "07-test-coverage",
]
type Level = Literal["low", "medium", "high"]
type Severity = Literal["informational", "low", "medium", "high", "critical"]
type ObservationTag = Literal["security", "ci-cd", "test-coverage", "hardening"]


class OutputRule(StrEnum):
    """Persist the code independently of the wording sent to the model."""

    SCHEMA = auto()
    MULTIPLE_CALLS = auto()
    REPEATED_ID = auto()
    UNKNOWN_EVIDENCE = auto()
    DELIVERY = auto()
    SKIP = auto()
    COVERAGE = auto()
    RECONSIDER = auto()
    PAGE = auto()
    READING_ACTION = auto()
    NOTE_EDIT = auto()
    ASSESS_NEXT = auto()
    ASSESS_IDS = auto()
    ASSESS_QUESTION = auto()
    ASSESS_NOTES = auto()
    ASSESS_EDIT = auto()
    ASSESS_CHAPTERS = auto()
    ASSESS_SKIP = auto()
    REVIEW_DECISION = auto()
    EVIDENCE_PROGRESS = auto()
    DRAFT_PROGRESS = auto()
    CHOOSE_EVIDENCE = auto()
    CHAPTER_PROGRESS = auto()
    QUESTION_PROGRESS = auto()
    FIRST_NOTE = auto()
    REPORT_BATCH = auto()
    REPORT_LOOKUP = auto()  # Earlier attempts did not distinguish lookup errors.
    LOOKUP_EARLY = auto()
    LOOKUP_CHAINED = auto()
    LOOKUP_WITH_FINISH = auto()
    LOOKUP_UNKNOWN_ID = auto()
    LOOKUP_REPEATED_ID = auto()
    REPORT_PROGRESS = auto()
    SELECTION = auto()
    UNASSESSED = auto()
    CHAPTER_EVIDENCE = auto()
    MISSING_LIMITATION = auto()
    REGISTER = auto()
    PRIMARY_EVIDENCE = auto()
    RATINGS = auto()
    TARGET = auto()
    DUPLICATE = auto()
    CANONICAL = auto()
    GROUP = auto()
    RECOMMENDATIONS = auto()

    @property
    def feedback(self) -> str:
        return _FEEDBACK[self]


_FEEDBACK = {
    OutputRule.SCHEMA: "Return all required fields with the types in the output schema",
    OutputRule.MULTIPLE_CALLS: "All calls from this turn were discarded. Return exactly one tool call for this page",
    OutputRule.REPEATED_ID: "Repeated ID: use each ID only once in its list",
    OutputRule.UNKNOWN_EVIDENCE: "Use only supplied evidence IDs in each section",
    OutputRule.DELIVERY: "Cite only original excerpts delivered to assessment, including on this page. Open other IDs first",
    OutputRule.SKIP: "Skip pending IDs seen in the index. Use IDs or exact indexed paths in one repository, with a reason and a remaining unknown",
    OutputRule.COVERAGE: "Open an original from every readable scan repository and open or explicitly skip each remaining ID",
    OutputRule.RECONSIDER: "Resolve questions or turn them into limitations. Reconsider contradictions and omissions. Finish only on the last page with reconsidered true and no edits, or revise with a changed note",
    OutputRule.PAGE: "Request a valid page. Use more only when this view has remaining rows",
    OutputRule.READING_ACTION: "Choose an allowed action in the current phase and a listed repository, eligible range or known E ID",
    OutputRule.NOTE_EDIT: "Add with a null noteId or change an active note once. Cite previously delivered E IDs for statements",
    OutputRule.ASSESS_NEXT: 'Include next. Use {} for the index, an object with ids or view for another page, "more" to continue or null to request review',
    OutputRule.ASSESS_IDS: 'Set next.ids to an array of 1 to 256 distinct E ID strings from the index, for example ["E1"]',
    OutputRule.ASSESS_QUESTION: "Set question to null or nonblank text of at most 256 characters",
    OutputRule.ASSESS_NOTES: 'Use N ID strings such as "N1" for noteId and in the includeNotes and supersedes arrays',
    OutputRule.ASSESS_EDIT: "Return edits as an array. Each edit needs kind (strength, concern, limitation or question), statement and chapters. Use nonblank text of at most 2048 characters for statement and any limitation",
    OutputRule.ASSESS_CHAPTERS: "Give each edit a chapters array of 1 to 7 entries. Each needs a chapter name from the schema. Use arrays of E ID strings for supporting and conflicting",
    OutputRule.ASSESS_SKIP: "Return skips as an array. Each skip needs a positive integer repositoryId, either ids or paths, and nonblank reason and limitation text of at most 2048 characters each",
    OutputRule.REVIEW_DECISION: "Set decision to more, finish or revise. Use a boolean for reconsidered. Only revise allows edits",
    OutputRule.EVIDENCE_PROGRESS: "Select listed IDs to open in next.ids or explain a skip for a listed pending ID. If only skipped IDs are shown, reopen one to cover a missing primary repository",
    OutputRule.DRAFT_PROGRESS: "Cover a missing chapter or resolve an open question by noteId. Cite supporting E IDs for a strength or concern, or record a limitation stating what remains unknown. Keep completed chapters covered",
    OutputRule.CHOOSE_EVIDENCE: 'Set action to an object with ids (1 to 256 distinct delivered E IDs) to reread, "more" if the index has another page, or one edit that resolves target now',
    OutputRule.CHAPTER_PROGRESS: 'While more is true, return {"edits":[]}. On the last page add one edit for target.chapter with null noteId and empty supersedes. Cite supporting E IDs for a strength or concern, or record a limitation stating what remains unknown',
    OutputRule.QUESTION_PROGRESS: 'Return only edits for target.noteId, with supersedes empty. While more is true, send {"edits":[]} or update the question. On the last page replace it with one strength or concern citing supporting E IDs, or a limitation stating what remains unknown',
    OutputRule.FIRST_NOTE: "You have seen these originals at least twice. In edits, save a strength or concern with a supporting E ID, or a limitation stating what remains unknown. No finding is required",
    OutputRule.REPORT_BATCH: "Edit assigned IDs or revise prior decisions. Set finish false while more pages or later batches remain. The worker advances automatically",
    OutputRule.REPORT_LOOKUP: "Ask one specific question about distinct known IDs on the last work page, with finish false. A lookup cannot request another lookup",
    OutputRule.LOOKUP_EARLY: "More work pages remain. Set lookup to null and finish to false until more is false",
    OutputRule.LOOKUP_CHAINED: "This page already answers a lookup. Set lookup to null and decide from the supplied details on the last page",
    OutputRule.LOOKUP_WITH_FINISH: "A lookup cannot finish the stage. Set lookup to null to finish, or set finish to false to request missing details",
    OutputRule.LOOKUP_UNKNOWN_ID: "lookup.ids contains an unknown ID. Use only listed register IDs (REG) in observe or listed observation IDs (OBS) in later stages, or set lookup to null",
    OutputRule.LOOKUP_REPEATED_ID: "lookup.ids repeats an ID. List each ID only once or set lookup to null",
    OutputRule.REPORT_PROGRESS: "Resolve at least one assigned ID in edits. A reasoned exclusion counts in observation. Set finish true when the stage is complete. Include a summary in the final report",
    OutputRule.SELECTION: "Select known E IDs once each, with evidence from every readable scan repository",
    OutputRule.UNASSESSED: "An unassessed section needs a limitation, not claims",
    OutputRule.CHAPTER_EVIDENCE: "A concern cannot cite evidence outside its chapters",
    OutputRule.MISSING_LIMITATION: "An unsupported concern needs a limitation",
    OutputRule.REGISTER: "Every register entry needs a decision or exclusion, never both",
    OutputRule.PRIMARY_EVIDENCE: "Each decision needs a linked register entry citing scan evidence. Exclude unsupported entries",
    OutputRule.RATINGS: "Provide one rating per observation",
    OutputRule.TARGET: "Link distinct decisions once and avoid dependency cycles",
    OutputRule.DUPLICATE: "Use disjoint equivalence sets of known observations",
    OutputRule.CANONICAL: "Use canonical IDs on both sides of non-duplicate relationships",
    OutputRule.GROUP: (
        "Give every ID a primary group number from groupGoals (starting at 1) or "
        "null. Equivalent IDs must agree. List each goal once and assign at least "
        "two distinct decisions to it"
    ),
    OutputRule.RECOMMENDATIONS: "Give each canonical observation one action with a distinct priority",
}


class RejectedOutput(ValueError):
    def __init__(self, rule: OutputRule) -> None:
        super().__init__(rule.feedback)
        self.rule = rule


def _unique(ids: tuple[str, ...]) -> set[str]:
    unique = set(ids)
    if len(unique) != len(ids):
        raise RejectedOutput(OutputRule.REPEATED_ID)
    return unique


def check_json_keys(output: str) -> None:
    def distinct(pairs: list[tuple[str, object]]) -> dict[str, object]:
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise RejectedOutput(OutputRule.REPEATED_ID)
        return fields

    try:
        json.loads(output, object_pairs_hook=distinct)
    except json.JSONDecodeError:
        raise RejectedOutput(OutputRule.SCHEMA) from None


type Role = Literal["scan", "context"]


def project_scope(ref: ScanRef, request: ProjectRequest, pin: Pin, mode: Role) -> Scope:
    reader = f"project-{request.project_id}-{request.project_revision}-{request.plan_digest}-{mode}"
    return Scope(scan=ref, pin=pin, reader=reader)


class Origin(ScanValue):
    pin: Pin
    mode: Role
    span_id: Identifier
    end: PositiveInt
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    @classmethod
    def from_span(cls, pin: Pin, mode: Role, span: Span) -> Self:
        return cls(
            pin=pin, mode=mode, span_id=span.id, end=span.end, digest=span.digest
        )


class RepositoryCoverage(ScanValue):
    repository_id: PositiveInt
    repository: RepositoryName
    mode: Role
    pin: Pin | None
    excluded: tuple[PathRecord, ...]
    gaps: tuple[Text, ...]
    supplied: tuple[Identifier, ...]


class Evidence(ScanValue):
    id: Identifier
    path: Text
    line: PositiveInt
    excerpt: Text
    origin: Origin | None = Field(default=None, exclude_if=lambda v: v is None)


def check_project_evidence(
    ref: ScanRef,
    request: ProjectRequest,
    evidence: tuple[Evidence, ...],
    coverage: tuple[RepositoryCoverage, ...],
) -> None:
    # Check the saved receipts without requiring GitHub to reopen a sealed report.
    remaining = {e.id: e for e in evidence}
    if len({c.repository_id for c in coverage}) != len(coverage):
        raise ValueError("Duplicate repository in project coverage")
    for repo in coverage:
        pin = repo.pin
        if not pin:
            if repo.supplied or not repo.gaps:
                raise ValueError("Missing repository pin")
            continue
        if (
            pin.repository_id != repo.repository_id
            or pin.repository.name != repo.repository
        ):
            raise ValueError("Repository identity differs from coverage")
        scope = project_scope(ref, request, pin, repo.mode)
        excluded = {p.path for p in repo.excluded}
        for ordinal, key in enumerate(repo.supplied, 1):
            item = remaining.pop(key, None)
            if not item or not item.origin or item.path in excluded:
                raise ValueError("Expected a unique, eligible project citation")
            end = item.line + item.excerpt.count("\n")
            span = span_for(
                scope, ordinal, item.path, item.line, end, item.excerpt.encode()
            )
            if item.origin != Origin.from_span(pin, repo.mode, span):
                raise ValueError("Project citation differs from its supplied span")
    if remaining or not any(c.mode == "scan" and c.supplied for c in coverage):
        raise ValueError("Expected project coverage and primary evidence")


class Citation(ScanValue):
    id: Identifier
    span_id: Identifier
    extent: Literal["lines", "file"] = "lines"


class Provenance(ScanValue):
    reads: ReadLog
    citations: tuple[Citation, ...]
    assumptions: tuple[Text, ...]
    relevance: Literal["requires-human-review"] = "requires-human-review"


class ReviewInput(ScanValue):
    scan: ScanRef
    request: Request
    evidence: tuple[Evidence, ...]
    missing: tuple[Text, ...]
    knowledge_base: Literal["unavailable", "disabled"]
    prompt_revision: Literal["498377af4798a6e926aa5fb108fd5bed5c2db2e1"]
    schema_version: Literal[1, 2] = 1
    # Existing scripted manifests hash the JSON without this field.
    provenance: Provenance | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    coverage: tuple[RepositoryCoverage, ...] = Field(
        default=(), exclude_if=lambda v: not v
    )

    @model_validator(mode="after")
    def check_source(self) -> Self:
        config = self.request.config
        _unique(tuple(e.id for e in self.evidence))
        if isinstance(self.request, ProjectRequest):
            if (
                self.schema_version != 2
                or self.provenance
                or not self.coverage
                or not self.evidence
                or not supported_model(config.provider, config.model)
            ):
                raise ValueError("Expected project evidence and coverage")
            check_project_evidence(
                self.scan, self.request, self.evidence, self.coverage
            )
        elif (
            self.schema_version != 1
            or self.coverage
            or any(e.origin for e in self.evidence)
        ):
            raise ValueError("Unexpected project data in a single repository review")
        elif supported_model(config.provider, config.model) is not None:
            if (
                self.provenance is None
                or not self.evidence
                or self.provenance.reads.scope.scan != self.scan
                or self.provenance.reads.scope.pin.repository != self.request.repository
            ):
                raise ValueError("Hosted reviews need matching source reads")
        elif config.provider != "fixture" or config.model != "scripted":
            raise ValueError("Expected fixture/scripted or an approved hosted model")
        if not self.evidence and not self.missing:
            raise ValueError("Explain the missing evidence")
        return self


class Section(ScanValue):
    chapter: Chapter
    evidence_ids: tuple[Identifier, ...]
    strengths: tuple[Text, ...]
    limitations: tuple[Text, ...]


type Sections = Annotated[tuple[Section, ...], Field(min_length=7, max_length=7)]


class Concern(ScanValue):
    chapters: tuple[Chapter, ...] = Field(min_length=1)
    concern: Text
    evidence_ids: tuple[Identifier, ...]
    limitation: Text | None


class Strength(ScanValue):
    chapter: Chapter
    statement: Text
    evidence_ids: tuple[Identifier, ...] = Field(min_length=1)


class Limitation(ScanValue):
    chapter: Chapter
    reason: Text


class ChapterSupport(ScanValue):
    chapter: Chapter
    evidence_ids: tuple[Identifier, ...]


class ConcernDraft(ScanValue):
    concern: Text
    support: tuple[ChapterSupport, ...] = Field(min_length=1)
    limitation: Text | None


class AssessmentDraft(ScanValue):
    strengths: tuple[Strength, ...]
    limitations: tuple[Limitation, ...]
    concerns: tuple[ConcernDraft, ...]


class RegisterEntry(Concern):
    id: Identifier


class Omission(ScanValue):
    """Collected by the reader, explicitly left out of assessment."""

    repository_id: PositiveInt
    evidence_ids: tuple[Identifier, ...] = Field(min_length=1)
    reason: Text
    limitation: Text


class Assessment(ScanValue):
    source: ReviewInput
    sections: Sections
    register_entries: tuple[RegisterEntry, ...] = Field(alias="register")
    omissions: tuple[Omission, ...] = Field(default=(), exclude_if=lambda v: not v)

    @property
    def primary_entries(self) -> set[str]:
        primary = {
            e.id for e in self.source.evidence if e.origin and e.origin.mode == "scan"
        }
        return {
            r.id for r in self.register_entries if primary.intersection(r.evidence_ids)
        }

    @model_validator(mode="after")
    def check_evidence(self) -> Self:
        known = {e.id for e in self.source.evidence}
        if self.omissions:
            by_repo = {c.repository_id: set(c.supplied) for c in self.source.coverage}
            for skip in self.omissions:
                ids = _unique(skip.evidence_ids)
                if not ids <= known or not ids <= by_repo.get(
                    skip.repository_id, set()
                ):
                    raise RejectedOutput(OutputRule.SKIP)
                known -= ids
            if any(
                c.mode == "scan" and c.supplied and known.isdisjoint(c.supplied)
                for c in self.source.coverage
            ):
                raise RejectedOutput(OutputRule.COVERAGE)
        chapters = _unique(tuple(s.chapter for s in self.sections))
        for section in self.sections:
            if not _unique(section.evidence_ids) <= known:
                raise RejectedOutput(OutputRule.UNKNOWN_EVIDENCE)
            if not section.evidence_ids and (
                section.strengths or not section.limitations
            ):
                raise RejectedOutput(OutputRule.UNASSESSED)
        for index, entry in enumerate(self.register_entries, 1):
            if entry.id != f"REG-{index:03}" or not _unique(entry.chapters) <= chapters:
                raise ValueError("Invalid register ID or source chapter")
            cited = {
                e
                for s in self.sections
                if s.chapter in entry.chapters
                for e in s.evidence_ids
            }
            if not _unique(entry.evidence_ids) <= cited:
                raise RejectedOutput(OutputRule.CHAPTER_EVIDENCE)
            if not entry.evidence_ids and not entry.limitation:
                raise RejectedOutput(OutputRule.MISSING_LIMITATION)
        return self


def assemble_assessment(
    source: ReviewInput, draft: AssessmentDraft, *, omissions: tuple[Omission, ...] = ()
) -> Assessment:
    chapters: tuple[Chapter, ...] = get_args(Chapter.__value__)
    citations: dict[Chapter, dict[str, None]] = {c: {} for c in chapters}
    gaps: dict[Chapter, list[str]] = {c: [] for c in chapters}
    for strength in draft.strengths:
        _unique(strength.evidence_ids)
        citations[strength.chapter].update(dict.fromkeys(strength.evidence_ids))
    for gap in draft.limitations:
        gaps[gap.chapter].append(gap.reason)

    entries: list[RegisterEntry] = []
    for index, concern in enumerate(draft.concerns, 1):
        evidence: dict[str, None] = {}
        for support in concern.support:
            if not support.evidence_ids:
                if not concern.limitation:
                    raise RejectedOutput(OutputRule.MISSING_LIMITATION)
                gaps[support.chapter].append(concern.limitation)
            _unique(support.evidence_ids)
            refs = dict.fromkeys(support.evidence_ids)
            citations[support.chapter].update(refs)
            evidence.update(refs)
        entries.append(
            RegisterEntry(
                id=f"REG-{index:03}",
                concern=concern.concern,
                chapters=tuple(s.chapter for s in concern.support),
                evidence_ids=tuple(evidence),
                limitation=concern.limitation,
            )
        )
    return Assessment(
        source=source,
        sections=tuple(
            Section(
                chapter=c,
                evidence_ids=tuple(citations[c]),
                strengths=tuple(s.statement for s in draft.strengths if s.chapter == c),
                limitations=tuple(dict.fromkeys(gaps[c])),
            )
            for c in chapters
        ),
        register_entries=tuple(entries),
        omissions=omissions,
    )


class Decision(ScanValue):
    register_ids: tuple[Identifier, ...] = Field(min_length=1)
    title: Text
    expected: Text
    current: Text
    mitigations: tuple[Text, ...]
    applicability: Text
    deployment_dependent: bool | None
    limitations: tuple[Text, ...]
    recommendation: Text
    verification: Text


class Exclusion(ScanValue):
    register_id: Identifier
    disposition: Literal["insufficient-evidence", "out-of-scope"]
    rationale: Text
    follow_up: Text


class ObservationDraft(ScanValue):
    decisions: tuple[Decision, ...]
    exclusions: tuple[Exclusion, ...]


class Observation(Decision):
    id: Identifier


class Observations(ScanValue):
    assessment: Assessment
    items: tuple[Observation, ...]
    exclusions: tuple[Exclusion, ...]

    @property
    def by_register(self) -> dict[str, list[str]]:
        links: dict[str, list[str]] = {}
        for item in self.items:
            _unique(item.register_ids)
            for entry in item.register_ids:
                links.setdefault(entry, []).append(item.id)
        return links

    @model_validator(mode="after")
    def check_register(self) -> Self:
        known = {entry.id for entry in self.assessment.register_entries}
        excluded = _unique(tuple(e.register_id for e in self.exclusions))
        documented = self.by_register.keys()
        for index, item in enumerate(self.items, 1):
            if item.id != f"OBS-{index:03}":
                raise ValueError("Invalid observation ID")
        if documented & excluded or documented | excluded != known:
            raise RejectedOutput(OutputRule.REGISTER)
        if self.assessment.source.coverage:
            primary = self.assessment.primary_entries
            if any(primary.isdisjoint(item.register_ids) for item in self.items):
                raise RejectedOutput(OutputRule.PRIMARY_EVIDENCE)
        return self


class ObservationRef(ScanValue):
    observation_id: Identifier


class _Rating[S](ScanValue):
    type: Literal[
        "security-defect",
        "control-gap",
        "hardening-opportunity",
        "test-coverage-gap",
        "operational-improvement",
        "supply-chain-assurance",
        "documentation-gap",
        "architectural-consideration",
        "requires-human-review",
    ]
    area: Text
    severity: S
    confidence: Level
    engineering_value: Level
    effort: Literal["small", "medium", "large"]
    rationale: Text
    # Omit empty tags so older checkpoints and sealed report bytes round-trip.
    tags: tuple[ObservationTag, ...] = Field(
        default_factory=tuple, exclude_if=lambda tags: not tags
    )

    @field_validator("tags")
    @classmethod
    def distinct_tags(
        cls, tags: tuple[ObservationTag, ...]
    ) -> tuple[ObservationTag, ...]:
        if len(set(tags)) != len(tags):
            raise ValueError("Duplicate observation tag")
        return tags


# Keep the original schema and tool names for unmarked runs.
class RatingDraft(_Rating[Level | Literal["informational"]]):
    pass


class FiveLevelRatingDraft(_Rating[Severity]):
    pass


class _Classification[R: RatingDraft | FiveLevelRatingDraft](ScanValue):
    ratings: dict[str, R]

    def bind(self, observations: Observations) -> Classified:
        if self.ratings.keys() != {item.id for item in observations.items}:
            raise RejectedOutput(OutputRule.RATINGS)
        return Classified(
            observations=observations,
            ratings=tuple(
                Rating(observation_id=item.id, **self.ratings[item.id].model_dump())
                for item in observations.items
            ),
        )


class ClassificationDraft(_Classification[RatingDraft]):
    pass


class FiveLevelClassificationDraft(_Classification[FiveLevelRatingDraft]):
    pass


class Rating(FiveLevelRatingDraft, ObservationRef):
    """Keep observationId first for existing report manifests."""


class Classified(ScanValue):
    ratings: tuple[Rating, ...]
    observations: Observations

    @model_validator(mode="after")
    def check_set(self) -> Self:
        if (
            self.observations.assessment.source.request.config.severity_scale
            == "four-level"
            and any(r.severity == "critical" for r in self.ratings)
        ):
            raise ValueError("Critical is outside the approved severity scale")
        if _unique(tuple(r.observation_id for r in self.ratings)) != {
            item.id for item in self.observations.items
        }:
            raise RejectedOutput(OutputRule.RATINGS)
        return self


class Relationship(ScanValue):
    kind: Literal["duplicate-of", "related", "depends-on"]
    source: Identifier
    target: Identifier
    rationale: Text


class GroupProposal(ScanValue):
    goal: Text
    members: tuple[Identifier, ...] = Field(min_length=2)


class ConsolidationProposal(ScanValue):
    relationships: tuple[Relationship, ...]
    groups: tuple[GroupProposal, ...]


class Equivalence(ScanValue):
    members: tuple[Identifier, ...] = Field(min_length=2)
    rationale: Text


class Link(ScanValue):
    kind: Literal["related", "depends-on"]
    source: Identifier
    target: Identifier
    rationale: Text


class ConsolidationDraft(ScanValue):
    equivalents: tuple[Equivalence, ...]
    group_goals: tuple[Text, ...]
    assignments: dict[str, Annotated[int, Field(strict=True, gt=0)] | None]
    relationships: tuple[Link, ...]

    def bind(self, classified: Classified) -> Consolidated:
        order = {item.id: i for i, item in enumerate(classified.observations.items)}
        representatives = {key: key for key in order}
        assigned: set[str] = set()
        links: list[Relationship] = []
        for equivalent in self.equivalents:
            members = _unique(equivalent.members)
            if members & assigned or not members <= order.keys():
                raise RejectedOutput(OutputRule.DUPLICATE)
            assigned.update(members)
            first, *aliases = sorted(members, key=order.__getitem__)
            for alias in aliases:
                representatives[alias] = first
                links.append(
                    Relationship(
                        kind="duplicate-of",
                        source=alias,
                        target=first,
                        rationale=equivalent.rationale,
                    )
                )

        seen: set[tuple[str, str, str]] = set()
        dependencies = graphlib.TopologicalSorter[str]()
        for link in self.relationships:
            if link.source not in order or link.target not in order:
                raise RejectedOutput(OutputRule.TARGET)
            source, target = representatives[link.source], representatives[link.target]
            if link.kind == "related" and order[source] > order[target]:
                source, target = target, source
            edge = (link.kind, source, target)
            if source == target or edge in seen:
                raise RejectedOutput(OutputRule.TARGET)
            seen.add(edge)
            if link.kind == "depends-on":
                dependencies.add(source, target)
            links.append(
                Relationship(
                    kind=link.kind,
                    source=source,
                    target=target,
                    rationale=link.rationale,
                )
            )
        try:
            dependencies.prepare()
        except graphlib.CycleError:
            raise RejectedOutput(OutputRule.TARGET) from None

        # Draft numbers refer to goals. Observation order determines published IDs.
        goals = dict(enumerate(self.group_goals, 1))
        if (
            len(set(self.group_goals)) != len(goals)
            or self.assignments.keys() != order.keys()
        ):
            raise RejectedOutput(OutputRule.GROUP)
        groups: dict[int, list[str]] = {}
        for key, representative in representatives.items():
            number = self.assignments[key]
            if number != self.assignments[representative]:
                raise RejectedOutput(OutputRule.GROUP)
            if key == representative and number is not None:
                groups.setdefault(number, []).append(key)
        if groups.keys() != goals.keys() or any(
            len(members) < 2 for members in groups.values()
        ):
            raise RejectedOutput(OutputRule.GROUP)
        return Consolidated(
            classified=classified,
            proposal=ConsolidationProposal(
                relationships=tuple(links),
                groups=tuple(
                    GroupProposal(goal=goals[number], members=tuple(members))
                    for number, members in groups.items()
                ),
            ),
        )


class Consolidated(ScanValue):
    classified: Classified
    proposal: ConsolidationProposal

    @property
    def aliases(self) -> dict[str, str]:
        return {
            r.source: r.target
            for r in self.proposal.relationships
            if r.kind == "duplicate-of"
        }

    @model_validator(mode="after")
    def check_targets(self) -> Self:
        order = {
            item.id: i for i, item in enumerate(self.classified.observations.items)
        }
        aliases = self.aliases
        canonical = order.keys() - aliases.keys()
        seen: set[str] = set()
        for link in self.proposal.relationships:
            if (
                link.target not in canonical
                or link.source not in order
                or link.source == link.target
            ):
                raise RejectedOutput(OutputRule.TARGET)
            if link.kind == "duplicate-of":
                if link.source in seen or order[link.source] < order[link.target]:
                    raise RejectedOutput(OutputRule.DUPLICATE)
                seen.add(link.source)
            elif link.source not in canonical:
                raise RejectedOutput(OutputRule.CANONICAL)
        grouped: set[str] = set()
        for group in self.proposal.groups:
            members = _unique(group.members)
            if not members <= canonical or members & grouped:
                raise RejectedOutput(OutputRule.GROUP)
            grouped.update(members)
        return self


class CanonicalSet(ScanValue):
    assessment: Assessment
    exclusions: tuple[Exclusion, ...]
    items: tuple[Observation, ...]
    ratings: tuple[Rating, ...]
    groups: tuple[GroupProposal, ...]
    relationships: tuple[Relationship, ...]


def canonical_set(stage: Consolidated) -> CanonicalSet:
    observations = stage.classified.observations
    aliases = stage.aliases
    ratings = {r.observation_id: r for r in stage.classified.ratings}
    canonical: dict[str, Observation] = {}
    for item in observations.items:
        if item.id not in aliases:
            canonical[item.id] = item
            continue
        original = canonical[aliases[item.id]]
        rating = ratings[original.id]
        tags = tuple(dict.fromkeys(rating.tags + ratings.pop(item.id).tags))
        ratings[original.id] = rating.model_copy(update={"tags": tags})
        canonical[original.id] = Observation(
            **original.model_dump(
                exclude={"register_ids", "limitations", "mitigations"}
            ),
            register_ids=tuple(
                dict.fromkeys(original.register_ids + item.register_ids)
            ),
            limitations=tuple(dict.fromkeys(original.limitations + item.limitations)),
            mitigations=tuple(dict.fromkeys(original.mitigations + item.mitigations)),
        )
    return CanonicalSet(
        assessment=observations.assessment,
        exclusions=observations.exclusions,
        items=tuple(canonical.values()),
        ratings=tuple(ratings.values()),
        groups=stage.proposal.groups,
        relationships=tuple(
            r for r in stage.proposal.relationships if r.kind != "duplicate-of"
        ),
    )


class Action(ScanValue):
    next_step: Text
    benefit: Text
    priority_reason: Text


class ActionDraft(Action):
    priority: int = Field(strict=True, gt=0)


class Recommendation(Action, ObservationRef):
    """Published priority is the position in the ordered backlog."""


class ReportDraft(ScanValue):
    summary: Text
    recommendations: dict[str, ActionDraft]

    def bind(self, consolidated: Consolidated) -> ReportProposal:
        actions = self.recommendations
        ids = {item.id for item in consolidated.classified.observations.items}
        if actions.keys() != ids - consolidated.aliases.keys() or len(
            {action.priority for action in actions.values()}
        ) != len(actions):
            raise RejectedOutput(OutputRule.RECOMMENDATIONS)
        return ReportProposal(
            consolidated=consolidated,
            summary=self.summary,
            recommendations=tuple(
                Recommendation(
                    observation_id=key, **action.model_dump(exclude={"priority"})
                )
                for key, action in sorted(
                    actions.items(), key=lambda pair: pair[1].priority
                )
            ),
        )


class ReportProposal(ScanValue):
    summary: Text
    recommendations: tuple[Recommendation, ...]
    consolidated: Consolidated

    @model_validator(mode="after")
    def check_recommendations(self) -> Self:
        known = {r.observation_id for r in self.consolidated.classified.ratings}
        if (
            _unique(tuple(r.observation_id for r in self.recommendations))
            != known - self.consolidated.aliases.keys()
        ):
            raise RejectedOutput(OutputRule.RECOMMENDATIONS)
        return self
