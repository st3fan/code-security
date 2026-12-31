"""V4 stage 6. Reconcile structured inputs without inference or storage."""

from collections import Counter
from graphlib import CycleError, TopologicalSorter
from typing import Literal

from pydantic import Field

from codesec.cwe_result import CweResult
from codesec.domain import DocumentRef, Request, ScanRef, ScanValue
from codesec.review import (
    Assessment,
    Chapter,
    Exclusion,
    GroupProposal,
    Observation,
    Omission,
    Rating,
    Recommendation,
    RegisterEntry,
    Relationship,
    ReportProposal,
    ReviewInput,
    Section,
    canonical_set,
)


class Register(ScanValue):
    source: ReviewInput
    entries: tuple[RegisterEntry, ...]
    omissions: tuple[Omission, ...] = Field(default=(), exclude_if=lambda v: not v)


class Progress(ScanValue):
    request: Request
    prompt_revision: str
    knowledge_base: str
    stage: Literal["reconciled"]
    outcome: Literal["complete", "partial", "failed"]
    unassessed: tuple[Chapter, ...]
    missing: tuple[str, ...]
    next_step: str | None
    omissions: tuple[Omission, ...] = Field(default=(), exclude_if=lambda v: not v)


class Backlog(ScanValue):
    recommendations: tuple[Recommendation, ...]


class Bucket(ScanValue):
    dimension: str
    label: str
    count: int


class Summary(ScanValue):
    summary: str
    observations: int
    groups: int
    duplicates: int
    breakdown: tuple[Bucket, ...]


class Group(GroupProposal):
    id: str


class Groups(ScanValue):
    groups: tuple[Group, ...]
    ungrouped: tuple[str, ...]


class Item(ScanValue):
    observation: Observation
    rating: Rating
    group_id: str | None
    related: tuple[str, ...]
    depends_on: tuple[str, ...]
    cwe: CweResult | None = Field(default=None, exclude_if=lambda value: value is None)


class Index(ScanValue):
    items: tuple[Item, ...]
    relationships: tuple[Relationship, ...]


class Disposition(ScanValue):
    register_id: str
    disposition: Literal[
        "documented", "merged", "insufficient-evidence", "out-of-scope"
    ]
    observation_ids: tuple[str, ...]
    rationale: str
    follow_up: str | None


class Reconciliation(ScanValue):
    rows: tuple[Disposition, ...]


class Check(ScanValue):
    category: Literal["structure", "integrity", "completeness"]
    result: Literal["pass", "fail", "unchecked"]
    method: str
    checked: int
    problems: tuple[str, ...] = ()


class Validation(ScanValue):
    checks: tuple[Check, ...]

    def require_pass(self) -> None:
        if tuple(c.category for c in self.checks) != (
            "structure",
            "integrity",
            "completeness",
        ):
            raise ValueError("Missing or repeated report check")
        for check in self.checks:
            if check.result != "pass":
                raise ValueError(f"{check.category} {check.result}: {check.problems}")


type Content = (
    Section
    | Register
    | Progress
    | Backlog
    | Summary
    | Groups
    | Index
    | Reconciliation
    | Validation
)


class ReportDocument(ScanValue):
    ref: DocumentRef
    content: Content


def _document(ref: ScanRef, key: str, content: Content) -> ReportDocument:
    return ReportDocument(
        ref=DocumentRef(run_id=ref.run_id, key=key, document_id=f"v1-{key}"),
        content=content,
    )


def assessment_documents(assessment: Assessment) -> tuple[ReportDocument, ...]:
    ref = assessment.source.scan
    return (
        *(_document(ref, s.chapter, s) for s in assessment.sections),
        _document(
            ref,
            "observation-register",
            Register(
                source=assessment.source,
                entries=assessment.register_entries,
                omissions=assessment.omissions,
            ),
        ),
    )


def _disposition(
    entry: RegisterEntry,
    links: dict[str, list[str]],
    aliases: dict[str, Relationship],
    exclusions: dict[str, Exclusion],
) -> Disposition:
    if entry.id in exclusions:
        return Disposition(**exclusions[entry.id].model_dump(), observation_ids=())
    linked = links[entry.id]
    targets = tuple(
        dict.fromkeys(aliases[i].target if i in aliases else i for i in linked)
    )
    merged = all(i in aliases for i in linked)
    return Disposition(
        register_id=entry.id,
        observation_ids=targets,
        disposition="merged" if merged else "documented",
        rationale=" ".join(aliases[i].rationale for i in linked)
        if merged
        else "Linked to the proposed decision.",
        follow_up=None,
    )


def _breakdown(items: tuple[Item, ...]) -> tuple[Bucket, ...]:
    counts: Counter[tuple[str, str]] = Counter()
    for item in items:
        r = item.rating
        counts.update(
            (
                ("type", r.type),
                ("area", r.area),
                ("severity", r.severity),
                ("confidence", r.confidence),
                ("engineeringValue", r.engineering_value),
                ("effort", r.effort),
            )
        )
    return tuple(
        Bucket(dimension=d, label=label, count=n)
        for (d, label), n in sorted(counts.items())
    )


def _progress(original: Assessment, *, legacy: bool = False) -> Progress:
    gaps = tuple(s.chapter for s in original.sections if not s.evidence_ids)
    missing = original.source.missing
    cited = {e for section in original.sections for e in section.evidence_ids}
    missing += tuple(
        f"{repo.repository}: no evidence cited in the assessment"
        for repo in original.source.coverage
        if repo.supplied and cited.isdisjoint(repo.supplied)
    )
    outcome: Literal["complete", "partial", "failed"] = "complete"
    if not cited or (
        original.source.coverage
        and not any(
            repo.mode == "scan" and not cited.isdisjoint(repo.supplied)
            for repo in original.source.coverage
        )
    ):
        outcome = "failed"
    elif legacy and (gaps or missing):
        # Reproduce the original bytes for sealed reports and lost acknowledgments.
        outcome = "partial"
    return Progress(
        request=original.source.request,
        prompt_revision=original.source.prompt_revision,
        knowledge_base=original.source.knowledge_base,
        stage="reconciled",
        outcome=outcome,
        unassessed=gaps,
        missing=missing,
        omissions=original.omissions,
        next_step="Supply the missing evidence and reassess the listed gaps."
        if gaps or missing
        else "Review the limitations of the skipped excerpts."
        if original.omissions
        else None,
    )


def reconcile(
    original: Assessment,
    proposal: ReportProposal,
    *,
    legacy: bool = False,
    cwe: dict[str, CweResult] | None = None,
) -> tuple[ReportDocument, ...]:
    """Compare the independently saved assessment with the handoff, then derive the indexes."""
    stage = proposal.consolidated
    observations = stage.classified.observations
    if original != observations.assessment:
        changed = [
            e.id
            for e in original.register_entries
            if e not in observations.assessment.register_entries
        ]
        raise ValueError(
            f"Assessment changed; restore original sections and register entries: {changed}"
        )
    canonical = canonical_set(stage)
    if cwe is not None:
        if cwe.keys() != {item.id for item in canonical.items}:
            raise ValueError(
                "CWE results must match the exact canonical observation IDs"
            )
        if len({result.version for result in cwe.values() if result.version}) > 1:
            raise ValueError("CWE results must use a consistent catalog version")
    groups = tuple(
        Group(id=f"GRP-{i:03}", **g.model_dump())
        for i, g in enumerate(canonical.groups, 1)
    )
    memberships = {member: group.id for group in groups for member in group.members}
    related = {item.id: set[str]() for item in canonical.items}
    dependencies = {item.id: set[str]() for item in canonical.items}
    for link in canonical.relationships:
        if link.kind == "related":
            related[link.source].add(link.target)
            related[link.target].add(link.source)
        else:
            dependencies[link.source].add(link.target)
    ratings = {rating.observation_id: rating for rating in canonical.ratings}
    items = tuple(
        Item(
            observation=item,
            rating=ratings[item.id],
            group_id=memberships.get(item.id),
            related=tuple(sorted(related[item.id])),
            depends_on=tuple(sorted(dependencies[item.id])),
            cwe=cwe[item.id] if cwe is not None else None,
        )
        for item in canonical.items
    )
    aliases = {
        r.source: r for r in stage.proposal.relationships if r.kind == "duplicate-of"
    }
    exclusions = {e.register_id: e for e in observations.exclusions}
    links = observations.by_register
    rows = tuple(
        _disposition(entry, links, aliases, exclusions)
        for entry in original.register_entries
    )
    summary = Summary(
        summary=proposal.summary,
        observations=len(items),
        groups=len(groups),
        duplicates=len(aliases),
        breakdown=_breakdown(items),
    )
    ref = original.source.scan
    documents = (
        *assessment_documents(original),
        _document(
            ref, "08-recommendations", Backlog(recommendations=proposal.recommendations)
        ),
        _document(ref, "09-executive-summary", summary),
        _document(
            ref,
            "10-groups",
            Groups(
                groups=groups,
                ungrouped=tuple(i.observation.id for i in items if not i.group_id),
            ),
        ),
        _document(
            ref,
            "11-observation-index",
            Index(items=items, relationships=stage.proposal.relationships),
        ),
        _document(ref, "12-reconciliation", Reconciliation(rows=rows)),
        _document(ref, "00-progress", _progress(original, legacy=legacy)),
    )
    checks = validate_documents(original, documents)
    checks.require_pass()
    return (*documents, _document(ref, "13-validation", checks))


def validate_documents(
    original: Assessment, documents: tuple[ReportDocument, ...]
) -> Validation:
    """Audit the 14 inputs to document 13. Coverage gaps are distinct from missing records."""
    by_key = {doc.ref.key: doc.content for doc in documents}
    summary = by_key.get("09-executive-summary")
    index = by_key.get("11-observation-index")
    groups = by_key.get("10-groups")
    backlog = by_key.get("08-recommendations")
    reconciliation = by_key.get("12-reconciliation")
    progress = by_key.get("00-progress")
    expected = assessment_documents(original)
    if not (
        len(by_key) == len(documents) == 14
        and all(isinstance(by_key.get(d.ref.key), type(d.content)) for d in expected)
        and isinstance(summary, Summary)
        and isinstance(index, Index)
        and isinstance(groups, Groups)
        and isinstance(backlog, Backlog)
        and isinstance(reconciliation, Reconciliation)
        and isinstance(progress, Progress)
    ):
        return Validation(
            checks=(
                Check(
                    category="structure",
                    result="fail",
                    method="Document catalogue",
                    checked=len(documents),
                    problems=("Missing, repeated or mistyped document",),
                ),
                Check(
                    category="integrity",
                    result="unchecked",
                    method="Invalid document set",
                    checked=0,
                ),
                Check(
                    category="completeness",
                    result="unchecked",
                    method="Invalid document set",
                    checked=0,
                ),
            )
        )
    errors: list[str] = []
    omissions: list[str] = []
    if any(
        d.ref.run_id != original.source.scan.run_id
        or d.ref.document_id != f"v1-{d.ref.key}"
        for d in documents
    ) or any(d not in documents for d in expected):
        errors.append("Assessment or ownership mismatch")
    ids = {i.observation.id for i in index.items}
    register_ids = {entry.id for entry in original.register_entries}
    if original.source.request.config.severity_scale == "four-level" and any(
        item.rating.severity == "critical" for item in index.items
    ):
        errors.append("Critical is outside the approved severity scale")
    mapped = [item.cwe for item in index.items if item.cwe is not None]
    if mapped and (
        len(mapped) != len(index.items)
        or len({result.version for result in mapped if result.version}) > 1
    ):
        errors.append("Incomplete or inconsistent CWE results")
    if (
        len(ids) != len(index.items)
        or summary.observations != len(ids)
        or summary.breakdown != _breakdown(index.items)
        or summary.groups != len(groups.groups)
        or summary.duplicates
        != sum(link.kind == "duplicate-of" for link in index.relationships)
    ):
        errors.append("Inconsistent counts")
    membership = {member: g.id for g in groups.groups for member in g.members}
    if (
        not membership.keys() <= ids
        or set(groups.ungrouped) != ids - membership.keys()
        or len(membership) != sum(len(g.members) for g in groups.groups)
        or len({g.id for g in groups.groups}) != len(groups.groups)
    ):
        errors.append("Invalid group index")
    related: set[tuple[str, str]] = set()
    dependencies: set[tuple[str, str]] = set()
    aliases: set[str] = set()
    for link in index.relationships:
        if link.target not in ids or link.source == link.target:
            errors.append(f"Invalid target for {link.source}")
        if link.kind == "duplicate-of":
            if link.source in ids or link.source in aliases:
                errors.append(f"Invalid alias {link.source}")
            aliases.add(link.source)
        elif link.source not in ids:
            errors.append(f"Unknown observation {link.source}")
        elif link.kind == "related":
            related.update(((link.source, link.target), (link.target, link.source)))
        else:
            dependencies.add((link.source, link.target))
    try:
        TopologicalSorter(
            {i.observation.id: i.depends_on for i in index.items}
        ).prepare()
    except CycleError as exc:
        errors.append(f"Dependency cycle: {exc.args[1]}")
    primary = original.primary_entries
    for item in index.items:
        key = item.observation.id
        if (
            item.rating.observation_id != key
            or membership.get(key) != item.group_id
            or not set(item.observation.register_ids) <= register_ids
            or (
                original.source.coverage
                and primary.isdisjoint(item.observation.register_ids)
            )
            or set(item.related) != {b for a, b in related if a == key}
            or set(item.depends_on) != {b for a, b in dependencies if a == key}
        ):
            errors.append(key)
    actions = [r.observation_id for r in backlog.recommendations]
    if set(actions) != ids or len(actions) != len(ids):
        omissions.append("Expected one action per canonical observation")
    rows = {row.register_id: row for row in reconciliation.rows}
    if len(rows) != len(reconciliation.rows) or rows.keys() != register_ids:
        omissions.append(f"Register row mismatch: {sorted(rows.keys() ^ register_ids)}")
    for row in reconciliation.rows:
        targets = {
            i.observation.id
            for i in index.items
            if row.register_id in i.observation.register_ids
        }
        if targets != set(row.observation_ids) or bool(targets) != (
            row.disposition in ("merged", "documented")
        ):
            errors.append(row.register_id)
    if progress != _progress(original, legacy=progress.outcome == "partial"):
        omissions.append("Coverage gaps do not match the assessment")
    return Validation(
        checks=(
            Check(
                category="structure",
                result="pass",
                method="Typed document catalogue",
                checked=len(documents),
            ),
            Check(
                category="integrity",
                result="fail" if errors else "pass",
                method="Ownership, links and canonical counts",
                checked=len(index.items),
                problems=tuple(errors),
            ),
            Check(
                category="completeness",
                result="fail" if omissions else "pass",
                method="Register, actions and coverage accounting",
                checked=len(rows),
                problems=tuple(omissions),
            ),
        )
    )
