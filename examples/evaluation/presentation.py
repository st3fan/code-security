"""Check saved report ownership and render its substantive documents without run metadata."""

from codesec.citations import ReadContext, verify_citations
from codesec.inventory import inventory
from codesec.projects import STAGES, Excerpt, HostedPlan
from codesec.reader import Scope
from codesec.report import (
    Backlog,
    Groups,
    Index,
    Progress,
    Reconciliation,
    Register,
    ReportDocument,
    Summary,
    Validation,
    validate_documents,
)
from codesec.review import Assessment, Section
from codesec.snapshot import Snapshot
from examples.evaluation.product import Attempt, Result


def check_report(
    result: Result, tree: Snapshot, plan: HostedPlan, attempts: list[Attempt]
) -> None:
    docs = result.documents
    if len(docs) != 15 or any(d.ref.run_id != result.run_id for d in docs):
        raise ValueError("Incomplete or mixed report")
    register = docs[7].content
    if not isinstance(register, Register):
        raise TypeError("Missing register")
    source = register.source
    provenance = source.provenance
    if not provenance or source.scan.run_id != result.run_id:
        raise ValueError("Missing report provenance")
    reads = provenance.reads
    scope = Scope(scan=source.scan, reader="assessment", pin=plan.pin)
    context = ReadContext(tree, inventory(tree), scope, reads)
    if source != verify_citations(context, plan.request, provenance.citations):
        raise ValueError("Invalid citation or source")
    parts = tuple(Excerpt(path=s.path, start=s.start, end=s.end) for s in reads.spans)
    stages = attempts[-len(STAGES) :]
    noted = {part.path for a in attempts if a.step == "note" for part in a.files}
    expected = tuple(
        p for p in plan.excerpts if result.method != "on-demand" or p.path in noted
    )
    if (
        parts != expected
        or tuple(a.step for a in stages) != STAGES
        or any(a.files != parts for a in stages)
        or any(a.problem for a in attempts)
        or len(attempts) != result.totals.calls
        or any(
            isinstance(d.content, Progress) and d.content.outcome == "failed"
            for d in docs
        )
    ):
        raise ValueError("Incomplete review or inconsistent read trace")
    assessment = Assessment(
        source=source,
        sections=tuple(d.content for d in docs if isinstance(d.content, Section)),
        register_entries=register.entries,
    )
    checks = validate_documents(assessment, docs[:-1])
    checks.require_pass()
    if docs[-1].ref.key != "13-validation" or docs[-1].content != checks:
        raise ValueError("Report validation changed")


def section(doc: ReportDocument) -> list[str]:
    content = doc.content
    parts = [f"## {doc.ref.key}"]
    if isinstance(content, Summary):
        parts.extend(
            [
                content.summary,
                f"{content.observations} observations · {content.groups} groups · {content.duplicates} duplicates",
            ]
        )
        parts.extend(f"{b.dimension} · {b.label}: {b.count}" for b in content.breakdown)
    elif isinstance(content, Backlog):
        for i, r in enumerate(content.recommendations, 1):
            parts.extend(
                [
                    f"### {i}. {r.observation_id}",
                    r.next_step,
                    r.benefit,
                    r.priority_reason,
                ]
            )
    elif isinstance(content, Section):
        parts.extend(content.strengths)
        parts.extend(f"**Limitation:** {gap}" for gap in content.limitations)
        parts.append(", ".join(content.evidence_ids))
    elif isinstance(content, Register):
        for entry in content.entries:
            parts.extend(
                [
                    f"### {entry.id}",
                    entry.concern,
                    entry.limitation or "",
                    ", ".join(entry.chapters),
                    ", ".join(entry.evidence_ids),
                ]
            )
        parts.append("### Evidence at the reviewed commit")
        for e in content.source.evidence:
            parts.append(
                f"**{e.id}** `{e.path}:{e.line}–{e.line + e.excerpt.count(chr(10))}`"
            )
    elif isinstance(content, Index):
        for item in content.items:
            o, r = item.observation, item.rating
            parts.extend(
                [
                    f"### {o.id} · {o.title}",
                    ", ".join(o.register_ids),
                    f"**Expected:** {o.expected}",
                    f"**Current:** {o.current}",
                    *o.mitigations,
                    o.applicability,
                    f"Deployment dependent: {o.deployment_dependent if o.deployment_dependent is not None else 'unknown'}",
                    *o.limitations,
                    o.recommendation,
                    f"**Verify:** {o.verification}",
                    f"{r.type} · {r.area} · Severity: {r.severity} · Confidence: {r.confidence} · Value: {r.engineering_value} · Effort: {r.effort}",
                    r.rationale,
                ]
            )
        parts.extend(
            f"{r.source} {r.kind} {r.target}: {r.rationale}"
            for r in content.relationships
        )
    elif isinstance(content, Groups):
        parts.extend(
            f"{g.id} · {g.goal}: {', '.join(g.members)}" for g in content.groups
        )
        if content.ungrouped:
            parts.append("Ungrouped: " + ", ".join(content.ungrouped))
    elif isinstance(content, Reconciliation):
        for row in content.rows:
            parts.extend(
                [
                    f"**{row.register_id}** · {row.disposition} · {', '.join(row.observation_ids)}",
                    row.rationale,
                    row.follow_up or "",
                ]
            )
    elif isinstance(content, Progress):
        parts.extend(
            [
                f"Review: {'failed' if content.outcome == 'failed' else 'complete'}",
                f"Chapters assessed: {7 - len(content.unassessed)} of 7",
                *content.unassessed,
                *content.missing,
                content.next_step or "",
            ]
        )
    elif isinstance(content, Validation):
        parts.extend(
            f"{c.category} · {c.result} · {c.method} ({c.checked})"
            for c in content.checks
        )
    return parts


def markdown(
    result: Result, tree: Snapshot, plan: HostedPlan, attempts: list[Attempt]
) -> str:
    check_report(result, tree, plan, attempts)
    order = {"09-executive-summary": 0, "08-recommendations": 1}
    docs = sorted(result.documents, key=lambda d: order.get(d.ref.key, 2))
    return "\n\n".join(text for doc in docs for text in section(doc) if text)
