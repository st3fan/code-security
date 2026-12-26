"""Resolve untrusted references against independently supplied host records."""

from dataclasses import dataclass

from codesec.domain import Request, ScanRequest
from codesec.inventory import Inventory
from codesec.reader import (
    ReadLog,
    Scope,
    Span,
    lines,
    source_files,
    span_for,
    supplied_ranges,
)
from codesec.review import Citation, Evidence, Origin, Provenance, ReviewInput, Role
from codesec.snapshot import Snapshot


@dataclass(frozen=True)
class ReadContext:
    snapshot: Snapshot
    inventory: Inventory
    expected: Scope
    log: ReadLog


def resolve_reads(
    context: ReadContext,
    citations: tuple[Citation, ...],
    *,
    mode: Role | None = None,
    exact_gaps: bool = False,
) -> tuple[tuple[Evidence, ...], tuple[str, ...]]:
    """Only the host can supply locations, excerpt text and coverage."""
    scope = context.expected
    if context.log.scope != scope or context.snapshot.pin != scope.pin:
        raise ValueError("Read scope does not match the run, reader or repository pin")
    files = source_files(context.snapshot, context.inventory)
    # Verify even interleaved reads using one line split per file. Keep the
    # original delivery ordinal: it is part of each receipt's identity.
    by_path: dict[str, list[tuple[int, Span]]] = {}
    for ordinal, span in enumerate(context.log.spans, 1):
        if span.path not in files:
            raise ValueError("Read outside the eligible inventory")
        by_path.setdefault(span.path, []).append((ordinal, span))
    excerpts: dict[str, str] = {}
    lengths: dict[str, int] = {}
    for path, reads in by_path.items():
        content = lines(files[path])
        lengths[path] = len(content)
        for ordinal, span in reads:
            if not 1 <= span.start <= span.end <= len(content):
                raise ValueError("Invalid supplied line range")
            data = b"\n".join(content[span.start - 1 : span.end])
            if span != span_for(scope, ordinal, path, span.start, span.end, data):
                raise ValueError("Supplied span differs from the pinned read")
            excerpts[span.id] = data.decode()

    spans = {span.id: span for span in context.log.spans}
    if len({c.span_id for c in citations}) != len(citations):
        raise ValueError("Reuse the same evidence ID for a repeated span")
    evidence: list[Evidence] = []
    for citation in citations:
        match = spans.get(citation.span_id)
        if match is None:
            raise ValueError("Citation was not supplied to this reader")
        if citation.extent == "file" and (
            match.start != 1 or match.end != lengths[match.path]
        ):
            raise ValueError("A file citation needs a complete file span")
        evidence.append(
            Evidence(
                id=citation.id,
                path=match.path,
                line=match.start,
                excerpt=excerpts[match.id],
                origin=Origin.from_span(scope.pin, mode, match) if mode else None,
            )
        )

    supplied = supplied_ranges(context.log.spans)
    gaps: list[str] = []
    for item in context.inventory.files:
        if item.gap:
            gaps.append(f"{item.path}: {item.disposition}")
        elif item.disposition == "eligible":
            seen = supplied.get(item.path)
            if not files[item.path].decode().strip():
                gaps.append(f"{item.path}: empty or whitespace only")
            elif exact_gaps:
                cursor = 1
                length = lengths[item.path] if seen else len(lines(files[item.path]))
                for start, end in (*(seen or ()), (length + 1, length)):
                    if cursor < start:
                        gaps.append(f"{item.path}: unread lines {cursor}-{start - 1}")
                    cursor = end + 1
            elif not seen:
                gaps.append(f"{item.path}: unread")
            elif seen != ((1, lengths[item.path]),):
                gaps.append(f"{item.path}: partially read")
    if not evidence:
        gaps.append("No source evidence cited.")
    return tuple(evidence), tuple(gaps)


def verify_citations(
    context: ReadContext,
    request: Request,
    citations: tuple[Citation, ...],
    *,
    assumptions: tuple[str, ...] = (),
) -> ReviewInput:
    scope = context.expected
    if (
        not isinstance(request, ScanRequest)
        or request.repository != scope.pin.repository
    ):
        raise ValueError("Read scope does not match the run, reader or repository pin")
    evidence, gaps = resolve_reads(context, citations)
    return ReviewInput(
        scan=scope.scan,
        request=request,
        evidence=evidence,
        missing=gaps,
        knowledge_base="disabled",
        prompt_revision="498377af4798a6e926aa5fb108fd5bed5c2db2e1",
        provenance=Provenance(
            reads=context.log, citations=citations, assumptions=assumptions
        ),
    )
