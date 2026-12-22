"""Resolve untrusted references against independently supplied host records."""

from dataclasses import dataclass

from codesec.domain import ScanRequest
from codesec.inventory import Inventory
from codesec.reader import ReadLog, Scope, lines, source_files, span_for
from codesec.review import Citation, Evidence, Provenance, ReviewInput
from codesec.snapshot import Snapshot


@dataclass(frozen=True)
class ReadContext:
    snapshot: Snapshot
    inventory: Inventory
    expected: Scope
    log: ReadLog


def verify_citations(
    context: ReadContext,
    request: ScanRequest,
    citations: tuple[Citation, ...],
    *,
    assumptions: tuple[str, ...] = (),
) -> ReviewInput:
    """Only the host can supply locations, excerpt text and coverage."""
    scope = context.expected
    if (
        context.log.scope != scope
        or context.snapshot.pin != scope.pin
        or request.repository != scope.pin.repository
    ):
        raise ValueError("Read scope does not match the run, reader or repository pin")
    files = source_files(context.snapshot, context.inventory)
    supplied: dict[str, set[int]] = {}
    excerpts: dict[str, str] = {}
    for ordinal, span in enumerate(context.log.spans, 1):
        if span.path not in files:
            raise ValueError("Read outside the eligible inventory")
        content = lines(files[span.path])
        if not 1 <= span.start <= span.end <= len(content):
            raise ValueError("Invalid supplied line range")
        data = b"\n".join(content[span.start - 1 : span.end])
        if span != span_for(scope, ordinal, span.path, span.start, span.end, data):
            raise ValueError("Supplied span differs from the pinned read")
        excerpts[span.id] = data.decode()
        supplied.setdefault(span.path, set()).update(range(span.start, span.end + 1))

    spans = {span.id: span for span in context.log.spans}
    if len({c.span_id for c in citations}) != len(citations):
        raise ValueError("Reuse the same evidence ID for a repeated span")
    evidence: list[Evidence] = []
    for citation in citations:
        match = spans.get(citation.span_id)
        if match is None:
            raise ValueError("Citation was not supplied to this reader")
        if citation.extent == "file" and (
            match.start != 1 or match.end != len(lines(files[match.path]))
        ):
            raise ValueError("A file citation needs a complete file span")
        evidence.append(
            Evidence(
                id=citation.id,
                path=match.path,
                line=match.start,
                excerpt=excerpts[match.id],
            )
        )

    gaps: list[str] = []
    for item in context.inventory.files:
        if item.gap:
            gaps.append(f"{item.path}: {item.disposition}")
        elif item.disposition == "eligible":
            seen = supplied.get(item.path)
            if not files[item.path].decode().strip():
                gaps.append(f"{item.path}: empty or whitespace only")
            elif not seen:
                gaps.append(f"{item.path}: unread")
            elif len(seen) < len(lines(files[item.path])):
                gaps.append(f"{item.path}: partially read")
    if not evidence:
        gaps.append("No source evidence cited.")
    return ReviewInput(
        scan=scope.scan,
        request=request,
        evidence=tuple(evidence),
        missing=tuple(gaps),
        knowledge_base="disabled",
        prompt_revision="498377af4798a6e926aa5fb108fd5bed5c2db2e1",
        provenance=Provenance(
            reads=context.log, citations=citations, assumptions=assumptions
        ),
    )
