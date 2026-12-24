"""Reconcile local assessment work without inferring delivery from a source read."""

from typing import Literal

from pydantic import computed_field

from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanValue
from codesec.inventory import Disposition, Inventory, inventory
from codesec.reader import LineRanges, Span, lines, supplied_ranges
from codesec.review import Assessment, Chapter, ReviewInput
from codesec.snapshot import Pin, Snapshot


class PathCoverage(ScanValue):
    path: str
    disposition: Disposition | Literal["blank", "deferred-requests", "deferred-bytes"]
    available_lines: int
    supplied: LineRanges


class AssessmentCoverage(ScanValue):
    reader: str
    state: Literal["planned", "supplied", "finished"]
    supplied: tuple[Span, ...]
    unassessed: tuple[Chapter, ...] = ()


class Coverage(ScanValue):
    pin: Pin
    paths: tuple[PathCoverage, ...]
    assessments: tuple[AssessmentCoverage, ...]

    @computed_field
    @property
    def available_lines(self) -> int:
        return sum(p.available_lines for p in self.paths)

    @computed_field
    @property
    def supplied_lines(self) -> int:
        return sum(end - start + 1 for p in self.paths for start, end in p.supplied)

    @computed_field
    @property
    def finished(self) -> int:
        return sum(a.state == "finished" for a in self.assessments)

    @computed_field
    @property
    def complete(self) -> bool:
        return (
            self.finished > 0
            and self.finished == len(self.assessments)
            and all(not a.unassessed for a in self.assessments)
            and self.supplied_lines == self.available_lines
            and all(
                p.disposition
                in (
                    "eligible",
                    "filtered",
                    "image",
                    "audio",
                    "binary",
                    "symlink",
                    "submodule",
                )
                for p in self.paths
            )
        )


def _reader(unit: ReviewInput) -> str:
    if not unit.provenance:
        raise ValueError("Coverage needs a host read log")
    return unit.provenance.reads.scope.reader


def coverage(
    source: Snapshot,
    plan: Inventory,
    *,
    approved: tuple[ReviewInput, ...] = (),
    supplied: tuple[ReviewInput, ...] = (),
    completed: tuple[Assessment, ...] = (),
) -> Coverage:
    """One reader per approved unit. Only the host records delivery and completion."""
    if inventory(source) != plan:
        raise ValueError("Coverage inventory changed")
    units = {_reader(unit): unit for unit in approved}
    if len(units) != len(approved):
        raise ValueError("Duplicate assessment reader")

    delivered: set[str] = set()
    for unit in supplied:
        reader = _reader(unit)
        if units.get(reader) != unit:
            raise ValueError("Supplied input differs from approval")
        delivered.add(reader)
    results: dict[str, Assessment] = {}
    for result in completed:
        reader = _reader(result.source)
        if reader not in delivered or result.source != units[reader]:
            raise ValueError("Assessment does not match supplied input")
        if results.setdefault(reader, result) != result:
            raise ValueError("Conflicting assessment retry")

    work: list[AssessmentCoverage] = []
    for reader, unit in sorted(units.items()):
        provenance = unit.provenance
        assert provenance is not None
        log = provenance.reads
        if unit.scan != approved[0].scan or unit.request != approved[0].request:
            raise ValueError("Mixed assessment runs")
        verified = verify_citations(
            ReadContext(source, plan, log.scope, log),
            unit.request,
            provenance.citations,
            assumptions=provenance.assumptions,
        )
        if unit != verified or not unit.evidence:
            raise ValueError("Assessment input differs from pinned evidence")
        # The host may have read more than it included in the request.
        sent = (
            {c.span_id for c in provenance.citations} if reader in delivered else set()
        )
        result = results.get(reader)
        work.append(
            AssessmentCoverage(
                reader=reader,
                state="finished" if result else "supplied" if sent else "planned",
                supplied=tuple(s for s in log.spans if s.id in sent),
                unassessed=tuple(
                    s.chapter for s in result.sections if not s.evidence_ids
                )
                if result
                else (),
            )
        )

    ranges = supplied_ranges(span for unit_work in work for span in unit_work.supplied)
    return Coverage(
        pin=plan.pin, paths=_paths(source, plan, ranges), assessments=tuple(work)
    )


def _paths(
    source: Snapshot, plan: Inventory, ranges: dict[str, LineRanges]
) -> tuple[PathCoverage, ...]:
    files = {f.entry.path: f for f in source.files}
    paths: list[PathCoverage] = []
    for item in plan.files:
        file = files[item.path]
        status = item.disposition
        count = 0
        if file.deferred and status != "filtered":
            status = (
                "deferred-requests" if file.deferred == "requests" else "deferred-bytes"
            )
        elif item.disposition == "eligible":
            assert file.data is not None
            if file.data.decode().strip():
                count = len(lines(file.data))
            else:
                status = "blank"
        paths.append(
            PathCoverage(
                path=item.path,
                disposition=status,
                available_lines=count,
                supplied=ranges.get(item.path, ()),
            )
        )
    return tuple(paths)
