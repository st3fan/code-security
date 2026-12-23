"""Host side of the on-demand arm. Give the component script only `read`."""

from codesec.citations import ReadContext, verify_citations
from codesec.inventory import inventory
from codesec.reader import DEFAULT_LIMITS, Limits, SourceReader
from codesec.review import Citation, Evidence, ReviewInput
from codesec.snapshot import Snapshot


class FixtureReader:
    def __init__(
        self, tree: Snapshot, approved: ReviewInput, limits: Limits = DEFAULT_LIMITS
    ) -> None:
        provenance = approved.provenance
        if not provenance:
            raise ValueError("Missing fixture approval")
        self._tree = tree
        self._plan = inventory(tree)
        self._scope = provenance.reads.scope
        self._reader = SourceReader(tree, self._plan, self._scope, limits)
        self._approved = approved
        self._files = {item.path: item for item in approved.evidence}
        self._citations: dict[str, Citation] = {}
        self._max_attempts = limits.calls
        self.attempts: list[str] = []

    async def read(self, path: str) -> Evidence:
        # Rejected paths also consume the allowance, before SourceReader sees them.
        if len(self.attempts) >= self._max_attempts:
            raise ValueError("Reader budget exhausted")
        self.attempts.append(path)
        item = self._files.get(path)
        if item is None:
            raise ValueError("Outside the approved fixture")
        # Each approved export fixture is exactly one line. No caller-chosen ranges.
        result = await self._reader.read_lines(path, item.line, item.line)
        if not result.span or result.excerpt != item.excerpt:
            raise ValueError("Read differs from the approved text")
        self._citations.setdefault(
            path, Citation(id=item.id, span_id=result.span.id, extent="file")
        )
        return item

    def supplied(self) -> ReviewInput:
        # Keep repeated deliveries in the log, but issue only one citation per file.
        return verify_citations(
            ReadContext(self._tree, self._plan, self._scope, self._reader.log),
            self._approved.request,
            tuple(self._citations.values()),
        )
