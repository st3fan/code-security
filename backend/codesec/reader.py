"""One host-owned budget and record of reads per review invocation."""

import asyncio
from collections.abc import Iterable
from hashlib import sha256
from time import monotonic
from typing import Literal

from pydantic import Field, PositiveFloat, PositiveInt

from codesec.domain import Identifier, ScanRef, ScanValue
from codesec.inventory import Inventory, inventory
from codesec.snapshot import Pin, Snapshot


class Limits(ScanValue):
    calls: PositiveInt = 32
    bytes: PositiveInt = 65536
    results: PositiveInt = 1000
    seconds: PositiveFloat = Field(default=30, allow_inf_nan=False)


DEFAULT_LIMITS = Limits()


class Scope(ScanValue):
    scan: ScanRef
    reader: Identifier
    pin: Pin


class Span(ScanValue):
    id: Identifier
    path: str
    start: PositiveInt
    end: PositiveInt
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class ReadLog(ScanValue):
    scope: Scope
    spans: tuple[Span, ...]


type LineRanges = tuple[tuple[int, int], ...]


def supplied_ranges(spans: Iterable[Span]) -> dict[str, LineRanges]:
    """Union inclusive ranges without allocating one set entry per line."""
    paths: dict[str, list[tuple[int, int]]] = {}
    for span in sorted(spans, key=lambda s: (s.path, s.start, s.end)):
        ranges = paths.setdefault(span.path, [])
        if ranges and span.start <= ranges[-1][1] + 1:
            start, end = ranges[-1]
            ranges[-1] = start, max(end, span.end)
        else:
            ranges.append((span.start, span.end))
    return {path: tuple(ranges) for path, ranges in paths.items()}


class Location(ScanValue):
    path: str
    line: PositiveInt | None = None


class Matches(ScanValue):
    locations: tuple[Location, ...]
    truncated: bool


class Read(ScanValue):
    status: Literal["ok", "empty", "missing", "truncated"]
    span: Span | None = None
    excerpt: str = Field(default="", repr=False)


def source_files(source: Snapshot, plan: Inventory) -> dict[str, bytes]:
    if inventory(source) != plan:
        raise ValueError("Inventory does not match the snapshot")
    plan.require_source()
    paths = {f.path for f in plan.files if f.disposition == "eligible"}
    return {
        f.entry.path: f.data
        for f in source.files
        if f.entry.path in paths and f.data is not None
    }


def lines(data: bytes) -> list[bytes]:
    # Git counts LF boundaries, not arbitrary Unicode line separators.
    return data.removesuffix(b"\n").split(b"\n") if data else []


def span_for(
    scope: Scope, ordinal: int, path: str, start: int, end: int, data: bytes
) -> Span:
    digest = sha256(data).hexdigest()
    identity = f"{scope.model_dump_json()}\0{ordinal}\0{path}\0{start}:{end}:{digest}"
    return Span(
        id="read-" + sha256(identity.encode()).hexdigest(),
        path=path,
        start=start,
        end=end,
        digest=digest,
    )


class SourceReader:
    def __init__(
        self,
        source: Snapshot,
        plan: Inventory,
        scope: Scope,
        limits: Limits = DEFAULT_LIMITS,
        *,
        previous: ReadLog | None = None,
    ) -> None:
        if scope.pin != source.pin or (previous and previous.scope != scope):
            raise ValueError("Reader belongs to a different snapshot")
        self._files = source_files(source, plan)
        self._missing = {f.path for f in plan.files if f.gap}
        self._scope = scope
        self._spans = list(previous.spans) if previous else []
        self._calls = limits.calls
        self._bytes = limits.bytes
        self._results = limits.results
        self._deadline = monotonic() + limits.seconds

    @property
    def log(self) -> ReadLog:
        return ReadLog(scope=self._scope, spans=tuple(self._spans))

    def _check_time(self) -> None:
        if monotonic() >= self._deadline:
            raise TimeoutError("Reader deadline reached")

    async def _begin(self) -> None:
        await asyncio.sleep(0)
        self._check_time()
        if not self._calls or not self._bytes or not self._results:
            raise ValueError("Reader budget exhausted")
        self._calls -= 1

    def _deliver[T: Matches | Read](self, result: T, count: int) -> T:
        self._check_time()
        size = len(result.model_dump_json().encode())
        if size > self._bytes or count > self._results:
            raise ValueError("Reader budget exhausted")
        self._bytes -= size
        self._results -= count
        return result

    async def list_files(self) -> Matches:
        """List eligible paths, without reading any lines for citation."""
        await self._begin()
        paths = sorted(self._files)
        results = tuple(Location(path=p) for p in paths[: self._results])
        return self._deliver(
            Matches(locations=results, truncated=len(results) < len(paths)),
            len(results),
        )

    async def search(self, literal: str) -> Matches:
        """Find literal text and return locations only, never excerpts."""
        await self._begin()
        if not 1 <= len(literal) <= 256 or "\n" in literal:
            raise ValueError("Expected a short, nonempty single line")
        needle = literal.encode()
        matches: list[Location] = []
        for path in sorted(self._files):
            await asyncio.sleep(0)
            self._check_time()
            for number, line in enumerate(lines(self._files[path]), 1):
                if needle in line:
                    if len(matches) >= self._results:
                        return self._deliver(
                            Matches(locations=tuple(matches), truncated=True),
                            len(matches),
                        )
                    matches.append(Location(path=path, line=number))
        return self._deliver(
            Matches(locations=tuple(matches), truncated=False), len(matches)
        )

    async def read_lines(self, path: str, start: int, end: int) -> Read:
        """Read an inclusive, one-based line range. Only returned spans are evidence."""
        await self._begin()
        if start < 1 or end < start:
            raise ValueError("Invalid line range")
        if path in self._missing:
            return self._deliver(Read(status="missing"), 0)
        if path not in self._files:
            raise ValueError("Path outside the approved inventory")
        content = lines(self._files[path])
        if start > len(content):
            return self._deliver(Read(status="empty"), 0)
        last = min(end, len(content), start + self._results - 1)
        data = b"\n".join(content[start - 1 : last])
        span = span_for(self._scope, len(self._spans) + 1, path, start, last, data)
        result = self._deliver(
            Read(
                status="ok" if end == last else "truncated",
                span=span,
                excerpt=data.decode(),
            ),
            last - start + 1,
        )
        self._spans.append(span)
        return result
