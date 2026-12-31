"""Read-only requests against verified originals. No snapshot or storage tools."""

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Annotated

from pydantic import Field, NonNegativeInt, PositiveInt

from codesec.domain import ScanValue
from codesec.review import Evidence, OutputRule, RejectedOutput, ReviewInput
from codesec.reviewer_v4.context import Context, estimate, schema_problem
from codesec.storage import Record

TARGET = 65_536
type EvidenceId = Annotated[str, Field(pattern=r"^E[1-9][0-9]*$")]


@dataclass
class Window:
    context: Context
    openai: bool
    overflow: bool = False

    @property
    def limit(self) -> int:
        room = self.context.room(0, self.context.stage_output)
        return min(
            TARGET, self.context.max_input or TARGET, TARGET if room is None else room
        )

    def preflight(
        self, raw: str, body: Record, previous: int | None
    ) -> tuple[int, str | None]:
        # The SDK can transform schemas, escape strings and add framing. Check
        # that exact envelope, independently on each stateless request.
        tokens = estimate(raw)
        self.overflow = False
        if self.openai and (problem := schema_problem(body.get("tools"))):
            return tokens, problem
        if tokens > self.limit:
            self.overflow = True
            return (
                tokens,
                f"Estimated input exceeds {self.limit} tokens after reserving reply room",
            )
        return tokens, None

    def page(self, rows: Iterable[Record]) -> list[Record]:
        # Pack whole items. Leave final sizing (including a possible correction)
        # to preflight, even for a single item larger than this projection.
        remaining = self.limit
        page: list[Record] = []
        for row in rows:
            remaining -= wire_size(row)
            if page and remaining < 0:
                break
            page.append(row)
        return page


def wire_size(row: Record) -> int:
    text = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
    return estimate(json.dumps(text, ensure_ascii=False)) + 1


class Index(ScanValue):
    """Browse the evidence index, optionally by repository or path prefix."""

    repository_id: PositiveInt | None = None
    prefix: str = Field(default="", max_length=1024)
    offset: NonNegativeInt = 0


class Open(ScanValue):
    """Read or revisit these original excerpts in order."""

    ids: tuple[EvidenceId, ...] = Field(min_length=1, max_length=256)


def original(item: Evidence) -> Record:
    origin = item.origin
    if not origin:
        raise ValueError("Missing project origin")
    return {
        "id": item.id,
        "repositoryId": origin.pin.repository_id,
        "mode": origin.mode,
        "path": item.path,
        "start": item.line,
        "end": origin.end,
        "text": item.excerpt,
    }


class Archive:
    def __init__(self, source: ReviewInput) -> None:
        self.source = source
        self.items = {item.id: item for item in source.evidence}

    def index(self, query: Index) -> Iterator[Record]:
        skip = query.offset
        for item in self.items.values():
            row = original(item)
            if query.repository_id and query.repository_id != row["repositoryId"]:
                continue
            if not item.path.startswith(query.prefix):
                continue
            if skip:
                skip -= 1
                continue
            del row["text"]
            yield row

    def open(self, query: Open) -> Iterator[Record]:
        if len(set(query.ids)) != len(query.ids) or not self.items.keys() >= set(
            query.ids
        ):
            raise RejectedOutput(OutputRule.UNKNOWN_EVIDENCE)
        return (original(self.items[key]) for key in query.ids)
