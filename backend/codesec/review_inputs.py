"""Run-owned evidence. Group receipts by file on disk, never in the review contract."""

from collections import defaultdict
from collections.abc import Iterator
from hashlib import sha256
from typing import Annotated, Literal

from bson import BSON
from pydantic import Field
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.common import MAX_BSON_SIZE

from codesec.domain import Identifier, ScanRef, ScanValue
from codesec.reader import ReadLog, Span, span_for
from codesec.review import (
    Citation,
    Evidence,
    Origin,
    Provenance,
    RepositoryCoverage,
    ReviewInput,
    Text,
)
from codesec.storage import Database, Record, load_scan

type _Number = Annotated[int, Field(strict=True, gt=0)]
type _Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class InputRef(ScanValue):
    run_id: Identifier
    storage_version: Literal["1"]
    sha256: _Digest

    @classmethod
    def for_source(cls, source: ReviewInput) -> InputRef:
        return cls(
            run_id=source.scan.run_id,
            storage_version="1",
            sha256=sha256(source.model_dump_json().encode()).hexdigest(),
        )


class _Header(InputRef):
    run_id: Identifier = Field(alias="_id")
    file_count: _Number
    excerpt_count: _Number
    # Validate the remaining ReviewInput fields together with their receipts.
    scope: Record
    provenance: Provenance | None
    coverage: tuple[RepositoryCoverage, ...]


class _Key(ScanValue):
    run_id: Identifier
    repository_id: _Number
    path: Text
    part: _Number | None = Field(default=None, exclude_if=lambda v: v is None)


class _Excerpt(ScanValue):
    id: Identifier
    ordinal: _Number
    start: _Number
    end: _Number
    text: Text = Field(repr=False)
    span_id: Identifier
    digest: _Digest
    extent: Literal["lines", "file"]


class _File(ScanValue):
    key: _Key = Field(alias="_id")
    storage_version: Literal["1"]
    excerpts: tuple[_Excerpt, ...] = Field(min_length=1)


class StorageLimit(ValueError):
    """Safe to report without logging the document or its contents."""


def _parts(key: _Key, excerpts: list[_Excerpt]) -> Iterator[Record]:
    record = _File(key=key, storage_version="1", excerpts=tuple(excerpts)).model_dump()
    if len(BSON.encode(record)) <= MAX_BSON_SIZE:
        yield record
        return

    # Repeated, overlapping reads can exceed a file's original size. Split only
    # at receipt boundaries, counting the BSON array keys and part number too.
    part = 1
    start = 0
    while start < len(excerpts):
        identity = {**key.model_dump(), "part": part}
        rows: list[Record] = []
        child: Record = {"_id": identity, "storageVersion": "1", "excerpts": rows}
        size = len(BSON.encode(child))
        while start < len(excerpts):
            row = excerpts[start].model_dump()
            # A BSON array element adds a type byte and a nul-terminated index.
            size += len(BSON.encode(row)) + len(str(len(rows))) + 2
            if size > MAX_BSON_SIZE:
                break
            rows.append(row)
            start += 1
        if not rows:
            raise StorageLimit("An individual evidence receipt exceeds the BSON limit")
        yield child
        part += 1


def input_records(source: ReviewInput, ref: InputRef) -> tuple[Record, list[Record]]:
    """Prepare the complete immutable write before opening the transaction."""
    if InputRef.for_source(source) != ref:
        raise ValueError("Review input differs from the acknowledged assessment")
    proof = source.provenance
    if proof and not (
        len(proof.reads.spans) == len(proof.citations) == len(source.evidence)
    ):
        raise ValueError("Expected one citation per supplied read")
    files: dict[_Key, list[_Excerpt]] = defaultdict(list)
    for ordinal, item in enumerate(source.evidence, 1):
        if item.id != f"E{ordinal}":
            raise ValueError("Expected evidence IDs in delivery order")
        if proof:
            span = proof.reads.spans[ordinal - 1]
            citation = proof.citations[ordinal - 1]
            if citation.id != item.id or citation.span_id != span.id:
                raise ValueError("Citation differs from the delivered read")
            repository_id = proof.reads.scope.pin.repository_id
            span_id, end, digest, extent = (
                span.id,
                span.end,
                span.digest,
                citation.extent,
            )
        elif item.origin:
            origin = item.origin
            repository_id = origin.pin.repository_id
            span_id, end, digest, extent = (
                origin.span_id,
                origin.end,
                origin.digest,
                "lines",
            )
        else:
            raise ValueError("Missing evidence receipt")
        key = _Key(run_id=ref.run_id, repository_id=repository_id, path=item.path)
        files[key].append(
            _Excerpt(
                id=item.id,
                ordinal=ordinal,
                start=item.line,
                end=end,
                text=item.excerpt,
                span_id=span_id,
                digest=digest,
                extent=extent,
            )
        )
    if proof:
        proof = proof.model_copy(
            update={
                "reads": ReadLog(scope=proof.reads.scope, spans=()),
                "citations": (),
            }
        )
    header = _Header(
        run_id=ref.run_id,
        storage_version=ref.storage_version,
        sha256=ref.sha256,
        file_count=len(files),
        excerpt_count=len(source.evidence),
        scope=source.model_dump(exclude={"evidence", "provenance", "coverage"}),
        provenance=proof,
        coverage=tuple(c.model_copy(update={"supplied": ()}) for c in source.coverage),
    ).model_dump()
    if len(BSON.encode(header)) > MAX_BSON_SIZE:
        raise StorageLimit("Review input metadata exceeds the BSON limit")
    return header, [part for key, items in files.items() for part in _parts(key, items)]


async def load_input(
    db: Database, ref: InputRef, session: AsyncClientSession | None = None
) -> ReviewInput:
    """Reconstruct in global delivery order and verify without fetching source."""
    header = _Header.model_validate(
        await db.review_inputs.find_one({"_id": ref.run_id}, session=session)
    )
    if (
        header.sha256 != ref.sha256
        or {"evidence", "coverage", "provenance"} & header.scope.keys()
    ):
        raise ValueError("Review input header differs from its reference")
    files: dict[tuple[int, str], list[_File]] = defaultdict(list)
    async for row in db.review_input_files.find(
        {"_id.runId": ref.run_id}, session=session
    ):
        child = _File.model_validate(row)
        files[child.key.repository_id, child.key.path].append(child)
    if len(files) != header.file_count:
        raise ValueError("Missing or unexpected evidence files")
    delivered: list[tuple[_Key, _Excerpt]] = []
    for parts in files.values():
        parts.sort(key=lambda child: child.key.part or 0)
        previous = 0
        for number, child in enumerate(parts, 1):
            if child.key.part != (number if len(parts) > 1 else None):
                raise ValueError("Missing or unexpected file continuation")
            for piece in child.excerpts:
                if piece.ordinal <= previous:
                    raise ValueError("Out-of-order file receipts")
                previous = piece.ordinal
                delivered.append((child.key, piece))
    if len(delivered) != header.excerpt_count:
        raise ValueError("Missing or unexpected evidence receipts")
    delivered.sort(key=lambda pair: pair[1].ordinal)
    evidence: list[Evidence] = []
    proof = header.provenance
    spans: list[Span] = []
    citations: list[Citation] = []
    repositories = {c.repository_id: c for c in header.coverage}
    supplied: dict[int, list[str]] = defaultdict(list)
    for ordinal, (key, piece) in enumerate(delivered, 1):
        # A unique multikey index alone allows repeated IDs inside one document.
        if piece.ordinal != ordinal or piece.id != f"E{ordinal}":
            raise ValueError("Missing, duplicate or out-of-order evidence")
        origin = None
        if proof:
            scope = proof.reads.scope
            end = piece.start + piece.text.count("\n")
            span = span_for(
                scope, ordinal, key.path, piece.start, end, piece.text.encode()
            )
            if (
                key.repository_id != scope.pin.repository_id
                or piece.end != end
                or piece.span_id != span.id
                or piece.digest != span.digest
            ):
                raise ValueError("Evidence differs from its supplied span")
            spans.append(span)
            citations.append(
                Citation(id=piece.id, span_id=span.id, extent=piece.extent)
            )
        else:
            repo = repositories.get(key.repository_id)
            if not repo or not repo.pin or piece.extent != "lines":
                raise ValueError("Evidence outside project scope")
            supplied[key.repository_id].append(piece.id)
            origin = Origin(
                pin=repo.pin,
                mode=repo.mode,
                span_id=piece.span_id,
                end=piece.end,
                digest=piece.digest,
            )
        evidence.append(
            Evidence(
                id=piece.id,
                path=key.path,
                line=piece.start,
                excerpt=piece.text,
                origin=origin,
            )
        )
    if proof:
        if proof.reads.spans or proof.citations:
            raise ValueError("Unexpected inline receipts")
        proof = proof.model_copy(
            update={
                "reads": ReadLog(scope=proof.reads.scope, spans=tuple(spans)),
                "citations": tuple(citations),
            }
        )
    if any(c.supplied for c in header.coverage):
        raise ValueError("Unexpected inline coverage")
    # ReviewInput verifies each combined receipt using its repository-local ordinal.
    source = ReviewInput.model_validate(
        {
            **header.scope,
            "evidence": evidence,
            "provenance": proof,
            "coverage": tuple(
                c.model_copy(update={"supplied": tuple(supplied[c.repository_id])})
                for c in header.coverage
            ),
        }
    )
    scan = await load_scan(db, ScanRef(run_id=ref.run_id), session=session)
    if source.request != scan.request or InputRef.for_source(source) != ref:
        raise ValueError("Restored evidence differs from the approved review input")
    return source
