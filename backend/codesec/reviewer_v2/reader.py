"""Host-owned coverage, working set and transitions for Conversational V2."""

import asyncio
import json
from collections import Counter
from dataclasses import replace
from functools import cached_property
from pathlib import PurePosixPath
from typing import Self

from pydantic import Field

from codesec.citations import ReadContext, verify_citations
from codesec.domain import Request, ScanRequest, ScanValue
from codesec.project_review import ProjectContext
from codesec.reader import (
    Limits,
    LineRanges,
    Location,
    Matches,
    SourceReader,
    lines,
    source_files,
    span_for,
    supplied_ranges,
)
from codesec.review import Citation, OutputRule, RejectedOutput, ReviewInput, Role
from codesec.review_contract import Infer
from codesec.reviewer_v2.conversation import (
    ROUTE,
    SAMPLED_ROUTE,
    Batch,
    Edit,
    Extension,
    Finish,
    LimitReached,
    ListFiles,
    Move,
    Note,
    Policy,
    PrimaryFile,
    Read,
    ReadingProgress,
    Recall,
    Reconsider,
    Search,
    Session,
    Turn,
)
from codesec.snapshot import MAX_BYTES, Pin

# Legacy full-1 approvals embed the source and reserve 4 MiB for other fields.
_FULL_STORAGE_BYTES = 12 * 1024 * 1024


def _area(path: str) -> str:
    file = PurePosixPath(path.lower())
    if path.startswith(".github/workflows/"):
        return "workflows"
    if (
        {"tests", "test", "spec"}.intersection(file.parts)
        or file.name.startswith("test_")
        or ".test." in file.name
    ):
        return "tests"
    if (
        file.name.startswith(("readme", "changelog"))
        or file.suffix in (".md", ".rst")
        or "docs" in file.parts
    ):
        return "docs"
    if (
        file.name
        in (
            "package.json",
            "pyproject.toml",
            "go.mod",
            "cargo.toml",
            "requirements.txt",
        )
        or file.suffix == ".lock"
    ):
        return "manifests"
    if (
        file.suffix in (".yaml", ".yml", ".toml", ".json", ".ini", ".conf")
        or file.name == "dockerfile"
    ):
        return "configuration"
    if "src" in file.parts or file.suffix in (
        ".py",
        ".js",
        ".ts",
        ".go",
        ".rs",
        ".swift",
        ".java",
        ".c",
        ".cpp",
        ".rb",
    ):
        return "source"
    return "other"


class FileInfo(ScanValue):
    path: str
    lines: int
    first_nonblank: int | None
    read: LineRanges = ()


class RepositoryMap(ScanValue):
    repository_id: int
    repository: str
    mode: Role
    pin: Pin | None
    problem: str | None = None
    excluded: int = 0
    unavailable: int = 0
    gaps: tuple[str, ...] = ()
    eligible: int = 0
    lines: int = 0
    supplied_lines: int = 0
    areas: dict[str, dict[str, int]] = Field(default_factory=dict)
    directories: tuple[str, ...] = ()
    files: tuple[FileInfo, ...] = ()


class IndexEntry(ScanValue):
    id: str
    repository_id: int
    path: str
    line: int
    end: int


class Excerpt(IndexEntry):
    excerpt: str


class Window(ScanValue):
    repositories: tuple[RepositoryMap, ...]
    notes: tuple[Note, ...]
    evidence: tuple[Excerpt, ...] = ()
    index: tuple[IndexEntry, ...] = ()
    # Avoid repeating the repository and path on every page of a large file.
    ranges: dict[int, dict[str, dict[str, tuple[int, int]]]] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )

    def fit(
        self,
        archive: dict[str, Excerpt],
        required: tuple[str, ...],
        priority: tuple[str, ...],
        policy: Policy,
        stage: str,
    ) -> Self:
        # Account for UTF-8 and JSON escaping. Swap entries for whole excerpts;
        # never split a receipt or replace its text with a model summary.
        size = policy.input_bytes
        if policy.full:
            selected = {key: archive[key] for key in required}
            ranges: dict[int, dict[str, dict[str, tuple[int, int]]]] = {}
            for key, item in archive.items():
                if key not in selected:
                    paths = ranges.setdefault(item.repository_id, {})
                    paths.setdefault(item.path, {})[key] = (item.line, item.end)
            window = self.model_copy(
                update={"evidence": tuple(selected.values()), "ranges": ranges}
            )
            remaining = size - len(window.model_dump_json().encode())
            if remaining < 0:
                # A batch target is not the model's context window. Send only
                # the required material and let the provider enforce its limit.
                if policy.expand_required:
                    return window
                raise LimitReached(
                    f"{stage}: Required map, notes, index or evidence exceed the context limit"
                )
            for key in dict.fromkeys(priority):
                if key in selected:
                    continue
                item = archive[key]
                cost = len(item.model_dump_json().encode()) + 1
                if cost <= remaining:
                    remaining -= cost
                    selected[key] = item
                    paths = ranges[item.repository_id]
                    del paths[item.path][key]
                    if not paths[item.path]:
                        del paths[item.path]
                    if not paths:
                        del ranges[item.repository_id]
            return window.model_copy(update={"evidence": tuple(selected.values())})
        entries = {
            key: IndexEntry.model_validate(item.model_dump(exclude={"excerpt"}))
            for key, item in archive.items()
        }
        indexed = self.model_copy(update={"index": tuple(entries.values())})
        remaining = size - len(indexed.model_dump_json().encode())
        chosen: list[Excerpt] = []
        for key in dict.fromkeys((*required, *priority)):
            item = archive[key]
            cost = len(item.model_dump_json().encode()) - len(
                entries[key].model_dump_json().encode()
            )
            if cost <= remaining or key in required:
                remaining -= cost
                chosen.append(item)
                del entries[key]
        if remaining < 0:
            raise LimitReached(
                f"{stage}: Required map, notes, index or evidence exceed the context limit"
            )
        return self.model_copy(
            update={"evidence": tuple(chosen), "index": tuple(entries.values())}
        )


class View(Window):
    phase: str
    allowed: tuple[str, ...]
    missing_primaries: tuple[int, ...]
    last_result: Matches | str | None
    calls_made: int
    stalled: int
    full_pass: bool = Field(default=False, exclude_if=lambda v: not v)
    omitted_notes: int = Field(default=0, exclude_if=lambda v: not v)
    calls_left: int | None = Field(default=None, exclude_if=lambda v: v is None)
    extension_available: bool = Field(default=False, exclude_if=lambda v: not v)
    extension_result: str | None = Field(default=None, exclude_if=lambda v: v is None)


class Changes(ScanValue):
    edits: tuple[Edit, ...] = Field(max_length=8)


class Explore(Changes):
    action: Read | Search | ListFiles | Recall | Reconsider


class Extendable(Explore):
    extension: Extension | None


class RequiredRead(Changes):
    action: Read


class BeginPass(Changes):
    action: Reconsider


class FinalPass(Changes):
    action: Finish | Read | Recall


class Curate(Changes):
    action: Finish | Recall


class Close(Changes):
    action: Finish


async def choose(view: View, infer: Infer) -> Move:
    if view.allowed == ("batch",):
        updates = await infer(
            view,
            "Read every supplied excerpt for the project's defensive review. The host sends "
            "the next batch automatically. Keep a compact notebook: record material facts, "
            "contradictions and open questions about existing controls. Use one short sentence "
            "per note and the exact E IDs that support it. Revise a related note rather than "
            "duplicating it. Return empty edits when this batch adds nothing relevant.",
            Changes,
        )
        return Move(edits=updates.edits, action=Batch())
    task = (
        "Document existing controls for one V4 project review. Choose one allowed action. "
        "Read at least one nonblank excerpt from each missing scan repository first. "
        "Context repositories can supplement scan evidence only. Areas are path hints. "
        "Read inclusive one-based lines, search literal text or list a path prefix "
        "(empty for root, offset 0 for the first 20 paths). Recall retrieves an exact saved E ID. "
        "Use edits to add supported facts and open questions, revise the same point or supersede "
        "a conclusion when evidence changes. Omit unchanged notes. Notes are not evidence. "
    )
    if view.full_pass:
        task = (
            "The primary text pass is complete. Review the notebook against the supplied "
            "evidence. Revise or supersede notes when necessary. The ranges index groups "
            "saved E IDs by repository and path. Recall retrieves an exact excerpt. "
            "Only optional context repositories can have unread text. Context can supplement "
            "primary evidence but cannot support a decision alone. Choose one allowed action. "
        )
    output: type[Changes]
    if view.phase == "reconsider":
        task += (
            "Reconsider the whole project now. Check contradictions, missing qualifications and "
            "test scope. Finish with curated E IDs and explicit limitations, even with no concerns. "
            "If allowed, request a targeted unread range or recall only to resolve a specific uncertainty."
        )
        if view.full_pass:
            task += (
                " Select a small set of the strongest supporting and contrary excerpts across "
                "the chapters. The assessor can recall other IDs."
            )
        output = Close if view.allowed == ("finish",) else FinalPass
        if view.allowed == ("finish", "recall"):
            output = Curate
    elif view.allowed == ("read",):
        task += "Make progress now: read unseen nonblank lines in a missing scan repository."
        output = RequiredRead
    elif view.allowed == ("reconsider",):
        task += "Enter the final pass now. Explain gaps including areas left unread."
        output = BeginPass
    else:
        task += (
            "Compare source, documentation, examples and tests. Once all primaries have evidence, "
            "request reconsideration when ready. Reserve two calls to close if a limit is shown."
        )
        output = Explore
        if view.extension_available:
            task += " Request extra calls only for an active question and a specific unread target, otherwise set extension to null."
            output = Extendable
    reply = await infer(view, task, output)
    return Move.model_validate(reply.model_dump())


def _edit(
    session: Session, edits: tuple[Edit, ...], known: set[str]
) -> tuple[Note, ...]:
    active = {n.id: n for n in session.notes}
    count = sum(n.version == 1 for n in session.revisions)
    revisions = list(session.revisions)
    for edit in edits:
        previous = active.pop(edit.note_id, None) if edit.note_id else None
        if (
            (edit.operation == "add" and edit.note_id is not None)
            or (edit.operation != "add" and not previous)
            or (edit.kind == "statement" and not edit.evidence_ids)
            or len(set(edit.evidence_ids)) != len(edit.evidence_ids)
            or not known.issuperset(edit.evidence_ids)
        ):
            raise RejectedOutput(OutputRule.NOTE_EDIT)
        if edit.operation == "revise" and previous:
            key, version = previous.id, previous.version + 1
        else:
            count += 1
            key, version = f"N{count}", 1
        revisions.append(
            Note(
                id=key,
                version=version,
                supersedes=edit.note_id if edit.operation == "supersede" else None,
                kind=edit.kind,
                text=edit.text,
                evidence_ids=edit.evidence_ids,
            )
        )
    return tuple(revisions)


class Reader:
    def __init__(
        self, context: ReadContext | ProjectContext, request: Request, policy: Policy
    ) -> None:
        self.policy = policy
        self.full = policy.full
        route = ROUTE if self.full else SAMPLED_ROUTE
        self.archive: dict[str, Excerpt] = {}
        self.project: ProjectContext | None = None
        self.maps: dict[int, RepositoryMap] = {}
        if isinstance(context, ProjectContext):
            if (
                context.plan.engine != route
                or context.plan.combined_job().plan.request != request
            ):
                raise ValueError("Project differs from the V2 approval")
            self.project = context
            scan = context.ref
            self.reads = dict(context.reads)
            for repo in context.plan.repositories:
                key = repo.source.repository_id
                self.maps[key] = RepositoryMap(
                    repository_id=key,
                    repository=repo.source.repository,
                    mode=repo.source.mode,
                    pin=repo.pin,
                    problem=repo.problem,
                )
        else:
            pin = context.expected.pin
            if (
                not isinstance(request, ScanRequest)
                or pin.repository != request.repository
            ):
                raise ValueError("Wrong V2 repository")
            scan = context.expected.scan
            self.reads = {pin.repository_id: context}
            self.maps[pin.repository_id] = RepositoryMap(
                repository_id=pin.repository_id,
                repository=pin.repository.name,
                mode="scan",
                pin=pin,
            )
        self.files: dict[int, dict[str, FileInfo]] = {}
        self.data: dict[int, dict[str, bytes]] = {}
        for key, read in self.reads.items():
            if (
                read.log.spans
                or read.expected.scan != scan
                or read.expected.pin != self.maps[key].pin
                or read.log.scope != read.expected
            ):
                raise ValueError("Expected a fresh pinned V2 context")
            if self.full and any(f.deferred for f in read.snapshot.files):
                raise LimitReached("read: Approved inventory still has deferred paths")
            data = source_files(read.snapshot, read.inventory)
            self.data[key] = data
            files: dict[str, FileInfo] = {}
            for path in sorted(data):
                content = lines(data[path])
                first = next(
                    (i for i, line in enumerate(content, 1) if line.decode().strip()),
                    None,
                )
                files[path] = FileInfo(
                    path=path, lines=len(content), first_nonblank=first
                )
            self.files[key] = files
            gaps = tuple(
                f"{p.path}: {p.disposition}"
                for p in read.inventory.files
                if p.gap and read.inventory.rules.selects(p.path)
            )
            self.maps[key] = self.maps[key].model_copy(
                update={
                    "problem": None
                    if any(f.first_nonblank for f in files.values())
                    else "no-source",
                    "eligible": sum(
                        not self.full or bool(f.first_nonblank) for f in files.values()
                    ),
                    "lines": sum(
                        f.lines
                        for f in files.values()
                        if not self.full or f.first_nonblank
                    ),
                    "directories": tuple(
                        dict.fromkeys(p.split("/")[0] for p in files if "/" in p)
                    )[:12],
                    "excluded": len(read.inventory.files) - len(files) - len(gaps),
                    "unavailable": len(gaps),
                    "gaps": gaps[:8],
                }
            )
        self.primary = {
            key
            for key, repo in self.maps.items()
            if repo.mode == "scan" and not repo.problem
        }
        if not self.primary or not self.primary <= self.reads.keys():
            raise LimitReached("read: No readable primary repository")
        minimum = len(self.primary) + 2
        cap = policy.ceiling
        if not self.full and cap is not None and cap < minimum:
            raise LimitReached(
                "read: Cannot reserve primary coverage and two closing calls"
            )
        self.session = Session(
            route=route,
            scan=scan,
            request=request,
            allowance=min(cap, max(16, minimum))
            if cap is not None and policy.profile == "standard-1"
            else cap,
        )

    @cached_property
    def batches(self) -> tuple[tuple[Excerpt, ...], ...]:
        # Make the boundaries independent of model choices and retry counts. Pack
        # many individually citable excerpts, leaving room for the map and notes.
        size = self.policy.input_bytes
        budget = size * 3 // 4
        target = min(4096, budget)
        batches: list[tuple[Excerpt, ...]] = []
        pending: list[Excerpt] = []
        used = total = number = 0
        for key in sorted(self.primary):
            for path, file in self.files[key].items():
                if not file.first_nonblank:
                    continue
                data = self.data[key][path]
                total += len(data)
                if not self.policy.file_backed and total > _FULL_STORAGE_BYTES:
                    raise LimitReached(
                        "read: Primary text exceeds the evidence storage limit"
                    )
                content = lines(data)
                start = 0
                length = 0
                nonblank = False
                for end in range(file.lines + 1):
                    # Close before a long line, not after combining it with an
                    # otherwise small range. Keep blanks with citable text.
                    text = content[end].decode() if end < file.lines else ""
                    # JSON quotes cost as much as an escaped LF between lines.
                    line_cost = len(json.dumps(text, ensure_ascii=False).encode())
                    if end < file.lines and (
                        not nonblank
                        or not text.strip()
                        or (length < target and length + line_cost <= budget)
                    ):
                        length += line_cost
                        nonblank |= bool(text.strip())
                        continue
                    number += 1
                    item = Excerpt(
                        id=f"E{number}",
                        repository_id=key,
                        path=path,
                        line=start + 1,
                        end=end,
                        excerpt=b"\n".join(content[start:end]).decode(),
                    )
                    cost = len(item.model_dump_json().encode()) + 1
                    if pending and used + cost > budget:
                        batches.append(tuple(pending))
                        pending, used = [], 0
                    if cost > size and not self.policy.expand_required:
                        raise LimitReached(
                            "read: An intact line range exceeds the context limit"
                        )
                    pending.append(item)
                    used += cost
                    start, length, nonblank = end, line_cost, True
        if pending:
            batches.append(tuple(pending))
        return tuple(batches)

    def progress(self) -> ReadingProgress:
        files: list[PrimaryFile] = []
        gaps: list[str] = []
        excluded = 0
        for key, repo in self.maps.items():
            if repo.mode != "scan":
                continue
            if repo.problem:
                gaps.append(f"{repo.repository}: {repo.problem}")
            # A primary with only blank files or exclusions still has a frozen
            # inventory, but the worker does not open a reader for it.
            context = self.reads.get(key)
            inventory = (
                self.project.inventories.get(key)
                if self.project
                else self.reads[key].inventory
            )
            if not inventory:
                continue
            seen = supplied_ranges(context.log.spans) if context else {}
            for item in inventory.files:
                path = item.path
                if item.gap:
                    gaps.append(f"{repo.repository}: {path}: {item.disposition}")
                    continue
                if item.disposition != "eligible":
                    excluded += 1
                    continue
                if not context or not self.files[key][path].first_nonblank:
                    gaps.append(f"{repo.repository}: {path}: empty or whitespace only")
                    continue
                ranges = seen.get(path, ())
                if ranges and (len(ranges) != 1 or ranges[0][0] != 1):
                    raise ValueError("Discontinuous primary delivery")
                files.append(
                    PrimaryFile(
                        repository_id=key,
                        path=path,
                        lines=self.files[key][path].lines,
                        through=ranges[0][1] if ranges else 0,
                    )
                )
        return ReadingProgress(
            files=tuple(files),
            excluded=excluded,
            gaps=tuple(gaps),
            excerpts=len(self.archive),
            assessment_ids=tuple(
                dict.fromkeys(
                    key for turn in self.session.assessment for key in turn.delivered
                )
            ),
        )

    @property
    def context(self) -> ReadContext | ProjectContext:
        if self.project:
            return replace(self.project, reads=self.reads, session=self.session)
        return next(iter(self.reads.values()))

    def source(self) -> ReviewInput:
        if not self.session.finished:
            raise ValueError("Missing V2 reconsideration and finish")
        if self.full and any(f.through != f.lines for f in self.progress().files):
            raise ValueError("Incomplete primary delivery")
        context = self.context
        if isinstance(context, ProjectContext):
            return context.source()
        return verify_citations(
            context,
            self.session.request,
            tuple(
                Citation(id=f"E{i}", span_id=span)
                for i, span in enumerate(self.session.span_ids, 1)
            ),
        )

    def project_map(self) -> tuple[RepositoryMap, ...]:
        result: list[RepositoryMap] = []
        for key, repo in self.maps.items():
            if repo.problem:
                result.append(repo)
                continue
            seen = supplied_ranges(self.reads[key].log.spans)
            counts: dict[str, Counter[str]] = {}
            entries: list[FileInfo] = []
            for path, file in self.files[key].items():
                ranges = seen.get(path, ())
                state = (
                    "blank"
                    if not file.first_nonblank
                    else "unread"
                    if not ranges
                    else "full"
                    if ranges == ((1, file.lines),)
                    else "partial"
                )
                counts.setdefault(_area(path), Counter())[state] += 1
                if file.first_nonblank:
                    entries.append(file.model_copy(update={"read": ranges}))
            total = sum(
                end - start + 1 for ranges in seen.values() for start, end in ranges
            )
            result.append(
                repo.model_copy(
                    update={
                        "areas": counts,
                        "supplied_lines": total,
                        "files": tuple(entries if len(entries) <= 16 else entries[:1]),
                    }
                )
            )
        return tuple(result)

    def view(self, calls: int) -> View:
        session = self.session
        last = session.history[-1] if session.history else None
        if session.finished or (last and calls < last.call):
            raise ValueError("Closed or inconsistent reading session")
        pending = self.batches[len(session.history) :] if self.full else ()
        missing = (
            tuple(sorted({e.repository_id for batch in pending for e in batch}))
            if self.full
            else tuple(
                sorted(key for key in self.primary if not self.reads[key].log.spans)
            )
        )
        left = session.allowance - calls if session.allowance is not None else None
        reserve = 1 if session.phase == "reconsider" else len(pending or missing) + 2
        if left is not None and left < reserve:
            raise LimitReached(
                "read: Not enough calls for mandatory coverage and reconsideration"
            )
        forced = left == reserve or session.stalled >= 3
        context = any(r.mode == "context" and not r.problem for r in self.maps.values())
        if pending:
            allowed = ("batch",)
        elif session.phase == "reconsider":
            allowed = ("finish",) if forced else ("finish", "recall", "read")
            if self.full and not context and not forced:
                allowed = ("finish", "recall")
        elif forced or (self.full and not context):
            allowed = ("read",) if missing else ("reconsider",)
        else:
            allowed = ("read", "search", "list", "recall") + (
                () if missing else ("reconsider",)
            )
        extend = (
            not forced
            and self.policy.profile == "standard-1"
            and session.phase == "read"
            and left == reserve + 1
            and session.allowance != self.policy.ceiling
        )
        view = View(
            repositories=self.project_map(),
            notes=() if pending else session.notes,
            full_pass=self.full,
            phase=session.phase,
            allowed=allowed,
            missing_primaries=missing,
            last_result=last.result if last else None,
            calls_made=calls,
            calls_left=left,
            stalled=session.stalled,
            extension_available=extend,
            extension_result=last.grant if last else None,
        )
        if pending:
            notes = session.notes
            batch = view.model_copy(
                update={"evidence": pending[0], "omitted_notes": len(notes)}
            )
            remaining = self.policy.input_bytes - len(batch.model_dump_json().encode())
            if remaining < 0:
                if self.policy.expand_required:
                    return batch
                raise LimitReached(
                    "read: Primary batch and map exceed the context limit"
                )
            recent: list[Note] = []
            for note in reversed(notes):
                remaining -= len(note.model_dump_json().encode()) + 1
                if remaining < 0:
                    break
                recent.append(note)
            return batch.model_copy(
                update={
                    "notes": tuple(reversed(recent)),
                    "omitted_notes": len(notes) - len(recent),
                }
            )
        archive = self.archive
        required: tuple[str, ...] = ()
        if last and isinstance(last.move.action, Recall):
            required = (last.move.action.evidence_id,)
        elif self.full and last and isinstance(last.move.action, Read):
            item = self._supplement(last.move.action, len(archive) + 1)
            archive = archive | {item.id: item}
            required = (item.id,)
        elif (
            last
            and isinstance(last.move.action, Read)
            and last.result == f"E{len(self.archive)}"
        ):
            required = (last.result,)
        questions = tuple(
            key
            for note in session.notes
            if note.kind == "question"
            for key in note.evidence_ids
        )
        return view.fit(
            archive,
            required,
            (*questions, *reversed(self.archive)),
            self.policy,
            "read",
        )

    def _supplement(self, action: Read, number: int) -> Excerpt:
        key, path = action.repository_id, action.path
        file = self.files[key].get(path)
        if (
            key in self.primary
            or not file
            or not action.start <= action.end <= file.lines
        ):
            raise RejectedOutput(OutputRule.READING_ACTION)
        content = lines(self.data[key][path])
        return Excerpt(
            id=f"E{number}",
            repository_id=key,
            path=path,
            line=action.start,
            end=action.end,
            excerpt=b"\n".join(content[action.start - 1 : action.end]).decode(),
        )

    def _unread(self, action: Read, reads: dict[int, ReadContext]) -> bool:
        key, path = action.repository_id, action.path
        data = self.data.get(key, {}).get(path)
        if not data:
            return False
        seen = supplied_ranges(reads[key].log.spans).get(path, ())
        return any(
            line.decode().strip() and not any(a <= i <= b for a, b in seen)
            for i, line in enumerate(
                lines(data)[action.start - 1 : action.end], action.start
            )
        )

    async def answer(self, move: Move, calls: int) -> Session:
        view = self.view(calls)
        action = move.action
        session = self.session
        invalid = RejectedOutput(OutputRule.READING_ACTION)
        if action.kind not in view.allowed or (
            move.extension and not view.extension_available
        ):
            raise invalid
        # Only accepting a valid reply commits the text supplied on this call.
        # The host computes the same view on replay, including any context read.
        archive = self.archive.copy()
        reads = self.reads.copy()
        ids = session.span_ids
        for excerpt in view.evidence:
            if excerpt.id in archive:
                continue
            key = excerpt.repository_id
            context = reads[key]
            spans = context.log.spans
            span = span_for(
                context.expected,
                len(spans) + 1,
                excerpt.path,
                excerpt.line,
                excerpt.end,
                excerpt.excerpt.encode(),
            )
            reads[key] = replace(
                context, log=context.log.model_copy(update={"spans": (*spans, span)})
            )
            ids += (span.id,)
            archive[excerpt.id] = excerpt
        revisions = _edit(session, move.edits, set(archive))
        phase = session.phase
        progressed = len(archive) > len(self.archive)
        result: Matches | str
        if isinstance(action, Batch):
            result = "Batch accepted"
        elif isinstance(action, Finish):
            chosen = set(action.evidence_ids)
            if (
                len(chosen) != len(action.evidence_ids)
                or not chosen <= archive.keys()
                or not self.primary <= {archive[k].repository_id for k in chosen}
            ):
                raise RejectedOutput(OutputRule.SELECTION)
            phase = "finished"
            result = "finished"
        elif isinstance(action, Reconsider):
            phase = "reconsider"
            result = action.gaps
        elif isinstance(action, Recall):
            if action.evidence_id not in archive:
                raise invalid
            result = action.evidence_id
        elif self.full and isinstance(action, Read):
            if not self._unread(action, reads):
                raise invalid
            result = self._supplement(action, len(archive) + 1).id
        else:
            key = action.repository_id
            if key not in reads or self.maps[key].problem:
                raise invalid
            context = reads[key]
            reader = SourceReader(
                context.snapshot,
                context.inventory,
                context.expected,
                Limits(results=20 if isinstance(action, Search) else 1000),
                previous=context.log,
            )
            if isinstance(action, ListFiles):
                paths = [p for p in self.files[key] if p.startswith(action.prefix)]
                end = action.offset + 20
                result = Matches(
                    locations=tuple(
                        Location(path=p, line=self.files[key][p].first_nonblank)
                        for p in paths[action.offset : end]
                    ),
                    truncated=end < len(paths),
                )
            elif isinstance(action, Search):
                if "\n" in action.literal:
                    raise invalid
                result = await reader.search(action.literal)
            else:
                if action.path not in self.files[key] or action.start > action.end:
                    raise invalid
                if view.allowed == ("read",) and key not in view.missing_primaries:
                    raise invalid
                try:
                    read = await reader.read_lines(
                        action.path, action.start, action.end
                    )
                except ValueError:
                    raise invalid from None
                result = "empty or blank range"
                if read.span and read.excerpt.strip():
                    span = read.span
                    progressed = self._unread(
                        action.model_copy(update={"end": span.end}), reads
                    )
                    reads[key] = replace(context, log=reader.log)
                    ids += (span.id,)
                    result = f"E{len(ids)}"
                    archive[result] = Excerpt(
                        id=result,
                        repository_id=key,
                        path=span.path,
                        line=span.start,
                        end=span.end,
                        excerpt=read.excerpt,
                    )
                if not progressed and session.stalled >= 3:
                    raise LimitReached("read: Stalled without new nonblank lines")
                if not progressed and (
                    view.allowed == ("read",) or phase == "reconsider"
                ):
                    raise invalid
        stalled = (
            0
            if progressed
            else session.stalled
            + int(isinstance(action, (Read, Search, ListFiles, Recall)))
        )
        updated = session.model_copy(
            update={
                "phase": phase,
                "span_ids": ids,
                "revisions": revisions,
                "stalled": stalled,
            }
        )
        allowance = session.allowance
        grant = None
        if move.extension:
            ext = move.extension
            assert allowance is not None and self.policy.ceiling is not None
            since = next(
                (
                    i + 1
                    for i, t in reversed(list(enumerate(session.history)))
                    if t.grant == "granted"
                ),
                0,
            )
            if not any(
                n.id == ext.question_id and n.kind == "question" for n in updated.notes
            ):
                grant = "denied: no active question"
            elif not self._unread(ext.target, reads):
                grant = "denied: no unread evidence at target"
            elif (
                since
                and not progressed
                and not any(t.progressed for t in session.history[since:])
            ):
                grant = "denied: no progress since previous grant"
            else:
                grant = "granted"
                allowance = min(allowance + 4, self.policy.ceiling)
        turn = Turn(
            call=calls + 1,
            move=move,
            delivered=tuple(e.id for e in view.evidence),
            result=result,
            progressed=progressed,
            grant=grant,
        )
        updated = updated.model_copy(
            update={"history": (*session.history, turn), "allowance": allowance}
        )
        if not self.fits_checkpoint(updated, archive):
            raise LimitReached(
                "read: Conversation and evidence exceed the storage limit"
            )
        self.session, self.reads, self.archive = updated, reads, archive
        return updated

    def fits_checkpoint(self, session: Session, archive: dict[str, Excerpt]) -> bool:
        if self.policy.file_backed:
            # Only the worker has the complete BSON record, including usage.
            return True
        size = len(session.model_dump_json().encode())
        # The first approvals checked the assessment history separately.
        if session.assessment and not self.policy.expand_required:
            return size <= MAX_BYTES
        size += sum(len(e.excerpt.encode()) for e in archive.values())
        return size <= (_FULL_STORAGE_BYTES if self.full else MAX_BYTES)

    async def restore(self, saved: Session) -> None:
        if (
            saved.route != self.session.route
            or saved.scan != self.session.scan
            or saved.request != self.session.request
        ):
            raise ValueError("V2 checkpoint belongs to another run")
        for turn in saved.history:
            await self.answer(turn.move, turn.call - 1)
            # Batch replay is CPU-only. Let the worker heartbeat and process
            # cancellation even when rebuilding a large file-backed review.
            if self.policy.file_backed:
                await asyncio.sleep(0)
        if self.session != saved:
            raise ValueError("V2 checkpoint differs from pinned actions and receipts")
