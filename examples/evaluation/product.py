"""Run the three assessment methods through the same V4 report stages."""

import asyncio
import json
from collections import defaultdict
from pathlib import Path
from time import perf_counter
from typing import TextIO
from uuid import uuid4

import httpx2

from codesec.citations import ReadContext
from codesec.domain import OPENAI_SOL, Identifier, ScanRef, ScanValue
from codesec.inference import HostedCall, outbound
from codesec.inventory import inventory
from codesec.projects import (
    STAGES,
    Excerpt,
    HostedPlan,
    Job,
    ProviderFailure,
    Usage,
    whole_repository_plan,
)
from codesec.reader import Limits, Scope, SourceReader
from codesec.report import ReportDocument, reconcile
from codesec.review import (
    Assessment,
    AssessmentDraft,
    ReportProposal,
    Text,
    assemble_assessment,
)
from codesec.snapshot import MAX_BYTES, Snapshot
from codesec.stages import FIXED_ENGINE
from examples.evaluation import pilot
from examples.evaluation.live_readers import STAGED_TASK, Reader
from examples.evaluation.paired import UsageSummary, usage
from examples.evaluation.pilot import DraftBudget

SELECT = """Choose the next files to read together from this approved inventory to explain existing defensive controls. Follow open questions about how components relate. Select IDs only. Revisiting a file costs another read. Return an empty list when enough evidence has been read, never on the first turn."""
NOTE = """Summarize what this component establishes about existing defensive controls. Note any open question about how the components fit together. Distinguish documentation, test source and runtime evidence. Refer to filenames, not evidence IDs. Previous notes are leads only."""
MAIN = DraftBudget(requests=5, input_tokens=262144, output_tokens=8192, seconds=300)
NOTES = DraftBudget(requests=4, input_tokens=262144, output_tokens=768, seconds=90)
CHOICES = DraftBudget(requests=4, input_tokens=24576, output_tokens=256, seconds=60)
DEADLINE = 1800


class Choice(ScanValue):
    files: tuple[Identifier, ...]


class Note(ScanValue):
    summary: Text
    question: Text | None


def components(plan: HostedPlan) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for i, part in enumerate(plan.excerpts, 1):
        match part.path.split("/")[0]:
            case "src" | "tests" as group:
                pass
            case name if name.endswith(".md"):
                group = "documentation"
            case _:
                group = "build and packaging"
        groups[group].append(f"F{i}")
    return dict(groups)


class Attempt(ScanValue):
    step: str
    files: tuple[Excerpt, ...]
    usage: Usage | None
    seconds: float
    problem: str | None


class Result(ScanValue):
    run_id: str
    method: Reader
    seconds: float
    totals: UsageSummary
    problem: str | None
    documents: tuple[ReportDocument, ...]


async def context(
    tree: Snapshot, ref: ScanRef, parts: tuple[Excerpt, ...]
) -> ReadContext:
    inv = inventory(tree)
    scope = Scope(scan=ref, reader="assessment", pin=tree.pin)
    reader = SourceReader(
        tree,
        inv,
        scope,
        Limits(
            calls=len(parts), results=sum(part.end for part in parts), bytes=MAX_BYTES
        ),
    )
    for part in parts:
        result = await reader.read_lines(part.path, part.start, part.end)
        if result.status != "ok":
            raise ValueError("Approved file unavailable")
    return ReadContext(tree, inv, scope, reader.log)


class Review:
    def __init__(
        self,
        tree: Snapshot,
        plan: HostedPlan,
        log: TextIO,
        transport: httpx2.AsyncBaseTransport | None,
    ) -> None:
        if (
            plan.selection != OPENAI_SOL
            or whole_repository_plan(
                tree,
                MAIN,
                engine=FIXED_ENGINE.route,
                severity_scale=plan.severity_scale,
            )
            != plan
        ):
            raise ValueError("Snapshot or model differs from approval")
        self.tree = tree
        self.plan = plan
        self.ref = ScanRef(run_id=uuid4().hex)
        self.log = log
        self.transport = transport
        self.attempts: list[Attempt] = []
        self.files = {f"F{i}": part for i, part in enumerate(plan.excerpts, 1)}

    def record(self, attempt: Attempt, output: ScanValue | None) -> None:
        self.attempts.append(attempt)
        print(
            json.dumps(
                {
                    "attempt": attempt.model_dump(mode="json"),
                    "output": output.model_dump(mode="json") if output else None,
                }
            ),
            file=self.log,
            flush=True,
        )

    async def request[T: ScanValue](
        self,
        step: str,
        task: str,
        schema: type[T],
        data: str,
        ids: list[str],
        budget: DraftBudget,
        parts: tuple[Excerpt, ...],
    ) -> T:
        started = perf_counter()
        try:
            call = await pilot.sol(data, ids, task, schema, budget, self.transport)
        except asyncio.CancelledError:
            self.record(
                Attempt(
                    step=step,
                    files=parts,
                    usage=None,
                    seconds=perf_counter() - started,
                    problem="Interrupted",
                ),
                None,
            )
            raise
        self.record(
            Attempt(
                step=step,
                files=parts,
                usage=call.usage,
                seconds=call.seconds,
                problem=call.problem,
            ),
            call.answer,
        )
        if not call.answer:
            raise ProviderFailure(call.problem)
        return call.answer

    async def notes(self, method: Reader) -> tuple[tuple[Excerpt, ...], list[Note]]:
        if method == "fixed":
            return self.plan.excerpts, []
        seen: set[str] = set()
        notes: list[Note] = []
        index = {key: part.path for key, part in self.files.items()}
        groups = list(components(self.plan).values())
        for turn in range(len(groups) if method == "staged" else CHOICES.requests):
            previous = [note.model_dump() for note in notes]
            if method == "staged":
                keys = groups[turn]
            else:
                choice = await self.request(
                    "select",
                    SELECT,
                    Choice,
                    json.dumps(
                        {
                            "inventory": index,
                            "alreadyRead": sorted(seen),
                            "notes": previous,
                        }
                    ),
                    list(index),
                    CHOICES,
                    (),
                )
                keys = list(choice.files)
                if not keys and seen:
                    break
                if (
                    not keys
                    or not set(keys) <= index.keys()
                    or len(set(keys)) != len(keys)
                ):
                    raise ValueError("Invalid file selection")
            parts = tuple(self.files[k] for k in keys)
            batch = await context(self.tree, self.ref, parts)
            source = self.hosted(batch, parts).source
            payload = json.dumps(
                {"notes": previous, "source": json.loads(outbound(source, source))},
                ensure_ascii=False,
            )
            notes.append(
                await self.request("note", NOTE, Note, payload, keys, NOTES, parts)
            )
            seen.update(keys)
        return tuple(part for key, part in self.files.items() if key in seen), notes

    def hosted(self, batch: ReadContext, parts: tuple[Excerpt, ...]) -> HostedCall:
        # Rebind the five stages to the actual subset, never the full input pool.
        plan = self.plan
        if parts != plan.excerpts:
            plan = plan.model_copy(
                update={"excerpts": parts, "whole_repository_digest": None}
            )

        async def approved() -> bool:
            return all(part in self.plan.excerpts for part in parts)

        return HostedCall(
            Job(project="omlx-gateway", plan=plan),
            batch,
            self.transport,
            approved=approved,
        )

    async def review(self, method: Reader) -> tuple[ReportDocument, ...]:
        parts, notes = await self.notes(method)
        batch = await context(self.tree, self.ref, parts)
        original: Assessment | None = None
        previous: ScanValue | None = None
        for stage in STAGES:
            call = self.hosted(batch, parts)
            if stage == "assess" and notes:
                source = call.source
                payload = json.dumps(
                    {
                        "source": json.loads(outbound(source, source)),
                        "notes": [note.model_dump() for note in notes],
                    },
                    ensure_ascii=False,
                )
                draft = await self.request(
                    stage,
                    STAGED_TASK,
                    AssessmentDraft,
                    payload,
                    [e.id for e in source.evidence],
                    MAIN,
                    parts,
                )
                previous = assemble_assessment(source, draft)
            else:
                started = perf_counter()
                answer = None
                try:
                    async with asyncio.timeout(MAIN.seconds):
                        answer = await FIXED_ENGINE.advance(
                            stage,
                            call.source if stage == "assess" else previous,
                            call.infer,
                        )
                finally:
                    self.record(
                        Attempt(
                            step=stage,
                            files=parts,
                            usage=call.usage,
                            seconds=perf_counter() - started,
                            problem=None if answer else "Stage did not complete",
                        ),
                        answer,
                    )
                previous = answer
            if isinstance(previous, Assessment):
                original = previous
        if not original or not isinstance(previous, ReportProposal):
            raise ValueError("Incomplete review")
        return reconcile(original, previous)


async def run_method(
    method: Reader,
    tree: Snapshot,
    plan: HostedPlan,
    directory: Path,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> Result:
    started = perf_counter()
    problem = None
    documents: tuple[ReportDocument, ...] = ()
    with (directory / f"{method}.jsonl").open("x", encoding="utf-8") as log:
        review = Review(tree, plan, log, transport)
        try:
            async with asyncio.timeout(DEADLINE):
                documents = await review.review(method)
        except TimeoutError:
            problem = "Review timed out"
        except (ValueError, ProviderFailure) as exc:
            problem = str(exc) or "Invalid stage result"
    result = Result(
        run_id=review.ref.run_id,
        method=method,
        seconds=perf_counter() - started,
        totals=usage(review.attempts),
        problem=problem,
        documents=documents,
    )
    with (directory / f"{method}.json").open("x", encoding="utf-8") as output:
        print(result.model_dump_json(), file=output)
    return result
