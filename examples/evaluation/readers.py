"""Compare assessment structure first, then the delivery of approved text."""

from dataclasses import dataclass
from hashlib import sha256
from time import perf_counter

from pydantic import TypeAdapter

from codesec.assessment import FIXED_V4, AssessmentStrategy
from codesec.coverage import Coverage, coverage
from codesec.domain import ScanValue
from codesec.inventory import inventory
from codesec.reader import Span
from codesec.review import Evidence, Exclusion, ReviewInput
from codesec.snapshot import Snapshot
from examples.evaluation import Result, Settings, totals
from examples.evaluation.cases import CASES, source_for, tree_for
from examples.evaluation.interactive import FixtureReader
from examples.evaluation.replay import recordings, replay
from examples.evaluation.scoring import Scores, grade
from examples.evaluation.staged import Note, components, fixed_notes, staged

REVISION = "readers-v2"
A, B, C = FIXED_V4.id, "staged-v1", "interactive-v1"


@dataclass(frozen=True)
class Arm:
    source: ReviewInput
    strategy: AssessmentStrategy
    notes: tuple[Note, ...]
    on_demand_attempts: tuple[str, ...] = ()

    def notes_digest(self) -> str:
        return sha256(TypeAdapter(tuple[Note, ...]).dump_json(self.notes)).hexdigest()


async def prepare(name: str, tree: Snapshot, approved: ReviewInput) -> Arm:
    if name == A:
        return Arm(approved, FIXED_V4, ())
    if name == B:
        notes = await fixed_notes(approved)
        return Arm(approved, staged(name, notes), notes)
    if name == C:
        reader = FixtureReader(tree, approved)
        notes = await components(reader.read, approved.missing)
        return Arm(
            reader.supplied(), staged(name, notes), notes, tuple(reader.attempts)
        )
    raise ValueError("Unknown fixture reader")


class Run(Result):
    local_seconds: float
    on_demand_attempts: tuple[str, ...]
    deliveries: tuple[Span, ...]
    evidence: tuple[Evidence, ...]
    coverage: Coverage
    missing: tuple[str, ...]
    notes: tuple[Note, ...]
    exclusions: tuple[Exclusion, ...]


class Change(ScanValue):
    retained: tuple[str, ...]
    gained: tuple[str, ...]
    lost: tuple[str, ...]
    improved: tuple[str, ...]
    regressed: tuple[str, ...]


def change(case_id: str, left: Result, right: Result) -> Change | None:
    a, b = left.grade, right.grade
    if not a or not b:
        return None
    before = a.supported_facts(case_id)
    after = b.supported_facts(case_id)
    improved: list[str] = []
    regressed: list[str] = []
    for key, x in a.scores.items():
        y = b.scores[key]
        delta = y.numerator * x.denominator - x.numerator * y.denominator
        if key in ("omissions", "contradictions"):
            delta = -delta
        if delta:
            (improved if delta > 0 else regressed).append(key)
    return Change(
        retained=tuple(sorted(before & after)),
        gained=tuple(sorted(after - before)),
        lost=tuple(sorted(before - after)),
        improved=tuple(improved),
        regressed=tuple(regressed),
    )


class ComparisonCase(ScanValue):
    pool_digest: str
    prompt_revision: str
    knowledge_base: str
    runs: dict[str, Run]
    staging: Change | None
    interactive: Change | None


class ReaderComparison(Settings):
    reader_revision: str = REVISION
    cases: dict[str, ComparisonCase]
    totals: dict[str, Scores]


async def compare_readers() -> ReaderComparison:
    baseline = recordings()
    records = recordings(REVISION)
    cases: dict[str, ComparisonCase] = {}
    for case in CASES:
        tree = tree_for(case)
        plan = inventory(tree)
        approved = await source_for(case)
        runs: dict[str, Run] = {}
        for name in (A, B, C):
            start = perf_counter()
            arm = await prepare(name, tree, approved)
            steps = (baseline if name == A else records)[case.id][name].copy()
            if name != A and steps.pop("notes", None) != arm.notes_digest():
                raise ValueError(f"Replay mismatch: {case.id}/{name}/notes")
            trial = await replay(case, arm.source, arm.strategy, steps)
            elapsed = perf_counter() - start
            source = arm.source
            assert source.provenance
            observed = (
                trial.proposal.consolidated.classified.observations
                if trial.proposal
                else None
            )
            runs[name] = Run(
                local_seconds=elapsed,
                on_demand_attempts=arm.on_demand_attempts,
                deliveries=source.provenance.reads.spans,
                evidence=source.evidence,
                coverage=coverage(
                    tree,
                    plan,
                    approved=(source,),
                    supplied=(source,),
                    completed=(trial.assessment,),
                ),
                missing=source.missing,
                notes=arm.notes,
                exclusions=observed.exclusions if observed else (),
                simulated_calls=trial.calls,
                last_completed="reconcile" if trial.progress else "assess",
                report_outcome=trial.progress.outcome if trial.progress else None,
                grade=grade(case.id, trial),
            )
        cases[case.id] = ComparisonCase(
            pool_digest=baseline[case.id][A]["input"],
            prompt_revision=approved.prompt_revision,
            knowledge_base=approved.knowledge_base,
            runs=runs,
            staging=change(case.id, runs[A], runs[B]),
            interactive=change(case.id, runs[B], runs[C]),
        )
    return ReaderComparison(
        cases=cases,
        totals={
            name: totals([c.runs[name] for c in cases.values()]) for name in (A, B, C)
        },
    )
