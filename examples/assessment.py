"""Compare two assessment strategies on the same verified, synthetic source."""

import asyncio

from pydantic import TypeAdapter

from codesec.assessment import FIXED_V4, AssessmentStrategy, InferAssessment
from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanConfig, ScanRef, ScanRequest, ScanValue
from codesec.fixtures import REQUEST
from codesec.inventory import inventory
from codesec.reader import Scope, SourceReader
from codesec.report import ReportDocument, reconcile
from codesec.review import (
    AssessmentDraft,
    ChapterSupport,
    Citation,
    ConcernDraft,
    Limitation,
    ReviewInput,
    Strength,
)
from codesec.scripted import MODELS
from codesec.snapshot import Entry, File, Pin, Snapshot
from codesec.stages import assess, propose
from examples.inventory import regular


def example_tree(
    *,
    check: str = 'assert columns[0] == "order_id"',
    example: str = "include_email = false",
) -> Snapshot:
    pin = Pin(repository=REQUEST.repository, repository_id=7, tree="b" * 40)
    files = (
        regular("README.md", b"Exports omit email addresses by default.\n"),
        regular("test_exports.py", f"{check}\n".encode()),
        regular("export.example.toml", f"{example}\n".encode()),
    )
    unavailable = Entry(path="production.toml", mode="100644", size=20, sha="c" * 40)
    return Snapshot(pin, (*files, File(unavailable, None)))


async def example_source(
    *, run_id: str = "swap", tree: Snapshot | None = None
) -> ReviewInput:
    tree = tree or example_tree()
    plan = inventory(tree)
    scope = Scope(scan=ScanRef(run_id=run_id), reader="assessment", pin=tree.pin)
    reader = SourceReader(tree, plan, scope)
    for file in tree.files:
        if file.data is not None:
            await reader.read_lines(file.entry.path, 1, 1)
    return verify_citations(
        ReadContext(tree, plan, scope, reader.log),
        # The exports-v1 recordings pin both the original request and instructions.
        ScanRequest(
            repository=REQUEST.repository,
            config=ScanConfig(
                scope="full",
                provider="fixture",
                model="scripted",
                severity_scale="four-level",
            ),
        ),
        tuple(
            Citation(id=f"E{i}", span_id=span.id, extent="file")
            for i, span in enumerate(reader.log.spans, 1)
        ),
    )


async def _stand_in(source: ReviewInput, _infer: InferAssessment) -> AssessmentDraft:
    files = {e.path: e for e in source.evidence}
    example = files["export.example.toml"]
    return AssessmentDraft(
        strengths=(
            Strength(
                chapter="06-deployment",
                statement=f"The example sets `{example.excerpt}`.",
                evidence_ids=(example.id,),
            ),
        ),
        limitations=(
            Limitation(chapter="01-project-overview", reason="Export example only."),
            Limitation(chapter="02-source-inventory", reason="Partial snapshot."),
            Limitation(chapter="03-security-architecture", reason="No data flows."),
            Limitation(chapter="05-dependencies", reason="No manifests."),
            Limitation(chapter="06-deployment", reason="Production settings unknown."),
        ),
        concerns=(
            ConcernDraft(
                concern="Does the column-order assertion check the documented default?",
                support=(
                    ChapterSupport(
                        chapter="04-security-controls",
                        evidence_ids=(files["README.md"].id, example.id),
                    ),
                    ChapterSupport(
                        chapter="07-test-coverage",
                        evidence_ids=(files["test_exports.py"].id,),
                    ),
                ),
                limitation="No test results supplied.",
            ),
        ),
    )


STAND_IN = AssessmentStrategy("export-example-v1", _stand_in)


class OfflineResult(ScanValue):
    strategy: str
    prompt_revision: str
    documents: tuple[ReportDocument, ...]


async def run(source: ReviewInput, strategy: AssessmentStrategy) -> OfflineResult:
    assessment = await assess(source, MODELS["assess"], strategy=strategy)
    return OfflineResult(
        strategy=strategy.id,
        prompt_revision=source.prompt_revision,
        documents=reconcile(assessment, await propose(assessment)),
    )


async def main() -> None:
    source = await example_source()
    results = [await run(source, strategy) for strategy in (FIXED_V4, STAND_IN)]
    print(TypeAdapter(list[OfflineResult]).dump_json(results, indent=2).decode())


if __name__ == "__main__":
    asyncio.run(main())
