"""A scripted reader for the export fixture, independent of case IDs and grades."""

from collections.abc import Awaitable, Callable
from typing import Literal

from codesec.assessment import AssessmentStrategy, InferAssessment
from codesec.domain import ScanValue
from codesec.review import (
    AssessmentDraft,
    Chapter,
    ChapterSupport,
    ConcernDraft,
    Evidence,
    ReviewInput,
    Strength,
)
from examples.evaluation.cases import LIMITATIONS

type Read = Callable[[str], Awaitable[Evidence]]
type Finding = Literal[
    "documented", "consistent", "conflict", "order-only", "omission-checked"
]


class Note(ScanValue):
    path: str
    outcome: Finding | Literal["unknown"]
    claim: Strength | None
    open_question: ConcernDraft


async def components(read: Read, missing: tuple[str, ...]) -> tuple[Note, ...]:
    notes: list[Note] = []
    support: list[ChapterSupport] = []

    def record(
        item: Evidence,
        chapter: Chapter,
        statement: str,
        outcome: Finding,
        question: str,
    ) -> None:
        support.append(ChapterSupport(chapter=chapter, evidence_ids=(item.id,)))
        notes.append(
            Note(
                path=item.path,
                outcome=outcome,
                claim=Strength(
                    chapter=chapter, statement=statement, evidence_ids=(item.id,)
                ),
                open_question=ConcernDraft(
                    concern=question, support=tuple(support), limitation=None
                ),
            )
        )

    policy = await read("README.md")
    if policy.excerpt != "Exports omit email addresses by default.":
        raise ValueError("Unrecognized export policy")
    record(
        policy,
        "04-security-controls",
        "The README says exports omit email by default.",
        "documented",
        "Does the example match the documented default?",
    )

    example = await read("export.example.toml")
    if example.excerpt not in ("include_email = true", "include_email = false"):
        raise ValueError("Unrecognized export setting")
    conflict = example.excerpt == "include_email = true"
    if conflict and await read(policy.path) != policy:
        raise ValueError("Policy changed during the follow-up read")
    question = (
        "Which default should the example show?"
        if conflict
        else "Does the test check omission?"
    )
    record(
        example,
        "06-deployment",
        f"The example sets `{example.excerpt}`.",
        "conflict" if conflict else "consistent",
        question,
    )

    if "production.toml: unavailable" not in missing:
        raise ValueError("Expected the unavailable production fixture")
    notes.append(
        Note(
            path="production.toml",
            outcome="unknown",
            claim=None,
            open_question=notes[-1].open_question,
        )
    )

    test = await read("test_exports.py")
    match test.excerpt:
        case 'assert columns[0] == "order_id"':
            record(
                test,
                "07-test-coverage",
                "The test source checks column order.",
                "order-only",
                question
                if conflict
                else "How will maintainers notice a regression in email omission?",
            )
        case 'assert "email" not in columns':
            record(
                test,
                "07-test-coverage",
                "The test source checks email omission.",
                "omission-checked",
                question
                if conflict
                else "Is there evidence the omission check failed?",
            )
        case _:
            raise ValueError("Unrecognized export assertion")
    return tuple(notes)


async def fixed_notes(source: ReviewInput) -> tuple[Note, ...]:
    files = {item.path: item for item in source.evidence}

    async def read(path: str) -> Evidence:
        return files[path]

    return await components(read, source.missing)


def staged(strategy_id: str, notes: tuple[Note, ...]) -> AssessmentStrategy:
    async def propose(_source: ReviewInput, _infer: InferAssessment) -> AssessmentDraft:
        return AssessmentDraft(
            strengths=tuple(n.claim for n in notes if n.claim),
            limitations=LIMITATIONS,
            concerns=(notes[-1].open_question,),
        )

    return AssessmentStrategy(strategy_id, propose)
