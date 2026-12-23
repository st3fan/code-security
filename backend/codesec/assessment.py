"""Trusted assessment strategies propose drafts from host-supplied evidence."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from codesec.review import AssessmentDraft, ReviewInput

type InferAssessment = Callable[[str], Awaitable[AssessmentDraft]]


@dataclass(frozen=True)
class AssessmentStrategy:
    id: str
    propose: Callable[[ReviewInput, InferAssessment], Awaitable[AssessmentDraft]]


ASSESS_TASK = (
    "Assess chapters 01–07. Cite each strength. Write its statement as a short "
    "Markdown paragraph with backticks for identifiers and bold only for a key "
    "phrase. Keep citations in evidenceIds. Record each concern or gap once, "
    "listing support separately for each affected chapter. Where support is "
    "missing, use an empty evidence list and explain the limitation. Give a "
    "reason for every chapter without evidence."
)


async def _fixed_v4(_source: ReviewInput, infer: InferAssessment) -> AssessmentDraft:
    return await infer(ASSESS_TASK)


FIXED_V4 = AssessmentStrategy("fixed-v4-v1", _fixed_v4)
