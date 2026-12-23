"""Scripted evidence checks for the export fixture. No case IDs or grading key."""

from collections.abc import Callable
from time import perf_counter
from typing import Literal

from pydantic import computed_field

from codesec.domain import ScanValue
from codesec.review import AssessmentDraft, Evidence, ReviewInput, Strength


class Question(ScanValue):
    statement: str
    cited: tuple[Evidence, ...]
    assumptions: tuple[str, ...]


def question(source: ReviewInput, claim: Strength) -> Question:
    # Chapter-level evidence can include citations belonging to other claims.
    files = {e.id: e for e in source.evidence}
    if not source.provenance or not set(claim.evidence_ids) <= files.keys():
        raise ValueError("Claim needs approved evidence")
    return Question(
        statement=claim.statement,
        cited=tuple(files[ref] for ref in claim.evidence_ids),
        assumptions=source.provenance.assumptions,
    )


type Verdict = Literal["supported", "contradicted", "irrelevant", "insufficient"]


def check(item: Question) -> Verdict:
    """Recognize only the literal statements and one-line evidence in exports-v1."""
    if len(item.cited) != 1:
        return "insufficient"
    (ref,) = item.cited
    match item.statement:
        case "The README says exports omit email by default.":
            if ref.path != "README.md":
                return "irrelevant"
            if ref.excerpt == "Exports omit email addresses by default.":
                return "supported"
        case "The example disables email." if ref.path == "export.example.toml":
            if ref.excerpt == "include_email = true":
                return "contradicted"
            if ref.excerpt == "include_email = false":
                return "supported"
        case "The test source checks column order." if ref.path == "test_exports.py":
            if ref.excerpt == 'assert columns[0] == "order_id"':
                return "supported"
        case "The test source checks email omission." if ref.path == "test_exports.py":
            if ref.excerpt == 'assert "email" not in columns':
                return "supported"
    # Neither a sample configuration nor an assertion establishes what ran.
    return "insufficient"


class Check(ScanValue):
    item: Question
    attempts: int
    verdict: Verdict | None

    @computed_field
    @property
    def state(self) -> Literal["finished", "unfinished", "missing"]:
        if self.verdict is not None:
            return "finished"
        return "unfinished" if self.attempts else "missing"

    @computed_field
    @property
    def route(self) -> Literal["retain", "refuted", "hold"]:
        if self.verdict == "supported":
            return "retain"
        if self.verdict == "contradicted":
            return "refuted"
        return "hold"


def self_review(source: ReviewInput, draft: AssessmentDraft) -> tuple[Check, ...]:
    """One contextual pass over the whole draft, using the same fixture rules."""
    items = (question(source, claim) for claim in draft.strengths)
    return tuple(Check(item=item, attempts=1, verdict=check(item)) for item in items)


class Checks:
    """One case and one fixed approval. Cache terminal results, including gaps."""

    def __init__(self, *, byte_limit: int, deadline: float) -> None:
        self._limit = byte_limit
        self._deadline = deadline
        self.results: dict[Question, Check] = {}
        self.used_bytes = 0

    def run(
        self, item: Question, answer: Callable[[Question], Verdict] = check
    ) -> Check:
        if item in self.results:
            return self.results[item]
        request = item.model_dump_json().encode()
        attempts = 0
        verdict = None
        while attempts < 2 and perf_counter() < self._deadline:
            # Reserve space for the longest possible scripted reply.
            if self.used_bytes + len(request) + len("contradicted") > self._limit:
                break
            self.used_bytes += len(request)
            attempts += 1
            try:
                reply = answer(Question.model_validate_json(request))
            except TimeoutError:
                continue
            self.used_bytes += len(reply.encode())
            if perf_counter() < self._deadline:
                verdict = reply
            break
        result = Check(item=item, attempts=attempts, verdict=verdict)
        self.results[item] = result
        return result
