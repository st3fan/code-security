from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from codesec.project_review import ProjectContext
from codesec.projects import Attempt, Execution, Usage
from codesec.review import OutputRule, RejectedOutput
from codesec.reviewer_v5.assessment import (
    Assess,
    Browse,
    Choose,
    Edit,
    Notebook,
    Resolve,
    Review,
    Skip,
    Support,
)
from codesec.reviewer_v5.evidence import Archive, Index, Open
from codesec.reviewer_v5.journal import Journal, Turn
from codesec.reviewer_v5.session import Handoff
from codesec.scripted import DRAFT
from tests.test_reviewer_v5_reader import fixture


@pytest.fixture
def context(tmp_path: Path) -> ProjectContext:
    review = fixture(tmp_path / "scratch")
    review.read(7, "index.txt", 1, 2)
    review.read(7, "data.txt", 3, 3)
    review.read(7, "index.txt", 2, 4)
    handoff = Handoff(
        summary="One lead.", limitations="No runtime results.", evidence_ids=["E1"]
    )
    return ProjectContext(
        review.session.scan,
        review.plan,
        {7: review.reads[7].inventory},
        review.reads,
        review.session.model_copy(update={"handoff": handoff}),
    )


@pytest.fixture
def notebook(context: ProjectContext) -> Notebook:
    assert context.session.handoff
    return Notebook(Archive(context.source()), context.session.handoff)


SKIP = Skip(
    repository_id=7,
    reason="The example establishes the conflict.",
    limitation="Whether tests check the default is unknown.",
    ids=("E2",),
)
REQUEST_REVIEW = Assess(next=None)
FINISH = Review(decision="finish", reconsidered=True)


def test_saved_turn_requires_the_current_storage_version(notebook: Notebook) -> None:
    journal = Journal(notebook.archive.source, notebook.handoff)
    rows = journal.work.rows()
    turn = journal.accept(0, rows, len(rows), Assess(next=Index()))
    saved = turn.model_dump()
    assert Turn.model_validate(saved) == turn
    assert saved.pop("storageVersion") == "5"
    for invalid in (saved, {**saved, "storageVersion": "4"}):
        with pytest.raises(ValidationError, match="storageVersion"):
            Turn.model_validate(invalid)


@pytest.mark.asyncio
async def test_restore_keeps_the_focused_reread_after_a_stall(
    context: ProjectContext, notebook: Notebook
) -> None:
    source = notebook.archive.source
    journal = Journal(source, notebook.handoff)
    question = Edit(
        kind="question",
        statement="Do the examples agree?",
        chapters=(Support(chapter="04-security-controls"),),
    )
    overview = Browse(view="overview")
    edits = (
        Assess(next=Open(ids=("E1", "E2", "E3"))),
        Assess(next=overview, edits=(question,)),
        Assess(next=overview),
        Assess(next=Open(ids=("E3", "E1")), include_notes=("N1",)),
    )
    usage = Usage(prompt_tokens=100, completion_tokens=10)
    attempts = [Attempt(stage="read", usage=usage)]
    turns: list[Turn] = []
    for edit in edits:
        rows = journal.work.rows()
        turn = journal.accept(len(attempts), rows, len(rows), edit)
        turns.append(turn)
        attempts.append(Attempt(stage="assess", usage=usage, turn_digest=turn.digest))
    rows = journal.work.rows()
    with pytest.raises(RejectedOutput) as rejected:
        journal.accept(len(attempts), rows, len(rows), Resolve(edits=()))
    assert rejected.value.rule == OutputRule.QUESTION_PROGRESS
    attempts.append(Attempt(stage="assess", usage=usage, rejection=rejected.value.rule))
    current = Execution(
        job=context.plan.combined_job(),
        simulated=True,
        completed=1,
        attempts=tuple(attempts),
        assessment_progress=journal.book.progress,
    )
    db = MagicMock()
    cursor = db.review_turns.find.return_value.sort.return_value
    cursor.__anext__.side_effect = [turn.model_dump() for turn in turns]
    restored = await Journal.restore(db, source, notebook.handoff, current, "assess")
    assert restored.stalls == journal.stalls == 2
    assert restored.work.output is Resolve
    assert restored.work.header() == journal.work.header()
    assert [row["id"] for row in restored.work.rows()] == ["E3", "E1"]
    carry = Resolve(edits=(), question="Does E1 agree with E3?")
    slot = len(attempts)
    expected = journal.accept(slot, rows, 1, carry)
    assert restored.accept(slot, restored.work.rows(), 1, carry) == expected
    assert restored.work.rows()[0]["id"] == "E1" and not restored.stalls


def test_unseen_group_and_missing_primary_are_not_coverage(notebook: Notebook) -> None:
    with pytest.raises(ValidationError):
        Skip.model_validate({**SKIP.model_dump(), "reason": " "})
    with pytest.raises(ValidationError):
        Skip.model_validate(SKIP.model_dump(exclude={"limitation"}))
    book = notebook.accept(notebook.rows(), False, Assess(next=Index()))
    group = SKIP.model_copy(update={"ids": (), "paths": ("index.txt",)})
    turn = Assess(skips=(group,), next="more")
    with pytest.raises(RejectedOutput, match="Skip pending"):
        book.accept(book.rows()[:2], True, turn)  # second overlapping range unseen
    assert not book.indexed and not book.skipped
    with pytest.raises(RejectedOutput, match="every readable"):
        book.accept(book.rows(), False, REQUEST_REVIEW)
    with pytest.raises(RejectedOutput, match="Skip pending"):
        book.accept(
            book.rows(),
            False,
            Assess(skips=(SKIP.model_copy(update={"repository_id": 8}),), next=Index()),
        )
    book = book.accept(
        book.rows(), False, Assess(skips=(group, SKIP), next=Browse(view="skips"))
    )
    assert book.progress.pending == 0 and book.progress.skipped == 3
    with pytest.raises(RejectedOutput, match="every readable"):
        book.accept(book.rows(), False, REQUEST_REVIEW)


def test_focused_decisions_preserve_other_work_and_require_target_support(
    notebook: Notebook,
) -> None:
    book = notebook.accept(
        notebook.rows(), False, Assess(next=Open(ids=("E1", "E2", "E3")))
    )
    question = Edit(
        kind="question",
        statement="Which tests ran?",
        chapters=(Support(chapter="07-test-coverage"),),
    )
    book = book.accept(book.rows(), False, Assess(next=Index(), edits=(question,)))
    book.redirect()
    answer = Edit(
        note_id="N1",
        kind="limitation",
        statement="No test results.",
        chapters=question.chapters,
    )
    for action in (
        Open(ids=("E1", "E1")),
        Open(ids=("E4",)),
        question,
        answer.model_copy(update={"note_id": None}),
    ):
        with pytest.raises(RejectedOutput):
            book.accept(book.rows(), False, Choose(action=action))
    book = book.accept(book.rows(), False, Choose(action=answer))
    assert not book.questions and book.unaddressed and not book.draft

    reread = Assess(
        next=Open(ids=("E3", "E1")), question="What does the example cover?"
    )
    book = book.accept(book.rows(), False, reread)
    book.redirect()
    target = "01-project-overview"
    assert book.header()["target"] == {"chapter": target}
    assert book.header()["question"] == reread.question
    assert [row["id"] for row in book.rows()] == ["E3", "E1"]
    decision = Edit(
        kind="strength",
        statement="Example scope is explicit.",
        chapters=(Support(chapter=target, supporting=("E3",)),),
    )
    with pytest.raises(RejectedOutput):
        book.accept(book.rows()[:1], True, Resolve(edits=(decision,)))
    carry = Resolve(edits=(), question="Does E1 agree with the scope in E3?")
    book = book.accept(book.rows()[:1], True, carry)
    assert book.header()["target"] == {"chapter": target}
    assert book.header()["question"] == carry.question and book.rows()[0]["id"] == "E1"
    with pytest.raises(RejectedOutput):
        book.accept(book.rows(), False, Resolve(edits=()))
    for invalid in (
        decision.model_copy(update={"note_id": "N1"}),
        decision.model_copy(update={"supersedes": ("N1",)}),
        decision.model_copy(
            update={"chapters": (Support(chapter=target, supporting=("E99",)),)}
        ),
        answer.model_copy(update={"note_id": None}),
    ):
        with pytest.raises(RejectedOutput):
            book.accept(book.rows(), False, Resolve(edits=(invalid,)))
    book = book.accept(book.rows(), False, Resolve(edits=(decision,)))
    assert target not in book.unaddressed and book.notes["N1"] == answer
    assert book.progress.cited == 1 and not book.result


def test_sparse_handoff_revision_and_explained_skip(notebook: Notebook) -> None:
    leads = [row["lead"] for row in notebook.rows() if "lead" in row]
    assert leads == ["E1"]
    book = notebook.accept(notebook.rows(), False, Assess(next=Index()))
    assert [row["id"] for row in book.rows()] == ["E1", "E2", "E3"]
    book = book.accept(
        book.rows(), False, Assess(skips=(SKIP,), next=Open(ids=("E1", "E3")))
    )
    question = Edit(
        kind="question",
        statement="Do the examples agree?",
        chapters=(Support(chapter="04-security-controls", supporting=("E1",)),),
    )
    book = book.accept(book.rows()[:1], True, Assess(next="more", edits=(question,)))
    assert (
        book.progress.delivered == 1 and book.rows()[0]["text"] == "beta\ngamma\ndelta"
    )
    for stale in ("E2", "E42"):
        wrong = question.model_copy(
            update={
                "chapters": (
                    Support(chapter="04-security-controls", supporting=(stale,)),
                )
            }
        )
        with pytest.raises(RejectedOutput, match="delivered"):
            book.accept(book.rows(), False, Assess(next=Index(), edits=(wrong,)))
        assert book.delivered == {"E1"}
    book = book.accept(book.rows(), False, Assess(next=Browse(view="notebook")))
    with pytest.raises(RejectedOutput, match="Resolve questions"):
        book.accept(book.rows(), False, REQUEST_REVIEW)
    revise = Edit(
        note_id="N1",
        kind="concern",
        statement="The two examples disagree.",
        chapters=(
            Support(
                chapter="04-security-controls", supporting=("E1",), conflicting=("E3",)
            ),
        ),
    )
    limits = Edit(
        kind="limitation",
        statement="Examples only.",
        chapters=tuple(Support(chapter=l.chapter) for l in DRAFT.limitations),
    )
    book = book.accept(
        book.rows(), False, Assess(next=Browse(view="notebook"), edits=(revise, limits))
    )
    assert book.notes["N1"].chapters[0].conflicting == ("E3",)
    with pytest.raises(RejectedOutput, match="Reconsider"):
        book.accept(book.rows()[:1], True, FINISH)
    book = book.accept(book.rows()[:1], True, Review(decision="more"))
    assert book.rows()[0]["noteId"] == "N2"
    skipped = book.rows()[1]["skipped"]
    assert isinstance(skipped, dict) and skipped["evidenceIds"] == ("E2",)
    revised = revise.model_copy(
        update={"statement": "The examples disagree on defaults."}
    )
    for invalid in (
        Review(decision="more"),
        Review(decision="revise", edits=(revise,)),
        Review(decision="revise", edits=(limits,)),
        Review(decision="finish", reconsidered=True, edits=(revised,)),
    ):
        with pytest.raises(RejectedOutput):
            book.accept(book.rows(), False, invalid)
    book = book.accept(book.rows(), False, Review(decision="revise", edits=(revised,)))
    assert not book.result and book.rows()[0]["noteId"] == "N1"
    result = book.accept(book.rows(), False, FINISH).result
    assert result and result.register_entries[0].evidence_ids == ("E1", "E3")
    assert result.register_entries[0].concern == revised.statement
    assert result.omissions[0].evidence_ids == ("E2",)
    assert result.omissions[0].limitation == SKIP.limitation
    assert result.source == notebook.archive.source
