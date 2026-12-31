from pathlib import Path

import pytest
from pydantic import ValidationError

from codesec.project_review import ProjectContext
from codesec.review import RejectedOutput
from codesec.reviewer_v4.session import Handoff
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
from codesec.scripted import DRAFT
from tests.test_reviewer_v4 import fixture


@pytest.fixture
def notebook(tmp_path: Path) -> Notebook:
    review = fixture(tmp_path / "scratch", paged=True)
    review.read(7, "index.txt", 1, 2)
    review.read(7, "data.txt", 3, 3)
    review.read(7, "index.txt", 2, 4)
    handoff = Handoff(
        summary="One lead.", limitations="No runtime results.", evidence_ids=["E1"]
    )
    context = ProjectContext(
        review.session.scan,
        review.plan,
        {7: review.reads[7].inventory},
        review.reads,
        review.session.model_copy(update={"handoff": handoff}),
    )
    return Notebook(Archive(context.source()), handoff)


SKIP = Skip(
    repository_id=7,
    reason="The example establishes the conflict.",
    limitation="Whether tests check the default is unknown.",
    ids=("E2",),
)
REQUEST_REVIEW = Assess(next=None)
FINISH = Review(decision="finish", reconsidered=True)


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
