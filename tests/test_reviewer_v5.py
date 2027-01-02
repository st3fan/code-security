from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from codesec.domain import ScanValue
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
    assert "emptyRecovery" not in saved  # Existing V5 turn digests must not change.
    assert saved.pop("storageVersion") == "5"
    for invalid in (saved, {**saved, "storageVersion": "4"}):
        with pytest.raises(ValidationError, match="storageVersion"):
            Turn.model_validate(invalid)


def after_first_reread(
    notebook: Notebook, ids: tuple[str, ...] = ("E1",), *, edits: tuple[Edit, ...] = ()
) -> Journal:
    journal = Journal(notebook.archive.source, notebook.handoff)
    first = Assess(next=Open(ids=ids))
    # The first index is new. The reread is the first turn without progress.
    replies = (first, Assess(next=Index(), edits=edits), first, Assess(next=Index()))
    for slot, reply in enumerate(replies):
        rows = journal.book.rows()
        journal.accept(slot, rows, len(rows), reply)
    assert journal.stalls == 1
    assert [row["id"] for row in journal.book.rows()] == ["E1", "E2", "E3"]
    return journal


@pytest.mark.parametrize("has_note", [False, True], ids=["empty", "partial"])
def test_stalled_notebook_requires_pending_work(
    notebook: Notebook, has_note: bool
) -> None:
    note = Edit(
        kind="limitation",
        statement="No examples of the output.",
        chapters=(Support(chapter="01-project-overview"),),
    )
    journal = after_first_reread(notebook, edits=(note,) if has_note else ())
    rows = journal.book.rows()
    repeat = Assess(next=Open(ids=("E1",)), question="Compare again?")
    journal.accept(4, rows, len(rows), repeat)

    pending = journal.book.rows()
    assert [(r["id"], r.get("state")) for r in pending] == [
        ("E2", "pending"),
        ("E3", "pending"),
    ]
    # Only E2 fits on this page. Reject browsing away without changing the page.
    with pytest.raises(RejectedOutput) as rejected:
        journal.accept(5, pending, 1, repeat)
    assert rejected.value.rule == OutputRule.EVIDENCE_PROGRESS
    assert journal.book.rows() == pending
    journal.accept(6, pending, 1, Assess(next="more", skips=(SKIP,)))
    remaining = journal.book.rows()
    assert [r["id"] for r in remaining] == ["E3"]
    journal.accept(7, remaining, 1, Assess(next=Open(ids=("E3",))))
    assert journal.book.delivered == {"E1"}
    journal.accept(8, journal.book.rows(), 1, Assess(next=Index()))
    assert journal.book.delivered == {"E1", "E3"}
    assert journal.book.skipped == {"E2"}
    assert journal.book.progress.notes == int(has_note)


def test_empty_notebook_keeps_a_new_selection_after_two_stalls(
    notebook: Notebook,
) -> None:
    journal = after_first_reread(notebook)
    rows = journal.book.rows()
    journal.accept(4, rows, len(rows), Assess(next=Open(ids=("E1", "E3"))))
    selected = journal.book.rows()
    assert [r["id"] for r in selected] == ["E1", "E3"]
    journal.accept(5, selected, 1, Assess(next="more"))
    assert [r["id"] for r in journal.book.rows()] == ["E3"]
    journal.accept(6, journal.book.rows(), 1, Assess(next=Index()))
    assert journal.book.delivered == {"E1", "E3"} and not journal.stalls


def test_empty_notebook_still_requires_a_first_note_when_nothing_is_pending(
    notebook: Notebook,
) -> None:
    journal = after_first_reread(notebook, ("E1", "E2", "E3"))
    rows = journal.book.rows()
    journal.accept(4, rows, len(rows), Assess(next=Open(ids=("E3", "E1"))))
    selected = journal.book.rows()
    assert [r["id"] for r in selected] == ["E3", "E1"]
    with pytest.raises(RejectedOutput) as rejected:
        journal.accept(5, selected, len(selected), Assess(next=Index()))
    assert rejected.value.rule == OutputRule.FIRST_NOTE


async def replay_assessment(
    context: ProjectContext, book: Notebook, history: list[Turn | OutputRule]
) -> Journal:
    usage = Usage(prompt_tokens=100, completion_tokens=10)
    attempts = [Attempt(stage="read", usage=usage)]
    turns: list[Turn] = []
    for item in history:
        if isinstance(item, Turn):
            turns.append(item)
            attempts.append(
                Attempt(stage="assess", usage=usage, turn_digest=item.digest)
            )
        else:
            attempts.append(Attempt(stage="assess", usage=usage, rejection=item))
    current = Execution(
        job=context.plan.combined_job(),
        simulated=True,
        completed=1,
        attempts=tuple(attempts),
        assessment_progress=book.progress,
    )
    db = MagicMock()
    cursor = db.review_turns.find.return_value.sort.return_value
    cursor.__anext__.side_effect = [turn.model_dump() for turn in turns]
    return await Journal.restore(
        db, book.archive.source, book.handoff, current, "assess"
    )


@pytest.mark.asyncio
async def test_restore_preserves_old_pages_then_redirects_an_empty_notebook(
    context: ProjectContext, notebook: Notebook
) -> None:
    journal = Journal(notebook.archive.source, notebook.handoff)
    first = Assess(next=Open(ids=("E1",)))
    overview = Assess(next=Browse(view="overview"))
    history: list[Turn | OutputRule] = []
    for slot, reply in enumerate((first, overview, first, overview), 1):
        rows = journal.book.rows()
        history.append(journal.accept(slot, rows, len(rows), reply))

    # An older worker showed the original overview again after the second stall.
    old = Journal(notebook.archive.source, notebook.handoff)
    rows = old.book.rows()
    previous = old.accept(5, rows, len(rows), first)
    history.append(previous)
    restored = await replay_assessment(context, journal.book, history)
    pending = restored.book.rows()
    assert restored.stalls == 3
    assert [row["id"] for row in pending] == ["E2", "E3"]

    # The next worker must replay both the old overview and the new filtered page.
    history.append(OutputRule.EVIDENCE_PROGRESS)
    selection = Assess(next=Open(ids=("E3",)))
    accepted = restored.accept(7, pending, len(pending), selection)
    history.append(accepted)
    resumed = await replay_assessment(context, restored.book, history)
    assert [row["id"] for row in resumed.book.rows()] == ["E3"]
    assert resumed.book.delivered == {"E1"}

    # Even a matching ledger digest cannot authorize a different page.
    history[-1] = accepted.model_copy(update={"page_digest": previous.page_digest})
    with pytest.raises(ValueError, match="page differs from checkpoint"):
        await replay_assessment(context, restored.book, history)


@pytest.mark.asyncio
async def test_restore_preserves_a_page_chosen_with_an_older_first_note(
    context: ProjectContext, notebook: Notebook
) -> None:
    journal = Journal(notebook.archive.source, notebook.handoff)
    reread = Assess(next=Open(ids=("E1", "E2", "E3")))
    note = Edit(
        kind="limitation",
        statement="No test results supplied.",
        chapters=(Support(chapter="07-test-coverage"),),
    )
    # Previous workers accepted a page choice alongside the first conclusion.
    saved = Assess(next=Browse(view="notebook"), edits=(note,))
    history: list[Turn | OutputRule] = []
    for slot, edit in enumerate((reread, reread, reread, saved), 1):
        rows = journal.book.rows()
        history.append(journal.accept(slot, rows, len(rows), edit))

    restored = await replay_assessment(context, journal.book, history)
    assert restored.book.header()["view"] == "notebook"
    (entry,) = restored.book.rows()
    assert entry["statement"] == note.statement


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
    history: list[Turn | OutputRule] = []
    for slot, edit in enumerate(edits, 1):
        rows = journal.work.rows()
        history.append(journal.accept(slot, rows, len(rows), edit))
    rows = journal.work.rows()
    with pytest.raises(RejectedOutput) as rejected:
        journal.accept(len(history) + 1, rows, len(rows), Resolve(edits=()))
    assert rejected.value.rule == OutputRule.QUESTION_PROGRESS
    history.append(rejected.value.rule)
    restored = await replay_assessment(context, journal.book, history)
    assert restored.stalls == journal.stalls == 2
    assert restored.work.output is Resolve
    assert restored.work.header() == journal.work.header()
    assert [row["id"] for row in restored.work.rows()] == ["E3", "E1"]
    carry = Resolve(edits=(), question="Does E1 agree with E3?")
    slot = len(history) + 1
    expected = journal.accept(slot, rows, 1, carry)
    assert restored.accept(slot, restored.work.rows(), 1, carry) == expected
    assert restored.work.rows()[0]["id"] == "E1" and not restored.stalls


@pytest.mark.asyncio
async def test_lead_pages_replay_without_promoting_skips_or_stale_concerns(
    context: ProjectContext, notebook: Notebook
) -> None:
    first = {"question": "Do the examples agree?", "evidenceIds": ["E3", "E1"]}
    second = {"question": "What does the other file show?", "evidenceIds": ["E2"]}
    handoff = Handoff.model_validate(
        {
            **notebook.handoff.model_dump(),
            "evidenceIds": ["E1", "E2", "E3"],
            "leads": [first, second],
        }
    )
    journal = Journal(notebook.archive.source, handoff)
    history: list[Turn | OutputRule] = []

    def save(edit: ScanValue, count: int | None = None) -> None:
        rows = journal.book.rows()
        history.append(
            journal.accept(
                len(history) + 1, rows, len(rows) if count is None else count, edit
            )
        )

    def answer(lead_id: str, outcome: object) -> ScanValue:
        return journal.book.output.model_validate(
            {"leadId": lead_id, "outcome": outcome}
        )

    save(Assess(next=Index()))
    save(Assess(next=Open(ids=("E1", "E3")), skips=(SKIP,)))
    limits = Edit(
        kind="limitation",
        statement="Examples only.",
        chapters=tuple(Support(chapter=gap.chapter) for gap in DRAFT.limitations),
    )
    save(Assess(next=None, edits=(limits,)))
    assert [r["id"] for r in journal.book.rows()] == ["E3", "E1"]
    target = journal.book.header()["target"]
    assert (
        isinstance(target, dict)
        and target["id"] == "L1"
        and target["question"] == first["question"]
    )
    uncertain = {
        "kind": "unresolved",
        "reason": "E2 was skipped.",
        "followUp": "Read the other file.",
    }
    with pytest.raises(RejectedOutput):
        save(answer("L1", uncertain), 1)
    save(
        journal.book.output.model_validate(
            {"leadId": "L1", "outcome": "more", "question": "Compare E1 with E3."}
        ),
        1,
    )
    assert not journal.stalls
    journal = await replay_assessment(context, journal.book, history)
    assert journal.book.header()["target"] == target
    assert journal.book.header()["question"] == "Compare E1 with E3."
    assert [r["id"] for r in journal.book.rows()] == ["E1"]
    concern = {
        "kind": "concern",
        "statement": "The examples differ.",
        "chapters": [{"chapter": "04-security-controls", "supporting": ["E3"]}],
    }
    save(answer("L1", concern))
    before = journal.book
    assert before.skipped == {"E2"} and before.delivered == {"E1", "E3"}
    assert any(
        row.get("state") == "skipped" and row.get("id") == "E2" and "text" not in row
        for row in before.rows()
    )
    for invalid in (
        {"kind": "dismissed", "reason": "   "},
        {"kind": "unresolved", "reason": "Unknown."},
        {**concern, "kind": "strength"},
    ):
        with pytest.raises(ValidationError):
            answer("L2", invalid)
    link = {"kind": "accepted", "registerId": "REG-001"}
    for invalid_answer in (
        answer("L1", link),
        answer("L2", {**link, "registerId": "REG-002"}),
        answer(
            "L2",
            {
                **concern,
                "chapters": [{"chapter": "04-security-controls", "supporting": ["E2"]}],
            },
        ),
    ):
        with pytest.raises(RejectedOutput) as rejected:
            save(invalid_answer)
        history.append(rejected.value.rule)
        assert journal.book is before and before.progress.notes == 2
    journal = await replay_assessment(context, before, history)
    save(answer("L2", uncertain))
    assert journal.book.output is Review
    change = journal.book.notes["N2"].model_copy(
        update={"statement": "The examples differ in scope."}
    )
    save(Review(decision="revise", edits=(change,)))
    assert journal.book.header()["target"] == target
    assert any(
        r.get("registerId") == "REG-001" and r.get("concern") == change.statement
        for r in journal.book.rows()
    )
    save(answer("L1", link))
    save(answer("L2", uncertain))
    restored = await replay_assessment(context, journal.book, history)
    assert restored.book.rows() == journal.book.rows() and not restored.stalls
    save(FINISH)
    result = journal.book.result
    assert (
        result
        and result == restored.book.accept(restored.book.rows(), False, FINISH).result
    )
    assert result.model_dump(mode="json")["leadDecisions"] == [
        {"id": "L1", **first, "outcome": link},
        {"id": "L2", **second, "outcome": uncertain},
    ]
    assert result.register_entries[0].concern == change.statement
    assert (
        result.omissions[0].evidence_ids == ("E2",) and journal.book.progress.cited == 1
    )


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
