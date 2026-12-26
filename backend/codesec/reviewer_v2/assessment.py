"""One project assessment, with recall limited to the verified reading archive."""

from codesec.assessment import ASSESS_TASK
from codesec.domain import ScanValue
from codesec.review import (
    Assessment,
    AssessmentDraft,
    Limitation,
    OutputRule,
    RejectedOutput,
    assemble_assessment,
)
from codesec.review_contract import AssessmentRound, Infer, Recall, ReviewEngine, step
from codesec.reviewer_v2.conversation import (
    ROUTE,
    SAMPLED_ROUTE,
    Delivery,
    Finish,
    LimitReached,
    Session,
)
from codesec.reviewer_v2.reader import Reader, View, Window, choose
from codesec.stages import FIXED_ENGINE


class AssessmentView(Window):
    limitations: tuple[str, ...]
    previously_delivered: tuple[str, ...]
    can_recall: bool

    @property
    def supplied(self) -> set[str]:
        return set(self.previously_delivered).union(e.id for e in self.evidence)


class Round(AssessmentRound):
    view: AssessmentView


class AssessmentReply(ScanValue):
    proposal: Recall | AssessmentDraft


def assessment_round(reader: Reader, calls: int) -> Round:
    source = reader.source()
    session = reader.session
    finish = session.history[-1].move.action
    if not isinstance(finish, Finish):
        raise TypeError("Expected a curated finish")
    previous = session.assessment
    last = previous[-1] if previous else None
    if last and (last.recall is None or calls < last.call):
        raise ValueError("Closed or inconsistent assessment")
    seen = tuple(dict.fromkeys(key for d in previous for key in d.delivered))
    required = finish.evidence_ids
    if last and last.recall:
        required = (
            (last.recall, *required)
            if reader.policy.expand_required
            else (last.recall,)
        )
    # The five V4 calls were set aside before reading. Every correction and
    # recall beyond those calls competes for the same remaining capacity.
    spent = session.history[-1].call + calls
    cap = reader.policy.ceiling
    if cap is not None and spent > cap:
        raise LimitReached("assess: No capacity for a valid final assessment")
    view = AssessmentView(
        repositories=reader.project_map(),
        notes=session.notes,
        limitations=finish.limitations,
        previously_delivered=seen,
        can_recall=bool(reader.archive.keys() - set(seen) - set(required))
        and (cap is None or spent < cap),
    ).fit(
        reader.archive,
        required,
        (*finish.evidence_ids, *reversed(seen)),
        reader.policy,
        "assess",
    )
    return Round(source=source, view=view)


def record_delivery(
    reader: Reader, request: Round, calls: int, recall: str | None
) -> Session:
    view = request.view
    if recall is not None and (
        not view.can_recall or recall in view.supplied or recall not in reader.archive
    ):
        raise RejectedOutput(OutputRule.UNKNOWN_EVIDENCE)
    delivery = Delivery(
        call=calls + 1, delivered=tuple(e.id for e in view.evidence), recall=recall
    )
    session = reader.session
    saved = session.model_copy(update={"assessment": (*session.assessment, delivery)})
    if not reader.fits_checkpoint(saved, reader.archive):
        raise LimitReached("assess: Delivery history exceeds the storage limit")
    reader.session = saved
    return saved


async def restore(reader: Reader, saved: Session) -> None:
    await reader.restore(saved.model_copy(update={"assessment": ()}))
    for delivery in saved.assessment:
        calls = delivery.call - 1
        record_delivery(reader, assessment_round(reader, calls), calls, delivery.recall)
    if reader.session != saved:
        raise ValueError("Assessment delivery differs from the pinned evidence")


async def assess(request: Round, infer: Infer) -> Assessment | Recall:
    view = request.view
    task = (
        ASSESS_TASK
        + " Review these repositories as one project. Context can only supplement "
        "scan evidence. Check notes against actual excerpts, including contrary evidence. "
        "Cite only E IDs delivered to this assessment. An index entry or note is not evidence. "
        "Preserve open questions and limitations."
    )
    if view.can_recall:
        if view.ranges:
            task += " The ranges index lists omitted E IDs by repository, path and inclusive line range."
        task += " Submit the complete draft or recall one previously undelivered indexed E ID needed to assess a claim."
        proposal = (await infer(view, task, AssessmentReply)).proposal
        if isinstance(proposal, Recall):
            return proposal
        draft = proposal
    else:
        draft = await infer(view, task, AssessmentDraft)
    gaps = tuple(
        Limitation(chapter="02-source-inventory", reason=text)
        for text in view.limitations
    )
    assessment = assemble_assessment(
        request.source,
        draft.model_copy(update={"limitations": (*draft.limitations, *gaps)}),
    )
    if not view.supplied.issuperset(
        key for section in assessment.sections for key in section.evidence_ids
    ):
        raise RejectedOutput(OutputRule.UNKNOWN_EVIDENCE)
    return assessment


ENGINE = ReviewEngine(
    ROUTE.pin,
    (
        step("read", View, choose),
        step("assess", Round, assess),
        *FIXED_ENGINE.steps[1:],
    ),
)
SAMPLED_ENGINE = ReviewEngine(SAMPLED_ROUTE.pin, ENGINE.steps)
