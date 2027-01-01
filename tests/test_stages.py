import json

import pytest
from pydantic import ValidationError

from codesec.report import Groups, Index, Reconciliation, Summary, reconcile
from codesec.review import (
    Assessment,
    AssessmentDraft,
    ChapterSupport,
    Classified,
    ConcernDraft,
    Consolidated,
    ConsolidationDraft,
    Equivalence,
    Exclusion,
    Link,
    Observation,
    Observations,
    OutputRule,
    Rating,
    RejectedOutput,
    ReportDraft,
    ReportProposal,
    ReviewInput,
    assemble_assessment,
    canonical_set,
)
from codesec.scripted import ACTION, CHECK, DRAFT, RATING, SOURCE, assess

ITEM = Observation(id="OBS-001", **CHECK.model_dump())


def test_saved_records_preserve_the_evidence_for_merged_decisions() -> None:
    draft = AssessmentDraft(
        strengths=DRAFT.strengths,
        limitations=DRAFT.limitations,
        concerns=(
            *DRAFT.concerns,
            ConcernDraft(
                support=(
                    ChapterSupport(chapter="07-test-coverage", evidence_ids=("E2",)),
                ),
                concern="The checklist omits the policy check.",
                limitation=None,
            ),
            ConcernDraft(
                support=(ChapterSupport(chapter="06-deployment", evidence_ids=()),),
                concern="Which deployments export data?",
                limitation="No deployment information supplied.",
            ),
        ),
    )
    assessment = assemble_assessment(SOURCE, draft)
    assert [e.id for e in assessment.register_entries] == [
        "REG-001",
        "REG-002",
        "REG-003",
    ]
    observations = Observations(
        assessment=Assessment.model_validate_json(assessment.model_dump_json()),
        items=(
            ITEM,
            ITEM.model_copy(
                update={
                    "id": "OBS-002",
                    "register_ids": ("REG-002",),
                    "limitations": ("Checklist date unknown.",),
                    "mitigations": ("A second reviewer signs off.",),
                }
            ),
            ITEM.model_copy(
                update={
                    "id": "OBS-003",
                    "title": "Link the checklist to the policy",
                    "recommendation": "Document the policy source.",
                    "verification": "The checklist names the policy.",
                }
            ),
        ),
        exclusions=(
            Exclusion(
                register_id="REG-003",
                disposition="insufficient-evidence",
                rationale="Deployment unknown.",
                follow_up="Ask the operator for deployment scope.",
            ),
        ),
    )
    classified = Classified(
        observations=Observations.model_validate_json(observations.model_dump_json()),
        ratings=(
            RATING,
            RATING.model_copy(
                update={
                    "observation_id": "OBS-002",
                    "confidence": "low",
                    "tags": ("ci-cd", "test-coverage"),
                }
            ),
            RATING.model_copy(
                update={
                    "observation_id": "OBS-003",
                    "type": "documentation-gap",
                    "effort": "large",
                    "tags": (),
                }
            ),
        ),
    )
    grouping = ConsolidationDraft(
        equivalents=(
            Equivalence(members=("OBS-002", "OBS-001"), rationale="Same check."),
        ),
        group_goals=("Maintain export checks",),
        assignments={item.id: 1 for item in observations.items},
        relationships=(
            Link(
                kind="related",
                source="OBS-002",
                target="OBS-003",
                rationale="Separate documentation decision.",
            ),
        ),
    )
    consolidated = grouping.bind(
        Classified.model_validate_json(classified.model_dump_json())
    )
    assert consolidated.aliases == {"OBS-002": "OBS-001"}
    summary = ReportDraft(
        summary="The policy is clear. Deployment remains unknown.",
        recommendations={
            "OBS-001": ACTION.model_copy(update={"priority": 2}),
            "OBS-003": ACTION.model_copy(
                update={
                    "next_step": "Add a policy reference.",
                }
            ),
        },
    )
    proposal = summary.bind(
        Consolidated.model_validate_json(consolidated.model_dump_json())
    )
    assert ReportProposal.model_validate_json(proposal.model_dump_json()) == proposal
    assert proposal.consolidated == consolidated
    assert [(r.observation_id, r.next_step) for r in proposal.recommendations] == [
        ("OBS-003", "Add a policy reference."),
        ("OBS-001", ACTION.next_step),
    ]
    reporting = canonical_set(consolidated)
    assert [item.id for item in reporting.items] == ["OBS-001", "OBS-003"]
    assert reporting.items[0].register_ids == ("REG-001", "REG-002")
    assert reporting.items[0].limitations == (
        "No test results available.",
        "Checklist date unknown.",
    )
    assert [r.observation_id for r in reporting.ratings] == ["OBS-001", "OBS-003"]
    assert reporting.items[0].mitigations == (
        *CHECK.mitigations,
        "A second reviewer signs off.",
    )
    (relationship,) = reporting.relationships
    assert relationship.model_dump() == {
        **grouping.relationships[0].model_dump(),
        "source": "OBS-001",
    }
    assert reporting.groups[0].members == ("OBS-001", "OBS-003")
    assert reporting.exclusions == observations.exclusions
    assert reporting.assessment == assessment

    records = {d.ref.key: d.content for d in reconcile(assessment, proposal)}
    summary_doc = records["09-executive-summary"]
    assert isinstance(summary_doc, Summary)
    assert (summary_doc.observations, summary_doc.groups, summary_doc.duplicates) == (
        2,
        1,
        1,
    )
    assert {
        b.label: b.count for b in summary_doc.breakdown if b.dimension == "type"
    } == {"test-coverage-gap": 1, "documentation-gap": 1}
    index = records["11-observation-index"]
    assert isinstance(index, Index)
    first, third = index.items
    assert first.rating.tags == ("test-coverage", "ci-cd")
    assert third.rating.tags == ()
    assert third.observation.verification == "The checklist names the policy."
    assert first.related == ("OBS-003",) and third.related == ("OBS-001",)
    assert first.group_id == third.group_id == "GRP-001"
    assert first.observation.register_ids == ("REG-001", "REG-002")
    reconciliation = records["12-reconciliation"]
    assert isinstance(reconciliation, Reconciliation)
    documented, merged, excluded = reconciliation.rows
    assert documented.observation_ids == ("OBS-001", "OBS-003")
    assert merged.disposition == "merged" and merged.observation_ids == ("OBS-001",)
    assert excluded.follow_up == observations.exclusions[0].follow_up

    for actions in (
        {"OBS-001": ACTION},
        {"OBS-001": ACTION, "OBS-003": ACTION},
        {
            **summary.recommendations,
            "OBS-002": ACTION.model_copy(update={"priority": 3}),
        },
        {"OBS-999": ACTION, "OBS-001": summary.recommendations["OBS-001"]},
    ):
        with pytest.raises(ValueError, match="canonical observation"):
            ReportDraft(summary="Invalid", recommendations=actions).bind(consolidated)
    with pytest.raises(ValueError, match="primary group"):
        grouping.model_copy(
            update={"assignments": {**grouping.assignments, "OBS-003": None}}
        ).bind(classified)


def test_decisions_and_exclusions_must_partition_the_register() -> None:
    assessment = assess(SOURCE)
    exclusion = Exclusion(
        register_id="REG-001",
        disposition="insufficient-evidence",
        rationale="Only one checklist supplied.",
        follow_up="Request the remaining checks.",
    )
    forged = ITEM.model_copy(update={"register_ids": ("REG-001", "REG-999")})
    for items, exclusions in (
        ((ITEM,), (exclusion,)),
        ((), (exclusion, exclusion)),
        ((forged,), ()),
    ):
        with pytest.raises(ValidationError):
            Observations(assessment=assessment, items=items, exclusions=exclusions)


def test_chapter_support_is_the_only_source_of_concern_evidence() -> None:
    result = assemble_assessment(SOURCE, DRAFT.model_copy(update={"strengths": ()}))
    assert [s.evidence_ids for s in result.sections] == [
        (),
        (),
        (),
        ("E1",),
        (),
        (),
        ("E2",),
    ]
    assert result.register_entries[0].evidence_ids == ("E1", "E2")
    clean = assemble_assessment(SOURCE, DRAFT.model_copy(update={"concerns": ()}))
    assert not clean.register_entries and clean.sections[3].strengths
    concern = ConcernDraft(
        concern="Missing context",
        support=(ChapterSupport(chapter="06-deployment", evidence_ids=()),),
        limitation=None,
    )
    with pytest.raises(ValueError, match="needs a limitation"):
        assemble_assessment(SOURCE, DRAFT.model_copy(update={"concerns": (concern,)}))


def test_incomplete_or_forged_handoffs_fail() -> None:
    assessment = assess(SOURCE)
    saved = assessment.model_dump(mode="json")
    saved["register"][0]["evidenceIds"] = ["E3"]
    with pytest.raises(ValidationError, match="outside its chapters"):
        Assessment.model_validate_json(json.dumps(saved))
    saved = assessment.model_dump(mode="json")
    saved["sections"][0]["strengths"] = ["Unsupported claim"]
    with pytest.raises(ValidationError, match="unassessed section"):
        Assessment.model_validate(saved)
    with pytest.raises(ValidationError, match="decision or exclusion"):
        Observations(assessment=assessment, items=(), exclusions=())
    observations = Observations(assessment=assessment, items=(ITEM,), exclusions=())
    unknown = RATING.model_copy(update={"observation_id": "OBS-999"})
    for ratings in ((), (unknown,), (RATING, unknown)):
        with pytest.raises(ValueError, match="one rating"):
            Classified(ratings=ratings, observations=observations)
    for tags in (["security", "security"], ["unknown"]):
        with pytest.raises(ValidationError):
            Rating.model_validate({**RATING.model_dump(), "tags": tags})
    forged = DRAFT.model_dump(mode="json")
    forged["concerns"][0]["id"] = "REG-999"
    with pytest.raises(ValidationError, match="extra_forbidden"):
        AssessmentDraft.model_validate(forged)


def test_review_input_rejects_unknown_providers() -> None:
    source = SOURCE.model_dump(mode="json")
    source["request"]["config"]["provider"] = "hosted"
    with pytest.raises(ValidationError, match="fixture/scripted"):
        ReviewInput.model_validate(source)


def test_group_indexes_and_conflicts_after_alias_resolution() -> None:
    assessment = assess(SOURCE)
    observations = Observations(
        assessment=assessment,
        items=tuple(ITEM.model_copy(update={"id": f"OBS-{i:03}"}) for i in range(1, 7)),
        exclusions=(),
    )
    ids = tuple(item.id for item in observations.items)
    a, b, c, d, e, f = ids
    classified = Classified(
        ratings=tuple(RATING.model_copy(update={"observation_id": key}) for key in ids),
        observations=observations,
    )
    equivalent = Equivalence(members=(f, b), rationale="Same action")
    link = Link(kind="depends-on", source=d, target=f, rationale="Check first")
    draft = ConsolidationDraft(
        equivalents=(equivalent,),
        group_goals=("Docs", "Checks"),
        assignments={d: 1, f: 2, e: None, c: 1, b: 2, a: 2},
        relationships=(link,),
    )
    result = draft.bind(Classified.model_validate_json(classified.model_dump_json()))
    saved = result.model_dump(mode="json")
    assert saved["proposal"]["groups"] == [
        {"goal": "Checks", "members": [a, b]},
        {"goal": "Docs", "members": [c, d]},
    ]
    saved["proposal"]["groups"][1]["members"].append(b)
    with pytest.raises(ValidationError, match="primary group"):
        Consolidated.model_validate(saved)
    proposal = ReportDraft(
        summary="Two groups",
        recommendations={
            key: ACTION.model_copy(update={"priority": i})
            for i, key in enumerate(ids[:-1], 1)
        },
    ).bind(result)
    records = {doc.ref.key: doc.content for doc in reconcile(assessment, proposal)}
    groups, index = records["10-groups"], records["11-observation-index"]
    assert isinstance(groups, Groups) and groups.ungrouped == (e,)
    assert [(g.id, g.members) for g in groups.groups] == [
        ("GRP-001", (a, b)),
        ("GRP-002", (c, d)),
    ]
    assert isinstance(index, Index) and index.items[3].depends_on == (b,)
    assert not index.items[1].depends_on
    for change in (
        {"equivalents": (equivalent, Equivalence(members=(a, b), rationale="Overlap"))},
        {"relationships": (link, link.model_copy(update={"source": b, "target": d}))},
        {"relationships": (link.model_copy(update={"target": "OBS-999"}),)},
        {"relationships": (link, link.model_copy(update={"target": b}))},
    ):
        with pytest.raises(ValueError):
            draft.model_copy(update=change).bind(classified)
    assignments = draft.assignments
    for change in (
        {
            "assignments": {
                key: number for key, number in assignments.items() if key != e
            }
        },
        {"assignments": {**assignments, "OBS-999": None}},
        {"assignments": {**assignments, f: 1}},
        {"assignments": {**assignments, f: None}},
        {"assignments": {**assignments, c: None}},
        {"assignments": {**assignments, c: 3, d: 3}},
        {"group_goals": ("Docs", "Checks", "Unused")},
        {"group_goals": ("Checks", "Checks")},
    ):
        with pytest.raises(RejectedOutput) as failure:
            draft.model_copy(update=change).bind(classified)
        assert failure.value.rule == OutputRule.GROUP
    for invalid in (0, -1, "1", True):
        with pytest.raises(ValidationError):
            ConsolidationDraft.model_validate(
                {**draft.model_dump(), "assignments": {**assignments, a: invalid}}
            )
