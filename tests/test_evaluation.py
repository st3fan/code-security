import json
import socket
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import pytest
from pydantic import ValidationError

from codesec.assessment import FIXED_V4
from codesec.reader import Limits
from codesec.scripted import MODELS
from codesec.stages import assess
from examples.assessment import STAND_IN
from examples.evaluation import Comparison, compare, conversation, pilot
from examples.evaluation.calibration import plan
from examples.evaluation.cases import CASES, source_for, tree_for
from examples.evaluation.checks import Checks, Question, Verdict, check, question
from examples.evaluation.interactive import FixtureReader
from examples.evaluation.readers import A, B, C, change, compare_readers
from examples.evaluation.replay import recordings, replay, scripted_trial
from examples.evaluation.scoring import Count, grade
from examples.evaluation.staged import fixed_notes, staged
from examples.evaluation.verification import (
    compare_verification,
    evaluate,
    lost_qualifications,
)

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        pytest.fail("The offline comparison attempted a network operation")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setenv("LLM_PROVIDER", "OPENAI")
    for key in ("LLM_API_KEY_OPENAI", "LLM_API_KEY_DEEPSEEK", "CODESEC_GITHUB_TOKEN"):
        monkeypatch.setenv(key, "offline-sentinel")


async def test_conversation_distinguishes_repeated_reads_from_new_evidence() -> None:
    result = await conversation.compare()
    fixed, agent, second = result.fixed, result.conversation, result.conversation_v2
    assert fixed.records == agent.records == second.records == 15
    assert agent.reads == (*fixed.reads, "README.md:1-1")
    assert second.reads == tuple(sorted(fixed.reads)) and second.assessment_recalls == (
        "E2",
    )
    assert (
        second.missing
        == agent.missing
        == fixed.missing
        == ("production.toml: unavailable",)
    )
    assert agent.simulated_usage.calls == fixed.simulated_usage.calls + 8 == 13
    assert (
        second.simulated_usage.calls == 9
    )  # Batch, reconsideration, finish, recall and V4.
    assert agent.simulated_usage.estimated_nanodollars
    assert fixed.metrics.contradicted == ("example-off",)
    assert fixed.metrics.omitted == ("example-on",)
    assert second.metrics == agent.metrics
    assert agent.metrics.scores["supported"] == Count(numerator=3, denominator=3)
    assert agent.metrics.scores["uncertainty"] == Count(numerator=2, denominator=2)
    assert (
        fixed.next_step == agent.next_step == second.next_step == "Correct the example."
    )
    assert (
        fixed.verification
        == agent.verification
        == second.verification
        == "The example sets include_email to false."
    )
    assert result.original_summary != result.same_assessment_reworded


async def test_pilot_prices_one_shared_draft_and_equal_followups_offline() -> None:
    manifest, _ = await pilot.prepare()
    repeated, _ = await pilot.prepare()
    assert repeated.model_dump_json() == manifest.model_dump_json()
    assert "offline-sentinel" not in manifest.model_dump_json()
    assert manifest.repetitions == 1 and manifest.retries == 0
    assert len(manifest.cases) == manifest.drafts.requests == 5
    assert len(set(manifest.input_digests.values())) == 5
    for name, payload in manifest.cases.items():
        assert manifest.input_digests[name] == sha256(payload.encode()).hexdigest()
        assert "production.toml" not in payload and "include_email" not in payload
    assert manifest.sol_calls == 55 and manifest.judge_calls == 25
    # At full limits: five drafts, two sets of 25 checks, one set of 25 judgments.
    assert manifest.estimated_max_usd_default_tier == 4.14208


async def test_held_out_plan_requires_distinct_private_families(tmp_path: Path) -> None:
    path = tmp_path / "cases.json"
    cases = {
        f"private-{i}": [
            {
                "guide.md": f"Rule {i}",
                "config.ini": f"mode={j}",
                "test.py": "assert ready",
            }
            for j in range(3)
        ]
        for i in range(10)
    }
    path.write_text(json.dumps(cases))
    manifest, sources = await pilot.prepare(path)
    assert manifest.revision == "held-out-strengths-v1"
    assert manifest.families.keys() == cases.keys()
    assert (
        len(sources)
        == len(set(manifest.input_digests.values()))
        == manifest.drafts.requests
        == 30
    )
    assert manifest.sol_calls == 330 and manifest.judge_calls == 150
    assert manifest.estimated_max_usd_default_tier == 24.85248
    for name, payload in manifest.cases.items():
        assert "private-" not in payload and "production.toml" not in payload
        assert manifest.input_digests[name] == sha256(payload.encode()).hexdigest()
        assert len(sources[name].evidence) == 3 and len(sources[name].missing) == 1

    last = cases.pop("private-9")
    for invalid in (
        cases,
        {**cases, "other": last[:2]},
        {**cases, "receipts": last},
        {**cases, "other": [*last[:2], dict(reversed(cases["private-0"][0].items()))]},
        {**cases, "other": [*last[:2], {**last[2], "test.py": "first\nsecond"}]},
    ):
        path.write_text(json.dumps(invalid))
        with pytest.raises(ValueError):
            await pilot.prepare(path)


async def test_calibration_plan_freezes_balanced_blind_controls_offline() -> None:
    manifest = await plan()
    assert (await plan()).model_dump_json() == manifest.model_dump_json()
    assert "offline-sentinel" not in manifest.model_dump_json()
    assert manifest.reviewer_calls == 0 and manifest.judge_model == "deepseek-flash"
    assert manifest.budget.requests == len(manifest.controls) == 8
    assert Counter(c.expected for c in manifest.controls.values()) == {
        "supported": 2,
        "insufficient": 2,
        "irrelevant": 2,
        "contradicted": 2,
    }
    for key, item in manifest.controls.items():
        assert key == sha256(item.sample.model_dump_json().encode()).hexdigest()
    assert {
        (c.sample.cited[0].excerpt, c.expected)
        for c in manifest.controls.values()
        if c.sample.statement == "The example disables email."
    } == {
        ("include_email = false", "supported"),
        ("include_email = true", "contradicted"),
    }


async def test_paired_replay_is_stable_and_keeps_incomplete_work_visible() -> None:
    result = await compare()
    data = result.model_dump_json()
    assert (await compare()).model_dump_json() == data
    assert Comparison.model_validate_json(data) == result
    assert "offline-sentinel" not in data and "include_email" not in data
    assert result.usage == "simulated" and result.model_profile == "fixture/scripted"
    assert result.cost_usd is result.elapsed_seconds is result.measured_tokens is None
    assert len(result.cases) == len(CASES) == 6
    for case in CASES:
        pair = result.cases[case.id]
        source = await source_for(case)
        assert case.id not in source.scan.run_id
        assert (
            pair.input_digest == sha256(source.model_dump_json().encode()).hexdigest()
        )
        assert pair.prompt_revision == source.prompt_revision
        assert pair.missing == ("production.toml: unavailable",)
        baseline, other = pair.results[FIXED_V4.id], pair.results[STAND_IN.id]
        assert baseline.simulated_calls == ("assess", *other.simulated_calls)
        if case.id == "interrupted":
            assert baseline.last_completed == other.last_completed == "assess"
            assert baseline.grade is other.grade is None
            assert baseline.report_outcome is other.report_outcome is None
        else:
            assert baseline.last_completed == other.last_completed == "reconcile"
            assert baseline.report_outcome == other.report_outcome == "complete"
            assert other.simulated_calls == (
                "observe",
                "classify",
                "consolidate",
                "report",
            )

    # The narrower stand-in makes no unsupported assertions but skips two facts per case.
    a, b = result.totals[FIXED_V4.id], result.totals[STAND_IN.id]
    assert a["completed"] == b["completed"] == Count(numerator=5, denominator=6)
    assert a["supported"] == Count(numerator=11, denominator=15)
    assert b["supported"] == Count(numerator=5, denominator=5)
    assert a["omissions"] == Count(numerator=3, denominator=15)
    assert b["omissions"] == Count(numerator=10, denominator=15)
    assert a["actions"] == b["actions"] == Count(numerator=4, denominator=4)
    assert (
        a["justifiedEmpty"] == b["justifiedEmpty"] == Count(numerator=1, denominator=1)
    )


async def test_distinguish_refuted_unknown_and_miscited_claims() -> None:
    cases = (await compare()).cases
    conflict = cases["conflict"].results[FIXED_V4.id].grade
    assert conflict and conflict.contradicted == ("example-off",)
    assert conflict.omitted == ("example-on",)
    missing = cases["missing"].results[FIXED_V4.id].grade
    assert missing and missing.unsupported == ("deployment", "execution")
    assert not missing.contradicted
    assert missing.scores["uncertainty"] == Count(numerator=0, denominator=2)
    miscited = cases["miscited"].results[FIXED_V4.id].grade
    assert miscited and not miscited.omitted and not miscited.contradicted
    # E1 exists in the same chapter via the register, but the claim only cites E2.
    assert miscited.unsupported == ("documented-default",)
    assert miscited.scores["relevantCitations"] == Count(numerator=2, denominator=3)


async def test_paraphrase_omission_and_uncheckable_action() -> None:
    case = CASES[0]
    source = await source_for(case)
    policy, config, order = case.assessment.strengths
    paraphrase = policy.model_copy(
        update={"statement": "Email is excluded by default according to the README."}
    )
    reworded = replace(
        case,
        assessment=case.assessment.model_copy(
            update={"strengths": (paraphrase, config, order)}
        ),
    )
    omitted = replace(
        case,
        assessment=case.assessment.model_copy(update={"strengths": (config, order)}),
    )
    (decision,) = case.observation.decisions
    vague = decision.model_copy(update={"verification": "Looks good."})
    uncheckable = replace(
        case, observation=case.observation.model_copy(update={"decisions": (vague,)})
    )
    grades = []
    for variant in (case, reworded, omitted, uncheckable):
        trial = await scripted_trial(variant, source, FIXED_V4, lambda *_: None)
        grades.append(grade(case.id, trial))
    original, alternate, incomplete, weak = grades
    assert original and original == alternate and not original.omitted
    assert incomplete and incomplete.omitted == ("documented-default",)
    assert weak and weak.scores["actions"] == Count(numerator=0, denominator=1)


async def test_bad_replay_cannot_fall_back_to_inference() -> None:
    case = CASES[0]
    steps = recordings()[case.id][FIXED_V4.id]
    source = await source_for(case)
    with pytest.raises(
        ValueError, match="Missing replay step: documented/fixed-v4-v1/observe"
    ):
        await replay(
            case, source, FIXED_V4, {k: v for k, v in steps.items() if k != "observe"}
        )
    with pytest.raises(ValueError, match="Replay mismatch: .*/input"):
        await replay(case, await source_for(CASES[1]), FIXED_V4, steps)
    with pytest.raises(ValueError, match="Replay mismatch: .*/classify"):
        await replay(case, source, FIXED_V4, {**steps, "classify": steps["observe"]})
    with pytest.raises(ValueError, match="Unused replay steps"):
        await replay(case, source, FIXED_V4, {**steps, "extra": steps["report"]})


async def test_readers_separate_delivery_from_completed_work() -> None:
    comparison = await compare_readers()
    assert "offline-sentinel" not in comparison.model_dump_json()
    assert comparison.totals[A] == (await compare()).totals[FIXED_V4.id]
    assert comparison.totals[B] == comparison.totals[C]
    assert comparison.totals[B]["supported"] == Count(numerator=15, denominator=15)
    assert comparison.totals[B]["uncertainty"] == Count(numerator=10, denominator=10)
    for name, case in comparison.cases.items():
        a, b, c = (case.runs[key] for key in (A, B, C))
        assert a.deliveries == b.deliveries
        assert a.evidence == b.evidence
        assert {e.id: e for e in c.evidence} == {e.id: e for e in a.evidence}
        assert not a.on_demand_attempts and not b.on_demand_attempts
        assert c.on_demand_attempts == tuple(s.path for s in c.deliveries)
        assert b.notes == c.notes and b.grade == c.grade
        assert a.simulated_calls == ("assess", *b.simulated_calls)
        assert b.simulated_calls == c.simulated_calls
        assert [len(n.open_question.support) for n in c.notes] == [1, 2, 2, 3]
        assert c.notes[2].outcome == "unknown" and c.notes[2].claim is None
        for run in (a, b, c):
            assert run.local_seconds >= 0
            assert run.coverage.available_lines == run.coverage.supplied_lines == 3
            assert run.coverage.finished == 1 and not run.coverage.complete
            assert run.missing == ("production.toml: unavailable",)
            assert run.coverage.paths == a.coverage.paths
            if name == "interrupted":
                assert run.last_completed == "assess" and run.grade is None
                assert case.staging is case.interactive is None
            else:
                assert (
                    run.last_completed == "reconcile"
                    and run.report_outcome == "complete"
                )
                assert case.interactive and len(case.interactive.retained) == 3
                assert (
                    case.staging
                    and not case.staging.lost
                    and not case.staging.regressed
                )
        if name != "conflict":
            assert len(c.deliveries) == 3

    conflict = comparison.cases["conflict"]
    assert [s.path for s in conflict.runs[C].deliveries] == [
        "README.md",
        "export.example.toml",
        "README.md",
        "test_exports.py",
    ]
    assert conflict.staging and conflict.staging.gained == ("example-on",)
    reverse = change("conflict", conflict.runs[B], conflict.runs[A])
    assert reverse and reverse.lost == ("example-on",)
    assert "contradictions" in reverse.regressed and "omissions" in reverse.regressed
    empty = comparison.cases["empty"].runs[C]
    assert empty.notes[-1].outcome == "omission-checked"
    assert empty.exclusions[0].register_id == "REG-001"
    assert empty.exclusions[0].disposition == "insufficient-evidence"


async def test_on_demand_can_only_cite_delivered_approved_text() -> None:
    case = CASES[0]
    approved = await source_for(case)
    reader = FixtureReader(tree_for(case), approved, Limits(calls=5))
    for path in ("../README.md", "production.toml", "other.txt"):
        with pytest.raises(ValueError, match="Outside the approved fixture"):
            await reader.read(path)
    first = await reader.read("README.md")
    assert await reader.read("README.md") == first
    with pytest.raises(ValueError, match="budget exhausted"):
        await reader.read("test_exports.py")
    assert len(reader.attempts) == 5
    supplied = reader.supplied()
    assert supplied.evidence == (first,)
    assert "test_exports.py: unread" in supplied.missing
    assert "export.example.toml: unread" in supplied.missing
    # Valid IDs from the full approval must fail against the actual delivery.
    with pytest.raises(ValidationError, match="only supplied evidence"):
        await assess(
            supplied, MODELS["assess"], strategy=staged(C, await fixed_notes(approved))
        )


async def test_reader_rejects_unapproved_paths_and_changed_text() -> None:
    case, conflict = CASES[:2]
    approved = await source_for(case)
    restricted = FixtureReader(tree_for(case), approved, Limits(calls=1))
    await restricted.read("README.md")
    reader = FixtureReader(tree_for(case), restricted.supplied())
    with pytest.raises(ValueError, match="Outside the approved fixture"):
        await reader.read("test_exports.py")
    changed = FixtureReader(tree_for(conflict), approved)
    with pytest.raises(ValueError, match="differs from the approved text"):
        await changed.read("export.example.toml")


async def test_fresh_check_sees_only_claim_citations_and_assumptions() -> None:
    case = CASES[3]  # The register also cites E1, but this claim only cites E2.
    source = await source_for(case)
    trial = await replay(case, source, FIXED_V4, recordings()[case.id][FIXED_V4.id])
    assert trial.proposal and source.provenance
    assert set(trial.assessment.sections[3].evidence_ids) == {"E1", "E2"}
    claim = trial.draft.strengths[0]
    before = trial.proposal.model_dump_json()
    run = evaluate(case.id, trial, "independent", perf_counter())
    item = run.checks[0].item
    assert item.model_dump() == {
        "statement": claim.statement,
        "cited": (source.evidence[1].model_dump(),),
        "assumptions": (),
    }
    assert run.checks[0].verdict == "irrelevant" and run.checks[0].route == "hold"
    assert trial.proposal.model_dump_json() == before
    assert run.grade and run.grade.omitted == ("documented-default",)
    assumptions = ("Assume production omits email.",)
    context = source.provenance.model_copy(update={"assumptions": assumptions})
    assumed = question(
        source.model_copy(update={"provenance": context}),
        CASES[2].assessment.strengths[1],
    )
    assert assumed.assumptions == assumptions and check(assumed) == "insufficient"
    with pytest.raises(ValueError, match="approved evidence"):
        question(source, claim.model_copy(update={"evidence_ids": ("E99",)}))


async def test_retries_charge_attempts_but_never_duplicate_a_check() -> None:
    case = CASES[0]
    item = question(await source_for(case), case.assessment.strengths[0])
    inputs: list[Question] = []

    def flaky(request: Question) -> Verdict:
        inputs.append(request)
        if len(inputs) == 1:
            raise TimeoutError
        return check(request)

    work = Checks(byte_limit=4096, deadline=perf_counter() + 10)
    first = work.run(item, flaky)
    assert first.attempts == 2 and first.state == "finished" and first.route == "retain"
    assert work.run(item, flaky) == first
    assert len(work.results) == 1 and inputs == [item, item]
    assert inputs[0] is not inputs[1]
    size = len(item.model_dump_json().encode())
    assert work.used_bytes == 2 * size + len("supported")
    inputs.clear()
    limited = Checks(
        byte_limit=size + len("contradicted"), deadline=perf_counter() + 10
    )
    failed = limited.run(item, flaky)
    assert (
        failed.state == "unfinished" and failed.route == "hold" and failed.attempts == 1
    )
    assert limited.run(item, flaky) == failed and len(inputs) == 1
    assert Checks(byte_limit=4096, deadline=0).run(item).state == "missing"


async def test_verification_separates_disagreement_and_missing_work() -> None:
    result = await compare_verification()
    assert "offline-sentinel" not in result.model_dump_json()
    assert (
        result.cost_usd
        is result.measured_tokens
        is result.provider_p95_ms
        is result.reviewer_seconds
        is None
    )
    a, b, c = (result.totals[key] for key in ("normal", "extended", "independent"))
    assert a.scores == (await compare()).totals[FIXED_V4.id]
    assert b.allowance == c.allowance and b.allowance.tokens == 2 * a.allowance.tokens
    assert b.allowance.seconds == 2 * a.allowance.seconds
    assert (
        a.independent_checks
        == b.independent_checks
        == Count(numerator=0, denominator=0)
    )
    assert c.independent_checks == Count(numerator=15, denominator=18)
    assert c.retries == 2 and c.simulated_calls == a.simulated_calls + 18
    assert b.simulated_calls == a.simulated_calls + 5
    assert a.unsupported == 4 and b.unsupported == c.unsupported == 0
    assert b.retained == c.retained == Count(numerator=11, denominator=11)
    assert b.abstentions == c.abstentions == 3
    assert c.scores["omissions"] == Count(numerator=4, denominator=15)
    assert b.scores == c.scores
    for pair in result.cases.values():
        assert pair.runs["extended"].independent_status == "skipped"
        delta = pair.independent_vs_extended
        if pair.runs["independent"].grade:
            assert delta and not delta.lost and not delta.gained
        else:
            assert delta is None
        for method, run in pair.runs.items():
            assert run.simulated_tokens <= result.totals[method].allowance.tokens
            assert run.local_seconds <= result.totals[method].allowance.seconds
    missing = result.cases["missing"].runs["independent"]
    assert (
        missing.outcome == "needs-review" and missing.independent_status == "finished"
    )
    assert [r.verdict for r in missing.checks] == [
        "supported",
        "insufficient",
        "insufficient",
    ]
    conflict = result.cases["conflict"].runs["independent"]
    assert (
        conflict.checks[1].verdict == "contradicted"
        and conflict.checks[1].route == "refuted"
    )
    stopped = result.cases["interrupted"].runs["independent"]
    assert stopped.grade is None and stopped.outcome == "unfinished"
    assert [r.state for r in stopped.checks] == ["unfinished", "missing", "missing"]
    blind = result.blinded()
    assert len(blind) == 15 and list(blind) == sorted(blind)
    for key, items in blind.items():
        assert len(bytes.fromhex(key)) == 16
        assert all(
            set(q.model_dump()) == {"statement", "cited", "assumptions"} for q in items
        )


async def test_lost_qualifications_are_separate_from_claim_checks() -> None:
    case = CASES[1]
    trial = await replay(
        case, await source_for(case), FIXED_V4, recordings()[case.id][FIXED_V4.id]
    )
    assert trial.proposal and trial.progress
    assert lost_qualifications(trial) == {
        "deployment": ("summary",),
        "execution": ("REG-001", "summary"),
    }
    corrected = replace(
        trial,
        proposal=trial.proposal.model_copy(
            update={"summary": "Production settings unknown. No test results supplied."}
        ),
    )
    assert lost_qualifications(corrected) == {"execution": ("REG-001",)}
    assert grade(case.id, corrected) == grade(case.id, trial)
