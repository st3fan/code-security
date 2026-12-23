import socket
from dataclasses import replace
from hashlib import sha256

import pytest
from pydantic import ValidationError

from codesec.assessment import FIXED_V4
from codesec.reader import Limits
from codesec.scripted import MODELS
from codesec.stages import assess
from examples.assessment import STAND_IN
from examples.evaluation import Comparison, compare
from examples.evaluation.cases import CASES, source_for, tree_for
from examples.evaluation.interactive import FixtureReader
from examples.evaluation.readers import A, B, C, change, compare_readers
from examples.evaluation.replay import recordings, replay, scripted_trial
from examples.evaluation.scoring import Count, grade
from examples.evaluation.staged import fixed_notes, staged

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
            assert baseline.report_outcome == other.report_outcome == "partial"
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
                    and run.report_outcome == "partial"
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
