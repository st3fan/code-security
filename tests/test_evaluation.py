import socket
from dataclasses import replace
from hashlib import sha256

import pytest

from codesec.assessment import FIXED_V4
from examples.assessment import STAND_IN
from examples.evaluation import Comparison, compare
from examples.evaluation.cases import CASES, source_for
from examples.evaluation.replay import recordings, replay, scripted_trial
from examples.evaluation.scoring import Count, grade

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
