from pathlib import Path

import pytest
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel

from codesec.projects import ProviderFailure
from codesec.reviewer_v5.agent import explore
from codesec.reviewer_v5.session import Session
from tests.test_reviewer_v5_reader import fixture


@pytest.mark.asyncio
async def test_agent_checks_computed_leads_against_source_and_resumes(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "first")
    saved: list[Session] = []

    async def save(session: Session) -> bool:
        saved.append(session)
        return session.calls >= 3

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        last = str(messages[-1])
        finish = info.output_tools[0].name
        handoff = {
            "summary": "Check the example.",
            "evidenceIds": ["E1"],
            "limitations": "Deployment unknown.",
            "leads": [],
        }
        match len(saved):
            case 0:
                assert "scan" in last
                return ModelResponse(
                    parts=[
                        ToolCallPart("list_files", {"repository_id": 7}),
                        ToolCallPart(
                            "list_files",
                            {"repository_id": 7, "offset": -1},
                            tool_call_id="bad_offset",
                        ),
                    ]
                )
            case 1:
                assert "index.txt" in last and "logo.png" not in last
                correction = messages[-1].parts[1]
                assert (
                    isinstance(correction, ToolReturnPart)
                    and correction.outcome == "retried"
                    and correction.tool_call_id == "bad_offset"
                )
                call = ToolCallPart(
                    "run_code",
                    {
                        "code": "text = await analysis_text(repository_id=7, path='index.txt', start=1, end=3)\nawait analysis_scratch(action='write', name='TODO.md', text='private reminder')\ntext.count('beta') + 41"
                    },
                )
                return ModelResponse(
                    parts=[
                        call,
                        ToolCallPart("scratch", {"action": "read", "name": "TODO.md"}),
                    ]
                )
            case 2:
                part = messages[-1].parts[0]
                assert isinstance(part, ToolReturnPart) and part.content == 42, last
                note = messages[-1].parts[1]
                assert (
                    isinstance(note, ToolReturnPart)
                    and note.content == "private reminder"
                )
                call = ToolCallPart(
                    "read_lines",
                    {
                        "repository_id": 7,
                        "path": "index.txt",
                        "start": 2,
                        "end": 2,
                        "focus": "data handling",
                    },
                )
            case 3:
                assert (
                    "resumingWithEmptyScratch" in last
                    and "private reminder" not in last
                    and "beta" in last
                )
                call = ToolCallPart("recall", {"evidence_id": "E1"})
            case 4:
                assert "beta" in last
                call = ToolCallPart("reconsider", {"gaps": "No deployment evidence."})
            case 5:
                call = ToolCallPart(finish, {**handoff, "evidenceIds": ["E2"]})
            case 6:
                assert "distinct E IDs" in last
                call = ToolCallPart(finish, handoff)
            case _:
                pytest.fail("Unexpected inference")
        return ModelResponse(parts=[call])

    model = FunctionModel(respond)
    pending = await explore(review, model, acknowledge=save)
    assert (tmp_path / "first/TODO.md").read_text() == "private reminder"
    assert review.focus == "data handling"
    assert not saved[1].receipts and not pending.finished
    encoded = pending.model_dump_json()
    assert "private reminder" not in encoded and "beta" not in encoded

    while not pending.finished:
        resumed = fixture(
            tmp_path / str(pending.calls), saved=Session.model_validate_json(encoded)
        )
        pending = await explore(resumed, model, acknowledge=save)
        encoded = pending.model_dump_json()
        assert "beta" not in encoded and "E2" not in encoded
    assert pending.calls == 7 and "lastTurn" not in encoded
    assert resumed.text == {"E1": "beta"}
    assert pending.receipts == saved[2].receipts
    with pytest.raises(ValueError, match="receipts"):
        fixture(
            tmp_path / "third",
            saved=Session.model_validate_json(
                encoded.replace('"start":2', '"start":1')
            ),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool,reason",
    [
        ("recall", "tool corrections exhausted: missing primary evidence"),
        ("final_result", "handoff validation corrections exhausted"),
    ],
)
async def test_resume_does_not_refill_retries(
    tmp_path: Path, tool: str, reason: str
) -> None:
    def invalid(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(tool, {"bad": "private"})])

    async def pause(session: Session) -> bool:
        return True

    model = FunctionModel(invalid)
    saved = None
    for i in range(3):
        saved = await explore(
            fixture(tmp_path / str(i), saved=saved), model, acknowledge=pause
        )
        assert "private" not in saved.model_dump_json()
    with pytest.raises(ProviderFailure, match=reason):
        await explore(fixture(tmp_path / "last", saved=saved), model, acknowledge=pause)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "script,reason",
    [
        ("open('/etc/passwd').read()", "Error"),
        ("import socket", "import-not-found"),
        ("'x' * 100000000", "MemoryError"),
        ("'x' * 40000", "exceeded 32 KiB"),
        (
            "await read_lines(repository_id=7, path='index.txt', start=1, end=1)",
            "unresolved-reference",
        ),
    ],
)
async def test_monty_limits_do_not_issue_receipts(
    tmp_path: Path, script: str, reason: str
) -> None:
    review = fixture(tmp_path / "scratch")

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if review.session.calls:
            assert reason in str(messages[-1]), str(messages[-1])[:500]
            return ModelResponse(
                parts=[ToolCallPart("list_files", {"repository_id": 7})]
            )
        return ModelResponse(parts=[ToolCallPart("run_code", {"code": script})])

    async def stop(session: Session) -> bool:
        return session.calls == 2

    saved = await explore(review, FunctionModel(respond), acknowledge=stop)
    assert not saved.receipts
