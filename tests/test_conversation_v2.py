import pytest
from pydantic import ValidationError

from codesec import conversation_v2 as v2
from codesec.domain import ProjectRequest, ScanRef
from codesec.fixtures import REQUEST
from codesec.project_review import ProjectSession
from codesec.reader import ReadLog, Scope
from codesec.reading import AGENT_ENGINE, Session
from codesec.stages import FIXED_ENGINE
from examples.inventory import mixed_tree

REF = ScanRef(run_id="reader")
PROJECT = ProjectRequest(
    version=2,
    project_id="a" * 24,
    project="orders",
    project_revision=1,
    plan_digest="b" * 64,
    config=REQUEST.config,
)


def test_saved_v1_sessions_and_v2_are_not_interchangeable() -> None:
    assert FIXED_ENGINE.pin.id == "fixed-v4"
    assert AGENT_ENGINE.pin.model_dump() == {
        "id": "conversation-v4",
        "build": "1",
        "contract": 1,
    }
    assert v2.ROUTE.pin.id == "conversation-v4-v2"
    assert v2.ROUTE.stages == AGENT_ENGINE.stages == ("read", *FIXED_ENGINE.stages)
    scope = Scope(scan=REF, reader="assessment", pin=mixed_tree().pin)
    turn = {
        "move": {"register": "Check the policy", "action": {"kind": "list"}},
        "result": {"locations": [], "truncated": False},
    }
    project_turn = {**turn, "move": {**turn["move"], "repositoryId": 7}}
    for old, data, request in (
        (
            Session,
            {"log": ReadLog(scope=scope, spans=()), "history": [turn] * 16},
            REQUEST,
        ),
        (
            ProjectSession,
            {
                "version": 2,
                "scan": REF,
                "request": PROJECT,
                "history": [project_turn] * 16,
                "spanIds": [],
            },
            PROJECT,
        ),
    ):
        original = old.model_validate(data)
        assert old.model_validate_json(original.model_dump_json()) == original
        with pytest.raises(ValidationError):
            old.model_validate({**data, "history": original.history * 2})
        with pytest.raises(ValidationError):
            v2.Session.model_validate_json(original.model_dump_json())
        new = v2.Session(route=v2.ROUTE, scan=REF, request=request, allowance=16)
        with pytest.raises(ValidationError):
            old.model_validate_json(new.model_dump_json())
        for route in (
            AGENT_ENGINE.route,
            v2.ROUTE.model_copy(
                update={"pin": v2.ROUTE.pin.model_copy(update={"build": "2"})}
            ),
        ):
            with pytest.raises(ValidationError, match="Incompatible"):
                v2.Session.model_validate({**new.model_dump(), "route": route})
