from dataclasses import replace

import pytest
from bson import ObjectId
from pydantic import ValidationError

from codesec.citations import ReadContext
from codesec.domain import (
    OPENAI_SOL,
    TRUSTED_TARGETS,
    ProjectRequest,
    Repository,
    ScanRef,
    ScanRequest,
    ScanValue,
)
from codesec.file_rules import FileRules
from codesec.fixtures import REQUEST
from codesec.inference import outbound
from codesec.inventory import inventory
from codesec.project_catalog import ProjectRepository
from codesec.project_plan import ProjectPlan, RepositoryPlan
from codesec.project_review import ProjectContext
from codesec.reader import ReadLog, Scope
from codesec.report import Register, reconcile
from codesec.review import (
    Assessment,
    ClassificationDraft,
    ConsolidationDraft,
    ObservationDraft,
    RejectedOutput,
    ReportDraft,
    assemble_assessment,
    project_scope,
)
from codesec.review_contract import Infer, Stage
from codesec.reviewer_v1.project import ProjectSession
from codesec.reviewer_v1.reading import AGENT_ENGINE, Session
from codesec.reviewer_v2 import assessment
from codesec.reviewer_v2 import conversation as v2
from codesec.reviewer_v2.reader import BeginPass, Changes, Curate, Reader
from codesec.scripted import DRAFT, scripted
from codesec.snapshot import Snapshot
from codesec.stages import FIXED_ENGINE, scripted_inference
from codesec.standalone import ReadingInput, proposals
from examples.inventory import mixed_tree, regular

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
                update={"pin": v2.ROUTE.pin.model_copy(update={"build": "unknown"})}
            ),
        ):
            with pytest.raises(ValidationError, match="Incompatible"):
                v2.Session.model_validate({**new.model_dump(), "route": route})


def single(
    tree: Snapshot, request: ScanRequest = REQUEST, policy: v2.Policy | None = None
) -> Reader:
    scope = Scope(scan=REF, reader="assessment", pin=tree.pin)
    return Reader(
        ReadContext(tree, inventory(tree), scope, ReadLog(scope=scope, spans=())),
        request,
        policy or v2.policy_for(request.config, route=v2.SAMPLED_ROUTE),
    )


def read(start: int, *, path: str = "src/orders.py", repo: int = 7) -> v2.Read:
    return v2.Read(
        kind="read",
        repository_id=repo,
        path=path,
        start=start,
        end=start,
        purpose="What does the export include?",
    )


QUESTION = v2.Edit(
    operation="add",
    note_id=None,
    kind="question",
    text="Does the example follow the policy?",
    evidence_ids=(),
)
BATCH = v2.Move(edits=(), action=v2.Batch())
PASS = v2.Move(
    edits=(), action=v2.Reconsider(kind="reconsider", gaps="Deployment unknown")
)
FINISH = v2.Move(
    edits=(),
    action=v2.Finish(
        kind="finish", evidence_ids=("E1",), limitations=("Deployment unknown",)
    ),
)


@pytest.mark.asyncio
async def test_full_pass_delivers_every_git_line_once_and_resumes_at_last_range() -> (
    None
):
    # Each long UTF-8 line forces a separate request. CR and Unicode line
    # separators are content. Leading, intervening and closing blanks count.
    rows = [f'{n} "\u2028" ' + "é" * 2100 + "\r" for n in range(40)]
    text = "\n" + "\n\n".join(rows) + "\n\nfinal line\n\n"
    tree = Snapshot(
        mixed_tree().pin,
        (
            regular("end.txt", text.encode()),
            regular("begin.txt", b"first\nsecond\n"),
            regular("blank.txt", b"  \n\t"),
            regular("ignored.txt", b"ignored text"),
        ),
        rules=FileRules(exclude=("ignored.txt",)),
    )
    policy = v2.policy_for(REQUEST.config, input_tokens=16384 + 8300)
    reader = single(tree, policy=policy)
    first = reader.view(0)
    assert first.allowed == ("batch",) and first.calls_left is None
    assert (
        first.evidence[0].path == "begin.txt"
        and first.evidence[0].excerpt == "first\nsecond"
    )
    assert "ignored.txt" not in first.model_dump_json()
    assert reader.progress().excluded == 1
    assert reader.progress().gaps == (
        "demo/orders: blank.txt: empty or whitespace only",
    )
    for invalid in (
        PASS,
        FINISH,
        v2.Move(edits=(), action=read(1)),
        v2.Move(
            edits=(QUESTION.model_copy(update={"evidence_ids": ("E999",)}),),
            action=v2.Batch(),
        ),
    ):
        with pytest.raises(RejectedOutput):
            await reader.answer(invalid, 0)
        assert not reader.session.span_ids and not any(
            f.through for f in reader.progress().files
        )
    with pytest.raises(v2.LimitReached, match="mandatory coverage"):
        single(tree, policy=policy.model_copy(update={"ceiling": 36})).view(0)
    calls = 1  # the rejected call earned no credit
    received: list[str] = []
    while reader.view(calls).allowed == ("batch",):
        view = reader.view(calls)
        assert len(view.model_dump_json().encode()) <= policy.input_bytes
        for item in view.evidence:
            if item.path == "end.txt":
                assert item.line == len(received) + 1
                received.extend(item.excerpt.split("\n"))
                assert item.end == len(received)
        if "final line" in received:
            assert calls > 36 and reader.progress().files[-1].through < len(received)
            restored = single(tree, policy=policy)
            await restored.restore(
                v2.Session.model_validate_json(reader.session.model_dump_json())
            )
            assert restored.view(calls) == view
            reader = restored
        await reader.answer(BATCH, calls)
        calls += 1
    assert received == text.removesuffix("\n").split("\n")
    assert [f.through for f in reader.progress().files] == [2, 83]
    assert reader.view(calls).allowed == ("reconsider",)
    with pytest.raises(RejectedOutput):
        await reader.answer(FINISH, calls)
    await reader.answer(PASS, calls)
    saved = await reader.answer(FINISH, calls + 1)
    recovered = single(tree, policy=policy)
    await recovered.restore(saved)
    assert recovered.progress() == reader.progress()
    assert recovered.source().missing == ("blank.txt: empty or whitespace only",)
    with pytest.raises(ValueError, match="another run"):
        await single(tree).restore(saved)


@pytest.mark.asyncio
async def test_full_pass_can_span_downloads_and_keep_long_lines_intact() -> None:
    # Each file fits one download. Together they exceed the inline allowance.
    # The short line must not drag the next line into an oversized range.
    pair = b"a" * 3000 + b"\n" + b"b" * 63000 + b"\n"
    paths = tuple(f"{i}.txt" for i in range(6))
    tree = Snapshot(
        mixed_tree().pin,
        tuple(regular(path, pair * 32) for path in paths),
        resumed=True,
    )
    policy = v2.policy_for(REQUEST.config)
    inline = policy.model_copy(update={"profile": "full-1"})
    with pytest.raises(v2.LimitReached, match="storage limit"):
        single(tree, policy=inline).view(0)
    reader = single(tree, policy=policy)
    calls = 0
    while (view := reader.view(calls)).allowed == ("batch",):
        assert len(view.model_dump_json().encode()) <= reader.policy.input_bytes
        await reader.answer(BATCH, calls)
        calls += 1
    await reader.answer(PASS, calls)
    await reader.answer(FINISH, calls + 1)
    source = reader.source()
    assert not source.missing
    for path in paths:
        data = b"".join(
            e.excerpt.encode() + b"\n" for e in source.evidence if e.path == path
        )
        assert data == pair * 32


@pytest.mark.asyncio
async def test_full_pass_refuses_deferred_files_but_keeps_indivisible_lines() -> None:
    tree = mixed_tree()
    policy = v2.policy_for(REQUEST.config)
    deferred = replace(tree.files[0], data=None, deferred="requests")
    with pytest.raises(v2.LimitReached, match="deferred"):
        single(replace(tree, files=(deferred, *tree.files[1:])), policy=policy)
    line = b"x" * policy.input_bytes
    large = Snapshot(tree.pin, (regular("large.txt", line + b"\nend\n"),))
    for bounded in (
        policy.model_copy(update={"expand_required": False}),
        v2.policy_for(REQUEST.config, requests=9, input_tokens=262144),
    ):
        reader = single(large, policy=bounded)
        with pytest.raises(v2.LimitReached, match="context limit"):
            reader.view(0)
        assert reader.progress().files[0].through == 0

    reader = single(large, policy=policy)
    (first,) = reader.view(0).evidence
    assert first.excerpt.encode() == line and reader.progress().files[0].through == 0
    await reader.answer(BATCH, 0)
    (last,) = reader.view(1).evidence
    assert last.excerpt == "end" and reader.progress().files[0].through == 1
    await reader.answer(BATCH, 1)
    assert reader.progress().files[0].through == 2
    assert reader.view(2).allowed == ("reconsider",)


@pytest.mark.asyncio
async def test_atomic_notebook_and_dedicated_pass_replay() -> None:
    tree = replace(mixed_tree(), rules=FileRules(exclude=("README.md", "legacy.txt")))
    reader = single(tree)
    initial = reader.view(0)
    assert initial.missing_primaries == (7,) and not initial.evidence
    assert (
        "README.md" not in initial.model_dump_json()
        and "legacy.txt" not in initial.model_dump_json()
    )
    assert "missing.py: unavailable" in initial.repositories[0].gaps
    for proposal in (PASS, FINISH, v2.Move(edits=(), action=read(1, path="README.md"))):
        with pytest.raises(RejectedOutput):
            await reader.answer(proposal, 0)
    saved = await reader.answer(v2.Move(edits=(QUESTION,), action=read(2)), 0)
    fact = v2.Edit(
        operation="revise",
        note_id="N1",
        kind="statement",
        text="Policy omits email.",
        evidence_ids=("E1",),
    )
    for bad in (
        QUESTION.model_copy(update={"evidence_ids": ("E2",)}),
        fact,
        fact.model_copy(update={"note_id": "N9"}),
    ):
        with pytest.raises(RejectedOutput):
            await reader.answer(v2.Move(edits=(fact, bad), action=read(1)), 1)
        assert reader.session == saved
    with pytest.raises(RejectedOutput):
        await reader.answer(FINISH, 1)
    await reader.answer(PASS.model_copy(update={"edits": (fact,)}), 1)
    with pytest.raises(ValueError, match="finish"):
        reader.source()
    await reader.answer(v2.Move(edits=(), action=read(3)), 2)
    restored = single(tree)
    await restored.restore(
        v2.Session.model_validate_json(reader.session.model_dump_json())
    )
    assert restored.view(3) == reader.view(3)
    assert restored.view(3).phase == "reconsider"
    replacement = fact.model_copy(
        update={
            "operation": "supersede",
            "text": "Order ID is retained while email is omitted.",
            "evidence_ids": ("E1", "E2"),
        }
    )
    final = await restored.answer(
        FINISH.model_copy(update={"edits": (replacement,)}), 3
    )
    assert [(n.id, n.version, n.supersedes) for n in final.revisions] == [
        ("N1", 1, None),
        ("N1", 2, None),
        ("N2", 1, "N1"),
    ]
    assert final.notes == (final.revisions[-1],)
    assert "src/orders.py: partially read" in restored.source().missing
    with pytest.raises(ValueError, match="differs"):
        await single(tree).restore(final.model_copy(update={"revisions": ()}))


@pytest.mark.asyncio
async def test_reserve_each_readable_primary_and_keep_context_optional() -> None:
    repos: list[RepositoryPlan] = []
    trees: dict[int, Snapshot] = {}
    for key in range(1, 5):
        source = ProjectRepository(
            repository=f"demo/repo{key}",
            repository_id=key,
            mode="context" if key == 2 else "scan",
        )
        if key == 3:
            repos.append(RepositoryPlan(source=source, problem="unavailable"))
            continue
        pin = mixed_tree().pin.model_copy(
            update={
                "repository_id": key,
                "repository": Repository(name=source.repository, commit="a" * 40),
            }
        )
        tree = Snapshot(pin, (regular("src/orders.py", b"\nexport\n"),))
        trees[key] = tree
        repos.append(
            RepositoryPlan(
                source=source,
                pin=pin,
                inventory_digest=inventory(tree).digest,
                branch="main",
            )
        )
    plan = ProjectPlan(
        project_id=ObjectId(),
        project="orders",
        project_revision=1,
        name="Orders",
        engine=v2.ROUTE,
        provider_id="p",
        provider_revision="r",
        selection=OPENAI_SOL,
        target=TRUSTED_TARGETS["openai"],
        threat_ref=None,
        repositories=tuple(repos),
    )
    request = plan.combined_job().plan.request
    context = ProjectContext(
        REF, plan, {}, {}, ProjectSession(version=2, scan=REF, request=request)
    )
    for key, tree in trees.items():
        scope = project_scope(REF, request, tree.pin, repos[key - 1].source.mode)
        context.inventories[key] = inventory(tree)
        context.reads[key] = ReadContext(
            tree, inventory(tree), scope, ReadLog(scope=scope, spans=())
        )
    reader = Reader(context, request, v2.policy_for(request.config, requests=8))
    view = reader.view(0)
    assert (
        view.missing_primaries == (1, 4)
        and view.repositories[2].problem == "unavailable"
    )
    assert (
        view.allowed == ("batch",) and view.repositories[0].files[0].first_nonblank == 2
    )
    assert [(e.repository_id, e.excerpt) for e in view.evidence] == [
        (1, "\nexport"),
        (4, "\nexport"),
    ]
    assert reader.progress().gaps == ("demo/repo3: unavailable",)
    for action in (read(2, repo=2), read(1, repo=4)):
        with pytest.raises(RejectedOutput):
            await reader.answer(v2.Move(edits=(), action=action), 0)
    with pytest.raises(v2.LimitReached):
        reader.view(1)  # A correction would leave too little capacity.
    await reader.answer(BATCH, 0)
    assert reader.view(1).allowed == ("reconsider",)
    await reader.answer(PASS, 1)
    assert reader.view(2).allowed == ("finish",)
    with pytest.raises(RejectedOutput):
        await reader.answer(FINISH, 2)
    await reader.answer(
        v2.Move(
            edits=(),
            action=v2.Finish(kind="finish", evidence_ids=("E1", "E2"), limitations=()),
        ),
        2,
    )
    assert [repo.supplied for repo in reader.source().coverage] == [
        ("E1",),
        (),
        (),
        ("E2",),
    ]


@pytest.mark.asyncio
async def test_recall_evicted_excerpt_restores_exact_range_without_another_receipt() -> (
    None
):
    tree = Snapshot(
        mixed_tree().pin, (regular("src/orders.py", b"a" * 2200 + b"\n" + b"b" * 2200),)
    )
    policy = v2.policy_for(REQUEST.config, route=v2.SAMPLED_ROUTE).model_copy(
        update={"input_bytes": 4000}
    )
    reader = single(tree, policy=policy)
    await reader.answer(v2.Move(action=read(1), edits=()), 0)
    original = reader.view(1).evidence[0]
    saved = await reader.answer(v2.Move(action=read(2), edits=()), 1)
    view = reader.view(2)
    assert [e.id for e in view.evidence] == ["E2"] and [e.id for e in view.index] == [
        "E1"
    ]
    resumed = single(tree, policy=policy)
    await resumed.restore(saved)
    with pytest.raises(RejectedOutput):
        await resumed.answer(
            v2.Move(edits=(), action=v2.Recall(kind="recall", evidence_id="foreign")), 2
        )
    await resumed.answer(
        v2.Move(edits=(), action=v2.Recall(kind="recall", evidence_id="E1")), 2
    )
    assert resumed.view(3).evidence == (original,)
    assert resumed.session.stalled == 1 and resumed.session.span_ids == saved.span_ids
    assert resumed.project_map() == reader.project_map()


@pytest.mark.asyncio
async def test_full_pass_handoff_can_exceed_one_reading_batch() -> None:
    # Both excerpts fit individually, but their combined text exceeds 128 KiB.
    request = REQUEST.model_copy(
        update={"config": REQUEST.config.model_copy(update={"provider": "homelab"})}
    )
    tree = Snapshot(
        mixed_tree().pin,
        (
            regular("a.txt", b"a" * 70000),
            regular("b.txt", b"b" * 70000),
            regular("c.txt", b"index only"),
        ),
    )
    policy = v2.policy_for(request.config)
    reader = single(tree, request, policy)
    await reader.answer(BATCH.model_copy(update={"edits": (QUESTION,)}), 0)
    await reader.answer(BATCH, 1)
    await reader.answer(PASS, 2)
    finish = v2.Finish(kind="finish", evidence_ids=("E2", "E1"), limitations=())
    saved = await reader.answer(v2.Move(edits=(), action=finish), 3)
    initial = assessment.assessment_round(reader, 0)
    chosen = (reader.archive["E2"], reader.archive["E1"])
    assert initial.view.evidence == chosen and initial.view.notes == saved.notes
    assert initial.view.ranges == {7: {"c.txt": {"E3": (1, 1)}}}
    assessment.record_delivery(reader, initial, 0, "E3")
    recalled = assessment.assessment_round(reader, 1)
    assert recalled.view.evidence == (reader.archive["E3"], *chosen)
    original = assemble_assessment(initial.source, DRAFT)
    data = outbound(original, initial.source, policy=policy)
    assert all(e.excerpt in data for e in chosen) and "index only" not in data

    legacy = v2.Policy.model_validate_json(
        '{"profile":"full-1","inputBytes":131072,"ceiling":null}'
    )
    capped = v2.policy_for(request.config, requests=9, input_tokens=262144)
    for fixed in (legacy, capped):
        bounded = single(tree, request, fixed)
        await bounded.restore(saved.model_copy(update={"allowance": fixed.ceiling}))
        with pytest.raises(v2.LimitReached, match="assess: Required"):
            assessment.assessment_round(bounded, 0)
        with pytest.raises(v2.LimitReached, match="observe: Required"):
            outbound(original, initial.source, policy=fixed)


@pytest.mark.asyncio
async def test_standard_extensions_require_an_open_question_and_new_material() -> None:
    tree = Snapshot(mixed_tree().pin, (regular("src/orders.py", b"item\n" * 80),))
    reader = single(tree)
    for i in range(13):
        await reader.answer(
            v2.Move(edits=() if i else (QUESTION,), action=read(i + 1)), i
        )
    assert reader.view(13).extension_available
    denied = single(tree)
    await denied.restore(reader.session)
    await denied.answer(
        v2.Move(
            edits=(),
            action=read(14),
            extension=v2.Extension(question_id="N1", target=read(14)),
        ),
        13,
    )
    assert denied.view(14).allowed == ("reconsider",) and denied.session.allowance == 16
    for i in range(13, 34):
        extension = (
            v2.Extension(question_id="N1", target=read(i + 2))
            if i in (13, 17, 21, 25, 29)
            else None
        )
        await reader.answer(
            v2.Move(edits=(), action=read(i + 1), extension=extension), i
        )
    assert reader.view(34).allowed == ("reconsider",) and reader.session.allowance == 36
    with pytest.raises(v2.LimitReached):
        reader.view(35)
    resumed = single(tree)
    await resumed.restore(reader.session)
    assert resumed.view(34) == reader.view(34)


@pytest.mark.asyncio
async def test_homelab_restarts_after_72_calls_but_cannot_loop() -> None:
    tree = Snapshot(mixed_tree().pin, (regular("src/orders.py", b"item\n" * 80),))
    request = REQUEST.model_copy(
        update={
            "config": REQUEST.config.model_copy(
                update={"provider": "homelab", "model": "dynamic"}
            )
        }
    )
    reader = single(tree, request)
    for i in range(73):
        await reader.answer(v2.Move(edits=(), action=read(i + 1)), i)
    resumed = single(tree, request)
    await resumed.restore(
        v2.Session.model_validate_json(reader.session.model_dump_json())
    )
    view = resumed.view(73)
    assert "callsLeft" not in view.model_dump() and not view.extension_available
    for i in range(3):
        await resumed.answer(v2.Move(edits=(QUESTION,), action=read(73)), i + 73)
    assert resumed.view(76).repositories[0].supplied_lines == 73
    assert resumed.view(76).allowed == ("reconsider",)
    await resumed.answer(PASS, 76)
    assert resumed.view(77).allowed == ("finish",)
    await resumed.answer(FINISH, 77)
    assert len(resumed.source().evidence) == 76
    stalled = single(tree, request)
    for i in range(3):
        await stalled.answer(
            v2.Move(
                edits=(),
                action=v2.Search(kind="search", repository_id=7, literal="missing"),
            ),
            i,
        )
    with pytest.raises(v2.LimitReached, match="Stalled"):
        await stalled.answer(v2.Move(edits=(), action=read(81)), 3)


@pytest.mark.asyncio
async def test_assessor_must_recall_before_citing_and_recover_delivery() -> None:
    tree = Snapshot(
        mixed_tree().pin,
        (
            regular(
                "src/orders.py",
                b"Omit email\nTest: column order only\nExample enables email",
            ),
        ),
    )
    reader = single(tree)
    for i in range(3):
        await reader.answer(v2.Move(edits=(), action=read(i + 1)), i)
    await reader.answer(
        PASS.model_copy(
            update={
                "edits": (QUESTION.model_copy(update={"evidence_ids": ("E2", "E3")}),)
            }
        ),
        3,
    )
    await reader.answer(FINISH, 4)
    initial = assessment.assessment_round(reader, 0)
    assert initial.view.supplied == {"E1"} and initial.view.notes[0].evidence_ids == (
        "E2",
        "E3",
    )
    assert "column order only" not in initial.view.model_dump_json()
    assert [e.id for e in initial.view.index] == ["E2", "E3"]
    draft = scripted_inference(
        "assess", model=scripted(assessment.AssessmentReply(proposal=DRAFT))
    )
    with pytest.raises(RejectedOutput, match="supplied evidence"):
        await assessment.ENGINE.advance("assess", initial, draft)
    for key in ("E1", "N1", "E99"):
        with pytest.raises(RejectedOutput):
            assessment.record_delivery(reader, initial, 0, key)
    recall = v2.Recall(kind="recall", evidence_id="E2")
    ask = scripted_inference(
        "assess", model=scripted(assessment.AssessmentReply(proposal=recall))
    )
    assert await assessment.ENGINE.advance("assess", initial, ask) == recall
    saved = assessment.record_delivery(reader, initial, 1, "E2")
    restored = single(tree)
    await assessment.restore(
        restored, v2.Session.model_validate_json(saved.model_dump_json())
    )
    next_round = assessment.assessment_round(restored, 2)
    assert next_round.view.evidence[0] == reader.archive["E2"]
    with pytest.raises(RejectedOutput):
        assessment.record_delivery(restored, next_round, 2, "E2")
    original = await assessment.ENGINE.advance("assess", next_round, draft)
    assert isinstance(original, Assessment) and original.source == initial.source
    assert original.register_entries[0].evidence_ids == ("E1", "E2")
    assessment.record_delivery(restored, next_round, 2, None)
    proposal = await assessment.ENGINE.finish(original, scripted_inference)
    stages = proposal.consolidated.classified
    for stage in (original, stages.observations, stages):
        data = outbound(stage, original.source, policy=reader.policy)
        assert "column order only" in data and "Example enables email" not in data
        with pytest.raises(v2.LimitReached, match="cited evidence"):
            outbound(
                stage,
                original.source,
                policy=reader.policy.model_copy(
                    update={"input_bytes": len(data.encode()) - 1}
                ),
            )
    docs = reconcile(original, proposal)
    register = docs[7].content
    assert len(docs) == 15 and isinstance(register, Register)
    assert register.source.evidence[2].excerpt == "Example enables email"
    assert "Deployment unknown" in original.sections[1].limitations
    # The one remaining extra call can bring back the contrary example too.
    alternate = single(
        tree, policy=v2.policy_for(REQUEST.config, route=v2.SAMPLED_ROUTE, requests=13)
    )
    await assessment.restore(alternate, saved.model_copy(update={"allowance": 8}))
    assessment.record_delivery(
        alternate, assessment.assessment_round(alternate, 2), 2, "E3"
    )
    final = assessment.assessment_round(alternate, 3)
    assert (
        not final.view.can_recall
        and final.view.evidence[0].excerpt == "Example enables email"
    )
    with pytest.raises(v2.LimitReached, match="final assessment"):
        assessment.assessment_round(alternate, 4)


@pytest.mark.asyncio
async def test_standalone_zero_observations_preserves_limits_and_hides_notebook() -> (
    None
):
    reader = single(
        Snapshot(mixed_tree().pin, (regular("policy.txt", b"Omit email"),)),
        policy=v2.policy_for(REQUEST.config),
    )
    context = reader.context
    assert isinstance(context, ReadContext)
    actions = iter(
        (
            Changes(edits=()),
            BeginPass(
                edits=(QUESTION,),
                action=v2.Reconsider(kind="reconsider", gaps="No deployment data"),
            ),
            Curate(
                edits=(),
                action=v2.Finish(
                    kind="finish",
                    evidence_ids=("E1",),
                    limitations=("Unknown deployment",),
                ),
            ),
        )
    )
    replies: dict[Stage, ScanValue] = {
        "assess": DRAFT.model_copy(
            update={"strengths": DRAFT.strengths[:1], "concerns": ()}
        ),
        "observe": ObservationDraft(decisions=(), exclusions=()),
        "classify": ClassificationDraft(ratings={}),
        "consolidate": ConsolidationDraft(
            equivalents=(), group_goals=(), assignments={}, relationships=()
        ),
        "report": ReportDraft(
            summary="No decisions. Deployment is unknown.", recommendations={}
        ),
    }

    def inference(stage: Stage) -> Infer:
        response = next(actions) if stage == "read" else replies[stage]
        return scripted_inference(stage, model=scripted(response))

    original, proposal = await proposals(
        assessment.ENGINE, ReadingInput(context, REQUEST), inference
    )
    docs = reconcile(original, proposal)
    assert not proposal.recommendations and len(docs) == 15
    assert "Unknown deployment" in original.sections[1].limitations
    assert all(QUESTION.text not in doc.model_dump_json() for doc in docs)
