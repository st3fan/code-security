import json
from pathlib import Path

import pytest
from bson import ObjectId
from pydantic import ValidationError
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage

from codesec.citations import ReadContext
from codesec.domain import (
    OPENAI_SOL,
    ModelSelection,
    ProviderTarget,
    Repository,
    ScanRef,
)
from codesec.inventory import inventory
from codesec.project_catalog import ProjectRepository
from codesec.project_plan import ProjectPlan, RepositoryPlan
from codesec.project_review import ProjectContext
from codesec.projects import ProviderFailure
from codesec.reader import ReadLog
from codesec.report import Progress, reconcile
from codesec.review import project_scope
from codesec.review_contract import REVIEW_VERSION
from codesec.reviewer_v5.agent import explore
from codesec.reviewer_v5.context import Context
from codesec.reviewer_v5.evidence import Window
from codesec.reviewer_v5.session import OversizedRead, Review, Session
from codesec.scripted import assess, propose
from codesec.snapshot import Pin, Snapshot
from codesec.workspace import Scratch
from examples.inventory import mixed_tree, regular


def fixture(
    root: Path,
    window: int | None = 1_050_000,
    saved: Session | None = None,
    *,
    data: bytes = (b"abcd" * 60 + b"\n") * 650,
    trees: tuple[Snapshot, ...] = (),
    selection: ModelSelection = OPENAI_SOL,
) -> Review:
    if not trees:
        files = (
            regular("data.txt", data),
            regular("index.txt", b"alpha\nbeta\ngamma\ndelta\nepsilon\n"),
            regular("logo.png", b"\x89PNG\0"),
        )
        trees = (Snapshot(mixed_tree().pin, files),)
    inventories = {tree.pin.repository_id: inventory(tree) for tree in trees}
    plan = ProjectPlan(
        project_id=ObjectId("a" * 24),
        project="orders",
        project_revision=1,
        name="Orders",
        review_version=REVIEW_VERSION,
        provider_id="p",
        provider_revision="r",
        selection=selection,
        target=ProviderTarget(
            endpoint="https://reader.invalid", token_env="LLM_API_KEY_TEST"
        ),
        threat_ref=None,
        context=Context(source="discovered" if window else "unknown", window=window),
        repositories=tuple(
            RepositoryPlan(
                source=ProjectRepository(
                    repository=tree.pin.repository.name,
                    repository_id=tree.pin.repository_id,
                    mode="scan",
                ),
                pin=tree.pin,
                inventory_digest=inventories[tree.pin.repository_id].digest,
                branch="main",
            )
            for tree in trees
        ),
    )
    request = plan.combined_job().plan.request
    ref = ScanRef(run_id="example")
    reads: dict[int, ReadContext] = {}
    for tree in trees:
        key = tree.pin.repository_id
        scope = project_scope(ref, request, tree.pin, "scan")
        reads[key] = ReadContext(
            tree, inventories[key], scope, ReadLog(scope=scope, spans=())
        )
    return Review(
        plan,
        reads,
        saved or Session(version=plan.review_version, scan=ref, request=request),
        Scratch(root),
    )


def read(start: int, end: int | None = None) -> ToolCallPart:
    return ToolCallPart(
        "read_lines",
        {"repository_id": 7, "path": "data.txt", "start": start, "end": end or start},
    )


def finish(info: AgentInfo) -> ToolCallPart:
    return ToolCallPart(
        info.output_tools[0].name,
        {
            "summary": "Checked data",
            "evidenceIds": ["E1"],
            "limitations": "Partial",
            "leads": [],
        },
    )


def test_resume_requires_the_current_session_and_approval(tmp_path: Path) -> None:
    review = fixture(tmp_path / "first")
    saved = review.session
    with pytest.raises(ValidationError, match="version"):
        Session.model_validate({**saved.model_dump(), "version": 4})
    with pytest.raises(ValueError, match="reader approval"):
        fixture(tmp_path / "changed", window=32768, saved=saved)
    other = saved.model_copy(update={"scan": ScanRef(run_id="other")})
    with pytest.raises(ValueError, match="fresh approved read context"):
        Review(review.plan, review.reads, other, None)


@pytest.mark.asyncio
async def test_resume_rebuilds_only_last_turn_from_pinned_files(tmp_path: Path) -> None:
    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        part = messages[0].parts[0]
        assert isinstance(part, UserPromptPart) and isinstance(part.content, str)
        prompt = json.loads(part.content)
        if not review.session.calls:
            assert "lastTurn" not in prompt
            return ModelResponse(
                parts=[
                    ToolCallPart("list_files", {"repository_id": 7, "offset": 1}),
                    ToolCallPart("search", {"repository_id": 7, "literal": "gamma"}),
                    ToolCallPart("search", {"repository_id": 7, "literal": "absent"}),
                    ToolCallPart(
                        "list_files", {"repository_id": 7, "prefix": "private"}
                    ),
                    ToolCallPart("recall", {"evidence_id": "private-invalid"}),
                    ToolCallPart(
                        "scratch",
                        {"action": "write", "name": "todo", "text": "private-note"},
                    ),
                ]
            )
        last = prompt["lastTurn"]
        assert "private" not in part.content
        match review.session.calls:
            case 1:
                page, found, absent, empty = last["navigation"]
                assert page["paths"] == ["index.txt"] and page["offset"] == 1
                assert found["hits"] == [["index.txt", 3]] and absent["hits"] == []
                assert "offset" not in found and "offset" not in absent
                assert empty["paths"] == [] and empty["offset"] is None
                assert "Unknown evidence ID" in part.content
                assert last["missingPrimary"] == [7]
                return ModelResponse(parts=[read(1, 501)])
            case 2:
                assert "500 lines maximum" in last["batch"]
                assert "index.txt" not in part.content
                return ModelResponse(parts=[read(1)])
            case 3:
                assert last["evidence"] == {"E1": "abcd" * 60}
                assert last["missingPrimary"] == []
                return ModelResponse(
                    parts=[ToolCallPart("reconsider", {"gaps": "Partial"})]
                )
            case _:
                assert last["unreadFiles"] == {"7": 1}
                return ModelResponse(parts=[finish(info)])

    async def pause(session: Session) -> bool:
        return True

    saved = None
    for i in range(5):
        review = fixture(tmp_path / str(i), saved=saved)
        result = await explore(review, FunctionModel(respond), acknowledge=pause)
        encoded = result.model_dump_json()
        assert all(
            s not in encoded
            for s in ("private", "index.txt", "gamma", "absent", "abcd" * 60)
        )
        saved = Session.model_validate_json(encoded)
    assert saved and saved.finished and len(saved.receipts) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["filtered", "legacy", "tight"])
async def test_restored_listings_keep_their_own_filter_and_end_of_page(
    tmp_path: Path, case: str
) -> None:
    # Both listings start at inventory index 2, but only one skips a prefix.
    titles = [f"books/{i:03}-{'a' * 160}.txt" for i in range(1, 52)]
    books = tuple(regular(path, b"Book title\n") for path in titles)
    other = Pin(
        repository=Repository(name="demo/library", commit="c" * 40),
        repository_id=11,
        tree="d" * 40,
    )
    trees = (
        Snapshot(mixed_tree().pin, (regular("authors.txt", b"Authors\n"), *books)),
        Snapshot(other, books[:3]),
    )
    window = 32768 if case == "tight" else 1_050_000
    prompts: list[str] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        part = messages[-1].parts[-1]
        assert isinstance(part, UserPromptPart) and isinstance(part.content, str)
        prompts.append(part.content)
        return ModelResponse(
            parts=[
                ToolCallPart("list_files", {"repository_id": 11, "offset": 2}),
                ToolCallPart(
                    "list_files", {"repository_id": 7, "prefix": "books/", "offset": 1}
                ),
            ]
        )

    async def pause(session: Session) -> bool:
        return True

    review = fixture(tmp_path / "first", window, trees=trees)
    model = FunctionModel(respond)
    saved = await explore(review, model, acknowledge=pause)
    encoded = saved.model_dump_json()
    assert "books/" not in encoded and "Book title" not in encoded
    raw = json.loads(encoded)
    if case == "legacy":
        # Original V5 records cannot distinguish global and prefix-relative offsets.
        raw["lastTurn"]["navigation"] = [
            {"repositoryId": 11, "indices": [2], "lines": None, "truncated": False},
            {
                "repositoryId": 7,
                "indices": list(range(2, 52)),
                "lines": None,
                "truncated": False,
            },
        ]
    review = fixture(
        tmp_path / "next", window, Session.model_validate(raw), trees=trees
    )
    await explore(review, model, acknowledge=pause)
    last = json.loads(prompts[1])["lastTurn"]
    short, filtered = last["navigation"]
    assert short["repositoryId"] == 11 and short["paths"] == [titles[2]]
    assert filtered["repositoryId"] == 7
    visible = filtered["paths"]
    if case == "tight":
        assert "omitted" in last and 0 < len(visible) < 50
    else:
        assert "omitted" not in last and len(visible) == 50
    assert visible == titles[1 : 1 + len(visible)]
    # Clipping the restoration does not create another page in the catalog.
    assert not short["truncated"] and not filtered["truncated"]
    assert filtered["count"] == 50 and "nextOffset" not in filtered
    assert filtered.get("prefix") == (None if case == "legacy" else "books/")
    offsets = [short["offset"], filtered["offset"]]
    assert offsets == ([None, None] if case == "legacy" else [2, 1])


@pytest.mark.asyncio
async def test_resume_bounds_escaped_text_without_losing_receipts(
    tmp_path: Path,
) -> None:
    data = b'"' * 2200 + b"\nshort\n"
    review = fixture(tmp_path / "first", 32768, data=data)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not review.session.calls:
            return ModelResponse(parts=[read(1), read(2)])
        part = messages[0].parts[0]
        assert isinstance(part, UserPromptPart) and isinstance(part.content, str)
        prompt = json.loads(part.content)
        assert set(prompt["recall"]) == {"E1", "E2"}
        assert prompt["lastTurn"]["evidence"] == {"E2": "short"}
        assert "omitted" in prompt["lastTurn"]
        return ModelResponse(parts=[ToolCallPart("reconsider", {"gaps": "Partial"})])

    async def pause(session: Session) -> bool:
        return True

    model = FunctionModel(respond)
    saved = await explore(review, model, acknowledge=pause)
    assert len(saved.receipts) == 2
    review = fixture(tmp_path / "second", 32768, saved, data=data)
    assert (await explore(review, model, acknowledge=pause)).receipts == saved.receipts


@pytest.mark.asyncio
async def test_productive_batches_can_continue_for_hundreds_of_reads(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "scratch")

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        if n < 101:
            return ModelResponse(parts=[read(n * 6 + i) for i in range(1, 7)])
        if n == 101:
            return ModelResponse(
                parts=[ToolCallPart("reconsider", {"gaps": "Remainder"})]
            )
        assert n == 102
        return ModelResponse(parts=[finish(info)])

    saved = await explore(review, FunctionModel(respond), monty=False)
    assert saved.finished and saved.calls == 103
    assert [r.span.start for r in saved.receipts] == list(range(1, 607))
    assert sum(len(text.encode()) for text in review.text.values()) > 128 * 1024


@pytest.mark.asyncio
async def test_distinct_search_results_can_lead_to_new_evidence(tmp_path: Path) -> None:
    # A long first line must not reserve the entire window before navigation.
    review = fixture(tmp_path / "scratch", 32768, data=b"{}" * 14500 + b"\nshort\n")
    terms = ["alpha", "beta", "gamma", "delta", "epsilon"]

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        if n < len(terms):
            return ModelResponse(
                parts=[
                    ToolCallPart("search", {"repository_id": 7, "literal": terms[n]})
                ]
            )
        assert "index.txt" in str(messages[-1])
        return ModelResponse(parts=[read(2)])

    async def pause(saved: Session) -> bool:
        return bool(saved.receipts)

    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    assert saved.calls == 6 and not saved.closing
    assert review.text == {"E1": "short"}


@pytest.mark.asyncio
async def test_oversized_range_updates_room_before_closing(tmp_path: Path) -> None:
    review = fixture(tmp_path / "scratch", 32768)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not review.session.calls:
            return ModelResponse(parts=[read(1)], usage=RequestUsage(input_tokens=4000))
        return ModelResponse(
            parts=[read(2, 502)], usage=RequestUsage(input_tokens=26000)
        )

    async def pause(saved: Session) -> bool:
        return saved.calls == 2

    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    assert saved.closing == "reader context" and len(saved.receipts) == 1
    assert saved.room is not None and 0 < saved.room < 3000


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "last,reason", [(120, "assessment capacity"), (150, "32 KiB maximum")]
)
async def test_batch_narrows_before_effects_and_keeps_ids(
    tmp_path: Path, last: int, reason: str
) -> None:
    review = fixture(tmp_path / "scratch", 6000)
    calls = [
        ToolCallPart("scratch", {"action": "write", "name": "todo", "text": "private"}),
        read(1),
        read(2, last),
    ]

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not review.session.calls:
            return ModelResponse(parts=calls, usage=RequestUsage(input_tokens=1000))
        assert not review.text and review.scratch and not review.scratch.names()
        parts = [p for p in messages[-1].parts if isinstance(p, ToolReturnPart)]
        assert [p.tool_call_id for p in parts] == [p.tool_call_id for p in calls]
        assert all(reason in str(p.content) for p in parts)
        return ModelResponse(parts=[read(3)], usage=RequestUsage(input_tokens=2000))

    async def pause(saved: Session) -> bool:
        return saved.calls == 2

    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    assert [r.span.start for r in saved.receipts] == [3]


@pytest.mark.asyncio
async def test_worker_capacity_reserves_a_valid_handoff(tmp_path: Path) -> None:
    review = fixture(tmp_path / "scratch")
    review.fits_worker = lambda saved: saved.calls == 0

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        match review.session.calls:
            case 0:
                return ModelResponse(parts=[read(1)])
            case 1:
                return ModelResponse(parts=[read(2), read(3)])
            case 2:
                assert "worker storage" in str(messages[-1])
                assert {t.name for t in info.function_tools} == {"reconsider"}
                return ModelResponse(
                    parts=[ToolCallPart("reconsider", {"gaps": "Partial"})]
                )
            case _:
                assert not info.function_tools
                return ModelResponse(parts=[finish(info)])

    saved = await explore(review, FunctionModel(respond))
    assert saved.finished and len(saved.receipts) == 1
    assert saved.closing == "worker capacity"


@pytest.mark.asyncio
async def test_handoff_can_select_reads_outside_the_resume_index(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "scratch")
    for line in range(1, 501):
        review.read(7, "data.txt", line, line)
        review.read(7, "data.txt", line, line + 1)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert len(str(messages)) < 8192
        return ModelResponse(
            parts=[
                read(501),
                read(502),
                ToolCallPart("reconsider", {"gaps": "Partial"}),
            ]
        )

    async def pause(saved: Session) -> bool:
        return True

    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    assert len(saved.receipts) == 1002 and not saved.closing

    def close(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        part = messages[0].parts[0]
        assert isinstance(part, UserPromptPart) and isinstance(part.content, str)
        prompt = json.loads(part.content)
        options = prompt["lastTurn"]["eligibleByPrimary"]["7"]
        assert prompt["partialIndex"] and options == list(prompt["recall"])
        assert options[0] == "E1" and options[-1] == "E1002" and "E2" not in options
        # The abbreviated list offers choices without restricting valid selections.
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "summary": "Checked data",
                        "evidenceIds": ["E2"],
                        "limitations": "Partial",
                        "leads": [],
                    },
                )
            ]
        )

    resumed = fixture(tmp_path / "replacement", saved=saved)
    result = await explore(resumed, FunctionModel(close))
    assert result.handoff and result.handoff.evidence_ids == ["E2"]


@pytest.mark.asyncio
async def test_reader_requires_explicit_questions_with_selected_references(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "scratch")
    handoff = {
        "summary": "Two records.",
        "evidenceIds": ["E2"],
        "limitations": "Partial.",
    }
    lead = {"question": "Is the second record complete?", "evidenceIds": ["E2"]}
    replies = iter(
        (
            handoff,  # Only persisted handoffs may omit the list.
            {**handoff, "leads": [{**lead, "evidenceIds": ["E1"]}]},
            {**handoff, "leads": [{**lead, "evidenceIds": ["E2", "E2"]}]},
            {**handoff, "leads": [lead]},
        )
    )

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not review.session.calls:
            return ModelResponse(
                parts=[
                    read(1),
                    read(2),
                    ToolCallPart("reconsider", {"gaps": "Partial."}),
                ]
            )
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, next(replies))]
        )

    result = await explore(review, FunctionModel(respond))
    assert result.calls == 5 and result.handoff
    assert result.handoff.model_dump(mode="json")["leads"] == [lead]
    saved = result.model_dump(mode="json")
    saved["handoff"]["leads"][0]["evidenceIds"] = ["E1"]
    with pytest.raises(ValidationError):
        Session.model_validate(saved)
    del saved["handoff"]["leads"]
    assert Session.model_validate(saved).model_dump(mode="json") == saved


def test_each_original_must_fit_an_assessment_page(tmp_path: Path) -> None:
    small = fixture(tmp_path / "small", window=10_000)
    with pytest.raises(OversizedRead, match="assessment capacity"):
        small.read(7, "data.txt", 1, 128)
    assert small.read(7, "data.txt", 1, 2) == "E1"


def test_sizes_escaped_wire_and_tools_without_assuming_a_model_window() -> None:
    small = Window(Context(window=8192, source="discovered"), False)
    assert small.limit == 7168
    unknown = Window(Context(window=None, source="unknown"), True)
    assert unknown.limit == 65_536 and unknown.context.window is None
    raw = json.dumps({"input": '"' * 4096})
    assert small.preflight(raw, {}, 10)[1] and small.overflow
    assert not unknown.preflight(raw, {}, None)[1]
    tools = [{"enum": [str(i) for i in range(1001)]}]
    assert unknown.preflight(json.dumps(tools), {"tools": tools}, None)[1]
    assert not unknown.overflow


@pytest.mark.asyncio
@pytest.mark.parametrize("last_line", [0, 2, 3], ids=["missing", "partial", "full"])
async def test_third_repeat_stops_reading_without_deciding_coverage(
    tmp_path: Path, last_line: int
) -> None:
    data = b"Exports omit email addresses.\nExport checks: column order only.\nIndex.\n"
    trees = (Snapshot(mixed_tree().pin, (regular("data.txt", data),)),)
    review = fixture(tmp_path / "first", trees=trees)
    # One original listing and two repeats, plus an initial read when supplied.
    pause_at = 4 if last_line else 3

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if review.session.closing:
            if review.session.reconsideration:
                return ModelResponse(parts=[finish(info)])
            return ModelResponse(
                parts=[ToolCallPart("reconsider", {"gaps": "No runtime results."})]
            )
        if last_line and not review.session.calls:
            return ModelResponse(parts=[read(1), read(2, last_line)])
        assert review.session.calls <= pause_at
        parts = [ToolCallPart("list_files", {"repository_id": 7})]
        if last_line:
            parts.append(ToolCallPart("recall", {"evidence_id": "E1"}))
        return ModelResponse(parts=parts)

    async def pause(session: Session) -> bool:
        return session.calls == pause_at

    model = FunctionModel(respond)
    saved = await explore(review, model, acknowledge=pause)
    assert saved.repeats == 2 and saved.closing is None
    assert review.coverage() == last_line
    review = fixture(
        tmp_path / "next",
        saved=Session.model_validate_json(saved.model_dump_json()),
        trees=trees,
    )
    if not last_line:
        with pytest.raises(
            ProviderFailure, match="repeated results: missing primary evidence"
        ):
            await explore(review, model)
        assert not review.session.receipts and not review.session.finished
        return

    result = await explore(review, model)
    assert (
        result.finished and result.closing == "repeated results" and result.repeats == 3
    )
    assert result.receipts == saved.receipts and review.coverage() == last_line
    source = ProjectContext(
        result.scan, review.plan, {7: review.reads[7].inventory}, review.reads, result
    ).source()
    assessment = assess(source)
    docs = reconcile(assessment, propose(assessment))
    progress = next(d.content for d in docs if d.ref.key == "00-progress")
    assert isinstance(progress, Progress) and progress.outcome == "complete"
    assert progress.missing == (
        ("demo/orders: data.txt: unread lines 3-3",) if last_line == 2 else ()
    )


@pytest.mark.asyncio
async def test_overlapping_reads_and_scratch_cycles_close_across_resume(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "scratch", None)

    def repeat(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        assert n < 8
        if not n:
            return ModelResponse(parts=[read(1, 10)])
        if n % 2:
            return ModelResponse(parts=[read(n)])
        return ModelResponse(
            parts=[
                ToolCallPart(
                    "scratch",
                    {"action": "write", "name": "todo", "text": f"private-{n}"},
                )
            ]
        )

    async def pause(saved: Session) -> bool:
        return saved.closing is not None

    saved = await explore(review, FunctionModel(repeat), acknowledge=pause)
    assert saved.closing == "repeated results" and review.coverage() == 10
    encoded = saved.model_dump_json()
    assert "private" not in encoded and "abcd" not in encoded
    resumed = fixture(
        tmp_path / "replacement", None, Session.model_validate_json(encoded)
    )

    def close(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        tools = {t.name for t in info.function_tools}
        if not resumed.session.reconsideration:
            assert "Results repeated" not in str(messages[-1])
            assert tools == {"reconsider"}
            return ModelResponse(
                parts=[ToolCallPart("reconsider", {"gaps": "Partial"})]
            )
        assert not tools
        return ModelResponse(parts=[finish(info)])

    assert (await explore(resumed, FunctionModel(close))).finished


@pytest.mark.asyncio
async def test_cancellation_between_tools_stops_the_batch(tmp_path: Path) -> None:
    review = fixture(tmp_path / "scratch")

    async def cancel() -> None:
        if review.text:
            raise ProviderFailure("Inactive")

    review.check_active = cancel
    with pytest.raises(ProviderFailure, match="Inactive"):
        await explore(
            review,
            FunctionModel(
                lambda messages, info: ModelResponse(parts=[read(1), read(2)])
            ),
        )
    assert list(review.text) == ["E1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["read_lines", "recall", "run_code", "reconsider"])
async def test_exhausted_tool_corrections_leave_a_validated_exit(
    tmp_path: Path, tool: str
) -> None:
    review = fixture(tmp_path / "scratch")

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        if not n:
            return ModelResponse(parts=[read(1)])
        if n <= 4:
            arguments = {
                "read_lines": {"path": "data.txt"},
                "recall": {"evidence_id": "E999"},
                "run_code": {"code": f"missing_name_{n}()"},
                "reconsider": {"gaps": ""},
            }
            return ModelResponse(parts=[ToolCallPart(tool, arguments[tool])])
        assert review.session.closing == "tool corrections exhausted"
        if n == 5:
            assert {t.name for t in info.function_tools} == {"reconsider"}
            return ModelResponse(
                parts=[ToolCallPart("reconsider", {"gaps": "Partial"})]
            )
        assert n == 6 and not info.function_tools
        return ModelResponse(parts=[finish(info)])

    saved = await explore(review, FunctionModel(respond))
    assert saved.finished and saved.calls == 7 and len(saved.receipts) == 1


@pytest.mark.asyncio
async def test_successful_reads_do_not_reset_another_tools_retries(
    tmp_path: Path,
) -> None:
    review = fixture(tmp_path / "scratch")

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        assert n < 8
        if n % 2:
            return ModelResponse(
                parts=[ToolCallPart("recall", {"evidence_id": "E999"})]
            )
        return ModelResponse(parts=[read(n + 1)])

    async def pause(saved: Session) -> bool:
        return saved.calls == 6 or saved.closing is not None

    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    review = fixture(tmp_path / "replacement", saved=saved)
    saved = await explore(review, FunctionModel(respond), acknowledge=pause)
    assert saved.closing == "tool corrections exhausted" and saved.calls == 8
    assert [r.span.start for r in saved.receipts] == [1, 3, 5, 7]


@pytest.mark.asyncio
async def test_tool_corrections_cannot_replace_primary_evidence(tmp_path: Path) -> None:
    review = fixture(tmp_path / "scratch")

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert review.session.calls < 4
        return ModelResponse(parts=[read(9999)])

    with pytest.raises(ProviderFailure, match="missing primary evidence"):
        await explore(review, FunctionModel(respond))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("last_input", "reason"), [(20000, "repeated results"), (26000, "reader context")]
)
async def test_escaped_duplicate_returns_narrow_then_finish(
    tmp_path: Path, last_input: int, reason: str
) -> None:
    # One JSON line fits. Two identical results must both be encoded on the wire.
    data = b"[" + b'"a",' * 1500 + b'"b"]\n'
    review = fixture(tmp_path / "scratch", 32768, data=data)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        n = review.session.calls
        if not n:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "scratch", {"action": "write", "name": "todo", "text": "note"}
                    ),
                    read(1),
                    read(1),
                ],
                usage=RequestUsage(input_tokens=3500, output_tokens=300),
            )
        if n == 1:
            assert not review.text and review.scratch and not review.scratch.names()
            assert "smaller" in str(messages[-1])
            return ModelResponse(parts=[read(1)], usage=RequestUsage(input_tokens=4100))
        if not review.session.closing:
            assert n <= 5 and len(review.text) == 1
            return ModelResponse(
                parts=[read(1), read(1)],
                usage=RequestUsage(input_tokens=last_input if n == 5 else 20000),
            )
        if not review.session.reconsideration:
            assert {t.name for t in info.function_tools} == {"reconsider"}
            return ModelResponse(
                parts=[ToolCallPart("reconsider", {"gaps": "partial"})]
            )
        return ModelResponse(parts=[finish(info)])

    saved = await explore(review, FunctionModel(respond))
    assert saved.finished and saved.closing == reason


@pytest.mark.asyncio
async def test_scratch_sizes_follow_order_on_small_models(tmp_path: Path) -> None:
    review = fixture(tmp_path / "scratch", 32768)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not review.session.calls:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "scratch",
                        {"action": "write", "name": "todo", "text": "check docs"},
                    ),
                    ToolCallPart("scratch", {"action": "list"}),
                    ToolCallPart("scratch", {"action": "read", "name": "todo"}),
                ]
            )
        results = [
            p.content for p in messages[-1].parts if isinstance(p, ToolReturnPart)
        ]
        if review.session.calls == 1:
            assert results == ["ok", '["todo"]', "check docs"]
            return ModelResponse(
                parts=[
                    ToolCallPart("scratch", {"action": "read", "name": "todo"}),
                    ToolCallPart("scratch", {"action": "remove", "name": "todo"}),
                    ToolCallPart("scratch", {"action": "list"}),
                ]
            )
        assert results == ["check docs", "ok", "[]"]
        return ModelResponse(parts=[read(1)])

    async def pause(saved: Session) -> bool:
        return bool(saved.receipts)

    assert (await explore(review, FunctionModel(respond), acknowledge=pause)).calls == 3
