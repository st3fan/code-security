from typing import get_args

import pytest
from pydantic_ai.models import override_allow_model_requests

from codesec.citations import ReadContext, verify_citations
from codesec.coverage import coverage
from codesec.domain import ScanRef
from codesec.file_rules import FileRules
from codesec.fixtures import REQUEST
from codesec.inventory import inventory
from codesec.reader import Limits, Scope, SourceReader
from codesec.review import (
    AssessmentDraft,
    Chapter,
    Citation,
    ReviewInput,
    Strength,
    assemble_assessment,
)
from codesec.scripted import MODELS
from codesec.snapshot import Snapshot
from codesec.stages import assess
from examples.citations import read_example
from examples.inventory import mixed_tree, regular

pytestmark = pytest.mark.asyncio
REF = ScanRef(run_id="coverage")


async def test_only_supplied_evidence_counts_even_if_host_read_more() -> None:
    ctx = await read_example(REF)
    tree = Snapshot(ctx.snapshot.pin, (*ctx.snapshot.files, regular("blank", b" \n")))
    plan = inventory(tree)
    unit = verify_citations(
        ReadContext(tree, plan, ctx.expected, ctx.log),
        REQUEST,
        (Citation(id="E1", span_id=ctx.log.spans[0].id),),
    )
    before = coverage(tree, plan, approved=(unit,))
    assert before.supplied_lines == before.finished == 0
    assert before.assessments[0].state == "planned" and not before.complete
    sent = coverage(tree, plan, approved=(unit,), supplied=(unit,))
    assert sent.available_lines == before.available_lines == 8
    assert sent.supplied_lines == 2 and sent.finished == 0
    assert sent.assessments[0].state == "supplied" and not sent.complete
    assert sent.assessments[0].supplied == ctx.log.spans[:1]
    paths = {p.path: p for p in sent.paths}
    assert list(paths) == [p.path for p in plan.files]
    assert paths["src/orders.py"].supplied == ((2, 3),)
    assert paths["tests/checks.txt"].supplied == ()
    assert paths["blank"].disposition == "blank"
    assert paths["missing.py"].disposition == "unavailable"
    assert paths["logo.png"].disposition == "binary"
    assert paths["large.py"].disposition == "oversized"
    assert "Omit email" not in sent.model_dump_json()


@pytest.mark.parametrize("middle", [True, False])
async def test_complete_requires_every_selected_text_line(*, middle: bool) -> None:
    tree = Snapshot(
        mixed_tree().pin,
        (
            regular("notes", b"first\nsecond\nthird\n"),
            regular("image", b"\x89PNG\r\n\x1a\n\0"),
            regular("private", b"not part of this review\n"),
        ),
        rules=FileRules(exclude=("private",)),
    )
    plan = inventory(tree)
    scope = Scope(scan=REF, reader="notes", pin=tree.pin)
    reader = SourceReader(tree, plan, scope)
    await reader.read_lines("notes", 3, 3)
    await reader.read_lines("notes", 1, 2 if middle else 1)
    unit = verify_citations(
        ReadContext(tree, plan, scope, reader.log),
        REQUEST,
        tuple(
            Citation(id=f"E{i}", span_id=s.id)
            for i, s in enumerate(reader.log.spans, 1)
        ),
    )
    draft = AssessmentDraft(
        strengths=tuple(
            Strength(
                chapter=chapter,
                statement="Scripted evidence.",
                evidence_ids=("E1", "E2"),
            )
            for chapter in get_args(Chapter.__value__)
        ),
        limitations=(),
        concerns=(),
    )
    result = assemble_assessment(unit, draft)
    summary = coverage(
        tree, plan, approved=(unit,), supplied=(unit,), completed=(result,)
    )
    assert summary.finished == 1 and summary.complete is middle
    assert summary.available_lines == 3 and summary.supplied_lines == (
        3 if middle else 2
    )
    assert summary.paths[2].disposition == "filtered" and not summary.paths[2].supplied
    assert summary.paths[1].supplied == (((1, 3),) if middle else ((1, 1), (3, 3)))


async def test_input_limit_is_separate_from_source_and_completion() -> None:
    # Each half fits the scripted stage. The complete approved input does not.
    tree = Snapshot(
        mixed_tree().pin,
        (
            regular(
                "policy", b"Exports omit email.\n" + b"a" * 34000 + b"\n" + b"b" * 34000
            ),
            regular("checks", b"Column order only.\n"),
        ),
    )
    plan = inventory(tree)

    async def inputs(name: str, start: int, end: int) -> ReviewInput:
        scope = Scope(scan=REF, reader=name, pin=tree.pin)
        reader = SourceReader(tree, plan, scope, Limits(bytes=80000))
        await reader.read_lines("policy", start, end)
        await reader.read_lines("checks", 1, 1)
        return verify_citations(
            ReadContext(tree, plan, scope, reader.log),
            REQUEST,
            tuple(
                Citation(id=f"E{i}", span_id=s.id)
                for i, s in enumerate(reader.log.spans, 1)
            ),
        )

    whole = await inputs("whole", 1, 3)
    first, second = await inputs("a", 1, 2), await inputs("b", 3, 3)
    with override_allow_model_requests(False):
        with pytest.raises(ValueError, match="refusing to truncate"):
            await assess(whole, MODELS["assess"])
        refused = coverage(tree, plan, approved=(whole,))
        assert refused.available_lines == 4 and refused.supplied_lines == 0
        assert not refused.complete and not refused.finished
        a = await assess(first, MODELS["assess"])
        b = await assess(second, MODELS["assess"])

    pair = (first, second)
    partial = coverage(tree, plan, approved=pair, supplied=pair, completed=(b,))
    assert [p.supplied for p in partial.paths] == [((1, 1),), ((1, 3),)]
    assert partial.available_lines == partial.supplied_lines == 4
    assert partial.finished == 1 and not partial.complete
    assert [u.state for u in partial.assessments] == ["supplied", "finished"]
    assert [u.supplied[0].start for u in partial.assessments] == [1, 3]
    assert partial == coverage(
        tree, plan, approved=pair[::-1], supplied=(*pair, first), completed=(b, b)
    )
    done = coverage(tree, plan, approved=pair, supplied=pair, completed=(b, a))
    assert done.finished == 2 and not done.complete
    assert "06-deployment" in done.assessments[0].unassessed
    with pytest.raises(ValueError, match="supplied input"):
        coverage(tree, plan, approved=pair, supplied=(first,), completed=(b,))
    with pytest.raises(ValueError, match="approval"):
        coverage(tree, plan, approved=pair, supplied=(await inputs("a", 1, 3),))
    with pytest.raises(ValueError, match="inventory changed"):
        coverage(Snapshot(tree.pin, tree.files[:1]), plan, approved=pair)
    with pytest.raises(ValueError, match="pinned evidence"):
        coverage(tree, plan, approved=(first.model_copy(update={"missing": ()}),))
