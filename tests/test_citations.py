from dataclasses import replace

import pytest
from pydantic import ValidationError

from codesec.citations import verify_citations
from codesec.domain import ScanRef
from codesec.fixtures import REQUEST
from codesec.reader import ReadLog, SourceReader
from codesec.review import Citation, ReviewInput
from codesec.scripted import SOURCE
from examples.citations import read_example

pytestmark = pytest.mark.asyncio
REF = ScanRef(run_id="R1")


async def test_verified_locations_still_need_a_relevance_check() -> None:
    context = await read_example(REF)
    first, second = context.log.spans
    refs = (
        Citation(id="E1", span_id=first.id),
        Citation(id="E2", span_id=second.id, extent="file"),
    )
    assumptions = ("Production uses this policy.",)
    result = verify_citations(context, REQUEST, refs, assumptions=assumptions)
    assert ReviewInput.model_validate_json(result.model_dump_json()) == result
    assert result.provenance and result.provenance.assumptions == assumptions
    assert result.provenance.relevance == "requires-human-review"
    assert [(e.id, e.path, e.line, e.excerpt) for e in result.evidence] == [
        ("E1", "src/orders.py", 2, "# Omit email.\n# Keep order ID."),
        ("E2", "tests/checks.txt", 1, "Verify column order."),
    ]
    # A genuine checklist line says nothing about email omission.
    assert "email" not in result.evidence[1].excerpt
    assert "src/orders.py: partially read" in result.missing
    assert "missing.py: unavailable" in result.missing
    assert "README.md: unread" in result.missing
    assert not any("checks.txt" in gap or "alias" in gap for gap in result.missing)
    assert "provenance" not in SOURCE.model_dump()


async def test_hosted_input_cannot_use_standalone_citations() -> None:
    context = await read_example(REF)
    citation = Citation(id="E1", span_id=context.log.spans[0].id)
    source = verify_citations(context, REQUEST, (citation,)).model_dump()
    source["request"]["config"].update(provider="deepseek", model="deepseek-flash")
    with pytest.raises(ValidationError, match="fixture/scripted"):
        ReviewInput.model_validate(source)


async def test_require_the_exact_reader_run_and_pin() -> None:
    ctx = await read_example(REF)
    ref = Citation(id="E1", span_id=ctx.log.spans[0].id)
    other = ctx.expected.model_copy(update={"reader": "second"})
    reader = SourceReader(ctx.snapshot, ctx.inventory, other)
    await reader.read_lines("src/orders.py", 2, 3)
    with pytest.raises(ValueError, match="not supplied"):
        verify_citations(replace(ctx, expected=other, log=reader.log), REQUEST, (ref,))
    with pytest.raises(ValueError, match="scope"):
        verify_citations(replace(ctx, log=reader.log), REQUEST, (ref,))
    with pytest.raises(ValueError, match="pinned read"):
        verify_citations(
            replace(ctx, log=ReadLog(scope=ctx.expected, spans=reader.log.spans)),
            REQUEST,
            (ref,),
        )
    run = await read_example(ScanRef(run_id="R2"))
    with pytest.raises(ValueError, match="not supplied"):
        verify_citations(run, REQUEST, (ref,))
    for change in ({"commit": "c" * 40}, {"name": "other/orders"}):
        request = REQUEST.model_copy(
            update={"repository": REQUEST.repository.model_copy(update=change)}
        )
        with pytest.raises(ValueError, match="scope"):
            verify_citations(ctx, request, (ref,))
    changed = ctx.inventory.pin.model_copy(update={"repository_id": 123})
    with pytest.raises(ValueError, match="Inventory"):
        verify_citations(
            replace(ctx, inventory=ctx.inventory.model_copy(update={"pin": changed})),
            REQUEST,
            (ref,),
        )


@pytest.mark.parametrize(
    "change",
    [
        {"path": "alias"},
        {"path": "missing.py"},
        {"path": "README.md", "start": 1, "end": 1},
        {"start": 1},
        {"start": 3, "end": 2},
        {"end": 4},
        {"digest": "0" * 64},
        {"id": "fake"},
    ],
)
async def test_reject_altered_read_record(change: dict[str, object]) -> None:
    ctx = await read_example(REF)
    altered = ctx.log.spans[0].model_copy(update=change)
    log = ReadLog(scope=ctx.expected, spans=(altered,))
    with pytest.raises(ValueError, match="inventory|range|pinned read"):
        verify_citations(
            replace(ctx, log=log), REQUEST, (Citation(id="E1", span_id=altered.id),)
        )


async def test_no_gaps_hidden_by_overlapping_reads_or_overstated_extent() -> None:
    ctx = await read_example(REF)
    reader = SourceReader(ctx.snapshot, ctx.inventory, ctx.expected)
    await reader.read_lines("src/orders.py", 1, 2)
    await reader.read_lines("src/orders.py", 2, 2)
    ctx = replace(ctx, log=reader.log)
    first, second = ctx.log.spans
    ref = Citation(id="E1", span_id=first.id)
    partial = "src/orders.py: partially read"
    assert partial in verify_citations(ctx, REQUEST, (ref,)).missing
    with pytest.raises(ValueError, match="complete file"):
        verify_citations(
            ctx, REQUEST, (Citation(id="E1", span_id=first.id, extent="file"),)
        )
    with pytest.raises(ValueError, match="Repeated ID"):
        verify_citations(ctx, REQUEST, (ref, Citation(id="E1", span_id=second.id)))
    with pytest.raises(ValueError, match="repeated span"):
        verify_citations(ctx, REQUEST, (ref, ref))
    with pytest.raises(ValidationError, match="extra_forbidden"):
        Citation.model_validate({**ref.model_dump(), "excerpt": "fabricated"})
    await reader.read_lines("src/orders.py", 3, 3)
    with pytest.raises(ValueError, match="not supplied"):
        verify_citations(
            ctx, REQUEST, (Citation(id="E3", span_id=reader.log.spans[-1].id),)
        )
    assert (
        partial
        not in verify_citations(replace(ctx, log=reader.log), REQUEST, (ref,)).missing
    )
    assert "No source evidence cited." in verify_citations(ctx, REQUEST, ()).missing
