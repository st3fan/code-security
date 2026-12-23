"""Show the difference between reading, supplying and assessing synthetic text."""

import asyncio

from codesec.citations import verify_citations
from codesec.coverage import coverage
from codesec.domain import ScanRef
from codesec.fixtures import REQUEST
from codesec.review import Citation
from codesec.scripted import MODELS
from codesec.stages import assess
from examples.citations import read_example


async def main() -> None:
    context = await read_example(ScanRef(run_id="coverage"))
    inputs = verify_citations(
        context,
        REQUEST,
        tuple(
            Citation(id=f"E{i}", span_id=span.id)
            for i, span in enumerate(context.log.spans, 1)
        ),
    )
    result = await assess(inputs, MODELS["assess"])
    summary = coverage(
        context.snapshot,
        context.inventory,
        approved=(inputs,),
        supplied=(inputs,),
        completed=(result,),
    )
    print(summary.model_dump_json(indent=2))


if __name__ == "__main__":
    asyncio.run(main())
