"""Show how a valid location can still be irrelevant to a claim."""

import asyncio

from codesec.citations import ReadContext, verify_citations
from codesec.domain import ScanRef
from codesec.fixtures import REQUEST
from codesec.inventory import inventory
from codesec.reader import Scope, SourceReader
from codesec.review import Citation
from examples.inventory import mixed_tree


async def read_example(ref: ScanRef) -> ReadContext:
    tree = mixed_tree()
    plan = inventory(tree)
    scope = Scope(scan=ref, reader="assessment", pin=tree.pin)
    reader = SourceReader(tree, plan, scope)
    await reader.read_lines("src/orders.py", 2, 3)
    await reader.read_lines("tests/checks.txt", 1, 1)
    return ReadContext(tree, plan, scope, reader.log)


async def main() -> None:
    context = await read_example(ScanRef(run_id="example"))
    policy, checklist = context.log.spans
    source = verify_citations(
        context,
        REQUEST,
        (
            Citation(id="E1", span_id=policy.id),
            Citation(id="E2", span_id=checklist.id, extent="file"),
        ),
        assumptions=("The service uses this export policy in production.",),
    )
    print(source.model_dump_json(indent=2))


if __name__ == "__main__":
    asyncio.run(main())
