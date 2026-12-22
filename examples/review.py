"""Run the assessment alone or produce a complete set of synthetic documents offline."""

import argparse
import asyncio

from pydantic import TypeAdapter

from codesec.report import ReportDocument, reconcile
from codesec.scripted import MODELS, SOURCE
from codesec.stages import assess, propose


async def main(report: bool) -> None:
    assessment = await assess(SOURCE, MODELS["assess"])
    if not report:
        print(assessment.model_dump_json(indent=2))
        return
    docs = reconcile(assessment, await propose(assessment))
    print(TypeAdapter(tuple[ReportDocument, ...]).dump_json(docs, indent=2).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    asyncio.run(main(parser.parse_args().report))
