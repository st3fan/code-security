"""Run the assessment alone or produce a complete set of synthetic documents offline."""

import argparse
import asyncio

from pydantic import TypeAdapter

from codesec.report import ReportDocument
from codesec.review_contract import review
from codesec.scripted import MODELS, SOURCE
from codesec.stages import FIXED_ENGINE, assess, scripted_inference


async def main(report: bool) -> None:
    if not report:
        assessment = await assess(SOURCE, MODELS["assess"])
        print(assessment.model_dump_json(indent=2))
        return
    docs = await review(FIXED_ENGINE, SOURCE, scripted_inference)
    print(TypeAdapter(tuple[ReportDocument, ...]).dump_json(docs, indent=2).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    asyncio.run(main(parser.parse_args().report))
