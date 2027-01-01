"""Run the assessment alone or produce a complete set of synthetic documents offline."""

import argparse

from pydantic import TypeAdapter

from codesec.report import ReportDocument, reconcile
from codesec.scripted import SOURCE, assess, propose


def main(report: bool) -> None:
    assessment = assess(SOURCE)
    if not report:
        print(assessment.model_dump_json(indent=2))
        return
    docs = reconcile(assessment, propose(assessment))
    print(TypeAdapter(tuple[ReportDocument, ...]).dump_json(docs, indent=2).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    main(parser.parse_args().report)
