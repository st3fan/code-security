"""Compare the two scripted assessments locally, optionally saving a new JSON file."""

import argparse
import asyncio
import os
from pathlib import Path

from examples.evaluation import Comparison, compare
from examples.evaluation.scoring import Count


def fraction(count: Count) -> str:
    return f"{count.numerator}/{count.denominator}" if count.denominator else "n/a"


def summary(comparison: Comparison) -> str:
    left, right = comparison.totals
    lines = [
        f"{comparison.fixture_revision} · scripted replay · {left} → {right}",
        "Simulated calls only. Tokens, cost and timing unknown.",
        "",
        f"{'Case':15}{'Supported':15}{'Omissions':15}Unsupported claims",
    ]
    for case_id, pair in comparison.cases.items():
        a, b = (r.grade for r in pair.results.values())
        if not a or not b:
            lines.append(f"{case_id:15}Stopped after assessment; unscored")
            continue
        row = f"{case_id:15}"
        for metric in ("supported", "omissions"):
            change = f"{fraction(a.scores[metric])} → {fraction(b.scores[metric])}"
            row += f"{change:15}"
        lines.append(
            row + " → ".join(", ".join(g.unsupported) or "none" for g in (a, b))
        )
    lines.append("")
    lines.append(f"{'Totals':20}{left:>16}{right:>20}")
    for key, x in comparison.totals[left].items():
        y = comparison.totals[right][key]
        lines.append(f"{key:20}{fraction(x):>16}{fraction(y):>20}")
    lines.append("\nCompleted runs can still have partial source coverage.")
    lines.append(f"Human review: {comparison.human_review}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", type=Path, help="New file for the machine-readable comparison"
    )
    args = parser.parse_args()
    os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")
    comparison = asyncio.run(compare())
    if args.json:
        try:
            with args.json.open("x", encoding="utf-8") as output:
                print(comparison.model_dump_json(indent=2), file=output)
        except FileExistsError:
            parser.error(f"Refusing to overwrite {args.json}")
    print(summary(comparison))
