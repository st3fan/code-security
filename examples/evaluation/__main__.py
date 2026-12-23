"""Compare scripted assessments locally, optionally saving a new JSON file."""

import argparse
import asyncio
import json
import os
from pathlib import Path

from examples.evaluation import Comparison, compare
from examples.evaluation.readers import (
    A,
    B,
    C,
    Change,
    ReaderComparison,
    compare_readers,
)
from examples.evaluation.scoring import Count
from examples.evaluation.verification import Verification, compare_verification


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


def _delta(change: Change | None) -> str:
    if change is None:
        return "interrupted, unscored"
    if not (change.improved or change.regressed or change.gained or change.lost):
        return "tie"
    text = f"kept {len(change.retained)}, +{len(change.gained)} -{len(change.lost)}"
    if change.regressed:
        text += " worse: " + ", ".join(change.regressed)
    return text


def reader_summary(comparison: ReaderComparison) -> str:
    lines = [
        f"{comparison.fixture_revision} · {comparison.reader_revision} · scripted replay",
        "A fixed bundle · B staged bundle · C staged on demand",
        "",
        f"{'Supported facts':22}{'B vs A':30}C vs B",
    ]
    for case_id, case in comparison.cases.items():
        lines.append(f"{case_id:22}{_delta(case.staging):30}{_delta(case.interactive)}")
    lines.extend(["", f"{'Totals':22}{'A':>10}{'B':>10}{'C':>10}"])
    for metric in comparison.totals[A]:
        lines.append(
            f"{metric:22}"
            + "".join(
                f"{fraction(scores[metric]):>10}"
                for scores in comparison.totals.values()
            )
        )
    columns = [
        [case.runs[name] for case in comparison.cases.values()] for name in (A, B, C)
    ]
    lines.extend(
        [
            f"{'Span deliveries':22}"
            + "".join(f"{sum(len(r.deliveries) for r in runs):10}" for runs in columns),
            f"{'Simulated calls':22}"
            + "".join(
                f"{sum(len(r.simulated_calls) for r in runs):10}" for runs in columns
            ),
            f"{'Local replay (ms)':22}"
            + "".join(
                f"{sum(r.local_seconds for r in runs) * 1000:10.1f}" for runs in columns
            ),
            "\nCoverage is partial. A includes deliberate mistakes; B and C script the assessment directly.",
            "Provider tokens, latency and cost unknown. Scripted results cannot rank real reviewers.",
        ]
    )
    return "\n".join(lines)


def verification_summary(comparison: Verification) -> str:
    lines = [
        f"{comparison.fixture_revision} · {comparison.revision} · scripted replay",
        "A normal · B extended self-review · C independent check (same allowance as B)",
        "",
        "    Finished   Retained   Unsupported   Omitted   Abstained   Checks   Retries",
    ]
    for label, run in zip("ABC", comparison.totals.values(), strict=True):
        lines.append(
            f"{label} {fraction(run.scores['completed']):>10} {fraction(run.retained):>10}"
            f" {run.unsupported:>13} {fraction(run.scores['omissions']):>9} {run.abstentions:>11}"
            f" {fraction(run.independent_checks):>8} {run.retries:>9}"
        )
    lines.append("\n    Simulated calls   Simulated tokens   Local p95 (ms)")
    for label, run in zip("ABC", comparison.totals.values(), strict=True):
        lines.append(
            f"{label} {run.simulated_calls:>17} {run.simulated_tokens:>18} {run.local_p95_ms:>16.1f}"
        )
    lines.extend(
        [
            "",
            "Provider tokens, latency, cost and reviewer time unknown.",
            comparison.decision,
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--readers",
        action="store_true",
        help="Compare fixed, staged and on-demand reading",
    )
    modes.add_argument(
        "--verification",
        action="store_true",
        help="Compare self-review with an independent evidence check",
    )
    parser.add_argument(
        "--blind",
        type=Path,
        help="Separate randomized statements for judges, with --verification and --json",
    )
    parser.add_argument(
        "--json", type=Path, help="New file for the machine-readable comparison"
    )
    args = parser.parse_args()
    if args.blind and not (args.verification and args.json):
        parser.error("--blind requires --verification and --json")
    if args.blind and args.blind.resolve() == args.json.resolve():
        parser.error("Use separate paths for the private comparison and blind samples")
    for path in (args.json, args.blind):
        if path and path.exists():
            parser.error(f"Refusing to overwrite {path}")
    os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")
    if args.verification:
        comparison = asyncio.run(compare_verification())
        text = verification_summary(comparison)
    elif args.readers:
        comparison = asyncio.run(compare_readers())
        text = reader_summary(comparison)
    else:
        comparison = asyncio.run(compare())
        text = summary(comparison)
    if args.json:
        with args.json.open("x", encoding="utf-8") as output:
            print(comparison.model_dump_json(indent=2), file=output)
    if args.blind and isinstance(comparison, Verification):
        with args.blind.open("x", encoding="utf-8") as output:
            samples = {
                key: [q.model_dump(mode="json") for q in items]
                for key, items in comparison.blinded().items()
            }
            print(json.dumps(samples, indent=2), file=output)
    print(text)
