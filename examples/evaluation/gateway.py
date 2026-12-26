"""Plan, approve and compare four private V4 reports on the catalog gateway pin."""

import argparse
import asyncio
import json
import os
import re
from hashlib import sha256
from pathlib import Path
from random import SystemRandom
from typing import Literal

import httpx2
from pydantic import TypeAdapter

from codesec import stages
from codesec.assessment import ASSESS_TASK
from codesec.domain import OPENAI_SOL, ScanValue
from codesec.inventory import inventory
from codesec.pricing import RATE_REVISION, pilot_estimate
from codesec.projects import OMLX_GATEWAY, HostedPlan, whole_repository_plan
from codesec.review import Text, check_json_keys
from codesec.snapshot import Snapshot, snapshot
from codesec.sol import SolCall
from examples.evaluation import opencode, product, viewer
from examples.evaluation.live_readers import READERS, STAGED_TASK
from examples.evaluation.presentation import markdown

SNAPSHOT = TypeAdapter(Snapshot)
INVENTORY = "8fd707eeea3cd9755e0ca97d15fa9c8da4e9672ae1d5a5c3f80bd15bd4217f04"


def save(path: Path, data: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(data)


def encoded(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def approved_files(tree: Snapshot) -> HostedPlan:
    plan = whole_repository_plan(tree, product.MAIN, engine=stages.FIXED_ENGINE.route)
    if (
        plan.pin != OMLX_GATEWAY
        or plan.whole_repository_digest != INVENTORY
        or plan.selection != OPENAI_SOL
    ):
        raise ValueError(
            "Expected the complete catalog gateway snapshot and OpenAI Sol"
        )
    return plan


def manifest(
    folder: Path, tree: Snapshot, plan: HostedPlan, profile: opencode.Profile
) -> str:
    reference = (folder / "reference.md").read_bytes()
    if not reference.strip():
        raise ValueError("Missing private reference")
    prompt = opencode.handoff((folder / "v4.md").read_bytes(), plan)
    if (folder / "prompt.md").read_bytes() != prompt.encode() or (
        folder / "config.json"
    ).read_bytes() != encoded(opencode.CONFIG).encode():
        raise ValueError("OpenCode handoff changed")
    engine = Path(stages.__file__).parent
    harness = Path(__file__).parent
    limits = {
        "stages": product.MAIN,
        "notes": product.NOTES,
        "selection": product.CHOICES,
    }
    estimates = {}
    for method in READERS:
        budgets = [product.MAIN]
        if method != "fixed":
            budgets.append(product.NOTES)
        if method == "on-demand":
            budgets.append(product.CHOICES)
        estimates[method] = pilot_estimate(
            sum(b.requests * b.input_tokens for b in budgets),
            sum(b.requests * b.output_tokens for b in budgets),
            0,
            0,
        )
    return encoded(
        {
            "revision": "gateway-v1",
            "hosted": plan.model_dump(mode="json"),
            "inventory": inventory(tree).model_dump(mode="json"),
            "components": product.components(plan),
            "referenceSha256": digest(reference),
            "snapshotSha256": digest((folder / "snapshot.json").read_bytes()),
            "instructions": stages.REVIEW_RULES,
            "fixed": ASSESS_TASK,
            "staged": STAGED_TASK,
            "select": product.SELECT,
            "note": product.NOTE,
            "knowledgeBase": "disabled",
            "implementationSha256": {
                p.relative_to(harness.parents[1]).as_posix(): digest(p.read_bytes())
                for p in sorted(
                    [
                        *engine.glob("*.py"),
                        *harness.glob("*.py"),
                        harness / "opencode.md",
                        harness.parents[1] / "uv.lock",
                    ]
                )
            },
            "endpoint": SolCall.endpoint,
            "retries": 0,
            "secondsPerReview": product.DEADLINE,
            "limits": {k: b.model_dump() for k, b in limits.items()},
            "rateRevision": RATE_REVISION,
            "estimatedMaxUsdDefaultTier": estimates,
            "opencode": profile.model_dump(),
            "opencodeConfig": opencode.CONFIG,
            "opencodeEnvironment": opencode.ENV,
            "opencodePromptSha256": digest(prompt.encode()),
            "originalPromptSha256": opencode.V4_SHA256,
            "failurePolicy": "Keep partial attempts. Never retry, substitute or score incomplete reports.",
        }
    )


def prepare(
    folder: Path, tree: Snapshot, profile: opencode.Profile, v4: bytes, reference: str
) -> str:
    plan = approved_files(tree)
    prompt = opencode.handoff(v4, plan)
    folder.mkdir(mode=0o700)
    save(folder / "reference.md", reference)
    save(folder / "v4.md", v4.decode())
    save(folder / "prompt.md", prompt)
    save(folder / "config.json", encoded(opencode.CONFIG))
    save(folder / "snapshot.json", SNAPSHOT.dump_json(tree).decode())
    for file in tree.files:
        if file.data is not None and file.entry.path in {e.path for e in plan.excerpts}:
            dest = folder / "input" / opencode.exported(file.entry.path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            save(dest, file.data.decode())
            dest.chmod(0o400)
    text = manifest(folder, tree, plan, profile)
    save(folder / "plan.json", text)
    key = digest(text.encode())
    opencode.pack(folder, key, profile)
    return key


def check(folder: Path, expected: str) -> tuple[Snapshot, HostedPlan, opencode.Profile]:
    raw = (folder / "plan.json").read_bytes()
    if digest(raw) != expected:
        raise ValueError("Plan digest differs from approval")
    tree = SNAPSHOT.validate_json((folder / "snapshot.json").read_bytes())
    plan = approved_files(tree)
    profile = opencode.Profile.model_validate(json.loads(raw)["opencode"])
    if manifest(folder, tree, plan, profile).encode() != raw:
        raise ValueError("Plan changed. Prepare a new comparison.")
    root = folder / "input"
    inputs = {
        opencode.exported(f.entry.path): f.data
        for f in tree.files
        if f.entry.path in {e.path for e in plan.excerpts}
    }
    if (
        root.is_symlink()
        or any(p.is_symlink() for p in root.rglob("*"))
        or {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in root.rglob("*")
            if p.is_file()
        }
        != inputs
    ):
        raise ValueError("Manual input differs from the frozen snapshot")
    return tree, plan, profile


async def run(
    folder: Path, approval: str, transport: httpx2.AsyncBaseTransport | None = None
) -> bool:
    tree, plan, _ = check(folder, approval)
    SolCall(product.MAIN, transport).check_configuration(OPENAI_SOL)
    directory = folder / "product"
    directory.mkdir(mode=0o700)
    save(directory / "approval", approval)
    complete = True
    for method in SystemRandom().sample(READERS, len(READERS)):
        result = await product.run_method(method, tree, plan, directory, transport)
        if result.problem:
            complete = False
        print(
            method,
            "incomplete" if result.problem else "reconciled",
            result.totals.calls,
            "attempts",
            flush=True,
        )
    return complete


def compare(folder: Path, manual: Path) -> None:
    directory = folder / "product"
    approval = (directory / "approval").read_text()
    tree, plan, profile = check(folder, approval)
    original = opencode.load_export(manual, approval, profile, plan)
    ids = {original.session.run_id}
    reports = {"manual": original.anonymous()}
    costs = {}
    for method in READERS:
        result = product.Result.model_validate_json(
            (directory / f"{method}.json").read_bytes()
        )
        if (
            result.method != method
            or result.run_id in ids
            or result.problem
            or not result.documents
        ):
            raise ValueError("Expected three distinct, reconciled product reports")
        ids.add(result.run_id)
        with (directory / f"{method}.jsonl").open(encoding="utf-8") as stream:
            attempts = [
                product.Attempt.model_validate(json.loads(line)["attempt"])
                for line in stream
            ]
        reports[method] = markdown(result, tree, plan, attempts)
        deliveries = [p for a in attempts for p in a.files]
        costs[method] = {
            "distinctFiles": len({p.path for p in deliveries}),
            "eligibleFiles": len(plan.excerpts),
            "lineDeliveries": sum(p.end - p.start + 1 for p in deliveries),
            "elapsedSeconds": result.seconds,
            "usage": result.totals.model_dump(),
        }
    for report in reports.values():
        if any(run_id in report for run_id in ids) or re.search(
            r"\b(?:OpenCode|gpt-6\.2-sol|Sol model|(?:fixed|staged|on-demand) reader)\b",
            report,
            re.IGNORECASE,
        ):
            raise ValueError("Check report for identifying metadata before blinding")
    mapping = dict(zip("ABCD", SystemRandom().sample(list(reports), 4), strict=True))
    blind = {letter: reports[name] for letter, name in mapping.items()}
    key = digest(encoded(blind).encode())
    page = viewer.render(blind, key)
    save(folder / "manual.json", original.model_dump_json(indent=2))
    save(
        folder / "private.json",
        encoded(
            {
                "digest": key,
                "mapping": mapping,
                "pageSha256": digest(page.encode()),
                "readers": costs,
                "manual": original.session.model_dump(),
            }
        ),
    )
    save(folder / "compare.html", page)
    print("Open compare.html privately. Manual evidence:", original.provenance)


class Ballot(ScanValue):
    digest: str
    preference: Literal["A", "B", "C", "D", "tie"]
    notes: dict[str, Text]


def reveal(folder: Path, preference: Path) -> None:
    raw = preference.read_text(encoding="utf-8")
    check_json_keys(raw)
    vote = Ballot.model_validate_json(raw)
    key = json.loads((folder / "private.json").read_bytes())
    if (
        vote.digest != key["digest"]
        or set(vote.notes) != set("ABCD")
        or digest((folder / "compare.html").read_bytes()) != key["pageSha256"]
    ):
        raise ValueError("Preference does not match the complete comparison")
    save(folder / "decision.json", vote.model_dump_json(indent=2))
    print(encoded(key["mapping"]))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path, help="Private batch directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--plan",
        nargs=3,
        type=Path,
        metavar=("OPENCODE", "V4", "REFERENCE"),
        help="Fetch the pinned snapshot and inspect a trusted local OpenCode binary without inference",
    )
    mode.add_argument("--check", metavar="SHA256", help="Verify frozen inputs offline")
    mode.add_argument(
        "--approve", metavar="SHA256", help="Spend on the three product runs once"
    )
    mode.add_argument(
        "--compare",
        type=Path,
        metavar="MANUAL",
        help="Import the manual export and generate the private HTML page",
    )
    mode.add_argument(
        "--reveal",
        type=Path,
        metavar="PREFERENCE",
        help="Save the ballot before revealing the mapping",
    )
    args = parser.parse_args()
    if args.plan:
        exe, v4, reference = args.plan
        profile = opencode.inspect_profile(
            exe, args.folder.with_name(args.folder.name + ".preflight")
        )
        tree = asyncio.run(snapshot(OMLX_GATEWAY.repository.name, OMLX_GATEWAY))
        key = prepare(
            args.folder,
            tree,
            profile,
            v4.read_bytes(),
            reference.read_text(encoding="utf-8"),
        )
        check(args.folder, key)
        print("No inference. Plan SHA-256:", key)
        print(
            "Product estimates (USD at full allowances):",
            json.loads((args.folder / "plan.json").read_bytes())[
                "estimatedMaxUsdDefaultTier"
            ],
        )
        print("OpenCode cost unknown. Review differences before approval.")
    elif args.check:
        check(args.folder, args.check)
        print("Verified frozen plan and input files without inference.")
    elif args.approve:
        if not asyncio.run(run(args.folder, args.approve)):
            raise SystemExit(
                "Incomplete batch. Inspect private attempt logs. Do not retry."
            )
    elif args.compare:
        compare(args.folder, args.compare)
    else:
        reveal(args.folder, args.reveal)
