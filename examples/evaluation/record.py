"""Print candidate digests for a new fixture revision. Never modify the recorded one."""

import argparse
import asyncio
import json

from examples.evaluation import STRATEGIES
from examples.evaluation.cases import CASES, source_for, tree_for
from examples.evaluation.readers import Arm, B, C, prepare
from examples.evaluation.replay import Steps, scripted_trial


async def record(*, readers: bool = False) -> dict[str, dict[str, Steps]]:
    records: dict[str, dict[str, Steps]] = {}
    for case in CASES:
        source = await source_for(case)
        records[case.id] = {}
        arms = (
            [await prepare(name, tree_for(case), source) for name in (B, C)]
            if readers
            else [Arm(source, strategy, ()) for strategy in STRATEGIES]
        )
        for arm in arms:
            steps: Steps = {"notes": arm.notes_digest()} if arm.notes else {}
            await scripted_trial(case, arm.source, arm.strategy, steps.__setitem__)
            records[case.id][arm.strategy.id] = steps
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readers", action="store_true")
    print(
        json.dumps(asyncio.run(record(readers=parser.parse_args().readers)), indent=2)
    )
