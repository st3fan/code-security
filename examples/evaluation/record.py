"""Print candidate digests for a new fixture revision. Never modify the recorded one."""

import asyncio
import json

from examples.evaluation import STRATEGIES
from examples.evaluation.cases import CASES, source_for
from examples.evaluation.replay import Steps, scripted_trial


async def record() -> dict[str, dict[str, Steps]]:
    records: dict[str, dict[str, Steps]] = {}
    for case in CASES:
        source = await source_for(case)
        records[case.id] = {}
        for strategy in STRATEGIES:
            steps: Steps = {}
            await scripted_trial(case, source, strategy, steps.__setitem__)
            records[case.id][strategy.id] = steps
    return records


if __name__ == "__main__":
    print(json.dumps(asyncio.run(record()), indent=2))
