"""Print the identity of a public snapshot without printing repository content."""

import argparse
import asyncio

from codesec.inventory import inventory
from codesec.snapshot import snapshot

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("revision")
    parser.add_argument("--inventory", action="store_true")
    args = parser.parse_args()
    result = asyncio.run(snapshot(args.repository, args.revision))
    if args.inventory:
        plan = inventory(result)
        print(plan.model_dump_json())
        plan.require_source()
    else:
        print(result.pin.model_dump_json())
