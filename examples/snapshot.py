"""Print the identity of a public snapshot without printing repository content."""

import argparse
import asyncio

from pydantic import ValidationError

from codesec.file_rules import FileRules
from codesec.inventory import inventory
from codesec.snapshot import snapshot

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("revision")
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--include", action="append", default=[], metavar="PATTERN")
    parser.add_argument("--exclude", action="append", default=[], metavar="PATTERN")
    args = parser.parse_args()
    try:
        rules = FileRules(include=args.include, exclude=args.exclude)
    except ValidationError as exc:
        parser.error(str(exc))
    result = asyncio.run(snapshot(args.repository, args.revision, rules=rules))
    if args.inventory:
        plan = inventory(result)
        print(plan.model_dump_json())
        try:
            plan.require_source()
        except ValueError as exc:
            parser.error(str(exc))
    else:
        print(result.pin.model_dump_json())
