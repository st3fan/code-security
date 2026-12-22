"""Print the identity of a public snapshot without printing repository content."""

import argparse
import asyncio

from codesec.snapshot import snapshot

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("revision")
    args = parser.parse_args()
    result = asyncio.run(snapshot(args.repository, args.revision))
    print(result.pin.model_dump_json())
