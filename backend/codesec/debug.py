"""Development-only provider bodies, separate from reports and workflow state."""

import json
import os
from typing import Literal

from pymongo.errors import PyMongoError

from codesec.domain import ScanRef, ScanValue
from codesec.storage import _VERSION, Database

type Part = Literal["prompt", "response"]
MAX_BODY = 12 * 1024 * 1024


def development() -> bool:
    return os.getenv("CODESEC_DEBUG", os.getenv("CODESEC_DEVELOPMENT")) == "1"


class Capture(ScanValue):
    body: str | None = None
    reason: str | None = None


def capture(raw: bytes, secrets: tuple[str, ...]) -> Capture:
    if len(raw) > MAX_BODY:
        return Capture(reason="Body exceeded the 12 MiB capture limit.")
    try:
        body = raw.decode()
        # Check decoded JSON too: escaped characters can mask a credential.
        decoded = json.dumps(json.loads(body), ensure_ascii=False)
        if not any(secret in body or secret in decoded for secret in secrets):
            return Capture(body=body)
    except ValueError, RecursionError:
        pass
    return Capture(reason="Body withheld because it could not be safely captured.")


def capture_key(ref: ScanRef, slot: int, part: Part) -> dict[str, str | int]:
    return {"runId": ref.run_id, "slot": slot, "part": part}


async def save_captures(
    db: Database, ref: ScanRef, slot: int, captures: dict[Part, Capture]
) -> None:
    try:
        await db.debug_captures.insert_many(
            [
                {
                    "_id": capture_key(ref, slot, part),
                    "storageVersion": _VERSION,
                    **value.model_dump(),
                }
                for part, value in captures.items()
            ]
        )
    except PyMongoError:
        # A debug write must never cause another provider dispatch.
        return
