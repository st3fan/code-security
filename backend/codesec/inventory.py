"""Classify every pinned path without treating acquisition as review coverage."""

from typing import Literal, Self

from pydantic import model_validator

from codesec.domain import GitId, ScanValue
from codesec.snapshot import MAX_BLOB, File, Pin, Snapshot

type Disposition = Literal[
    "eligible", "symlink", "submodule", "binary", "oversized", "unavailable", "non-utf8"
]


class PathRecord(ScanValue):
    path: str
    blob: GitId
    disposition: Disposition

    @property
    def gap(self) -> bool:
        return self.disposition in ("oversized", "unavailable", "non-utf8")


class Inventory(ScanValue):
    pin: Pin
    policy: Literal["regular-utf8-v1"] = "regular-utf8-v1"
    files: tuple[PathRecord, ...]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        paths = [item.path for item in self.files]
        if paths != sorted(set(paths)):
            raise ValueError("Expected unique, sorted inventory paths")
        return self

    def require_source(self) -> None:
        if not any(item.disposition == "eligible" for item in self.files):
            raise ValueError("No eligible primary source")


def _classify(file: File) -> Disposition:
    entry = file.entry
    if entry.mode == "120000":
        return "symlink"
    if entry.mode == "160000":
        return "submodule"
    if entry.size is not None and entry.size > MAX_BLOB:
        return "oversized"
    if file.data is None:
        return "unavailable"
    if b"\0" in file.data:
        return "binary"
    try:
        file.data.decode("utf-8")
    except UnicodeDecodeError:
        return "non-utf8"
    return "eligible"


def inventory(source: Snapshot) -> Inventory:
    return Inventory(
        pin=source.pin,
        files=tuple(
            PathRecord(
                path=file.entry.path, blob=file.entry.sha, disposition=_classify(file)
            )
            for file in sorted(source.files, key=lambda f: f.entry.path)
        ),
    )
