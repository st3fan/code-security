"""Classify every pinned path without treating acquisition as review coverage."""

from hashlib import sha256
from typing import Literal, Self

from pydantic import Field, model_validator

from codesec.content import Content, classify_content
from codesec.domain import GitId, ScanValue
from codesec.file_rules import FileRules
from codesec.snapshot import MAX_BYTES, File, Pin, Snapshot

type Disposition = (
    Content | Literal["filtered", "symlink", "submodule", "oversized", "unavailable"]
)


class PathRecord(ScanValue):
    path: str
    blob: GitId
    disposition: Disposition

    @property
    def gap(self) -> bool:
        return self.disposition in ("oversized", "unavailable", "non-utf8")


class Inventory(ScanValue):
    pin: Pin
    policy: Literal["regular-utf8-v2"] = "regular-utf8-v2"
    rules: FileRules = Field(default=FileRules(), exclude_if=FileRules.empty)
    files: tuple[PathRecord, ...]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        paths = [item.path for item in self.files]
        if paths != sorted(set(paths)):
            raise ValueError("Expected unique, sorted inventory paths")
        return self

    @property
    def digest(self) -> str:
        return sha256(self.model_dump_json().encode()).hexdigest()

    def require_source(self) -> None:
        if not any(item.disposition == "eligible" for item in self.files):
            raise ValueError("No eligible primary source")


def _classify(file: File, rules: FileRules) -> Disposition:
    entry = file.entry
    if entry.mode == "120000":
        return "symlink"
    if entry.mode == "160000":
        return "submodule"
    if not rules.selects(entry.path):
        return "filtered"
    if file.exclusion:
        return file.exclusion
    if entry.size is not None and entry.size > MAX_BYTES:
        return "oversized"
    if file.data is None:
        return "unavailable"
    return classify_content(file.data)


def inventory(source: Snapshot) -> Inventory:
    return Inventory(
        pin=source.pin,
        rules=source.rules,
        files=tuple(
            PathRecord(
                path=file.entry.path,
                blob=file.entry.sha,
                disposition=_classify(file, source.rules),
            )
            for file in sorted(source.files, key=lambda f: f.entry.path)
        ),
    )
