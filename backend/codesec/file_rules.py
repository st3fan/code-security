"""Case-sensitive selection on repository-relative Git paths (G15)."""

from fnmatch import fnmatchcase
from pathlib import PureWindowsPath
from typing import Annotated

from pydantic import AfterValidator

from codesec.domain import ScanValue


def _validate(pattern: str) -> str:
    if not pattern.strip() or "\0" in pattern or PureWindowsPath(pattern).root:
        raise ValueError("Use a nonempty repository-relative pattern")
    for part in pattern.split("/"):
        if part in ("", ".", ".."):
            raise ValueError("Patterns cannot contain empty, . or .. segments")
        if "**" in part and part != "**":
            raise ValueError("Use ** only as a whole path segment")
    return pattern


type FilePattern = Annotated[str, AfterValidator(_validate)]


def _matches(pattern: str, parts: list[str]) -> bool:
    # Track possible positions instead of backtracking across repeated ** segments.
    positions = {0}
    for segment in pattern.split("/"):
        if segment == "**":
            positions = set(range(min(positions), len(parts) + 1))
        else:
            # fnmatch's other wildcard characters are literal in G15.
            literal = segment.replace("[", "[[]").replace("?", "[?]")
            positions = {
                i + 1
                for i in positions
                if i < len(parts) and fnmatchcase(parts[i], literal)
            }
            if not positions:
                return False
    return len(parts) in positions


class FileRules(ScanValue):
    include: tuple[FilePattern, ...] = ()
    exclude: tuple[FilePattern, ...] = ()

    def empty(self) -> bool:
        return not self.include and not self.exclude

    def selects(self, path: str) -> bool:
        if self.empty():
            return True
        parts = path.split("/")
        return (
            not self.include or any(_matches(p, parts) for p in self.include)
        ) and not any(_matches(p, parts) for p in self.exclude)
