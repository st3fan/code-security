"""The review version and the fixed order of its durable stages."""

from typing import Literal

type ReviewVersion = Literal[5]
REVIEW_VERSION: ReviewVersion = 5

type Stage = Literal["read", "assess", "observe", "classify", "consolidate", "report"]
STAGES: tuple[Stage, ...] = (
    "read",
    "assess",
    "observe",
    "classify",
    "consolidate",
    "report",
)

type ReadingFocus = Literal[
    "authentication and sessions",
    "access controls",
    "input validation",
    "data handling",
    "dependencies",
    "build and release workflows",
    "deployment settings",
    "tests",
    "documentation",
    "other controls",
]
