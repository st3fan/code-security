"""Self-contained CWE results retained with immutable reports."""

from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from codesec.domain import ScanValue


class CweResult(ScanValue):
    status: Literal[
        "matched",
        "not-applicable",
        "insufficient-evidence",
        "no-candidates",
        "unavailable",
    ]
    id: int | None = Field(strict=True, gt=0)
    name: str | None
    rationale: str
    version: str | None

    @field_validator("name", "rationale", "version")
    @classmethod
    def nonblank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("CWE text must not be blank")
        return value

    @model_validator(mode="after")
    def check_match(self) -> Self:
        if self.version is None and self.status != "unavailable":
            raise ValueError("A completed classification requires a catalog version")
        if self.status == "matched":
            if self.id is None or self.name is None:
                raise ValueError("A matched CWE requires an ID and name")
        elif self.id is not None or self.name is not None:
            raise ValueError("An unmatched CWE cannot have an ID or name")
        return self
