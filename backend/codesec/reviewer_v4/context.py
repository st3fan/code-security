"""Per-request capacity, independent of cumulative usage and provider pricing."""

import re
from typing import Literal

from pydantic import PositiveInt

from codesec.domain import ModelSelection, ScanValue


class Context(ScanValue):
    revision: Literal[1] = 1
    source: Literal["published", "discovered", "unknown"]
    window: PositiveInt | None
    max_input: PositiveInt | None = None
    max_output: PositiveInt | None = None

    @classmethod
    def resolve(
        cls, selection: ModelSelection, discovered: int | None = None
    ) -> Context:
        # Only called for supported selections. Freeze the values, not a lookup
        # key: an alias or the serving configuration can change during a run.
        match selection.provider:
            case "homelab":
                return cls(
                    source="discovered" if discovered else "unknown", window=discovered
                )
            case "openai":  # developers.openai.com/api/docs/models/gpt-6.2-sol
                return cls(
                    source="published",
                    window=1_050_000,
                    max_input=922_000,
                    max_output=128_000,
                )
            case "deepseek":  # api-docs.deepseek.com/quick_start/pricing
                return cls(source="published", window=1_000_000, max_output=384_000)
            case "kimi":  # platform.kimi.ai/docs/api/models-overview
                return cls(source="published", window=1_048_576, max_output=1_048_576)

    def room(self, inputs: int, output: int) -> int | None:
        if self.window is None:
            return None
        reserved = min(output, self.max_output or output)
        return min(self.max_input or self.window, self.window - reserved) - inputs


def estimate(text: str) -> int:
    """Local planning estimate for code and JSON, never a billable token count."""
    # Approximate word pieces separately from punctuation and non-ASCII text.
    # No remote tokenizer, model downloads or one-byte-per-token gate.
    return sum(
        (len(m[0]) + 3) // 4
        for m in re.finditer(r"[a-zA-Z0-9]+|[^a-zA-Z0-9 ]| {2,}", text)
    )
