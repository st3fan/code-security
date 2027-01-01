"""Checked tool connection with a per-conversation input estimate."""

import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256

import httpx2

from codesec import tool_provider
from codesec.projects import ProjectJob, ProviderFailure
from codesec.reviewer_v5.context import Context, estimate
from codesec.tool_provider import Connection


@dataclass
class _Preflight:
    context: Context
    length: int = 0
    digest: bytes = b""
    estimated: int = 0

    def __call__(
        self, raw: str, body: dict[str, object], previous: int | None
    ) -> tuple[int, str | None]:
        full = inputs = estimate(raw)
        field = "messages" if "messages" in body else "input"
        history = body.get(field)
        if isinstance(history, list):
            # Include tool definitions, instructions and framing in the comparison.
            # Responses adds a changing comparison_response_id for cache metrics.
            prompt = body.copy()
            prompt.pop("prompt_cache_options", None)
            # Keep only a fingerprint and counts, never the transcript.
            if previous is not None and len(history) >= self.length:
                prefix = {**prompt, field: history[: self.length]}
                if sha256(json.dumps(prefix).encode()).digest() == self.digest:
                    inputs = previous + max(0, full - self.estimated)
            self.length = len(history)
            self.digest = sha256(json.dumps(prompt).encode()).digest()
            self.estimated = full
        else:
            self.digest = b""
        room = self.context.room(inputs, self.context.reader_output)
        if room is not None and room < 0:
            return (
                inputs,
                "Estimated reader input and response exceed the context limit",
            )
        return inputs, None


@asynccontextmanager
async def connection(
    job: ProjectJob, transport: httpx2.AsyncBaseTransport | None
) -> AsyncGenerator[Connection]:
    if job.plan.context is None:
        raise ProviderFailure("The reader requires an approved context limit")
    async with tool_provider.connection(
        job, transport, preflight=_Preflight(job.plan.context)
    ) as conn:
        yield conn
