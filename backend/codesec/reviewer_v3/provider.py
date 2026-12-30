"""Checked tool connection for the original five-call reader."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2

from codesec import tool_provider
from codesec.chat import HOMELAB_REQUEST_TIMEOUT
from codesec.projects import ProjectJob, ProviderFailure
from codesec.reviewer_v3.session import MAX_CALLS_PER_TURN, ROUTE
from codesec.tool_provider import Connection


@asynccontextmanager
async def connection(
    job: ProjectJob, transport: httpx2.AsyncBaseTransport | None
) -> AsyncGenerator[Connection]:
    if (
        not isinstance(job, ProjectJob)
        or job.plan.budget != "development"
        or job.plan.engine != ROUTE
    ):
        raise ProviderFailure("V3 requires a development project approval")
    async with tool_provider.connection(
        job,
        transport,
        reader="V3",
        homelab_timeout=HOMELAB_REQUEST_TIMEOUT,
        max_calls=MAX_CALLS_PER_TURN,
    ) as conn:
        yield conn
