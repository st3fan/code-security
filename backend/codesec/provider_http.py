"""Bound explicit 5xx retries and retain only safe HTTP metadata, never bodies."""

import re
from asyncio import sleep
from collections.abc import Awaitable, Callable
from time import monotonic

import httpx2
from pydantic import Field, NonNegativeInt

from codesec.domain import ScanValue


class HttpAttempt(ScanValue):
    status: int | None = Field(default=None, ge=100, le=599)
    elapsed_ms: NonNegativeInt
    cf_ray: str | None = Field(default=None, max_length=128)
    request_id: str | None = Field(default=None, max_length=128)


class ProviderHTTP(httpx2.AsyncBaseTransport):
    def __init__(
        self,
        transport: httpx2.AsyncBaseTransport | None,
        *,
        retry: bool,
        secrets: tuple[str, ...],
    ) -> None:
        self.transport = transport or httpx2.AsyncHTTPTransport(trust_env=False)
        self.retry = retry
        self.secrets = secrets
        self.before_dispatch: Callable[[], Awaitable[None]] | None = None
        self.attempts: list[HttpAttempt] = []

    @property
    def diagnostics(self) -> tuple[HttpAttempt, ...]:
        # Keep successful, single-dispatch history byte-compatible.
        if len(self.attempts) == 1 and self.attempts[0].status == 200:
            return ()
        return tuple(self.attempts)

    def status_problem(self, status: int) -> str:
        detail = f"Provider returned HTTP {status}"
        if len(self.attempts) > 1:
            detail += f" after {len(self.attempts)} HTTP attempts"
        return detail

    def _identifier(self, value: str | None) -> str | None:
        if (
            value
            and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value)
            and not any(secret in value for secret in self.secrets)
        ):
            return value
        return None

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.attempts.clear()
        for index in range(3 if self.retry else 1):
            if self.before_dispatch:
                await self.before_dispatch()
            start = monotonic()
            self.attempts.append(HttpAttempt(elapsed_ms=0))
            try:
                response = await self.transport.handle_async_request(request)
            except BaseException:
                self.attempts[-1] = HttpAttempt(
                    elapsed_ms=int((monotonic() - start) * 1000)
                )
                raise
            self.attempts[-1] = HttpAttempt(
                status=response.status_code,
                elapsed_ms=int((monotonic() - start) * 1000),
                cf_ray=self._identifier(response.headers.get("cf-ray")),
                request_id=self._identifier(response.headers.get("x-request-id")),
            )
            if not 500 <= response.status_code < 600 or not self.retry or index == 2:
                return response
            # Only a received 5xx permits another dispatch. Never drain or save
            # its body, retry an uncertain exception, or swallow cancellation.
            await response.aclose()
            await sleep(2 ** (index + 1))
        raise AssertionError("Unreachable HTTP retry state")

    async def aclose(self) -> None:
        await self.transport.aclose()
