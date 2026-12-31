"""Bound provider retries and retain only safe HTTP metadata, never bodies."""

import json
import re
from asyncio import sleep
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from time import monotonic
from typing import Literal, Never

import anyio
import httpx2
from pydantic import AliasPath, BaseModel, Field, NonNegativeInt

from codesec.domain import HostedProvider, ScanValue


def provider_json(raw: str) -> object:
    def distinct(pairs: list[tuple[str, object]]) -> dict[str, object]:
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("Duplicate JSON key")
        return fields

    def invalid_number(value: str) -> Never:
        raise ValueError("Invalid JSON number")

    return json.loads(raw, object_pairs_hook=distinct, parse_constant=invalid_number)


class _KimiThrottle(BaseModel):
    kind: Literal["rate_limit_reached_error", "engine_overloaded_error"] = Field(
        validation_alias=AliasPath("error", "type")
    )


async def _kimi_throttled(response: httpx2.Response) -> bool:
    # A 429 can also mean insufficient quota. Require a complete, unambiguous
    # error envelope without buffering an arbitrary gateway page or logging it.
    body = bytearray()
    try:
        async with aclosing(response.aiter_bytes()) as chunks:
            async for chunk in chunks:
                if len(body) + len(chunk) > 16 * 1024:
                    return False
                body.extend(chunk)
        _KimiThrottle.model_validate(provider_json(body.decode()))
    except httpx2.HTTPError, ValueError, RecursionError:
        return False
    return True


def _retry_after(value: str) -> float:
    value = value.strip()
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except ValueError:
        return 0
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return (when - datetime.now(UTC)).total_seconds()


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
        provider: HostedProvider,
        retry: bool,
        secrets: tuple[str, ...],
    ) -> None:
        self.transport = transport or httpx2.AsyncHTTPTransport(trust_env=False)
        self.provider = provider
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
        limit = 3 if self.retry else 1
        for attempt in range(1, limit + 1):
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
            if attempt == limit:
                return response
            delay = 2**attempt
            if self.provider == "kimi" and response.status_code == 429:
                if not await _kimi_throttled(response):
                    return response
                after = _retry_after(response.headers.get("retry-after", ""))
                delay = max(delay, after)
                # Never shorten the provider's wait or reset the SDK deadline.
                if delay >= anyio.current_effective_deadline() - anyio.current_time():
                    return response
            elif not 500 <= response.status_code < 600:
                return response
            await response.aclose()
            await sleep(delay)
        raise AssertionError("Unreachable HTTP retry state")

    async def aclose(self) -> None:
        await self.transport.aclose()
