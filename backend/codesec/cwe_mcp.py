"""Worker-only access to the operator's CWE MCP deployment."""

import asyncio
import os
from typing import Annotated, Literal

import httpx2
from mcp import ClientSession, MCPError
from mcp.client.streamable_http import StreamableHTTPError, streamable_http_client
from pydantic import BaseModel, Field, TypeAdapter

from codesec.cwe_result import CweResult
from codesec.domain import ScanValue
from codesec.provider import secrets


class Configuration(ScanValue):
    endpoint: str | None = None
    problem: str | None = None


def configuration() -> Configuration:
    endpoint = os.getenv("CWE_MCP_ENDPOINT", "")
    token = os.getenv("CWE_MCP_BEARER_TOKEN", "")
    if not endpoint and not token:
        return Configuration()
    try:
        url = httpx2.URL(endpoint)
        if (
            not url.host
            or url.userinfo
            or url.query
            or url.fragment
            or not url.path.endswith("/mcp")
            or str(url) != endpoint
            or any(secret in endpoint for secret in secrets())
            or not (
                url.scheme == "https"
                or (
                    url.scheme == "http"
                    and url.host in {"localhost", "127.0.0.1", "::1"}
                )
            )
        ):
            raise ValueError
    except httpx2.InvalidURL, ValueError:
        return Configuration(
            problem="Set CWE_MCP_ENDPOINT to the full HTTPS URL ending in /mcp. HTTP is allowed on loopback only."
        )
    if (
        not token
        or not token.isascii()
        or not token.isprintable()
        or " " in token
        or secrets().count(token) != 1
    ):
        return Configuration(
            problem="Set a distinct CWE_MCP_BEARER_TOKEN on the worker."
        )
    return Configuration(endpoint=endpoint)


class Unavailable(Exception):
    """Do not surface MCP errors or untrusted response bodies outside the worker."""


type _Text = Annotated[str, Field(pattern=r"\S", max_length=4096)]


class Weakness(BaseModel):
    id: int = Field(strict=True, gt=0, le=2**31 - 1)
    name: _Text
    description: _Text | None = None


class _Recommendation(Weakness):
    role: Literal["primary", "alternative", "coexisting"]
    explanation: _Text


class _Answer(BaseModel):
    outcome: Literal["answered"]
    catalog_version: _Text
    ranked: list[_Recommendation] = Field(min_length=1, max_length=5)


class _Abstention(BaseModel):
    outcome: Literal["abstained"]
    catalog_version: _Text
    missing_evidence: _Text


class _NoCandidates(BaseModel):
    outcome: Literal["no_candidates"]
    catalog_version: _Text


_result = TypeAdapter(_Answer | _Abstention | _NoCandidates)


class _Hit(Weakness):
    eligibility: str


class _Search(BaseModel):
    hits: list[_Hit] = Field(max_length=10)


class _Lookup(BaseModel):
    version: _Text
    eligibility: str
    record: Weakness


async def _reject_redirect(response: httpx2.Response) -> None:
    # The MCP SDK follows same-origin redirects even with follow_redirects=False.
    if response.is_redirect:
        raise Unavailable


class CweClient:
    def __init__(
        self, endpoint: str, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self.endpoint = endpoint
        self.transport = transport

    async def _call(self, tool: str, arguments: dict[str, object]) -> object:
        if self.endpoint != configuration().endpoint:
            raise Unavailable
        sensitive = secrets()
        if any(
            s in value
            for value in arguments.values()
            if isinstance(value, str)
            for s in sensitive
        ):
            raise Unavailable
        token = os.environ["CWE_MCP_BEARER_TOKEN"]
        try:
            async with (
                asyncio.timeout(120 if tool == "classify_vulnerability" else 8),
                httpx2.AsyncClient(
                    headers={
                        "Authorization": f"Bearer {token}",
                        "User-Agent": "CodeSecurity/1.0",
                    },
                    transport=self.transport,
                    trust_env=False,
                    timeout=120,
                    event_hooks={"response": [_reject_redirect]},
                ) as http,
                streamable_http_client(self.endpoint, http_client=http) as streams,
                # Validate the fields we use locally, not against a remote schema.
                ClientSession(*streams, validate_tool_results=False) as session,
            ):
                await session.initialize()
                result = await session.call_tool(tool, arguments)
                # get_cwe reports an unknown ID as a tool error, not an empty record.
                if (
                    tool == "get_cwe"
                    and result.is_error
                    and len(result.content) == 1
                    and result.content[0].type == "text"
                    and result.content[0].text.startswith(
                        "Unknown CWE identifier in release "
                    )
                ):
                    return None
                payload = result.model_dump_json()
                if (
                    result.is_error
                    or result.structured_content is None
                    or any(s in payload for s in sensitive)
                ):
                    raise Unavailable
                return result.structured_content
        except (
            ExceptionGroup,
            MCPError,
            StreamableHTTPError,
            httpx2.HTTPError,
            TimeoutError,
        ):
            # SDK transport and protocol failures can arrive as exception groups.
            raise Unavailable from None

    async def classify(self, description: str, context: str) -> CweResult:
        description = description.encode()[:4096].decode(errors="ignore").strip()
        remaining = 4096 - len(description.encode()) - 1
        arguments: dict[str, object] = {"description": description, "live": True}
        if remaining > 0 and (
            excerpt := context.encode()[:remaining].decode(errors="ignore").strip()
        ):
            arguments["context"] = excerpt
        answer = _result.validate_python(
            await self._call("classify_vulnerability", arguments)
        )
        if isinstance(answer, _Answer):
            primary = answer.ranked[0]
            if primary.role != "primary" or any(
                r.role == "primary" for r in answer.ranked[1:]
            ):
                raise Unavailable
            return CweResult(
                status="matched",
                id=primary.id,
                name=primary.name,
                rationale=primary.explanation,
                version=answer.catalog_version,
            )
        if isinstance(answer, _Abstention):
            return CweResult(
                status="insufficient-evidence",
                id=None,
                name=None,
                rationale=answer.missing_evidence,
                version=answer.catalog_version,
            )
        return CweResult(
            status="no-candidates",
            id=None,
            name=None,
            rationale="The catalog search found no eligible candidates.",
            version=answer.catalog_version,
        )

    async def search(self, query: str) -> tuple[Weakness, ...]:
        result = _Search.model_validate(
            await self._call(
                "search_cwe", {"query": query, "mode": "keyword", "limit": 10}
            )
        )
        return tuple(
            Weakness(id=hit.id, name=hit.name)
            for hit in result.hits
            if hit.eligibility in {"eligible", "review_required"}
        )

    async def lookup(self, number: int) -> tuple[Weakness, str] | None:
        record = await self._call("get_cwe", {"identifier": str(number)})
        if record is None:
            return None
        result = _Lookup.model_validate(record)
        if result.record.id != number or result.eligibility not in {
            "eligible",
            "review_required",
        }:
            return None
        return result.record, result.version
