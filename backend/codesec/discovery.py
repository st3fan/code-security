"""Read model IDs and CWE definitions through the worker without exposing credentials."""

import asyncio
import os
from datetime import timedelta
from uuid import uuid4

import httpx2
from pydantic import BaseModel, Field
from temporalio import activity
from temporalio.client import ActivityFailureError, Client
from temporalio.common import RetryPolicy
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.service import RPCError

from codesec import cwe_mcp
from codesec.catalog import CatalogChanged, Model, Provider, SavedProvider, current
from codesec.domain import HostedModel, ScanValue
from codesec.projects import ProviderFailure
from codesec.provider import credential, secrets
from codesec.storage import Database

TEMPORAL_ADDRESS = os.getenv("CODESEC_TEMPORAL_ADDRESS", "127.0.0.1:7233")


class _Entry(BaseModel):
    id: HostedModel
    max_model_len: object = None


class _Listing(BaseModel):
    data: list[_Entry] = Field(max_length=4096)


class Discovery(ScanValue):
    models: tuple[Model, ...] = ()
    problem: str | None = None


class CweMatches(ScanValue):
    matches: tuple[cwe_mcp.Weakness, ...] = ()
    version: str | None = None


async def fetch_models(
    provider: Provider, transport: httpx2.AsyncBaseTransport | None = None
) -> Discovery:
    if provider.source != "dynamic" or provider.problem:
        return Discovery(problem="Discovery is not enabled for this provider.")
    try:
        key = credential(provider.token_env)
    except ProviderFailure:
        return Discovery(problem=f"Check {provider.token_env} on the worker.")
    try:
        async with (
            asyncio.timeout(6),
            httpx2.AsyncClient(
                transport=transport, trust_env=False, follow_redirects=False
            ) as client,
            client.stream(
                "GET",
                provider.endpoint + "/models",
                headers={
                    "Authorization": f"Bearer {key}",
                    "Accept-Encoding": "identity",
                },
            ) as response,
        ):
            if response.status_code != 200:
                return Discovery(
                    problem=f"Model discovery returned HTTP {response.status_code}."
                )
            if response.headers.get("content-encoding", "identity") != "identity":
                raise ValueError
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > 1024 * 1024:
                    raise ValueError
                data.extend(chunk)
        windows: dict[str, int | None] = {}
        for entry in _Listing.model_validate_json(data).data:
            value = entry.max_model_len
            window = value if type(value) is int and 0 < value < 2**53 else None
            if windows.setdefault(entry.id, window) != window:
                windows[entry.id] = None
        if any(secret in model for secret in secrets() for model in windows):
            raise ValueError
        return Discovery(
            models=tuple(
                Model(id=model, max_model_len=size) for model, size in windows.items()
            )
        )
    except ValueError:
        return Discovery(problem="The provider returned an invalid model list.")
    except httpx2.HTTPError, TimeoutError:
        return Discovery(problem="Could not reach the model provider.")


class DiscoveryActivity:
    def __init__(
        self, db: Database, transport: httpx2.AsyncBaseTransport | None
    ) -> None:
        self.db = db
        self.transport = transport

    @activity.defn
    async def cwe_configuration(self) -> cwe_mcp.Configuration:
        return cwe_mcp.configuration()

    @activity.defn
    async def cwe_matches(self, query: str | int) -> CweMatches | None:
        endpoint = cwe_mcp.configuration().endpoint
        if not endpoint:
            return None
        client = cwe_mcp.CweClient(endpoint, self.transport)
        try:
            if isinstance(query, str):
                return CweMatches(matches=await client.search(query))
            result = await client.lookup(query)
            if result is None:
                return CweMatches()
            weakness, version = result
            return CweMatches(matches=(weakness,), version=version)
        except cwe_mcp.Unavailable, ValueError:
            return None

    @activity.defn
    async def discover(self, provider_id: str, revision: str) -> Discovery:
        try:
            provider = await current(self.db, provider_id, revision)
        except CatalogChanged:
            return Discovery(problem="Provider changed. Reload the catalog.")
        return await fetch_models(provider, self.transport)


def manual_queue(db: Database) -> str:
    return f"codesec-catalog-manual-{db.name}"


async def worker_configuration(db: Database) -> cwe_mcp.Configuration:
    try:
        async with asyncio.timeout(4):
            client = await Client.connect(
                TEMPORAL_ADDRESS, data_converter=pydantic_data_converter
            )
            return await client.execute_activity_method(
                DiscoveryActivity.cwe_configuration,
                id=f"cwe-config:{uuid4().hex}",
                task_queue=manual_queue(db),
                schedule_to_close_timeout=timedelta(seconds=3),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
    except ActivityFailureError, RPCError, RuntimeError, TimeoutError:
        return cwe_mcp.Configuration(
            problem="Could not read CWE MCP settings. Check the manual worker."
        )


async def cwe_matches(db: Database, query: str | int) -> CweMatches | None:
    try:
        async with asyncio.timeout(12):
            client = await Client.connect(
                TEMPORAL_ADDRESS, data_converter=pydantic_data_converter
            )
            return await client.execute_activity_method(
                DiscoveryActivity.cwe_matches,
                query,
                id=f"cwe-lookup:{uuid4().hex}",
                task_queue=manual_queue(db),
                schedule_to_close_timeout=timedelta(seconds=10),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
    except ActivityFailureError, RPCError, RuntimeError, TimeoutError:
        return None


async def discover(db: Database, provider: SavedProvider) -> tuple[Model, ...]:
    if provider.source != "dynamic" or provider.problem:
        raise ProviderFailure("Discovery is not enabled for this provider.")
    try:
        async with asyncio.timeout(12):
            client = await Client.connect(
                TEMPORAL_ADDRESS, data_converter=pydantic_data_converter
            )
            result = await client.execute_activity_method(
                DiscoveryActivity.discover,
                args=[provider.id, provider.revision],
                id=f"models:{uuid4().hex}",
                task_queue=manual_queue(db),
                schedule_to_close_timeout=timedelta(seconds=10),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
    except ActivityFailureError, RPCError, RuntimeError, TimeoutError:
        raise ProviderFailure(
            "Model discovery is unavailable. Check Temporal and the manual worker."
        ) from None
    if result.problem:
        raise ProviderFailure(result.problem)
    return result.models
