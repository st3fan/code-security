"""Provider configuration. Only the worker resolves credentials."""

from pathlib import Path
from typing import Literal, Self
from uuid import uuid4

from pydantic import Field, HttpUrl, TypeAdapter, field_validator, model_validator
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError

from codesec.domain import (
    TRUSTED_TARGETS,
    HostedModel,
    Identifier,
    ProviderTarget,
    ScanValue,
    supported_model,
)
from codesec.storage import _VERSION, Database, Record, _payload

DEFAULTS = Path(__file__).with_name("models.json")


class Model(ScanValue):
    id: HostedModel


class Provider(ProviderTarget):
    name: Identifier = Field(max_length=80)
    flavour: Literal["openai", "anthropic"]
    source: Literal["static", "dynamic"]
    token_env: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    models: tuple[Model, ...] = Field(default=(), max_length=4096)

    @field_validator("endpoint")
    @classmethod
    def base_url(cls, value: str) -> str:
        url = HttpUrl(value)
        if (
            url.scheme != "https"
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise ValueError(
                "Use an HTTPS base URL without credentials, query or fragment"
            )
        return str(url).rstrip("/")

    @model_validator(mode="after")
    def model_source(self) -> Self:
        if self.source == "dynamic" and self.models:
            raise ValueError("A dynamic provider cannot have a static model list")
        if len({model.id for model in self.models}) != len(self.models):
            raise ValueError("Model IDs must be unique within a provider")
        return self

    @property
    def target(self) -> ProviderTarget:
        return ProviderTarget(endpoint=self.endpoint, token_env=self.token_env)

    @property
    def problem(self) -> str | None:
        if self.flavour != "openai":
            return "Anthropic inference is not supported yet."
        if self.target != TRUSTED_TARGETS.get(self.name.lower()):
            return (
                "This provider, endpoint and token variable are not approved for use."
            )
        return None

    def unavailable(self, models: tuple[Model, ...]) -> dict[str, str]:
        return {
            model.id: "Requires special access"
            if self.name.lower() == "kimi" and model.id == "kimi-k3.2-flash"
            else "Unsupported model"
            for model in models
            if not supported_model(self.name.lower(), model.id)
        }


class SavedProvider(Provider):
    id: Identifier
    revision: Identifier

    def view(self) -> Record:
        return {
            **self.model_dump(),
            "problem": self.problem,
            "unavailable": self.unavailable(self.models),
        }


class CatalogChanged(Exception):
    pass


def record(provider: Provider, provider_id: str | None = None) -> Record:
    return {
        "_id": provider_id or uuid4().hex,
        "storageVersion": _VERSION,
        "revision": uuid4().hex,
        **provider.model_dump(),
    }


def saved(row: Record) -> SavedProvider:
    return SavedProvider.model_validate({"id": row["_id"], **_payload(row)})


def load_defaults(path: Path = DEFAULTS) -> list[Provider]:
    providers = TypeAdapter(list[Provider]).validate_json(path.read_bytes())
    if not providers or len({p.name.lower() for p in providers}) != len(providers):
        raise ValueError("Expected distinct provider names in models.json")
    return providers


async def initialize(db: Database, path: Path = DEFAULTS) -> None:
    await db.providers.create_index(
        "name", unique=True, collation=Collation("en", strength=2)
    )

    async def seed(session: AsyncClientSession) -> None:
        if await db.providers.find_one({}, {"_id": 1}, session=session):
            return
        providers = load_defaults(path)
        await db.providers.insert_many([record(p) for p in providers], session=session)

    async with db.client.start_session() as session:
        try:
            await session.with_transaction(seed)
        except DuplicateKeyError:
            # Another startup committed the entire catalog in the meantime.
            if not await db.providers.find_one({}, {"_id": 1}):
                raise


async def current(db: Database, provider_id: str, revision: str) -> SavedProvider:
    row = await db.providers.find_one({"_id": provider_id, "revision": revision})
    if not row:
        raise CatalogChanged
    return saved(row)
