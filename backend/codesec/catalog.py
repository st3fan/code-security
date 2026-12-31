"""Provider configuration. Only the worker resolves credentials."""

import os
from pathlib import Path
from typing import Literal, Self
from uuid import uuid4

from pydantic import Field, HttpUrl, TypeAdapter, field_validator, model_validator
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError

from codesec.domain import (
    DEEPSEEK_FLASH,
    REASONING_LEVELS,
    TRUSTED_TARGETS,
    HostedModel,
    Identifier,
    ProviderTarget,
    ReasoningEffort,
    ScanValue,
    supported_model,
)
from codesec.pricing import rate_label
from codesec.storage import _VERSION, Database, Record, _payload

DEFAULTS = Path(__file__).with_name("models.json")


class Model(ScanValue):
    id: HostedModel
    max_model_len: int | None = Field(
        default=None, strict=True, gt=0, lt=2**53, exclude_if=lambda v: v is None
    )
    reasoning_effort: ReasoningEffort = None


class Provider(ProviderTarget):
    name: Identifier = Field(max_length=80)
    flavour: Literal["openai", "anthropic"]
    source: Literal["static", "dynamic"]
    token_env: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    max_concurrent_requests: int = Field(default=1, strict=True, gt=0, lt=2**53)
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
        if any(model.max_model_len is not None for model in self.models):
            raise ValueError(
                "Model windows are discovery metadata, not provider settings"
            )
        if len({model.id for model in self.models}) != len(self.models):
            raise ValueError("Model IDs must be unique within a provider")
        for model in self.models:
            if (
                model.reasoning_effort
                and model.reasoning_effort
                not in self.reasoning_levels.get(model.id, ())
            ):
                raise ValueError("Unsupported reasoning effort for this model")
        return self

    @property
    def reasoning_levels(self) -> dict[str, tuple[str, ...]]:
        if self.source != "static" or self.problem:
            return {}
        return REASONING_LEVELS.get(self.name.lower(), {})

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
            model.id: "Unsupported model"
            for model in models
            if not supported_model(self.name.lower(), model.id)
        }


class SavedProvider(Provider):
    id: Identifier
    revision: Identifier

    def view(self) -> Record:
        homelab = self.name.lower() == "homelab"
        no_api_charge = homelab and self.problem is None
        return {
            **self.model_dump(),
            "problem": self.problem,
            "noApiCharge": no_api_charge,
            "reasoningLevels": self.reasoning_levels,
            "unavailable": self.unavailable(self.models),
            "rates": {
                item.id: rate_label(selection)
                if not homelab or no_api_charge
                else "Price unavailable"
                for item in self.models
                if (selection := supported_model(self.name.lower(), item.id))
            },
        }


class CatalogChanged(Exception):
    pass


type PreferenceKey = Literal["review"]


class ModelChoice(ScanValue):
    provider_id: Identifier
    provider_revision: Identifier
    model: HostedModel


class ModelSettings(ScanValue):
    choice: ModelChoice | None


class ModelPreference(ModelSettings):
    revision: Identifier

    def view(self, providers: list[SavedProvider]) -> Record:
        choice = self.choice
        problem = None
        if choice and not any(
            p.id == choice.provider_id
            and p.revision == choice.provider_revision
            and not p.problem
            and supported_model(p.name.lower(), choice.model)
            and (p.source == "dynamic" or any(m.id == choice.model for m in p.models))
            for p in providers
        ):
            problem = "The saved provider or model changed or is unavailable."
        return {**self.model_dump(), "problem": problem}


async def model_preference(
    db: Database, key: PreferenceKey, session: AsyncClientSession | None = None
) -> ModelPreference:
    row = await db.model_settings.find_one({"_id": key}, session=session)
    if row is None:
        return ModelPreference(revision="initial", choice=None)
    return ModelPreference.model_validate(_payload(row))


async def save_preferences(
    db: Database, changes: dict[PreferenceKey, ModelPreference]
) -> dict[PreferenceKey, ModelPreference]:
    updated = {
        key: ModelPreference(revision=uuid4().hex, choice=value.choice)
        for key, value in changes.items()
    }

    async def save(session: AsyncClientSession) -> None:
        for key, change in changes.items():
            if (await model_preference(db, key, session)).revision != change.revision:
                raise CatalogChanged
            choice = change.choice
            if choice and not await db.providers.find_one(
                {"_id": choice.provider_id, "revision": choice.provider_revision},
                {"_id": 1},
                session=session,
            ):
                raise CatalogChanged
            await db.model_settings.replace_one(
                {"_id": key},
                {"storageVersion": _VERSION, **updated[key].model_dump()},
                upsert=True,
                session=session,
            )

    async with db.client.start_session() as session:
        try:
            await session.with_transaction(save)
        except DuplicateKeyError:
            raise CatalogChanged from None
    return updated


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
        rows = [record(p) for p in load_defaults(path)]
        await db.providers.insert_many(rows, session=session)

        # No saved choice already means Kimi K3.2 Flash. Only override it for
        # a DeepSeek-only install, using presence flags rather than API keys.
        if (
            os.getenv("CODESEC_HAS_KIMI") == "1"
            or os.getenv("CODESEC_HAS_DEEPSEEK") != "1"
        ):
            return
        for row in rows:
            provider = saved(row)
            if provider.name.lower() != DEEPSEEK_FLASH.provider:
                continue
            preference = ModelPreference(
                revision=uuid4().hex,
                choice=ModelChoice(
                    provider_id=provider.id,
                    provider_revision=provider.revision,
                    model=DEEPSEEK_FLASH.model,
                ),
            )
            await db.model_settings.update_one(
                {"_id": "review"},
                {
                    "$setOnInsert": {
                        "storageVersion": _VERSION,
                        **preference.model_dump(),
                    }
                },
                upsert=True,
                session=session,
            )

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


async def replace_provider(
    db: Database, provider_id: str, revision: str, provider: Provider
) -> SavedProvider:
    previous = await current(db, provider_id, revision)
    row = record(provider, provider_id)
    # Older clients replace the whole provider even for a single model edit.
    if "max_concurrent_requests" not in provider.model_fields_set:
        row["maxConcurrentRequests"] = previous.max_concurrent_requests
    updated = saved(row.copy())

    async def replace(session: AsyncClientSession) -> None:
        result = await db.providers.replace_one(
            {"_id": provider_id, "revision": revision}, row, session=session
        )
        if not result.matched_count:
            raise CatalogChanged

        # Limits and effort change the write revision, not the selected models.
        settings = {
            "revision": True,
            "max_concurrent_requests": True,
            "models": {"__all__": {"reasoning_effort"}},
        }
        if previous.model_dump(exclude=settings) != updated.model_dump(
            exclude=settings
        ):
            return
        await db.model_settings.update_one(
            {
                "_id": "review",
                "choice.providerId": provider_id,
                "choice.providerRevision": revision,
            },
            {
                "$set": {
                    "choice.providerRevision": updated.revision,
                    "revision": uuid4().hex,
                }
            },
            session=session,
        )

    async with db.client.start_session() as session:
        await session.with_transaction(replace)
    return updated
