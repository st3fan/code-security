"""Single-process browser sessions. Only opaque, random handles leave the server."""

import asyncio
import os
from dataclasses import dataclass, field
from secrets import token_urlsafe
from time import monotonic
from typing import Literal

from pydantic import (
    BaseModel,
    Field,
    HttpUrl,
    SecretStr,
    ValidationError,
    field_validator,
)

from codesec.oidc import Client, Identity, OIDCError

type Role = Literal["view", "triage", "admin"]
GROUPS: dict[Role, str] = {
    "admin": "codesec-admin",
    "triage": "codesec-triage",
    "view": "codesec-view",
}
RUN_GROUP = "codesec-run"
LOGIN_SECONDS = 300
SESSION_SECONDS = 8 * 3600
CHECK_SECONDS = 900


class Settings(BaseModel, frozen=True):
    issuer: str
    origin: str
    client_id: str = Field(min_length=1)
    client_secret: SecretStr = Field(min_length=1)

    @field_validator("issuer", "origin")
    @classmethod
    def trusted_url(cls, value: str) -> str:
        url = HttpUrl(value)
        if (
            url.username is not None
            or url.password is not None
            or url.query is not None
            or url.fragment is not None
            or (url.scheme != "https" and url.host not in {"127.0.0.1", "localhost"})
            or str(url).rstrip("/") != value.rstrip("/")
        ):
            raise ValueError("Invalid OIDC URL")
        return value.rstrip("/")

    @field_validator("origin")
    @classmethod
    def no_path(cls, value: str) -> str:
        if HttpUrl(value).path != "/":
            raise ValueError("Expected an origin")
        return value

    @property
    def callback(self) -> str:
        return f"{self.origin}/auth/callback"


@dataclass(frozen=True)
class Actor:
    issuer: str
    subject: str
    role: Role
    run: bool

    @property
    def local(self) -> bool:
        return self is DEVELOPER

    @property
    def admin(self) -> bool:
        return self.role == "admin"

    @property
    def triage(self) -> bool:
        return self.role != "view"


DEVELOPER = Actor("local", "Local developer", "admin", True)


class AccessDenied(Exception):
    """Signed in but without a base role."""


@dataclass(frozen=True)
class Login:
    target: str
    started: float = field(default_factory=monotonic)
    state: str = field(default_factory=token_urlsafe, repr=False)
    nonce: str = field(default_factory=token_urlsafe, repr=False)
    verifier: str = field(default_factory=lambda: token_urlsafe(48), repr=False)


@dataclass
class Session:
    actor: Actor
    checked: float
    refresh_token: str = field(repr=False)
    started: float = field(default_factory=monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _store[T: (Login, Session)](entries: dict[str, T], entry: T, lifetime: int) -> str:
    # Insertion order is expiry order. Bound abandoned sign-ins independently.
    while entries:
        oldest = next(iter(entries))
        if len(entries) < 4096 and entries[oldest].started + lifetime > monotonic():
            break
        del entries[oldest]
    handle = token_urlsafe()
    entries[handle] = entry
    return handle


class Sessions:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = Client(
            settings.issuer,
            settings.client_id,
            settings.client_secret.get_secret_value(),
            settings.callback,
        )
        self.pending: dict[str, Login] = {}
        self.active: dict[str, Session] = {}

    def actor(self, user: Identity) -> Actor:
        for role, group in GROUPS.items():
            if group in user.groups:
                return Actor(
                    self.settings.issuer, user.subject, role, RUN_GROUP in user.groups
                )
        raise AccessDenied

    async def begin(self, target: str) -> tuple[str, str]:
        login = Login(target)
        url = await self.client.authorization_url(
            login.state, login.nonce, login.verifier
        )
        return _store(self.pending, login, LOGIN_SECONDS), url

    async def finish(self, handle: str, state: str, code: str) -> tuple[str, str]:
        login = self.pending.pop(handle, None)
        checked = monotonic()
        if (
            not login
            or not code
            or state != login.state
            or checked >= login.started + LOGIN_SECONDS
        ):
            raise AccessDenied
        user = await self.client.exchange(code, login.nonce, login.verifier)
        session = Session(self.actor(user), checked, user.refresh_token)
        return _store(self.active, session, SESSION_SECONDS), login.target

    async def current(self, handle: str) -> Actor | None:
        session = self.active.get(handle)
        if not session:
            return None
        async with session.lock:
            now = monotonic()
            if now >= session.started + SESSION_SECONDS:
                self.active.pop(handle, None)
            if handle not in self.active:
                return None
            if now >= session.checked + CHECK_SECONDS:
                try:
                    user = await self.client.refresh(
                        session.refresh_token, session.actor.subject
                    )
                    session.actor = self.actor(user)
                except AccessDenied, OIDCError:
                    # A new sign-in can recover even if the refresh token was revoked.
                    self.active.pop(handle, None)
                    raise
                if (
                    handle not in self.active
                    or monotonic() >= session.started + SESSION_SECONDS
                ):
                    return None
                session.refresh_token = user.refresh_token
                session.checked = now
            return session.actor


type Access = Sessions | Literal["development", "locked"]


def configured_access() -> Access:
    mode = os.getenv("CODESEC_ACCESS_MODE", "oidc")
    issuer = os.getenv("CODESEC_OIDC_ISSUER", "").strip()
    client_id = os.getenv("CODESEC_OIDC_CLIENT_ID", "").strip()
    secret = os.getenv("CODESEC_OIDC_CLIENT_SECRET", "").strip()
    origin = os.getenv("CODESEC_OIDC_ORIGIN", "").strip()
    if mode == "development" and not any((issuer, client_id, secret, origin)):
        return "development"
    if mode != "oidc":
        return "locked"
    try:
        settings = Settings.model_validate(
            {
                "issuer": issuer,
                "client_id": client_id,
                "client_secret": secret,
                "origin": origin,
            }
        )
    except ValidationError:
        return "locked"
    return Sessions(settings)
