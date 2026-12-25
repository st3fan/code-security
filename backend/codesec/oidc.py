"""Confidential OIDC code flow. Each operation owns its HTTP client and tokens."""

import asyncio
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from ipaddress import ip_address

import httpx2
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.jwk import KeySet
from pydantic import BaseModel, Field, field_validator


class OIDCError(Exception):
    """The provider could not establish a verified identity."""


@dataclass(frozen=True)
class Identity:
    subject: str
    groups: tuple[str, ...]
    refresh_token: str = field(repr=False)


class _Discovery(BaseModel):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str
    id_token_signing_alg_values_supported: tuple[str, ...] = ("RS256",)
    code_challenge_methods_supported: tuple[str, ...] = ("S256",)


class _Tokens(BaseModel):
    access_token: str = Field(repr=False, pattern=r"^\S+$")
    refresh_token: str = Field(repr=False, pattern=r"^\S+$")
    id_token: str | None = Field(default=None, repr=False, min_length=1)


class _Claims(BaseModel):
    sub: str = Field(pattern=r"^[!-~]{1,255}$")
    groups: tuple[str, ...] = ()

    @field_validator("groups", mode="before")
    @classmethod
    def _groups(cls, value: object) -> object:
        # Never keep a privileged subset of a malformed claim.
        if isinstance(value, list) and all(
            isinstance(name, str) and name.strip() and name.isprintable()
            for name in value
        ):
            return value
        return ()


def _origin(value: str) -> tuple[str, bytes]:
    url = httpx2.URL(value)
    if not url.host or url.userinfo or re.search(r"[\s\\?#]", value):
        raise OIDCError
    if url.scheme != "https" and not (
        url.scheme == "http"
        and (url.host == "localhost" or ip_address(url.host).is_loopback)
    ):
        raise OIDCError
    return url.scheme, url.netloc


async def _require_success(response: httpx2.Response) -> None:
    # Authlib can parse a JSON token response even on a non-success status.
    if response.status_code != 200:
        raise OIDCError


_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


@dataclass(frozen=True)
class Client:
    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    callback: str

    @asynccontextmanager
    async def _provider(self) -> AsyncGenerator[tuple[AsyncOAuth2Client, _Discovery]]:
        try:
            origin = _origin(self.issuer)
            async with (
                asyncio.timeout(10),
                AsyncOAuth2Client(
                    self.client_id,
                    self.client_secret,
                    token_endpoint_auth_method="client_secret_basic",
                    redirect_uri=self.callback,
                    scope="openid groups",
                    code_challenge_method="S256",
                    trust_env=False,
                    follow_redirects=False,
                    event_hooks={"response": [_require_success]},
                ) as oauth,
            ):
                response = await oauth.request(
                    "GET",
                    self.issuer.rstrip("/") + "/.well-known/openid-configuration",
                    withhold_token=True,
                )
                provider = _Discovery.model_validate_json(response.content)
                if (
                    provider.issuer != self.issuer
                    or "RS256" not in provider.id_token_signing_alg_values_supported
                    or "S256" not in provider.code_challenge_methods_supported
                ):
                    raise OIDCError
                # Pocket ID serves all endpoints on the configured origin.
                if any(
                    _origin(endpoint) != origin
                    for endpoint in (
                        provider.authorization_endpoint,
                        provider.token_endpoint,
                        provider.jwks_uri,
                        provider.userinfo_endpoint,
                    )
                ):
                    raise OIDCError
                yield oauth, provider
        except Exception:  # noqa: BLE001 - never propagate SDK errors containing tokens
            raise OIDCError("OpenID Connect request failed.") from None

    async def authorization_url(self, state: str, nonce: str, verifier: str) -> str:
        if not state or not nonce or not _VERIFIER.fullmatch(verifier):
            raise OIDCError
        async with self._provider() as (oauth, provider):
            url, _ = oauth.create_authorization_url(
                provider.authorization_endpoint,
                state=state,
                nonce=nonce,
                code_verifier=verifier,
            )
            return url

    async def _verify(
        self,
        oauth: AsyncOAuth2Client,
        provider: _Discovery,
        tokens: _Tokens,
        nonce: str | None,
    ) -> _Claims:
        if not tokens.id_token:
            raise OIDCError
        response = await oauth.request("GET", provider.jwks_uri, withhold_token=True)
        keys = KeySet.import_key_set(response.json())
        signed = jwt.decode(tokens.id_token, keys, algorithms=["RS256"])
        claims = CodeIDToken(
            signed.claims,
            signed.header,
            options={"iss": {"value": self.issuer}},
            params={
                "client_id": self.client_id,
                "nonce": nonce,
                "access_token": tokens.access_token,
            },
        )
        claims.validate()
        return _Claims.model_validate(claims)

    async def exchange(self, code: str, nonce: str, verifier: str) -> Identity:
        if not code or not nonce or not _VERIFIER.fullmatch(verifier):
            raise OIDCError
        async with self._provider() as (oauth, provider):
            response = await oauth.fetch_token(
                provider.token_endpoint,
                grant_type="authorization_code",
                code=code,
                code_verifier=verifier,
            )
            tokens = _Tokens.model_validate(response)
            claims = await self._verify(oauth, provider, tokens, nonce)
            return Identity(claims.sub, claims.groups, tokens.refresh_token)

    async def refresh(self, refresh_token: str, subject: str) -> Identity:
        if not refresh_token or not subject:
            raise OIDCError
        async with self._provider() as (oauth, provider):
            # Authlib retains the previous refresh token unless the provider rotates it.
            response = await oauth.refresh_token(
                provider.token_endpoint, refresh_token=refresh_token
            )
            tokens = _Tokens.model_validate(response)
            if tokens.id_token is not None:
                refreshed = await self._verify(oauth, provider, tokens, nonce=None)
                if refreshed.sub != subject:
                    raise OIDCError
            # Only the new access token's live UserInfo determines membership.
            info = await oauth.get(
                provider.userinfo_endpoint, headers={"Cache-Control": "no-cache"}
            )
            claims = _Claims.model_validate_json(info.content)
            if claims.sub != subject:
                raise OIDCError
            return Identity(claims.sub, claims.groups, tokens.refresh_token)
