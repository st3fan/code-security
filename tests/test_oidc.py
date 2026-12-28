"""Exercise the OIDC trust boundary with real signatures and offline HTTP."""

import logging
import time
from base64 import b64encode
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey

from codesec.oidc import Client, Identity, OIDCError

pytestmark = pytest.mark.asyncio

CLIENT = Client(
    "https://id.example", "reader", "synthetic-secret", "https://app.example/callback"
)
DISCOVERY = "/.well-known/openid-configuration"
# RFC 7636 Appendix B
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


class Provider:
    def __init__(self, key: RSAKey) -> None:
        self.key = key
        self.requests: list[httpx2.Request] = []
        self.discovery: dict[str, object] = {
            "issuer": CLIENT.issuer,
            "authorization_endpoint": CLIENT.issuer + "/authorize",
            "token_endpoint": CLIENT.issuer + "/token",
            "jwks_uri": CLIENT.issuer + "/keys",
            "userinfo_endpoint": CLIENT.issuer + "/userinfo",
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        now = int(time.time())
        self.claims: dict[str, object] = {
            "iss": CLIENT.issuer,
            "aud": CLIENT.client_id,
            "sub": "user-42",
            "iat": now,
            "exp": now + 3600,
            "nonce": "login-nonce",
            "groups": ["codesec-admin", "codesec-run"],
        }
        self.tokens: dict[str, object] = {
            "access_token": "fresh-access",
            "refresh_token": "rotated-refresh",
            "token_type": "Bearer",
        }
        self.info: dict[str, object] = {"sub": "user-42", "groups": ["codesec-view"]}
        self.overrides: dict[str, httpx2.Response] = {}

    def sign(self, key: RSAKey | None = None) -> None:
        self.tokens["id_token"] = jwt.encode(
            {"alg": "RS256", "kid": "signing"}, self.claims, key or self.key
        )

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        path = request.url.path
        if path in self.overrides:
            return self.overrides[path]
        responses = {
            DISCOVERY: self.discovery,
            "/keys": {"keys": [self.key.as_dict()]},
            "/token": self.tokens,
            "/userinfo": self.info,
        }
        if path not in responses:
            pytest.fail(f"Unexpected request to {path}")
        return httpx2.Response(200, json=responses[path])


@pytest.fixture(scope="module")
def signing_key() -> RSAKey:
    return RSAKey.generate_key(parameters={"kid": "signing"})


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch, signing_key: RSAKey) -> Provider:
    provider = Provider(signing_key)
    transport = httpx2.MockTransport(provider.handle)
    monkeypatch.setattr(
        httpx2.AsyncHTTPTransport,
        "handle_async_request",
        transport.handle_async_request,
    )
    return provider


async def test_confidential_code_flow(
    provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    url = await CLIENT.authorization_url("state", "login-nonce", VERIFIER)
    parsed = urlsplit(url)
    assert parsed._replace(query="").geturl() == CLIENT.issuer + "/authorize"
    assert parse_qs(parsed.query) == {
        "client_id": ["reader"],
        "response_type": ["code"],
        "scope": ["openid groups"],
        "redirect_uri": [CLIENT.callback],
        "state": ["state"],
        "nonce": ["login-nonce"],
        "code_challenge_method": ["S256"],
        "code_challenge": [CHALLENGE],
    }
    provider.sign()
    identity = await CLIENT.exchange("private-code", "login-nonce", VERIFIER)
    assert identity == Identity(
        "user-42", ("codesec-admin", "codesec-run"), "rotated-refresh"
    )
    first, second, post, keys = provider.requests
    assert first.url.path == second.url.path == DISCOVERY
    assert keys.url.path == "/keys"
    assert all("authorization" not in req.headers for req in (first, second, keys))
    assert post.method == "POST" and post.url.path == "/token"
    credentials = b64encode(b"reader:synthetic-secret").decode()
    assert post.headers["authorization"] == "Basic " + credentials
    assert parse_qs(post.content.decode()) == {
        "code": ["private-code"],
        "code_verifier": [VERIFIER],
        "grant_type": ["authorization_code"],
        "redirect_uri": [CLIENT.callback],
    }
    for secret in (
        CLIENT.client_secret,
        credentials,
        "private-code",
        VERIFIER,
        "fresh-access",
        identity.refresh_token,
        str(provider.tokens["id_token"]),
    ):
        assert secret not in caplog.text + repr(identity) + repr(CLIENT) + url


@pytest.mark.parametrize("verifier", ["", "x" * 42, "x" * 129, "!" * 43])
async def test_pkce_is_mandatory(provider: Provider, verifier: str) -> None:
    with pytest.raises(OIDCError):
        await CLIENT.authorization_url("state", "nonce", verifier)
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "nonce", verifier)
    assert not provider.requests


@pytest.mark.parametrize(
    "modified",
    [
        {"iss": "https://other.example"},
        {"aud": "other"},
        {"aud": ["other", "reader"]},
        {"azp": "other"},
        {"exp": 1},
        {"iat": 9999999999},
        {"nonce": "other"},
        {"sub": ""},
        {"sub": " "},
        {"sub": 42},
        {"at_hash": "wrong"},
    ],
)
async def test_invalid_signed_claims(
    provider: Provider, modified: dict[str, object]
) -> None:
    provider.claims.update(modified)
    provider.sign()
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "login-nonce", VERIFIER)


@pytest.mark.parametrize("name", ["iss", "aud", "exp", "iat", "nonce", "sub"])
async def test_missing_signed_claim(provider: Provider, name: str) -> None:
    del provider.claims[name]
    provider.sign()
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "login-nonce", VERIFIER)


async def test_wrong_signing_key(provider: Provider) -> None:
    provider.sign(RSAKey.generate_key())
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "login-nonce", VERIFIER)


@pytest.mark.parametrize("name", ["id_token", "access_token", "refresh_token"])
async def test_incomplete_exchange(provider: Provider, name: str) -> None:
    provider.sign()
    del provider.tokens[name]
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "login-nonce", VERIFIER)


@pytest.mark.parametrize(
    "groups", [None, "codesec-admin", ["codesec-admin", 42], ["codesec-run", ""]]
)
async def test_unusable_groups_never_grant_permissions(
    provider: Provider, groups: object
) -> None:
    for claims in (provider.claims, provider.info):
        if groups is None:
            del claims["groups"]
        else:
            claims["groups"] = groups
    provider.sign()
    assert not (await CLIENT.exchange("code", "login-nonce", VERIFIER)).groups
    assert not (await CLIENT.refresh("previous", "user-42")).groups


async def test_refresh_uses_live_membership_and_rotated_token(
    provider: Provider,
) -> None:
    del provider.claims["nonce"]
    provider.sign()
    identity = await CLIENT.refresh("previous", "user-42")
    assert identity == Identity("user-42", ("codesec-view",), "rotated-refresh")
    _, post, keys, info = provider.requests
    assert "authorization" not in keys.headers
    assert parse_qs(post.content.decode()) == {
        "grant_type": ["refresh_token"],
        "refresh_token": ["previous"],
        "scope": ["openid groups"],
    }
    assert info.url.path == "/userinfo" and info.method == "GET"
    assert info.headers["authorization"] == "Bearer fresh-access"
    assert info.headers["cache-control"] == "no-cache"


async def test_withheld_userinfo_groups_do_not_fall_back_to_id_token(
    provider: Provider,
) -> None:
    provider.sign()
    del provider.info["groups"]
    assert not (await CLIENT.refresh("previous", "user-42")).groups


async def test_refresh_without_id_token_or_rotation(provider: Provider) -> None:
    del provider.tokens["refresh_token"]
    provider.info["groups"] = []
    assert await CLIENT.refresh("previous", "user-42") == Identity(
        "user-42", (), "previous"
    )


@pytest.mark.parametrize("source", ["info", "claims"])
async def test_refresh_requires_same_subject(provider: Provider, source: str) -> None:
    target = provider.info if source == "info" else provider.claims
    target["sub"] = "someone-else"
    provider.sign()
    with pytest.raises(OIDCError):
        await CLIENT.refresh("previous", "user-42")


@pytest.mark.parametrize("path", [DISCOVERY, "/token", "/keys", "/userinfo"])
@pytest.mark.parametrize("status", [307, 503])
async def test_no_redirects_or_fallback(
    provider: Provider, path: str, status: int
) -> None:
    provider.sign()
    provider.overrides[path] = httpx2.Response(
        status, headers={"Location": "https://other.example/leak"}, json=provider.tokens
    )
    with pytest.raises(OIDCError):
        await CLIENT.refresh("previous", "user-42")
    assert provider.requests[-1].url.path == path


async def test_provider_error_is_private(
    provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    provider.tokens = {"error": "invalid_grant", "error_description": "sensitive-token"}
    with pytest.raises(OIDCError) as error:
        await CLIENT.refresh("previous", "user-42")
    assert "sensitive-token" not in caplog.text + str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("issuer", CLIENT.issuer + "/other"),
        ("code_challenge_methods_supported", ["plain"]),
        ("id_token_signing_alg_values_supported", ["none"]),
        ("authorization_endpoint", "http://id.example/auth"),
        ("token_endpoint", "https://other.example/token"),
        ("token_endpoint", "https://name@id.example/token"),
        ("userinfo_endpoint", "/userinfo"),
        ("jwks_uri", "https://id.example/keys#fragment"),
    ],
)
async def test_untrusted_discovery(
    provider: Provider, field: str, value: object
) -> None:
    provider.discovery[field] = value
    with pytest.raises(OIDCError):
        await CLIENT.exchange("code", "login-nonce", VERIFIER)
    assert [req.url.path for req in provider.requests] == [DISCOVERY]


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]"])
async def test_loopback_allows_http(provider: Provider, host: str) -> None:
    client = replace(CLIENT, issuer=f"http://{host}:9090")
    for key, value in provider.discovery.items():
        if isinstance(value, str):
            provider.discovery[key] = value.replace(CLIENT.issuer, client.issuer)
    url = await client.authorization_url("state", "nonce", VERIFIER)
    assert url.startswith(client.issuer + "/authorize?")


@pytest.mark.parametrize("host", ["example.org", "localhost.example.org", "10.0.0.1"])
async def test_remote_http_never_connects(provider: Provider, host: str) -> None:
    with pytest.raises(OIDCError):
        await replace(CLIENT, issuer=f"http://{host}").authorization_url(
            "state", "nonce", VERIFIER
        )
    assert not provider.requests
