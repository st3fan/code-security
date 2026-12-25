"""Check the session boundary without a database or live identity provider."""

import asyncio
from unittest.mock import AsyncMock

import pytest
from fastapi import Request, Response
from httpx2 import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from codesec import access, signin
from codesec.oidc import Identity, OIDCError

ORIGIN = "https://app.example.org"


@pytest.fixture
def sessions(monkeypatch: pytest.MonkeyPatch) -> access.Sessions:
    monkeypatch.setenv("CODESEC_ACCESS_MODE", "oidc")
    monkeypatch.setenv("CODESEC_OIDC_ORIGIN", ORIGIN)
    monkeypatch.setenv("CODESEC_OIDC_ISSUER", "https://id.example.org")
    monkeypatch.setenv("CODESEC_OIDC_CLIENT_ID", "reader")
    monkeypatch.setenv("CODESEC_OIDC_CLIENT_SECRET", "test-only")
    configured = access.configured_access()
    assert isinstance(configured, access.Sessions)
    return configured


def identity(*groups: str) -> Identity:
    return Identity(subject="subject", groups=groups, refresh_token="private")


def test_no_implicit_access(
    sessions: access.Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    for group in ("codesec-run", "admin", "CodeSec-admin", "codesec-admins"):
        with pytest.raises(access.AccessDenied):
            sessions.actor(identity(group))
    for name in ("CODESEC_DEBUG", "CODESEC_DEVELOPMENT"):
        monkeypatch.setenv(name, "1")
    monkeypatch.delenv("CODESEC_ACCESS_MODE")
    for issuer in (
        "",
        "http://public.example",
        "https://user:pass@id.example",
        "https://id.example?q=1",
    ):
        monkeypatch.setenv("CODESEC_OIDC_ISSUER", issuer)
        assert access.configured_access() == "locked"
    monkeypatch.setenv("CODESEC_ACCESS_MODE", "development")
    assert access.configured_access() == "locked"
    for name in ("ORIGIN", "ISSUER", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.delenv(f"CODESEC_OIDC_{name}")
    assert access.configured_access() == "development"


@pytest.mark.asyncio
async def test_browser_session(
    sessions: access.Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def route(request: Request) -> Response:
        actor = await signin.authenticate(request, sessions)
        if isinstance(actor, Response):
            return actor
        return JSONResponse({"role": actor.role, "run": actor.run})

    provider = AsyncMock(return_value="https://id.example.org/authorize")
    exchange = AsyncMock(return_value=identity("codesec-view", "codesec-admin"))
    monkeypatch.setattr(access.Client, "authorization_url", provider)
    monkeypatch.setattr(access.Client, "exchange", exchange)
    app = Starlette(routes=[Route("/{path:path}", route, methods=["GET", "POST"])])
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        target = "/projects/app/runs/one/observations?severity=high"
        assert (await client.get(target)).status_code == 401
        assert (await client.get("/v1/projects")).status_code == 401
        await client.get("/auth/login")
        bad = await client.get("/auth/callback?code=c&state=wrong")
        assert bad.status_code == 403
        exchange.assert_not_called()
        login = await client.get("/auth/login", params={"next": target})
        assert login.headers["location"] == provider.return_value
        state, nonce, verifier = provider.call_args.args
        callback = f"/auth/callback?code=c&state={state}"
        result = await client.get(callback)
        exchange.assert_awaited_once_with("c", nonce, verifier)
        assert result.headers["location"] == ORIGIN + target
        assert "private" not in str(result.headers)
        assert all(
            value in result.headers["set-cookie"]
            for value in ("HttpOnly", "Secure", "SameSite=lax")
        )
        assert (await client.get(callback)).status_code == 403
        assert (await client.get(target)).json() == {"role": "admin", "run": False}
        before = client.cookies["__Host-codesec-session"]
        assert (await client.post("/auth/logout")).status_code == 403
        assert (
            await client.post("/auth/logout", headers={"Origin": ORIGIN})
        ).status_code == 204
        assert await sessions.current(before) is None
        await client.get("/auth/login", params={"next": "//other.example"})
        result = await client.get(
            f"/auth/callback?code=c&state={provider.call_args.args[0]}"
        )
        assert result.headers["location"] == ORIGIN + "/"


@pytest.mark.asyncio
async def test_non_sliding_revalidation(
    sessions: access.Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 0
    monkeypatch.setattr(access, "monotonic", lambda: now)
    session = access.Session(
        access.Actor("id", "subject", "admin", True), 0, "old", started=0
    )
    sessions.active["key"] = session
    refresh = AsyncMock(side_effect=[identity("codesec-view"), identity("codesec-run")])
    monkeypatch.setattr(access.Client, "refresh", refresh)
    now = 899
    assert await sessions.current("key") == session.actor
    refresh.assert_not_called()
    now = 900
    pair = await asyncio.gather(sessions.current("key"), sessions.current("key"))
    refresh.assert_awaited_once_with("old", "subject")
    assert pair == [sessions.actor(identity("codesec-view"))] * 2
    now = 2000
    with pytest.raises(access.AccessDenied):
        await sessions.current("key")
    refresh.assert_called_with("private", "subject")
    assert await sessions.current("key") is None


@pytest.mark.asyncio
async def test_refresh_failure_and_expiry(
    sessions: access.Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1000
    monkeypatch.setattr(access, "monotonic", lambda: now)
    admin = sessions.actor(identity("codesec-admin", "codesec-run"))
    sessions.active["key"] = access.Session(admin, 0, "old", started=0)
    refresh = AsyncMock(side_effect=OIDCError)
    monkeypatch.setattr(access.Client, "refresh", refresh)
    with pytest.raises(OIDCError):
        await sessions.current("key")
    assert await sessions.current("key") is None
    sessions.active["new"] = access.Session(admin, now, "new", started=now)
    assert await sessions.current("new") == admin
    now += access.SESSION_SECONDS
    assert await sessions.current("new") is None
    refresh.assert_awaited_once()
