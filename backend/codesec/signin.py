"""Browser boundary for the single trusted OIDC origin."""

import re
from html import escape
from urllib.parse import urlencode

from fastapi import Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from codesec.access import LOGIN_SECONDS, SESSION_SECONDS, AccessDenied, Actor, Sessions
from codesec.oidc import OIDCError


def page(title: str, message: str, status: int, target: str | None = None) -> Response:
    link = ""
    if target is not None:
        query = urlencode({"next": target})
        link = f'<a href="/auth/login?{query}">Sign in</a>'
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · Code Security</title>
<style>
body {{ margin:0; min-height:100svh; display:grid; place-items:center; background:#f7f8fc;
       font:16px/1.55 system-ui,sans-serif; color:#171e35; text-align:center }}
main {{ margin:20px; max-width:26rem; padding:clamp(24px,5vw,44px); background:white;
       border:1px solid #e2e6ef; border-radius:16px; box-shadow:0 6px 28px #171e3509 }}
h1 {{ font-size:clamp(22px,4vw,28px); line-height:1.2; letter-spacing:-.035em; margin:16px 0 10px }}
p {{ color:#505b73; margin:0 }}
a {{ display:inline-block; margin-top:24px; padding:10px 24px; border-radius:8px;
     font-weight:600; color:white; background:#5549da; text-decoration:none }}
a:hover {{ background:#4235bf }} a:focus-visible {{ outline:3px solid #8980fa; outline-offset:3px }}
</style><main>
<svg width="44" height="48" viewBox="0 0 36 40" fill="none" aria-hidden="true">
<path d="M18 1 34 7v12c0 9-7 16-16 20C9 35 2 28 2 19V7Z" fill="#5149dd"/>
<path d="M18 1v38C9 35 2 28 2 19V7Z" fill="#7067fa"/>
<path d="M13 17v-3a5 5 0 0 1 10 0v3" stroke="white" stroke-width="2"/>
<rect x="10" y="16" width="16" height="12" rx="2" fill="white"/>
<path d="M18 21v3" stroke="#5149dd" stroke-width="2.5" stroke-linecap="round"/></svg>
<h1>{escape(title)}</h1><p>{escape(message)}</p>{link}</main></html>""",
        status_code=status,
        headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


def locked() -> Response:
    return page(
        "Sign-in is not configured",
        "Code Security is unavailable. Ask your administrator to configure OpenID Connect (OIDC) and restart the application.",
        503,
    )


def denied(request: Request, status: int, title: str, message: str) -> Response:
    if request.url.path.startswith("/v1/"):
        return JSONResponse(
            {"detail": message}, status, headers={"Cache-Control": "no-store"}
        )
    return page(title, message, status, "/" if status != 403 else None)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(
        url,
        303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


async def authenticate(request: Request, sessions: Sessions) -> Actor | Response:
    secure = sessions.settings.origin.startswith("https://")
    prefix = "__Host-codesec-" if secure else "codesec-"
    pending, active = prefix + "login", prefix + "session"
    handle = request.cookies.get(active, "")
    path = request.url.path
    params = request.query_params
    try:
        if path == "/auth/login" and request.method == "GET":
            target = params.get("next", "/")
            if not re.fullmatch(
                r"/(?:projects|configuration)/[\w./~-]+(?:\?severity=\w+)?",
                target,
                re.ASCII,
            ):
                target = "/"
            key, url = await sessions.begin(target)
            response = _redirect(url)
            response.set_cookie(
                pending,
                key,
                max_age=LOGIN_SECONDS,
                httponly=True,
                secure=secure,
                samesite="lax",
            )
            return response
        if path == "/auth/callback" and request.method == "GET":
            # Uvicorn builds its access log from this scope after the response starts.
            request.scope["query_string"] = b""
            if (
                "error" in params
                or len(params.getlist("code")) != 1
                or len(params.getlist("state")) != 1
            ):
                raise AccessDenied
            key, target = await sessions.finish(
                request.cookies.get(pending, ""), params["state"], params["code"]
            )
            sessions.active.pop(handle, None)
            response = _redirect(sessions.settings.origin + target)
            response.delete_cookie(pending, httponly=True, secure=secure)
            response.set_cookie(
                active,
                key,
                max_age=SESSION_SECONDS,
                httponly=True,
                secure=secure,
                samesite="lax",
            )
            return response
        if path == "/auth/logout" and request.method == "POST":
            if request.headers.get("origin") != sessions.settings.origin:
                return Response(status_code=403)
            sessions.active.pop(handle, None)
            sessions.pending.pop(request.cookies.get(pending, ""), None)
            result = Response(status_code=204, headers={"Cache-Control": "no-store"})
            for cookie in (pending, active):
                result.delete_cookie(cookie, httponly=True, secure=secure)
            return result
        actor = await sessions.current(handle)
    except AccessDenied:
        return denied(
            request,
            403,
            "Access denied",
            "Ask your administrator to check your group membership, then try signing in again.",
        )
    except OIDCError:
        return denied(
            request,
            503,
            "Could not verify access",
            "Sign in again or contact your administrator if the problem continues.",
        )
    if actor:
        return actor
    if path.startswith("/v1/") or request.method not in ("GET", "HEAD"):
        return JSONResponse(
            {"detail": "Sign in to continue."},
            401,
            headers={"Cache-Control": "no-store"},
        )
    if severity := params.get("severity"):
        path += "?" + urlencode({"severity": severity})
    return page(
        "Code Security", "Sign in to view projects and security reviews.", 401, path
    )
