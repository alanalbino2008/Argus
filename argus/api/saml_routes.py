"""SAML 2.0 single sign-on endpoints (argus.security.saml), alongside OpenID Connect.

Flow: ``GET /auth/saml/login`` -> the identity provider -> ``POST /auth/saml/acs`` -> session cookie -> the web
app. ``GET /auth/saml/metadata`` is Argus's own metadata for the provider's administrator. Failures redirect to
``/?sso_error=<code>`` like OIDC's; details go to the audit log, never to the browser.
"""

from __future__ import annotations

import hmac
import logging
import secrets
from datetime import timedelta

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response

from argus.api.auth_routes import LOGIN_TTL, complete_sign_in, fail_sign_in, login_limiter
from argus.api.deps import audit, client_ip, public_base_url
from argus.observability import metrics
from argus.security.auth import Principal, Role
from argus.security.oidc import OidcError, check_identity, resolve_role, safe_return_path
from argus.security.saml import MAX_RESPONSE_BYTES, SamlError, SamlProvider, claims_from, sp_metadata
from argus.storage.user_repo import UserRepository

logger = logging.getLogger("argus.api.saml")
router = APIRouter(tags=["single sign-on"])
LOGIN_COOKIE = "argus_saml"  # binds a sign-in to the browser that started it (HTTPS only)
COOKIE_PATH = "/auth/saml"
PROVIDER = "saml"  # marks the login state so no other sign-in can finish it


def _provider(request: Request) -> SamlProvider:
    provider: SamlProvider | None = getattr(request.app.state, "saml", None)
    if provider is None:
        raise HTTPException(status_code=404, detail="SAML single sign-on is not configured")
    return provider


def _urls(request: Request, provider: SamlProvider) -> tuple[str, str]:
    """(ACS URL, our entity id)."""
    base = public_base_url(request)
    return f"{base}/auth/saml/acs", provider.sp_entity_id(base)


def _https(request: Request) -> bool:
    return public_base_url(request).startswith("https://")


def _fail(code: str) -> RedirectResponse:
    response = fail_sign_in(code)
    response.delete_cookie(LOGIN_COOKIE, path=COOKIE_PATH)
    return response


@router.get("/auth/saml/metadata")
async def saml_metadata(request: Request) -> Response:
    """Argus's metadata (entity id and ACS URL), to upload to the identity provider."""
    acs, entity_id = _urls(request, _provider(request))
    return Response(sp_metadata(entity_id, acs), media_type="application/samlmetadata+xml")


@router.get("/auth/saml/login")
async def saml_login(request: Request, return_to: str | None = Query(None, max_length=512)):
    provider = _provider(request)
    if not await login_limiter.allow(client_ip(request) or "unknown"):
        metrics.RATE_LIMITED.labels("sso_login").inc()
        raise HTTPException(status_code=429, detail="Too many sign-in attempts")
    relay_state = secrets.token_urlsafe(32)
    request_id = provider.new_request_id()
    users: UserRepository = request.app.state.users
    await users.start_login(relay_state, request_id, "", safe_return_path(return_to), LOGIN_TTL, provider=PROVIDER)
    acs, entity_id = _urls(request, provider)
    try:
        url = await provider.login_url(request_id, relay_state, acs, entity_id)
    except SamlError as exc:
        logger.error("Cannot start SAML sign-in: %s", exc)
        return _fail("provider_misconfigured" if exc.code == "metadata" else exc.code)
    except Exception:
        logger.exception("Cannot read the SAML identity provider's metadata")
        return _fail("provider_unreachable")
    response = RedirectResponse(url, status_code=303)
    if _https(request):
        # SameSite=None: the provider's answer arrives as a cross-site POST, which a Lax cookie wouldn't join.
        response.set_cookie(LOGIN_COOKIE, relay_state, max_age=int(LOGIN_TTL.total_seconds()), httponly=True,
                            secure=True, samesite="none", path=COOKIE_PATH)  # fmt: skip
    return response


@router.post("/auth/saml/acs")
async def saml_acs(
    request: Request,
    saml_response: str | None = Form(None, alias="SAMLResponse", max_length=MAX_RESPONSE_BYTES * 4 // 3 + 4096),
    relay_state: str | None = Form(None, alias="RelayState", max_length=256),
):
    provider = _provider(request)
    settings = request.app.state.settings
    users: UserRepository = request.app.state.users
    anon = Principal(key_id="unauthenticated", name="unauthenticated", role=Role.VIEWER)

    async def refuse(reason: str, detail: str = "") -> RedirectResponse:
        extra = {"detail": detail[:300]} if detail else {}
        await audit(request, anon, "auth.sso_failed", None, "denied", {"reason": reason, "method": "saml", **extra})
        return _fail(reason)

    if not await login_limiter.allow(client_ip(request) or "unknown"):
        metrics.RATE_LIMITED.labels("sso_login").inc()
        raise HTTPException(status_code=429, detail="Too many sign-in attempts")
    login = await users.finish_login(relay_state) if relay_state else None  # consumed whatever happens next
    if login is None or login.get("provider") != PROVIDER or not saml_response:
        return await refuse("expired", "unknown, used or expired RelayState (unsolicited answers are refused)")
    if _https(request):
        started = request.cookies.get(LOGIN_COOKIE) or ""
        if not hmac.compare_digest(started.encode(), (relay_state or "").encode()):
            return await refuse("expired", "finished in a browser that didn't start this sign-in")
    acs, entity_id = _urls(request, provider)
    try:
        identity = await provider.verify(saml_response, login["nonce"], acs, entity_id)
        claims = claims_from(identity, settings)
        email = check_identity(claims, settings)
        role = resolve_role(claims, email, settings)
        if role is None:
            raise SamlError("no_role", "no Argus role is granted to this account")
    except (SamlError, OidcError) as exc:
        return await refuse(exc.code, str(exc))
    except Exception:
        logger.exception("SAML sign-in failed")
        return await refuse("provider_unreachable")

    max_ttl: timedelta | None = None
    if identity.session_not_on_or_after is not None:
        from datetime import UTC, datetime

        max_ttl = identity.session_not_on_or_after - datetime.now(UTC)
    response = await complete_sign_in(
        request, method="saml", issuer=f"saml:{identity.issuer}"[:512], subject=identity.subject, claims=claims,
        email=email, role=role, return_to=login["return_to"], max_ttl=max_ttl,
    )  # fmt: skip
    response.delete_cookie(LOGIN_COOKIE, path=COOKIE_PATH)
    return response
