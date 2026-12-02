"""Continue with Google / Continue with Microsoft: the first factor of an Argus account.

These buttons sign people in to their **Argus account** (the same account as an email and a password), unlike
the organisation's single sign-on (``/auth/oidc/...``), which creates accounts from an identity provider's
groups. The authenticator app is always asked for afterwards: a Google or Microsoft sign-in is the first
factor, never the whole sign-in.

How a sign-in finds its account
-------------------------------
1. A sign-in already linked to an account (the provider's stable id, never the email) opens that account.
2. Otherwise, an email **the provider has verified** links to the Argus account with that email. Google says so
   with ``email_verified``. Microsoft does for personal accounts, and for work or school accounts whose tenant
   verified the domain (``xms_edov``); an unverified address from a tenant is any text its admin typed, so it
   never links to an existing account ("nOAuth").
3. Otherwise, when sign-up is open, a new account is created (with its own workspace). An unverified address
   is first confirmed with a code by email, like a password sign-up.

The owner's email never gets an account this way: the owner claims it first with the server's admin key.
Signed-in people can also link a sign-in to their account from Settings (``?link=1``), whatever its email; the
callback checks that the same person is still signed in in this browser, so a link can't be forced on someone.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse

from argus.api.account_auth_routes import (
    _owner_email,
    _principal,
    _start_stage,
    enabled_providers,
    new_member_workspaces,
    require_fresh_code,
)
from argus.api.deps import SESSION_COOKIE, audit, client_ip, get_principal, public_base_url
from argus.observability import metrics
from argus.security.auth import Principal, Role
from argus.security.oidc import OidcError, OidcProvider, new_login_secrets
from argus.security.ratelimit import SlidingWindowLimiter
from argus.storage.user_repo import LOCAL, UserRepository

logger = logging.getLogger("argus.api.sign_in_buttons")
router = APIRouter(tags=["accounts"])
LOGIN_TTL = timedelta(minutes=10)
_limiter = SlidingWindowLimiter(limit=30, window=60, name="sign_in_button")  # per client IP

PROVIDERS: dict[str, dict[str, Any]] = {
    "google": {"name": "Google", "issuer": "https://accounts.google.com", "multi_tenant": False},
    # "common": personal Microsoft accounts and every work or school tenant.
    "microsoft": {"name": "Microsoft", "issuer": "https://login.microsoftonline.com/common/v2.0", "multi_tenant": True},
}
MICROSOFT_PERSONAL_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"  # outlook.com, hotmail.com, live.com...
LINK = "link:"


def _client(request: Request, name: str) -> OidcProvider:
    """The provider for a button, rebuilt when the owner changes its client in the console."""
    if name not in PROVIDERS or name not in {p["id"] for p in enabled_providers(request)}:
        raise HTTPException(status_code=404, detail="That sign-in is not set up on this server")
    settings = request.app.state.settings
    client_id = getattr(settings, f"{name}_client_id")
    secret = getattr(settings, f"{name}_client_secret").get_secret_value()
    state = request.app.state
    if getattr(state, "sign_in_buttons", None) is None:
        state.sign_in_buttons = {}
    cache: dict[str, OidcProvider] = state.sign_in_buttons
    hooks: dict[str, Any] = getattr(state, "sign_in_button_http", None) or {}  # tests: a fake provider
    known = cache.get(name)
    if known is None or known.client_id != client_id or known._client_secret != secret:
        spec = PROVIDERS[name]
        known = OidcProvider(settings, *hooks.get(name, ()), issuer=spec["issuer"], client_id=client_id,
                             client_secret=secret, scopes="openid email profile",
                             multi_tenant=spec["multi_tenant"])  # fmt: skip
        cache[name] = known
    return known


def _redirect_uri(request: Request, name: str) -> str:
    return f"{public_base_url(request)}/auth/{name}/callback"


def _fail(code: str, linking: bool = False) -> RedirectResponse:
    metrics.SSO_LOGINS.labels(code).inc()
    return RedirectResponse(f"/?sso_error={code}{'#/settings' if linking else ''}", status_code=303)


def verified_email(name: str, claims: dict[str, Any]) -> str | None:
    """The person's email, only if the provider vouches for it."""
    email = str(claims.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return None
    if name == "google":
        return email if claims.get("email_verified") is True else None
    if str(claims.get("tid") or "").lower() == MICROSOFT_PERSONAL_TENANT or claims.get("xms_edov") in (True, "1", 1):
        return email
    return None


def _names(claims: dict[str, Any]) -> tuple[str, str]:
    first = str(claims.get("given_name") or "").strip()
    last = str(claims.get("family_name") or "").strip()
    if not first:
        parts = str(claims.get("name") or "").strip().split(" ", 1)
        first, last = parts[0], (parts[1] if len(parts) > 1 else last)
    return first[:80], last[:80]


@router.get("/auth/{name}/login")
async def button_login(request: Request, name: str, link: bool = Query(False)):
    """Start "Continue with Google / Microsoft" (or, signed in, link one to your account)."""
    provider = _client(request, name)
    if not await _limiter.allow(client_ip(request) or "unknown"):
        metrics.RATE_LIMITED.labels("sign_in_button").inc()
        raise HTTPException(status_code=429, detail="Too many sign-in attempts")
    return_to = "/"
    if link:
        principal = await get_principal(request)  # 401 unless signed in
        if not principal.user_id:
            raise HTTPException(status_code=404, detail="Only people signed in with an account can link a sign-in")
        await require_fresh_code(request)
        return_to = f"{LINK}{principal.user_id}"
    state, nonce, verifier = new_login_secrets()
    users: UserRepository = request.app.state.users
    await users.start_login(state, nonce, verifier, return_to, LOGIN_TTL, provider=name)
    try:
        url = await provider.authorization_url(state, nonce, verifier, _redirect_uri(request, name))
    except OidcError as exc:
        logger.error("Cannot start %s sign-in: %s", name, exc)
        return _fail(exc.code, link)
    return RedirectResponse(url + ("&prompt=select_account" if not link else "&prompt=login"), status_code=303)


@router.get("/auth/{name}/callback")
async def button_callback(
    request: Request,
    name: str,
    code: str | None = Query(None, max_length=4096),
    state: str | None = Query(None, max_length=256),
    error: str | None = Query(None, max_length=128),
):
    provider = _client(request, name)
    users: UserRepository = request.app.state.users
    anon = Principal(key_id="unauthenticated", name="unauthenticated", role=Role.VIEWER)
    login = await users.finish_login(state) if state else None  # consumed whatever happens next
    linking = bool(login and str(login["return_to"]).startswith(LINK))
    if error:
        await audit(request, anon, "auth.sso_failed", None, "denied", {"reason": "provider_error", "via": name})
        return _fail("provider_denied", linking)
    if login is None or not code or login.get("provider") != name:
        await audit(
            request, anon, "auth.sso_failed", None, "denied", {"reason": "invalid_or_expired_state", "via": name}
        )
        return _fail("expired", linking)
    try:
        tokens = await provider.exchange_code(code, login["code_verifier"], _redirect_uri(request, name))
        claims = await provider.verify_id_token(tokens["id_token"], login["nonce"])
    except OidcError as exc:
        await audit(request, anon, "auth.sso_failed", None, "denied", {"reason": exc.code, "via": name,
                                                                        "detail": str(exc)[:300]})  # fmt: skip
        return _fail(exc.code, linking)
    except Exception:
        logger.exception("%s sign-in failed", name)
        return _fail("provider_unreachable", linking)
    subject = f"{claims.get('tid')}:{claims['sub']}" if name == "microsoft" else str(claims["sub"])
    email = verified_email(name, claims)
    if linking:
        return await _link(request, name, subject, email or claims.get("email"), str(login["return_to"])[len(LINK) :])

    user = await users.find_identity(name, subject)
    if user is None and email:
        found = await users.find_local(email)
        if found:
            user = found[0]
            await users.link_identity(user["id"], name, subject, email)
            await audit(request, _principal(user), "account.sign_in_linked", user["id"], details={"via": name})
    if user is None:
        created = await _sign_up(request, name, subject, email, claims)
        if isinstance(created, RedirectResponse):
            return created
        user = created
    if user["disabled"]:
        await audit(request, _principal(user), "auth.sso_failed", user["id"], "denied", {"reason": "disabled"})
        return _fail("disabled")
    if email and user["issuer"] == LOCAL and not user["email_verified"]:
        await users.mark_email_verified(user["id"])  # the provider vouches for it
        user = await users.get(user["id"]) or user
    if user["issuer"] != LOCAL:  # an organisation single sign-on account: it signs in through that
        return _fail("use_single_sign_on")
    await audit(request, _principal(user), "auth.first_factor", user["id"], details={"method": name})
    response = RedirectResponse("/", status_code=303)
    await _start_stage(request, response, user)
    return response


async def _sign_up(request: Request, name: str, subject: str, email: str | None,
                   claims: dict[str, Any]) -> dict[str, Any] | RedirectResponse:  # fmt: skip
    """A first sign-in with no account: a new one, if this server lets people sign up."""
    settings = request.app.state.settings
    users: UserRepository = request.app.state.users
    address = email or str(claims.get("email") or "").strip().lower()
    if not address or "@" not in address:
        return _fail("no_email")
    if await users.find_local(address):
        return _fail("account_exists")  # verified addresses were linked above; an unverified one never takes over
    if address == _owner_email(request):
        return _fail("account_exists")  # the owner claims it at /?setup with the server's key; never say so here
    from argus.api.plan_routes import pending_invites

    invited = bool(await pending_invites(request, address))
    if not settings.public_signup and not invited:
        return _fail("signup_closed")
    if not email and not settings.smtp_host:
        return _fail("unverified_email")  # nothing could confirm the address
    first, last = _names(claims)
    user = await users.create_local(email=address, password_hash=None, first_name=first or address.split("@")[0],
                                    last_name=last, role="analyst", verified=bool(email))  # fmt: skip
    if user is None:
        return _fail("account_exists")
    await users.link_identity(user["id"], name, subject, email)
    await new_member_workspaces(request, user, user["first_name"] or address.split("@")[0])
    await audit(request, _principal(user), "account.signup", user["id"], details={"via": name})
    return user


async def _link(request: Request, name: str, subject: str, email: str | None, user_id: str) -> RedirectResponse:
    """Link a Google or Microsoft sign-in to the account that asked, if it is still the one signed in here."""
    users: UserRepository = request.app.state.users
    token = request.cookies.get(SESSION_COOKIE) or ""
    current = await users.resolve_session(token) if token else None
    if current is None or current["id"] != user_id or current.get("stage", "full") != "full":
        return _fail("expired", True)
    if current["issuer"] != LOCAL:
        return _fail("use_single_sign_on", True)
    owner = await users.find_identity(name, subject)
    if owner is not None:
        if owner["id"] == user_id:
            return RedirectResponse("/?linked=" + name + "#/settings", status_code=303)
        return _fail("already_linked", True)
    if any(i["provider"] == name for i in await users.identities(user_id)):
        return _fail("one_per_provider", True)
    await users.link_identity(user_id, name, subject, email)
    await audit(request, _principal(current), "account.sign_in_linked", user_id, details={"via": name})
    return RedirectResponse("/?linked=" + name + "#/settings", status_code=303)


@router.post("/api/account/sign-ins/{name}")
async def start_link(name: str, request: Request, principal: Principal = Depends(get_principal)):
    """Check that a code is fresh before the browser goes to Google or Microsoft to link a sign-in."""
    _client(request, name)
    if not principal.user_id:
        raise HTTPException(status_code=404, detail="Only people signed in with an account can link a sign-in")
    await require_fresh_code(request)
    return {"url": f"/auth/{name}/login?link=true"}


@router.delete("/api/account/sign-ins/{name}")
async def unlink(name: str, request: Request, principal: Principal = Depends(get_principal)):
    """Stop signing in with Google or Microsoft (a fresh code needed). Not the last way in."""
    if not principal.user_id or name not in PROVIDERS:
        raise HTTPException(status_code=404, detail="Not found")
    await require_fresh_code(request)
    users: UserRepository = request.app.state.users
    secrets_ = await users.secrets_of(principal.user_id) or {}
    others = [i for i in await users.identities(principal.user_id) if i["provider"] != name]
    if not secrets_.get("password_hash") and not others:
        raise HTTPException(status_code=409, detail="Set a password first: this is your only way to sign in")
    if not await users.unlink_identity(principal.user_id, name):
        raise HTTPException(status_code=404, detail="Not linked")
    await audit(request, principal, "account.sign_in_unlinked", principal.user_id, details={"via": name})
    return {"unlinked": name}


__all__ = ["router", "verified_email"]
