"""Argus accounts: sign up and sign in with an email and a password, and an authenticator app for everyone.

Every account, whatever its first factor (a password here, or a provider such as Google), signs in with a
code from an authenticator app as well. A browser session moves through stages and can do nothing else until
it is ``full``:

* ``verify``: a new account confirms its email with a 6-digit code (needs the server's email);
* ``enrol``: the authenticator app is set up (QR code), and ten one-time recovery codes are shown once;
* ``mfa``: a returning account enters a code from the app (or a recovery code);
* ``full``: signed in. The token changes at every stage (no session fixation).

Who can sign up: the server's owner (``ARGUS_OWNER_EMAIL``), proving control of the server with an administrator
API key once; and, when the owner allows it (``ARGUS_PUBLIC_SIGNUP``, owner console), anyone, who gets their own
workspace. Five wrong passwords or codes lock an account for 15 minutes; addresses are rate-limited too.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from argus.accounts import owner as owner_mod
from argus.accounts.passwords import DUMMY_HASH, hash_password, verify_password, weakness
from argus.api.deps import SESSION_COOKIE, _same_origin, audit, client_ip, get_principal, public_base_url
from argus.observability import metrics
from argus.security import totp
from argus.security.auth import Principal, Role
from argus.security.ratelimit import SlidingWindowLimiter
from argus.storage.user_repo import LOCAL, UserRepository

logger = logging.getLogger("argus.api.accounts")
router = APIRouter(tags=["accounts"])

SIGN_IN_TTL = timedelta(minutes=15)  # to finish a stage before starting again
LOCK_AFTER, LOCK_FOR = 5, timedelta(minutes=15)
CONFIRM_FOR = timedelta(minutes=10)  # a code is fresh enough for a sensitive change this long
EMAIL_CODE_TRIES = 5
RESET_TTL = timedelta(hours=1)
TOTP_CONTEXT = "account-totp"
ACCOUNT_EXISTS = "There is already an account with this email: sign in instead"
INVITATION_ONLY = "Sign-up is by invitation only on this server"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")

_signin_limiter = SlidingWindowLimiter(limit=20, window=60, name="account_sign_in")  # per address
_signup_limiter = SlidingWindowLimiter(limit=10, window=3600, name="account_sign_up")  # per address
_mail_limiter = SlidingWindowLimiter(limit=5, window=3600, name="account_email")  # per account


# ---------------------------------------------------------------------------- bodies
class SignUp(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=1, max_length=256)
    first_name: str = Field(min_length=1, max_length=80)
    last_name: str = Field(default="", max_length=80)
    setup_key: str = Field(default="", max_length=256, description="The owner only: an administrator API key")


class SignIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=1, max_length=256)


class Code(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class Profile(BaseModel):
    first_name: str | None = Field(default=None, max_length=80)
    last_name: str | None = Field(default=None, max_length=80)
    preferred_name: str | None = Field(default=None, max_length=80)


class PasswordChange(BaseModel):
    current_password: str = Field(default="", max_length=256)  # none yet: signs in with Google or Microsoft
    new_password: str = Field(min_length=1, max_length=256)


class ResetRequest(BaseModel):
    email: str = Field(max_length=320)


class ResetConfirm(BaseModel):
    token: str = Field(min_length=20, max_length=128)
    password: str = Field(min_length=1, max_length=256)


# ---------------------------------------------------------------------------- helpers
def _users(request: Request) -> UserRepository:
    return request.app.state.users


def _box(request: Request) -> Any:
    box = request.app.state.secret_box
    if not box.available:
        raise HTTPException(status_code=503, detail="This server needs an encryption key (ARGUS_ENCRYPTION_KEY) "
                                                    "to keep authenticator secrets safe")  # fmt: skip
    return box


def _guard(request: Request) -> None:
    if request.app.state.settings.edition == "personal":
        raise HTTPException(status_code=404, detail="Not found")
    if not _same_origin(request):
        raise HTTPException(status_code=403, detail="Cross-site request refused")


async def _limit(limiter: SlidingWindowLimiter, key: str, what: str) -> None:
    if not await limiter.allow(key):
        metrics.RATE_LIMITED.labels(limiter.name).inc()
        raise HTTPException(status_code=429, detail=f"Too many {what}; wait a few minutes and try again",
                            headers={"Retry-After": str(limiter.retry_after(key))})  # fmt: skip


def _set_cookie(request: Request, response: Response, token: str, ttl: timedelta) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=int(ttl.total_seconds()), httponly=True, samesite="lax",
                        path="/", secure=public_base_url(request).startswith("https://"))  # fmt: skip


def _full_ttl(request: Request) -> timedelta:
    return timedelta(hours=request.app.state.settings.session_ttl_hours)


async def _signing_in(request: Request, *stages: str) -> tuple[str, dict[str, Any]]:
    """The browser's session, which must be at one of ``stages``."""
    token = request.cookies.get(SESSION_COOKIE) or ""
    user = await _users(request).resolve_session(token) if token else None
    if user is None or user.get("stage") not in stages:
        raise HTTPException(status_code=401, detail="Start signing in again")
    return token, user


def _owner_email(request: Request) -> str:
    return (request.app.state.settings.owner_email or "").strip().lower()


def public_signup(request: Request) -> bool:
    settings = request.app.state.settings
    return bool(settings.public_signup and settings.smtp_host)


def enabled_providers(request: Request) -> list[dict[str, str]]:
    """The sign-in buttons this server shows: Google and Microsoft, once the owner set them up."""
    settings = request.app.state.settings
    shown = []
    if settings.google_client_id and settings.google_client_secret:
        shown.append({"id": "google", "name": "Google"})
    if settings.microsoft_client_id and settings.microsoft_client_secret:
        shown.append({"id": "microsoft", "name": "Microsoft"})
    return shown


def _name(user: dict[str, Any]) -> str:
    return user.get("preferred_name") or user.get("first_name") or (user.get("email") or "").split("@")[0]


def _principal(user: dict[str, Any]) -> Principal:
    return Principal(key_id=f"user:{user['id']}", name=user["email"] or user["name"] or user["id"],
                     role=Role(user["role"]))  # fmt: skip


async def _send(request: Request, to: str, subject: str, lines: list[str]) -> bool:
    settings = request.app.state.settings
    if not settings.smtp_host:
        return False
    msg = EmailMessage()
    msg["From"] = settings.account_email_from or settings.smtp_from
    msg["To"], msg["Subject"], msg["Date"] = to, subject, formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(
        domain=urlsplit(settings.public_url or "http://argus.local").hostname or "argus.local"
    )
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content("\n\n".join(lines))
    try:
        result = await request.app.state.mailer.transport.send_email(msg)
    except Exception:
        logger.exception("Account email to a user failed")
        return False
    if not result.ok:
        logger.warning("Account email not sent: %s", result.error)
    return bool(result.ok)


def _code_hash(code: str) -> str:
    return hashlib.sha256(f"argus-email-code:{code}".encode()).hexdigest()


async def _email_code(request: Request, token: str, user: dict[str, Any]) -> None:
    """A fresh 6-digit code to the account's email; only its hash is kept, sealed in the session."""
    await _limit(_mail_limiter, user["id"], "emails")
    code = f"{secrets.randbelow(10**6):06d}"
    expires = (datetime.now(timezone.utc) + SIGN_IN_TTL).isoformat()
    sealed = _box(request).seal({"code": _code_hash(code), "expires": expires, "tries": 0}, "signup-email")
    await _users(request).set_session_secret(token, sealed)
    await _send(request, user["email"], f"Your Argus code: {code}",
                [f"Hello {_name(user)},", f"Your code to confirm this email address for Argus is {code}.",
                 "It works for 15 minutes. If you didn't just create an Argus account, ignore this email."])  # fmt: skip


async def check_code(request: Request, user_id: str, code: str) -> str | None:
    """'code' or 'recovery' if right for this account (each code works once), else None."""
    users = _users(request)
    secrets_ = await users.secrets_of(user_id)
    if not secrets_ or not secrets_["totp_sealed"]:
        return None
    if "-" in code or len(code.strip()) > 8:
        return "recovery" if await users.use_recovery(user_id, owner_mod.recovery_hash(code)) else None
    secret = _box(request).open(secrets_["totp_sealed"], TOTP_CONTEXT)["secret"]
    counter = totp.verify(secret, code.strip(), last_counter=secrets_["totp_last_counter"])
    return "code" if counter is not None and await users.use_counter(user_id, counter) else None


async def _wrong(request: Request, user: dict[str, Any], what: str) -> HTTPException:
    if await _users(request).login_failed(user["id"], LOCK_AFTER, LOCK_FOR):
        await _send(request, user["email"], "Your Argus account was locked",
                    [f"Five wrong {what}s in a row, the last from {client_ip(request)}.",
                     "The account is locked for 15 minutes. If this wasn't you, change your password."])  # fmt: skip
    await audit(request, _principal(user), "auth.failed", user["id"], "denied", {"step": what, "method": "password"})
    return HTTPException(status_code=401, detail="Wrong email or password" if what == "password" else "Wrong code")


def _locked(secrets_: dict[str, Any]) -> None:
    until = secrets_.get("locked_until")
    if until and until > datetime.now(timezone.utc):
        minutes = max(1, int((until - datetime.now(timezone.utc)).total_seconds() // 60) + 1)
        raise HTTPException(status_code=423, detail=f"Too many wrong attempts: try again in {minutes} minute(s)")


def _next(user: dict[str, Any]) -> str:
    if user["issuer"] == LOCAL and not user["email_verified"]:
        return "verify"
    return "mfa" if user["mfa_enrolled"] else "enrol"


async def _start_stage(request: Request, response: Response, user: dict[str, Any]) -> dict[str, Any]:
    stage = _next(user)
    token = await _users(request).create_session(user["id"], SIGN_IN_TTL, client_ip(request),
                                                 request.headers.get("user-agent"), stage=stage)  # fmt: skip
    _set_cookie(request, response, token, SIGN_IN_TTL)
    if stage == "verify":
        await _email_code(request, token, user)
    return {"stage": stage}


async def _finish(request: Request, response: Response, token: str, user: dict[str, Any], method: str) -> str:
    fresh = await _users(request).advance_session(token, "full", _full_ttl(request))
    if fresh is None:
        raise HTTPException(status_code=401, detail="Start signing in again")
    _set_cookie(request, response, fresh, _full_ttl(request))
    await _users(request).login_succeeded(user["id"])
    await audit(request, _principal(user), "auth.login", user["id"], details={"method": method})
    metrics.SSO_LOGINS.labels("success").inc()
    return fresh


# ---------------------------------------------------------------------------- the browser's stage
@router.get("/api/signin/state")
async def signin_state(request: Request):
    """Where this browser is in signing in (no sign-in needed to ask)."""
    token = request.cookies.get(SESSION_COOKIE) or ""
    user = await _users(request).resolve_session(token) if token else None
    if user is None:
        return {"stage": None}
    return {"stage": user.get("stage", "full"), "email": user["email"], "name": _name(user)}


# ---------------------------------------------------------------------------- sign up
@router.post("/api/signup", status_code=201)
async def sign_up(body: SignUp, request: Request, response: Response):
    """Create an Argus account. The owner proves control of the server with an administrator API key once;
    anyone else can sign up when the owner allows it, and gets their own workspace."""
    _guard(request)
    await _limit(_signup_limiter, client_ip(request) or "unknown", "sign-ups from this address")
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="That doesn't look like an email address")
    owner = bool(_owner_email(request)) and email == _owner_email(request)
    users = _users(request)
    if owner:
        key = body.setup_key.strip()
        principal = await request.app.state.keys.authenticate(key) if key else None
        if principal is None or not principal.platform_admin:
            await audit(request, Principal(key_id="unauthenticated", name="unauthenticated", role=Role.VIEWER),
                        "account.owner_claim_refused", None, "denied", {"ip": client_ip(request)})  # fmt: skip
            # The same answer as an email that already has an account: nothing tells a visitor which address is
            # the owner's, or that this server has an owner at all. The owner claims it at /?setup.
            raise HTTPException(status_code=409 if public_signup(request) else 403,
                                detail=ACCOUNT_EXISTS if public_signup(request) else INVITATION_ONLY)  # fmt: skip
    elif not public_signup(request) and not (request.app.state.settings.smtp_host and await _invited(request, email)):
        raise HTTPException(status_code=403, detail=INVITATION_ONLY)
    problem = weakness(body.password, email)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    _box(request)
    hashed = await asyncio.to_thread(hash_password, body.password)
    user = await users.create_local(email=email, password_hash=hashed, first_name=body.first_name.strip(),
                                    last_name=body.last_name.strip(), role="admin" if owner else "analyst",
                                    verified=owner)  # fmt: skip
    if user is None:
        raise HTTPException(status_code=409, detail=ACCOUNT_EXISTS)
    if not owner:
        await new_member_workspaces(request, user, body.first_name.strip())
    else:
        user = await _adopt_owner_authenticator(request, user)
    await audit(request, _principal(user), "account.signup", user["id"], details={"owner": owner})
    return await _start_stage(request, response, user)


async def _invited(request: Request, email: str) -> bool:
    from argus.api.plan_routes import pending_invites

    return bool(await pending_invites(request, email))


async def new_member_workspaces(request: Request, user: dict[str, Any], first_name: str) -> None:
    """Someone invited joins those workspaces; anyone else gets a workspace of their own, as its customer."""
    from argus.api.plan_routes import accept_invites

    if await accept_invites(request, user):
        return
    ws = await request.app.state.workspaces.create(f"{first_name}'s workspace", created_by=user["email"])
    await request.app.state.workspaces.set_member(ws["id"], user["id"], "admin", "sign-up")
    await request.app.state.workspace_billing.ensure(ws["id"], user["id"])


async def _adopt_owner_authenticator(request: Request, user: dict[str, Any]) -> dict[str, Any]:
    """An owner who already set up the old owner-console sign-in keeps their authenticator app entry and
    recovery codes: they move into the account, so the next step asks for a code from the same app."""
    legacy = await request.app.state.owner.get()
    if not legacy or not legacy.get("totp_sealed"):
        return user
    try:
        secret = owner_mod.box(request.app.state.settings).open(legacy["totp_sealed"], owner_mod.TOTP_CONTEXT)["secret"]
    except Exception:  # noqa: BLE001 - unreadable: they set up the app again instead
        logger.warning("The owner console's authenticator could not be read; the owner sets one up again")
        return user
    users = _users(request)
    await users.set_authenticator(user["id"], _box(request).seal({"secret": secret}, TOTP_CONTEXT),
                                  legacy.get("recovery_hashes") or [])  # fmt: skip
    if legacy.get("totp_last_counter", -1) >= 0:
        await users.use_counter(user["id"], legacy["totp_last_counter"])
    return await users.get(user["id"]) or user


@router.post("/api/signup/verify")
async def verify_email(body: Code, request: Request, response: Response):
    """The code emailed at sign-up confirms the address; next, the authenticator app."""
    _guard(request)
    token, user = await _signing_in(request, "verify")
    sealed = await _users(request).session_secret(token)
    try:
        pending = _box(request).open(sealed, "signup-email") if sealed else None
    except Exception:  # noqa: BLE001 - unreadable is the same as none
        pending = None
    if not pending or datetime.fromisoformat(pending["expires"]) < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="That code has expired: ask for a new one")
    if pending["tries"] >= EMAIL_CODE_TRIES:
        raise HTTPException(status_code=429, detail="Too many wrong codes: ask for a new one")
    if not hmac.compare_digest(pending["code"], _code_hash(body.code.strip())):
        pending["tries"] += 1
        await _users(request).set_session_secret(token, _box(request).seal(pending, "signup-email"))
        raise HTTPException(status_code=422, detail="That code isn't right")
    await _users(request).mark_email_verified(user["id"])
    fresh = await _users(request).advance_session(token, "enrol")
    _set_cookie(request, response, fresh or "", SIGN_IN_TTL)
    return {"stage": "enrol"}


@router.post("/api/signup/resend", status_code=202)
async def resend_email_code(request: Request):
    _guard(request)
    token, user = await _signing_in(request, "verify")
    await _email_code(request, token, user)
    return {"sent": True}


# ---------------------------------------------------------------------------- the authenticator app
@router.post("/api/mfa/setup")
async def mfa_setup(request: Request):
    """A new authenticator secret to scan (kept, encrypted, with this half-signed-in session only)."""
    _guard(request)
    token, user = await _signing_in(request, "enrol")
    secret = totp.new_secret()
    await _users(request).set_session_secret(token, _box(request).seal({"secret": secret}, "account-totp-setup"))
    host = urlsplit(public_base_url(request)).hostname or "Argus"
    uri = totp.provisioning_uri(secret, user["email"], issuer=f"Argus ({host})")
    return {"secret": secret, "uri": uri, "qr_svg": totp.qr_svg(uri)}


@router.post("/api/mfa/setup/finish")
async def mfa_setup_finish(body: Code, request: Request, response: Response):
    """The first code from the app proves it is set up; ten recovery codes are shown once; signed in."""
    _guard(request)
    token, user = await _signing_in(request, "enrol")
    sealed = await _users(request).session_secret(token)
    if not sealed:
        raise HTTPException(status_code=400, detail="Scan the QR code first")
    secret = _box(request).open(sealed, "account-totp-setup")["secret"]
    counter = totp.verify(secret, body.code.strip())
    if counter is None:
        raise HTTPException(status_code=422, detail="That code doesn't match: check the time on your phone")
    codes = owner_mod.new_recovery_codes()
    await _users(request).set_authenticator(user["id"], _box(request).seal({"secret": secret}, TOTP_CONTEXT),
                                            [owner_mod.recovery_hash(c) for c in codes])  # fmt: skip
    await _users(request).use_counter(user["id"], counter)
    await audit(request, _principal(user), "account.mfa_enrolled", user["id"])
    await _finish(request, response, token, user, "password" if user["issuer"] == LOCAL else "oidc")
    return {"stage": "full", "recovery_codes": codes}


# ---------------------------------------------------------------------------- sign in
@router.post("/api/signin")
async def account_sign_in(body: SignIn, request: Request, response: Response):
    """Email and password; then a code from the authenticator app (or its set-up, the first time)."""
    _guard(request)
    await _limit(_signin_limiter, client_ip(request) or "unknown", "sign-in attempts from this address")
    found = await _users(request).find_local(body.email)
    if found is None:
        await asyncio.to_thread(verify_password, body.password, DUMMY_HASH)  # same time either way
        raise HTTPException(status_code=401, detail="Wrong email or password")
    user, secrets_ = found
    _locked(secrets_)
    if not await asyncio.to_thread(verify_password, body.password, secrets_["password_hash"] or DUMMY_HASH):
        raise await _wrong(request, user, "password")
    if user["disabled"]:
        raise HTTPException(status_code=403, detail="This account is disabled")
    return await _start_stage(request, response, user)


@router.post("/api/signin/code")
async def sign_in_code(body: Code, request: Request, response: Response):
    """A code from the authenticator app (or a one-time recovery code) finishes signing in."""
    _guard(request)
    token, user = await _signing_in(request, "mfa")
    secrets_ = await _users(request).secrets_of(user["id"]) or {}
    _locked(secrets_)
    kind = await check_code(request, user["id"], body.code)
    if kind is None:
        raise await _wrong(request, user, "code")
    if kind == "recovery":
        left = (await _users(request).get(user["id"]) or {}).get("recovery_left", 0)
        await _send(request, user["email"], "A recovery code was used on your Argus account",
                    [f"Someone signed in to your account with a recovery code ({left} left), from "
                     f"{client_ip(request)}.", "If this wasn't you, change your password now."])  # fmt: skip
    await _finish(request, response, token, user, "password" if user["issuer"] == LOCAL else "oidc")
    return {"stage": "full", "recovery": kind == "recovery"}


@router.post("/api/signin/cancel", status_code=204)
async def sign_in_cancel(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE) or ""
    if token:
        await _users(request).delete_session(token)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return Response(status_code=204, headers=response.headers)


# ---------------------------------------------------------------------------- password reset
def _reset_key(token: str) -> str:
    """Where a reset link is kept: a hash of its token (192 bits), within the 64-character key column."""
    return "pwreset:" + hashlib.sha256(token.encode()).hexdigest()[:48]


@router.post("/api/password-reset", status_code=202)
async def password_reset(body: ResetRequest, request: Request):
    """Email a reset link if the address has an account (the answer is the same either way). A reset never
    skips the authenticator app: it is still asked for at the next sign-in."""
    _guard(request)
    await _limit(_signup_limiter, client_ip(request) or "unknown", "requests from this address")
    found = await _users(request).find_local(body.email)
    if found and request.app.state.settings.smtp_host:
        user = found[0]
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + RESET_TTL).isoformat()
        await request.app.state.app_state.set(_reset_key(token),
                                              {"user_id": user["id"], "expires": expires})  # fmt: skip
        link = f"{public_base_url(request)}/?reset={token}"
        await _send(request, user["email"], "Reset your Argus password",
                    [f"Hello {_name(user)},", f"To choose a new password, open this link within an hour:\n{link}",
                     "If you didn't ask for this, ignore this email: your password stays as it is."])  # fmt: skip
    return {"sent": True}


@router.post("/api/password-reset/confirm")
async def password_reset_confirm(body: ResetConfirm, request: Request):
    _guard(request)
    key = _reset_key(body.token)
    store = request.app.state.app_state
    pending = await store.get(key)
    if not pending or datetime.fromisoformat(pending["expires"]) < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="This link has expired: ask for a new one")
    user = await _users(request).get(pending["user_id"])
    if user is None:
        raise HTTPException(status_code=400, detail="This link has expired: ask for a new one")
    problem = weakness(body.password, user["email"] or "")
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    await _users(request).set_password(user["id"], await asyncio.to_thread(hash_password, body.password))
    await store.delete(key)
    await _users(request).end_sessions(user["id"])
    await audit(request, _principal(user), "account.password_reset", user["id"])
    return {"reset": True}


# ---------------------------------------------------------------------------- your account
def _me(request: Request, principal: Principal) -> str:
    if not principal.user_id:
        raise HTTPException(status_code=404, detail="Only people signed in with an account have one")
    return principal.user_id


@router.get("/api/account")
async def my_account(request: Request, principal: Principal = Depends(get_principal)):
    """Your profile and sign-in security."""
    users = _users(request)
    user = await users.get(_me(request, principal)) or {}
    current = (getattr(request.state, "user", None) or {}).get("session_id")
    return {
        "email": user.get("email"), "first_name": user.get("first_name"), "last_name": user.get("last_name"),
        "preferred_name": user.get("preferred_name"), "display_name": _name(user),
        "sign_in": "password" if user.get("issuer") == LOCAL else "single sign-on",
        "has_password": user.get("has_password"), "mfa_enrolled": user.get("mfa_enrolled"),
        "recovery_left": user.get("recovery_left"),
        "owner": bool(_owner_email(request)) and (user.get("email") or "").lower() == _owner_email(request),
        "sessions": [{**s, "current": s["id"] == current} for s in await users.sessions(user["id"])],
        "linked": await users.identities(user["id"]),
        "providers": enabled_providers(request) if user.get("issuer") == LOCAL else [],
    }  # fmt: skip


@router.patch("/api/account")
async def update_profile(body: Profile, request: Request, principal: Principal = Depends(get_principal)):
    user = await _users(request).set_profile(_me(request, principal), first_name=body.first_name,
                                             last_name=body.last_name, preferred_name=body.preferred_name)  # fmt: skip
    await audit(request, principal, "account.profile", principal.user_id)
    return {"display_name": _name(user or {})}


@router.post("/api/account/confirm")
async def confirm_code(body: Code, request: Request, principal: Principal = Depends(get_principal)):
    """A fresh code from your authenticator before a sensitive change (good for 10 minutes)."""
    user_id = _me(request, principal)
    if await check_code(request, user_id, body.code) is None:
        raise await _wrong(request, await _users(request).get(user_id) or {"id": user_id, "email": ""}, "code")
    await _users(request).mark_mfa(request.cookies.get(SESSION_COOKIE) or "")
    return {"confirmed": True, "for_minutes": int(CONFIRM_FOR.total_seconds() // 60)}


async def require_fresh_code(request: Request) -> None:
    """A code from the authenticator app in the last 10 minutes (sign-in counts)."""
    mfa_at = (getattr(request.state, "user", None) or {}).get("mfa_at")
    if not mfa_at or datetime.fromisoformat(mfa_at) + CONFIRM_FOR < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Enter a code from your authenticator app to confirm",
                            headers={"X-Argus-Confirm": "code"})  # fmt: skip


@router.post("/api/account/password")
async def change_password(body: PasswordChange, request: Request, principal: Principal = Depends(get_principal)):
    """Change your password, or set one if you sign in with Google or Microsoft (a fresh code needed); your
    other browsers are signed out."""
    user_id = _me(request, principal)
    await require_fresh_code(request)
    secrets_ = await _users(request).secrets_of(user_id) or {}
    if secrets_.get("password_hash") and not await asyncio.to_thread(
        verify_password, body.current_password, secrets_["password_hash"]
    ):
        raise HTTPException(status_code=401, detail="Your current password isn't right")
    if not secrets_.get("password_hash") and (await _users(request).get(user_id) or {}).get("issuer") != LOCAL:
        raise HTTPException(status_code=409, detail="Your organisation's single sign-on manages your password")
    user = await _users(request).get(user_id) or {}
    problem = weakness(body.new_password, user.get("email") or "")
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    await _users(request).set_password(user_id, await asyncio.to_thread(hash_password, body.new_password))
    current = (getattr(request.state, "user", None) or {}).get("session_id")
    await _users(request).end_sessions(user_id, keep=current)
    await audit(request, principal, "account.password_changed", user_id)
    return {"changed": True}


@router.post("/api/account/recovery-codes")
async def new_recovery_codes(request: Request, principal: Principal = Depends(get_principal)):
    """Ten new recovery codes (a fresh code needed); the old ones stop working."""
    user_id = _me(request, principal)
    await require_fresh_code(request)
    codes = owner_mod.new_recovery_codes()
    await _users(request).set_recovery_codes(user_id, [owner_mod.recovery_hash(c) for c in codes])
    await audit(request, principal, "account.recovery_codes", user_id)
    return {"recovery_codes": codes}


@router.post("/api/account/sessions/end-others")
async def end_other_sessions(request: Request, principal: Principal = Depends(get_principal)):
    user_id = _me(request, principal)
    current = (getattr(request.state, "user", None) or {}).get("session_id")
    ended = await _users(request).end_sessions(user_id, keep=current)
    await audit(request, principal, "account.sessions_ended", user_id, details={"ended": ended})
    return {"ended": ended}
