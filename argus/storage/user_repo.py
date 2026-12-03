"""Users, browser sessions and in-flight OIDC logins."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import delete, func, select
from sqlalchemy.engine import CursorResult

from argus.storage.db import Database, OidcLoginRow, SessionRow, UserIdentityRow, UserRow

SESSION_ID_LENGTH = 16  # the public id of a session: a prefix of its token's SHA-256, never the token
LOCAL = "local"  # the issuer of Argus's own email-and-password accounts


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: datetime | None) -> str | None:
    return _aware(value).isoformat() if value else None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _user(row: UserRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "issuer": row.issuer,
        "subject": row.subject,
        "email": row.email,
        "name": row.name,
        "role": row.role,
        "disabled": bool(row.disabled),
        "created_at": _iso(row.created_at),
        "last_login_at": _iso(row.last_login_at),
        "first_name": row.first_name,
        "last_name": row.last_name,
        "preferred_name": row.preferred_name,
        "has_password": bool(row.password_hash),
        "email_verified": row.email_verified_at is not None,
        "mfa_enrolled": bool(row.totp_sealed),
        "recovery_left": len(row.recovery_hashes or []),
        "details_done": row.details_at is not None,
    }


def _secrets(row: UserRow) -> dict[str, Any]:
    """The sign-in secrets of an account: only for the code that checks them, never for an API response."""
    return {"password_hash": row.password_hash, "totp_sealed": row.totp_sealed,
            "totp_last_counter": row.totp_last_counter, "failed_logins": row.failed_logins,
            "locked_until": _aware(row.locked_until) if row.locked_until else None}  # fmt: skip


class UserRepository:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------ users
    async def upsert_from_login(
        self, *, issuer: str, subject: str, email: str | None, name: str | None, role: str, role_from_idp: bool
    ) -> dict[str, Any]:
        """Create the user on first login; refresh profile (and role, if the IdP owns roles) after that."""
        now = _now()
        async with self.db.session() as s, s.begin():
            row = (
                await s.execute(select(UserRow).where(UserRow.issuer == issuer, UserRow.subject == subject))
            ).scalar_one_or_none()
            if row is None and email:
                # Provisioned over SCIM and never signed in: this first sign-in is that person (Phase 94).
                # Only such records are linked by email, so no existing account can be taken over this way.
                row = (await s.execute(select(UserRow).where(
                    UserRow.issuer == "scim", UserRow.scim_managed.is_(True), UserRow.last_login_at.is_(None),
                    func.lower(UserRow.email) == email.lower()))).scalars().first()  # fmt: skip
                if row is not None:
                    row.issuer, row.subject = issuer, subject
            if row is None:
                row = UserRow(
                    id=f"usr_{secrets.token_hex(8)}", issuer=issuer, subject=subject, email=email, name=name,
                    role=role, disabled=False, created_at=now, last_login_at=now,
                )  # fmt: skip
                s.add(row)
            else:
                row.email, row.name, row.last_login_at = email, name, now
                if role_from_idp:
                    row.role = role
            await s.flush()
            return _user(row)

    async def get(self, user_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(UserRow, user_id)
        return _user(row) if row else None

    async def list_users(self) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.execute(select(UserRow).order_by(UserRow.created_at))).scalars().all()
        return [_user(r) for r in rows]

    async def has_platform_admin(self) -> bool:
        async with self.db.session() as s:
            row = (
                await s.execute(select(UserRow.id).where(UserRow.role == "admin", UserRow.disabled.is_(False)).limit(1))
            ).first()
        return row is not None

    async def find_by_email(self, email: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = (await s.execute(select(UserRow).where(UserRow.email == email.lower()))).scalars().first()
        return _user(row) if row else None

    async def update(self, user_id: str, *, role: str | None = None, disabled: bool | None = None) -> dict | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is None:
                return None
            if role is not None:
                row.role = role
            if disabled is not None:
                row.disabled = disabled
                if disabled:  # signing someone out everywhere is the point of disabling them
                    await s.execute(delete(SessionRow).where(SessionRow.user_id == user_id))
            await s.flush()
            return _user(row)

    # ------------------------------------------------------------------ Argus's own accounts
    async def create_local(self, *, email: str, password_hash: str | None, first_name: str, last_name: str, role: str,
                           verified: bool) -> dict[str, Any] | None:  # fmt: skip
        """A new Argus account (no password: it signs in with Google or Microsoft); None if the email has one."""
        email = email.strip().lower()
        now = _now()
        async with self.db.session() as s, s.begin():
            taken = (
                await s.execute(select(UserRow.id).where(UserRow.issuer == LOCAL, UserRow.subject == email))
            ).first()
            if taken:
                return None
            row = UserRow(
                id=f"usr_{secrets.token_hex(8)}", issuer=LOCAL, subject=email, email=email,
                name=f"{first_name} {last_name}".strip()[:255] or None, role=role, disabled=False, created_at=now,
                password_hash=password_hash, first_name=first_name[:80] or None, last_name=last_name[:80] or None,
                email_verified_at=now if verified else None,
            )  # fmt: skip
            s.add(row)
            await s.flush()
            return _user(row)

    async def find_local(self, email: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """(account, its secrets) for an email-and-password account."""
        async with self.db.session() as s:
            row = (await s.execute(select(UserRow).where(UserRow.issuer == LOCAL,
                                                         UserRow.subject == email.strip().lower()))).scalar_one_or_none()  # fmt: skip
        return (_user(row), _secrets(row)) if row else None

    async def secrets_of(self, user_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(UserRow, user_id)
        return _secrets(row) if row else None

    async def login_failed(self, user_id: str, lock_after: int, lock_for: timedelta) -> bool:
        """Count a wrong password or code; True if the account is now locked."""
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is None:
                return False
            row.failed_logins = (row.failed_logins or 0) + 1
            if row.failed_logins >= lock_after:
                row.failed_logins, row.locked_until = 0, _now() + lock_for
                return True
        return False

    async def login_succeeded(self, user_id: str) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.failed_logins, row.locked_until, row.last_login_at = 0, None, _now()

    async def set_password(self, user_id: str, password_hash: str) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.password_hash, row.failed_logins, row.locked_until = password_hash, 0, None

    async def mark_email_verified(self, user_id: str) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None and row.email_verified_at is None:
                row.email_verified_at = _now()

    async def delete(self, user_id: str) -> bool:
        """Delete an account; its sessions and linked sign-ins go with it."""
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is None:
                return False
            await s.delete(row)
        return True

    async def set_profile(self, user_id: str, *, first_name: str | None = None, last_name: str | None = None,
                          preferred_name: str | None = None) -> dict[str, Any] | None:  # fmt: skip
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is None:
                return None
            if first_name is not None:
                row.first_name = first_name.strip()[:80] or None
            if last_name is not None:
                row.last_name = last_name.strip()[:80] or None
            if preferred_name is not None:
                row.preferred_name = preferred_name.strip()[:80] or None
            full = " ".join(x for x in (row.first_name, row.last_name) if x)
            row.name = full or row.name
            await s.flush()
            return _user(row)

    async def details_confirmed(self, user_id: str) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.details_at = _now()

    async def set_authenticator(self, user_id: str, totp_sealed: str, recovery_hashes: list[str]) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.totp_sealed, row.totp_last_counter = totp_sealed, -1
                row.recovery_hashes, row.mfa_enrolled_at = recovery_hashes, _now()

    async def set_recovery_codes(self, user_id: str, recovery_hashes: list[str]) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.recovery_hashes = recovery_hashes

    async def use_counter(self, user_id: str, counter: int) -> bool:
        """Accept an authenticator code's time step once: a code (even an intercepted one) never works twice."""
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id, with_for_update=True)
            if row is None or counter <= (row.totp_last_counter if row.totp_last_counter is not None else -1):
                return False
            row.totp_last_counter = counter
            return True

    async def use_recovery(self, user_id: str, code_hash: str) -> bool:
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id, with_for_update=True)
            remaining = list(row.recovery_hashes or []) if row else []
            if row is None or code_hash not in remaining:
                return False
            remaining.remove(code_hash)
            row.recovery_hashes = remaining
            return True

    async def reset_authenticator(self, user_id: str) -> None:
        """Break-glass (the command line): the next sign-in sets the authenticator up again."""
        async with self.db.session() as s, s.begin():
            row = await s.get(UserRow, user_id)
            if row is not None:
                row.totp_sealed, row.recovery_hashes, row.mfa_enrolled_at, row.totp_last_counter = None, None, None, -1
            await s.execute(delete(SessionRow).where(SessionRow.user_id == user_id))

    # ------------------------------------------------------------------ sessions
    async def create_session(self, user_id: str, ttl: timedelta, ip: str | None, user_agent: str | None,
                             stage: str = "full") -> str:  # fmt: skip
        token = secrets.token_urlsafe(32)
        now = _now()
        async with self.db.session() as s, s.begin():
            await s.execute(delete(SessionRow).where(SessionRow.expires_at < now))
            s.add(
                SessionRow(
                    token_hash=_digest(token), user_id=user_id, created_at=now, expires_at=now + ttl,
                    last_seen_at=now, ip=ip, user_agent=(user_agent or "")[:256] or None, stage=stage,
                    mfa_at=now if stage == "full" else None,
                )
            )  # fmt: skip
        return token

    async def advance_session(self, token: str, stage: str, ttl: timedelta | None = None) -> str | None:
        """Move a session to its next sign-in stage under a fresh token (the old one stops working: no session
        fixation). Reaching "full" records the code just given."""
        now = _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(SessionRow, _digest(token))
            if row is None or _aware(row.expires_at) <= now:
                return None
            fresh = secrets.token_urlsafe(32)
            s.add(SessionRow(
                token_hash=_digest(fresh), user_id=row.user_id, created_at=now,
                expires_at=now + ttl if ttl else row.expires_at, last_seen_at=now, ip=row.ip,
                user_agent=row.user_agent, stage=stage, mfa_at=now if stage == "full" else None,
            ))  # fmt: skip
            await s.delete(row)
        return fresh

    async def session_secret(self, token: str) -> str | None:
        async with self.db.session() as s:
            row = await s.get(SessionRow, _digest(token))
        return row.pending_sealed if row else None

    async def set_session_secret(self, token: str, sealed: str | None) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(SessionRow, _digest(token))
            if row is not None:
                row.pending_sealed = sealed

    async def mark_mfa(self, token: str) -> None:
        """A code was just given in this session (sensitive changes need one in the last few minutes)."""
        async with self.db.session() as s, s.begin():
            row = await s.get(SessionRow, _digest(token))
            if row is not None:
                row.mfa_at = _now()

    async def resolve_session(self, token: str, idle: timedelta | None = None) -> dict[str, Any] | None:
        """The active, enabled user behind a session cookie, or None. A session unused for ``idle`` has ended."""
        now = _now()
        async with self.db.session() as s, s.begin():
            found = (
                await s.execute(
                    select(SessionRow, UserRow)
                    .join(UserRow, UserRow.id == SessionRow.user_id)
                    .where(SessionRow.token_hash == _digest(token))
                )
            ).first()
            if found is None:
                return None
            session, user = found
            if _aware(session.expires_at) <= now or user.disabled:
                return None
            quiet = now - _aware(session.last_seen_at)
            if idle and quiet > idle:  # walked away from the browser: the session ends (and goes)
                await s.delete(session)
                return None
            # A cheap "last active" (not a write per request), often enough for the idle limit to hold.
            if quiet > min(timedelta(minutes=5), (idle or timedelta(minutes=20)) / 4):
                session.last_seen_at = now
            return {**_user(user), "session_id": session.token_hash[:SESSION_ID_LENGTH], "stage": session.stage or "full",
                    "mfa_at": _iso(session.mfa_at)}  # fmt: skip

    async def delete_session(self, token: str) -> bool:
        async with self.db.session() as s, s.begin():
            result = await s.execute(delete(SessionRow).where(SessionRow.token_hash == _digest(token)))
        return (cast("CursorResult[Any]", result).rowcount or 0) > 0

    async def sessions(self, user_id: str) -> list[dict[str, Any]]:
        """A user's signed-in browsers, most recently active first (ids are a prefix of the token's hash)."""
        now = _now()
        async with self.db.session() as s:
            rows = (await s.scalars(select(SessionRow).where(SessionRow.user_id == user_id, SessionRow.expires_at > now)
                                    .order_by(SessionRow.last_seen_at.desc()))).all()  # fmt: skip
        return [{"id": r.token_hash[:SESSION_ID_LENGTH], "created_at": _aware(r.created_at).isoformat(),
                 "last_seen_at": _aware(r.last_seen_at).isoformat(), "expires_at": _aware(r.expires_at).isoformat(),
                 "ip": r.ip, "user_agent": r.user_agent} for r in rows]  # fmt: skip

    async def end_sessions(self, user_id: str, *, only: str | None = None, keep: str | None = None) -> int:
        """End a user's sessions: one (``only``, a session id), all but one (``keep``), or all."""
        stmt = delete(SessionRow).where(SessionRow.user_id == user_id)
        if only:
            stmt = stmt.where(SessionRow.token_hash.startswith(only, autoescape=True))
        if keep:
            stmt = stmt.where(~SessionRow.token_hash.startswith(keep, autoescape=True))
        async with self.db.session() as s, s.begin():
            result = await s.execute(stmt)
        return cast("CursorResult[Any]", result).rowcount or 0

    async def count_sessions(self, user_id: str) -> int:
        async with self.db.session() as s:
            rows = (await s.execute(select(SessionRow.token_hash).where(SessionRow.user_id == user_id))).all()
        return len(rows)

    # ------------------------------------------------------------------ in-flight OIDC logins
    async def start_login(self, state: str, nonce: str, code_verifier: str, return_to: str, ttl: timedelta,
                          provider: str | None = None) -> None:  # fmt: skip
        now = _now()
        async with self.db.session() as s, s.begin():
            await s.execute(delete(OidcLoginRow).where(OidcLoginRow.expires_at < now))
            s.add(
                OidcLoginRow(
                    state_hash=_digest(state), nonce=nonce, code_verifier=code_verifier, return_to=return_to,
                    expires_at=now + ttl, provider=provider,
                )
            )  # fmt: skip

    async def finish_login(self, state: str) -> dict[str, Any] | None:
        """Atomically consume a login's state: a callback can only be completed once."""
        async with self.db.session() as s, s.begin():
            row = (
                await s.execute(
                    delete(OidcLoginRow)
                    .where(OidcLoginRow.state_hash == _digest(state))
                    .returning(
                        OidcLoginRow.nonce,
                        OidcLoginRow.code_verifier,
                        OidcLoginRow.return_to,
                        OidcLoginRow.expires_at,
                        OidcLoginRow.provider,
                    )
                )
            ).first()
        if row is None or _aware(row.expires_at) <= _now():
            return None
        return {"nonce": row.nonce, "code_verifier": row.code_verifier, "return_to": row.return_to,
                "provider": row.provider}  # fmt: skip

    # ------------------------------------------------------------------ Continue with Google / Microsoft
    async def find_identity(self, provider: str, subject: str) -> dict[str, Any] | None:
        """The Argus account this Google or Microsoft sign-in is linked to."""
        async with self.db.session() as s, s.begin():
            link = (await s.execute(select(UserIdentityRow).where(UserIdentityRow.provider == provider,
                                                                  UserIdentityRow.subject == subject))).scalar_one_or_none()  # fmt: skip
            if link is None:
                return None
            link.last_used_at = _now()
            row = await s.get(UserRow, link.user_id)
            return _user(row) if row else None

    async def link_identity(self, user_id: str, provider: str, subject: str, email: str | None) -> None:
        now = _now()
        async with self.db.session() as s, s.begin():
            s.add(UserIdentityRow(user_id=user_id, provider=provider, subject=subject[:255], email=email,
                                  created_at=now, last_used_at=now))  # fmt: skip

    async def identities(self, user_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.execute(select(UserIdentityRow).where(UserIdentityRow.user_id == user_id)
                                    .order_by(UserIdentityRow.id))).scalars().all()  # fmt: skip
        return [{"provider": r.provider, "email": r.email, "linked_at": _iso(r.created_at),
                 "last_used_at": _iso(r.last_used_at)} for r in rows]  # fmt: skip

    async def unlink_identity(self, user_id: str, provider: str) -> bool:
        async with self.db.session() as s, s.begin():
            result = cast(CursorResult[Any], await s.execute(delete(UserIdentityRow).where(
                UserIdentityRow.user_id == user_id, UserIdentityRow.provider == provider)))  # fmt: skip
        return bool(result.rowcount)


__all__ = ["UserRepository"]
