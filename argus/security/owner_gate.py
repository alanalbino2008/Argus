"""The owner console is invisible to anyone not already signed in to Argus as a platform administrator.

``/owner`` (and every ``/api/owner/...`` call behind it) answers only a browser that carries either the
owner's own session cookie or a short-lived **gate cookie**. A platform administrator signed in to Argus
gets the gate cookie from the account menu ("Owner console"); everyone else is sent to the home page and
gets "not found" from the console's API, so a visitor typing ``/owner`` or ``/admin`` learns nothing.

The gate is a door, not the lock: the console still asks for the owner's password and authenticator code.

The cookie is ``<expiry>.<HMAC-SHA256(expiry)>``. The HMAC key is random, created once and kept in the
database, so every replica accepts a cookie any replica issued, and no secret has to be configured.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any

COOKIE = "argus_owner_gate"
TTL_SECONDS = 15 * 60
STATE_KEY = "owner_gate"


async def _secret(app: Any) -> bytes:
    cached = getattr(app.state, "owner_gate_secret", None)
    if cached:
        return bytes(cached)
    store = app.state.app_state
    record = await store.get(STATE_KEY)
    if not record or not record.get("secret"):
        await store.set(STATE_KEY, {"secret": secrets.token_hex(32)})
        record = await store.get(STATE_KEY)  # another replica may have written first: use what is stored
    secret = bytes.fromhex(record["secret"])
    app.state.owner_gate_secret = secret
    return secret


def _sign(secret: bytes, expiry: int) -> str:
    return hmac.new(secret, f"owner-gate:{expiry}".encode(), hashlib.sha256).hexdigest()


async def issue(app: Any, now: float | None = None) -> tuple[str, int]:
    """A gate cookie value and its lifetime in seconds."""
    expiry = int((now if now is not None else time.time()) + TTL_SECONDS)
    return f"{expiry}.{_sign(await _secret(app), expiry)}", TTL_SECONDS


async def valid(app: Any, value: str | None, now: float | None = None) -> bool:
    if not value or "." not in value or len(value) > 128:
        return False
    expiry_text, _, signature = value.partition(".")
    if not expiry_text.isdigit() or int(expiry_text) < (now if now is not None else time.time()):
        return False
    return hmac.compare_digest(signature, _sign(await _secret(app), int(expiry_text)))
