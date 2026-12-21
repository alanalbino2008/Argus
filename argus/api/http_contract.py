"""HTTP conventions every API client can rely on (1.249.0).

* **Idempotency-Key** (IETF ``draft-ietf-httpapi-idempotency-key-header``) on ``POST`` and ``PATCH``: a client that
  retries a write after a lost answer sends the same key, and gets the first answer back (``Idempotent-Replayed:
  true``) instead of doing it twice. Keys belong to the credential that sent them (a hash of it), last 24 hours,
  and are refused for a different request (422) or while the first is still running (409). Answers of 500 and
  above, 429, and anything larger than 1 MiB aren't kept, so the retry runs again. Routes that hand out secrets
  (API keys, sign-in, the case vault, SSO, user invitations) don't take part: the key is ignored there, so no
  secret is ever stored for replay.
* **ETag and If-None-Match** on ``GET``: every JSON answer carries a strong ETag of its body; asking again with
  ``If-None-Match`` and that ETag gets ``304 Not Modified`` while nothing changed.
* **If-Match** on ``PUT``, ``PATCH`` and ``DELETE``: the write happens only if the resource's ``GET`` still has
  that ETag (otherwise ``412 Precondition Failed`` with the current one), so two people editing the same thing
  can't overwrite each other unknowingly. Checked in this process, one write per resource at a time.
* **Successor and deprecation** headers on v1 routes that v2 replaces: ``Link: <...>; rel="successor-version"``
  always; ``Deprecation`` (RFC 9745) and ``Sunset`` (RFC 8594) once the operator sets ``ARGUS_API_V1_DEPRECATED``
  and ``ARGUS_API_V1_SUNSET``.

Errors from here are problem details (RFC 9457) on v2 paths or when the client accepts
``application/problem+json``, and ``{"detail": ...}`` elsewhere, like every other error.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from email.utils import format_datetime
from typing import Any

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from argus.storage.db import IdempotencyKeyRow

logger = logging.getLogger("argus.api.contract")

KEEP = timedelta(hours=24)
STALE = timedelta(minutes=5)  # a request still "running" after this was lost with its process: retry allowed
MAX_KEPT = 1024 * 1024
MAX_KEY = 255
REPLAYED_HEADERS = {b"content-type", b"location", b"etag", b"argus-api-version", b"link", b"deprecation", b"sunset"}
NO_REPLAY = ("/api/auth", "/api/account", "/api/keys", "/api/vault", "/api/sso", "/api/saml", "/api/users",
             "/api/invitations", "/api/totp", "/api/mfa", "/api/owner/console/recovery")  # fmt: skip
# What a separate front-end (ARGUS_CORS_ORIGINS) may send and read, so the TypeScript client works from a browser:
# the writes it makes, the headers this middleware understands, and the ones it answers with.
CORS_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
CORS_HEADERS = ("Authorization", "X-API-Key", "Content-Type", "X-Argus-Workspace", "X-Argus-Approval",
                "Idempotency-Key", "If-Match", "If-None-Match")  # fmt: skip
CORS_EXPOSED = ("ETag", "Idempotent-Replayed", "Retry-After", "Link", "Deprecation", "Sunset")

SUCCESSORS = {  # v1 route (method, path template) → its v2 replacement
    ("GET", "/api/cases"): "/api/v2/cases",
    ("GET", "/api/investigations"): "/api/v2/investigations",
    ("GET", "/api/knowledge/entity"): "/api/v2/entities",
}
_KEY = re.compile(r'^"?([\x21\x23-\x7e]{1,255})"?$')
_locks: dict[str, asyncio.Lock] = {}


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key == name:
            return str(value.decode("latin-1"))
    return None


def _wants_problem(scope: Scope) -> bool:
    return str(scope.get("path", "")).startswith("/api/v2") or "application/problem+json" in (
        _header(scope, b"accept") or ""
    )


async def _error(scope: Scope, send: Send, status: int, title: str, detail: str,
                 headers: list[tuple[bytes, bytes]] | None = None) -> None:  # fmt: skip
    if _wants_problem(scope):
        body = {"type": "about:blank", "title": title, "status": status, "detail": detail,
                "instance": scope.get("path")}  # fmt: skip
        media = b"application/problem+json"
    else:
        body, media = {"detail": detail}, b"application/json"
    raw = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", media), (b"content-length", str(len(raw)).encode()), *(headers or [])],
        }
    )
    await send({"type": "http.response.body", "body": raw})


def etag_of(body: bytes) -> str:
    return '"' + hashlib.sha256(body).hexdigest()[:40] + '"'


def _tags(value: str) -> list[str]:
    return [t.strip().removeprefix("W/") for t in value.split(",") if t.strip()]


def http_date(day: date) -> str:
    return format_datetime(datetime.combine(day, time(0, 0), tzinfo=UTC), usegmt=True)


def lifecycle_headers(method: str, route_path: str | None, settings: Any) -> list[tuple[bytes, bytes]]:
    successor = SUCCESSORS.get((method, route_path or ""))
    if not successor:
        return []
    out = [(b"link", f'<{successor}>; rel="successor-version"'.encode())]
    deprecated, sunset = settings.api_v1_deprecated, settings.api_v1_sunset
    if deprecated:
        out.append(
            (b"deprecation", f"@{int(datetime.combine(deprecated, time(0, 0), tzinfo=UTC).timestamp())}".encode())
        )
    if sunset:
        out.append((b"sunset", http_date(sunset).encode()))
    return out


class _Captured:
    def __init__(self) -> None:
        self.status = 0
        self.headers: list[tuple[bytes, bytes]] = []
        self.chunks: list[bytes] = []
        self.streamed = False

    @property
    def body(self) -> bytes:
        return b"".join(self.chunks)


async def _run(app: ASGIApp, scope: Scope, receive: Receive, send: Send | None = None) -> _Captured:
    """Run the request, holding its answer back while it is one piece (``captured.streamed`` False: the caller sends
    it). An answer in several pieces (a stream, a download) is passed on to ``send`` as it comes, untouched, when
    ``send`` is given; without it, it is kept whole."""
    captured = _Captured()

    async def capture(message: Message) -> None:
        if message["type"] == "http.response.start":
            captured.status, captured.headers = message["status"], list(message.get("headers") or [])
            media = next((v for k, v in captured.headers if k.lower() == b"content-type"), b"")
            if send is not None and not media.startswith((b"application/json", b"application/problem+json")):
                captured.streamed = True  # not JSON (an event stream, a file): sent on at once, as it comes
                await send(message)
        elif message["type"] == "http.response.body":
            if captured.streamed and send is not None:
                await send(message)
                return
            captured.chunks.append(message.get("body", b""))
            if message.get("more_body"):
                captured.streamed = True
                if send is not None:
                    await send({"type": "http.response.start", "status": captured.status,
                                "headers": captured.headers})  # fmt: skip
                    await send({"type": "http.response.body", "body": captured.body, "more_body": True})
        elif send is not None:
            await send(message)

    await app(scope, receive, capture)
    return captured


async def _send(send: Send, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _without(headers: list[tuple[bytes, bytes]], *names: bytes) -> list[tuple[bytes, bytes]]:
    return [(k, v) for k, v in headers if k.lower() not in names]


class HttpContractMiddleware:
    """Innermost of the app's middleware: it sees request bodies and answers as the routes made them."""

    def __init__(self, app: ASGIApp, settings: Callable[[], Any] | None = None) -> None:
        self.app = app
        self._settings = settings

    def settings(self, scope: Scope) -> Any:
        if self._settings is not None:
            return self._settings()
        return scope["app"].state.settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = str(scope.get("path", ""))
        if scope["type"] != "http" or not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return
        method = scope["method"]
        if method in ("GET", "HEAD"):
            await self._read(scope, receive, send)
        elif method in ("PUT", "PATCH", "DELETE") and _header(scope, b"if-match") is not None:
            await self._conditional_write(scope, receive, send)
        elif method in ("POST", "PATCH") and _header(scope, b"idempotency-key") is not None:
            await self._idempotent(scope, receive, send)
        else:
            await self._plain(scope, receive, send)

    # ------------------------------------------------------------------------ lifecycle headers on any answer
    async def _plain(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def with_lifecycle(message: Message) -> None:
            if message["type"] == "http.response.start":
                route = scope.get("route")
                extra = lifecycle_headers(scope["method"], getattr(route, "path_format", None), self.settings(scope))
                if extra:
                    message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        await self.app(scope, receive, with_lifecycle)

    # ------------------------------------------------------------------------ ETag / If-None-Match
    async def _read(self, scope: Scope, receive: Receive, send: Send) -> None:
        answer = await _run(self.app, scope, receive, send)
        if answer.streamed:
            return  # already on its way, as it was made
        headers = answer.headers
        route = scope.get("route")
        headers = [*headers, *lifecycle_headers(scope["method"], getattr(route, "path_format", None),
                                                self.settings(scope))]  # fmt: skip
        names = {k.lower() for k, _ in headers}
        media = next((v.decode("latin-1") for k, v in headers if k.lower() == b"content-type"), "")
        taggable = (answer.status == 200 and media.startswith("application/json")
                    and b"etag" not in names and b"set-cookie" not in names)  # fmt: skip
        if taggable:
            tag = etag_of(answer.body)
            headers.append((b"etag", tag.encode()))
            wanted = _header(scope, b"if-none-match")
            if wanted and (tag in _tags(wanted) or wanted.strip() == "*"):
                await _send(send, 304, _without(headers, b"content-length", b"content-type"), b"")
                return
        await _send(send, answer.status, headers, answer.body)

    # ------------------------------------------------------------------------ If-Match
    async def _current_tag(self, scope: Scope) -> tuple[int, str | None]:
        probe = {**scope, "method": "GET",
                 "headers": [(k, v) for k, v in scope.get("headers") or []
                             if k not in (b"if-match", b"if-none-match", b"content-length", b"content-type",
                                          b"idempotency-key")]}  # fmt: skip
        sent = False

        async def empty() -> Message:
            nonlocal sent
            if sent:
                await asyncio.Event().wait()  # nothing more will come
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}

        answer = await _run(self.app, probe, empty)
        if answer.status != 200 or answer.streamed:
            return answer.status, None
        return 200, etag_of(answer.body)

    async def _conditional_write(self, scope: Scope, receive: Receive, send: Send) -> None:
        wanted = _header(scope, b"if-match") or ""
        lock = _locks.setdefault(str(scope["path"]), asyncio.Lock())
        async with lock:
            status, tag = await self._current_tag(scope)
            matches = tag is not None and (wanted.strip() == "*" or tag in _tags(wanted))
            if not matches:
                extra = [(b"etag", tag.encode())] if tag else []
                detail = (
                    "The resource doesn't exist"
                    if status == 404
                    else "The resource changed since you read it: read it again, then retry with its new ETag"
                )
                await _error(scope, send, 412, "Precondition Failed", detail, extra)
                return
            await self._plain(scope, receive, send)
        if len(_locks) > 10_000:
            _locks.clear()  # only unlocked entries remain between requests

    # ------------------------------------------------------------------------ Idempotency-Key
    async def _idempotent(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = str(scope["path"])
        credential = _header(scope, b"authorization") or _header(scope, b"x-api-key")
        raw_key = (_header(scope, b"idempotency-key") or "").strip()
        if not credential or any(path == p or path.startswith(p + "/") for p in NO_REPLAY):
            await self._plain(scope, receive, send)  # unauthenticated or secret-issuing: the key is ignored
            return
        match = _KEY.match(raw_key)
        if not match:
            await _error(scope, send, 400, "Bad Request",
                         f"An Idempotency-Key is 1 to {MAX_KEY} printable characters")  # fmt: skip
            return
        # The body is read here (the body limit middleware outside has already capped it) and handed on unchanged.
        chunks: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            chunks.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        body = b"".join(chunks)
        scope_hash = hashlib.sha256(credential.encode()).hexdigest()
        row_id = hashlib.sha256(f"{scope_hash}\n{match.group(1)}".encode()).hexdigest()
        query = scope.get("query_string", b"").decode("latin-1")
        fingerprint = hashlib.sha256(f"{scope['method']} {path}?{query}\n".encode() + body).hexdigest()
        db = scope["app"].state.db
        claimed = await _claim(db, row_id, fingerprint)
        if claimed is not None:
            await self._answer_existing(scope, send, claimed, fingerprint)
            return
        replayed = False

        async def body_once() -> Message:
            nonlocal replayed
            if replayed:
                await asyncio.Event().wait()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        answer: _Captured | None = None
        try:
            answer = await _run(self.app, scope, body_once, send)
        finally:
            keep = (answer is not None and answer.status < 500 and answer.status != 429 and not answer.streamed
                    and len(answer.body) <= MAX_KEPT)  # fmt: skip
            await _finish(db, row_id, answer if keep else None)
        if answer.streamed:
            return
        route = scope.get("route")
        headers = [*answer.headers, *lifecycle_headers(scope["method"], getattr(route, "path_format", None),
                                                       self.settings(scope))]  # fmt: skip
        await _send(send, answer.status, headers, answer.body)

    async def _answer_existing(self, scope: Scope, send: Send, row: dict[str, Any], fingerprint: str) -> None:
        if row["fingerprint"] != fingerprint:
            await _error(scope, send, 422, "Unprocessable Content",
                         "This Idempotency-Key was already used for a different request")  # fmt: skip
            return
        if row["status"] is None:
            await _error(scope, send, 409, "Conflict", "A request with this Idempotency-Key is still being processed",
                         [(b"retry-after", b"1")])  # fmt: skip
            return
        headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in row["headers"]]
        await _send(send, row["status"], [*headers, (b"idempotent-replayed", b"true")], row["body"] or b"")


async def _claim(db: Any, row_id: str, fingerprint: str) -> dict[str, Any] | None:
    """Claims the key for this request (None), or returns what an earlier request with it left."""
    now = datetime.now(UTC)
    async with db.session() as s, s.begin():
        await s.execute(delete(IdempotencyKeyRow).where(IdempotencyKeyRow.created_at < now - KEEP))
        row = await s.get(IdempotencyKeyRow, row_id)
        if row is not None:
            created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
            if row.status is None and created < now - STALE:
                await s.delete(row)  # its request died with its process: this one may run
            else:
                return {"fingerprint": row.fingerprint, "status": row.status, "headers": row.headers or [],
                        "body": row.body}  # fmt: skip
    try:
        async with db.session() as s, s.begin():
            s.add(IdempotencyKeyRow(id=row_id, fingerprint=fingerprint, status=None, headers=[], body=None,
                                    created_at=now))  # fmt: skip
    except IntegrityError:  # another request with the same key got there first
        async with db.session() as s:
            row = await s.get(IdempotencyKeyRow, row_id)
        if row is None:
            return {"fingerprint": fingerprint, "status": None, "headers": [], "body": None}
        return {"fingerprint": row.fingerprint, "status": row.status, "headers": row.headers or [], "body": row.body}
    return None


async def _finish(db: Any, row_id: str, answer: _Captured | None) -> None:
    """Keeps the answer for replay, or releases the key so a retry runs again."""
    try:
        async with db.session() as s, s.begin():
            row = await s.get(IdempotencyKeyRow, row_id)
            if row is None:
                return
            if answer is None:
                await s.delete(row)
                return
            row.status = answer.status
            row.headers = [[k.decode("latin-1"), v.decode("latin-1")] for k, v in answer.headers
                           if k.lower() in REPLAYED_HEADERS]  # fmt: skip
            row.body = answer.body
    except Exception:
        logger.exception("Could not keep the answer for an Idempotency-Key")
