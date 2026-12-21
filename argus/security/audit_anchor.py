"""Audit chain anchors (1.248.0): a trusted timestamp on the chain's head, every day.

The audit log is a hash chain (:class:`argus.storage.security_repo.AuditLog`): editing or deleting an entry breaks
every hash after it. Someone with write access to the database could still rewrite the whole chain from the
point they changed, recomputing every hash, and :meth:`AuditLog.verify` would pass. An anchor closes that gap.

Every ``ARGUS_AUDIT_TIMESTAMP_HOURS`` (default 24), when the chain has grown, the head's hash is sent to an RFC 3161
timestamp authority (``ARGUS_AUDIT_TIMESTAMP_URL``, else the evidence one). The authority signs "this hash existed
at this time" with its own key, which Argus doesn't hold. Argus keeps the signed reply (the token) with the entry
it anchors, and records the anchor as an audit entry of its own, so it also reaches exports and SIEM audit streams,
outside this database.

A rewritten chain no longer matches its anchors: :meth:`AuditLog.verify` checks every anchored entry's hash, and
anyone can check a token without Argus::

    openssl ts -reply -in anchor.tsr -text                         # what was stamped, when, by whom
    openssl ts -verify -in anchor.tsr -digest <hash> -CAfile <the authority's CA certificate>

Only the 32-byte hash leaves Argus, never an entry. Anchors are kept for as long as the audit log.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select

from argus.storage.db import AuditAnchorRow, Database

logger = logging.getLogger("argus.audit.anchor")

LOCK = 0x4152_4755_414E_4348  # "ARGUANCH": one replica anchors at a time
FIRST_WAIT = 300.0  # not during start-up
ACTION = "audit.anchor"
MAX_TOKEN = 64 * 1024
_GENERALIZED = re.compile(rb"^(\d{14})(?:\.\d{1,6})?Z$")


def authority_url(settings: Any) -> str | None:
    return settings.audit_timestamp_url or settings.evidence_timestamp_url or None


def stamps(token: bytes, digest_hex: str) -> bool:
    """Whether the token is for this hash (the authority's TSTInfo carries the hash it was sent, verbatim)."""
    try:
        return bytes.fromhex(digest_hex) in token
    except ValueError:
        return False


def stamped_at(token: bytes, digest_hex: str) -> datetime | None:
    """The authority's genTime, the first GeneralizedTime after the stamped hash (as the token says; a full
    check of the authority's signature is ``openssl ts -verify``)."""
    try:
        start = token.index(bytes.fromhex(digest_hex)) + 32
    except ValueError:
        return None
    for at in range(start, min(len(token) - 2, start + 64)):
        size = token[at + 1]
        if token[at] == 0x18 and 15 <= size <= 23:
            match = _GENERALIZED.match(token[at + 2 : at + 2 + size])
            if match:
                return datetime.strptime(match.group(1).decode(), "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    return None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)  # SQLite hands times back without their zone


def view(row: AuditAnchorRow) -> dict[str, Any]:
    return {"id": row.id, "event_id": row.event_id, "hash": row.hash, "authority": row.authority,
            "stamped_at": _aware(row.stamped_at).isoformat() if row.stamped_at else None,
            "created_at": _aware(row.created_at).isoformat(), "token_size": len(row.token)}  # fmt: skip


class AuditAnchors:
    """Takes, keeps and lists anchors. ``stamp`` is the timestamp call (overridden in tests)."""

    def __init__(self, db: Database, audit: Any, settings: Any, stamp: Any = None):
        self.db, self.audit, self.settings = db, audit, settings
        self.stamp = stamp

    async def _stamp(self, digest_hex: str, url: str) -> bytes | None:
        if self.stamp is not None:
            return bytes(await self.stamp(digest_hex, url))
        from argus.evidence.capture import trusted_timestamp

        return await trusted_timestamp(digest_hex, self.settings, url=url)

    async def latest(self) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = (await s.scalars(select(AuditAnchorRow).order_by(AuditAnchorRow.event_id.desc()).limit(1))).first()
        return view(row) if row else None

    async def list(self, *, limit: int = 100, up_to: int | None = None, from_id: int | None = None,
                   tokens: bool = False) -> list[dict[str, Any]]:  # fmt: skip
        """Newest first; ``tokens``: each with its token, base64 (for exports)."""
        stmt = select(AuditAnchorRow).order_by(AuditAnchorRow.event_id.desc()).limit(limit)
        if up_to is not None:
            stmt = stmt.where(AuditAnchorRow.event_id <= up_to)
        if from_id is not None:
            stmt = stmt.where(AuditAnchorRow.event_id >= from_id)
        async with self.db.session() as s:
            rows = (await s.scalars(stmt)).all()
        return [{**view(r), "token": base64.b64encode(r.token).decode()} if tokens else view(r) for r in rows]

    async def token(self, anchor_id: str) -> tuple[dict[str, Any], bytes] | None:
        async with self.db.session() as s:
            row = await s.get(AuditAnchorRow, anchor_id)
        return (view(row), bytes(row.token)) if row else None

    async def _changed_since(self, last: dict[str, Any] | None, head: dict[str, Any]) -> bool:
        """Whether anything but anchors was written after the last anchored entry."""
        if head["id"] == 0:
            return False
        if last is None:
            return True
        after = await self.audit.events(after_id=last["event_id"], limit=3)
        return any(e["action"] != ACTION for e in after)

    async def anchor(self, *, force: bool = False, principal: Any = None) -> dict[str, Any]:
        """Anchor the head now (when it changed since the last anchor, or ``force``): ``{anchored, reason, anchor}``."""
        from argus.api.scheduler import SCHEDULER
        from argus.observability import metrics

        url = authority_url(self.settings)
        if not url:
            return {"anchored": False, "reason": "no timestamp authority is configured", "anchor": None}
        async with self.db.cluster_lock(LOCK):
            head, last = await self.audit.head(), await self.latest()
            if head["id"] == 0 or (last and last["event_id"] == head["id"]):
                return {"anchored": False, "reason": "nothing new since the last anchor", "anchor": last}
            if not force and not await self._changed_since(last, head):
                return {"anchored": False, "reason": "nothing new since the last anchor", "anchor": last}
            try:
                token = await self._stamp(head["hash"], url)
            except Exception as exc:  # noqa: BLE001 - the authority's failure is reported, never raised
                logger.warning("Audit anchor: the timestamp authority failed (%s)", type(exc).__name__)
                token = None
            if not token or len(token) > MAX_TOKEN or not stamps(token, head["hash"]):
                metrics.AUDIT_ANCHOR_FAILURES.inc()
                return {"anchored": False, "reason": "the timestamp authority gave no valid token", "anchor": last}
            row = AuditAnchorRow(id=f"anc_{secrets.token_hex(8)}", event_id=head["id"], hash=head["hash"],
                                 token=token, authority=(urlsplit(url).hostname or "")[:255],
                                 stamped_at=stamped_at(token, head["hash"]), created_at=datetime.now(UTC))  # fmt: skip
            async with self.db.session() as s, s.begin():
                s.add(row)
            anchor = view(row)
        await self.audit.record(principal or SCHEDULER, ACTION, anchor["id"], details={
            "event_id": anchor["event_id"], "hash": anchor["hash"], "authority": anchor["authority"],
            "stamped_at": anchor["stamped_at"]})  # fmt: skip
        metrics.AUDIT_ANCHOR_LAST.set((row.stamped_at or row.created_at).timestamp())
        return {"anchored": True, "reason": None, "anchor": anchor}

    async def run_forever(self) -> None:
        await asyncio.sleep(FIRST_WAIT)
        while True:
            hours = int(self.settings.audit_timestamp_hours or 0)
            if hours > 0 and authority_url(self.settings):
                last = await self.latest()
                due = last is None or datetime.fromisoformat(last["created_at"]) <= datetime.now(UTC) - timedelta(
                    hours=hours
                )
                if due:
                    try:
                        await self.anchor()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("Audit anchor failed")
            await asyncio.sleep(15 * 60)  # checks often, anchors once per period
