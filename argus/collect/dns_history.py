"""DNS history (1.215.0): every DNS answer Argus sees, with when it was first and last seen.

Passive DNS ("what did this name point to last year?", "what else pointed to this address?") usually comes from
paid providers. Argus resolves names all the time: DNS reconnaissance, mail servers, reverse lookups,
lookalike triage. 1.215.0 keeps those answers.

* **Where answers come from.** Modules resolve through :class:`argus.collect.resolver.ObservedResolver`, a dnspython resolver that notes
  each answer (and the CNAME chain before it) when it runs for a workspace: inside a scan, or a brand watch's
  triage. Outside those it notes nothing.
* **Per workspace, per scan.** An answer is recorded for the workspace and the scan that saw it, never pooled
  across workspaces. Reading it applies need-to-know: answers seen only by scans in a restricted case you
  can't open are left out. Deleting a scan deletes what it saw.
* **Looked up, not listed.** Names and values are stored as keyed hashes (the workspace's knowledge-graph lookup
  key) and encrypted text: a lookup by name, by value or by registered domain works, and the table alone doesn't
  say which names a workspace investigated.
* **Batched.** Answers are buffered in memory and written every few seconds, so a scan doesn't wait on the
  database for each one.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import dns.rdatatype
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from argus.collect.resolver import current_source
from argus.core.runctx import current_investigation, current_run, current_workspace
from argus.storage.db import Database, DnsHistoryRow, InvestigationRow

logger = logging.getLogger("argus.dns_history")
TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "CAA", "SRV")
FLUSH_SECONDS = 5.0
MAX_BUFFER = 50_000  # answers held before a write is forced (a flood never grows memory without end)
MAX_ROWS = 500  # records returned by one lookup


# ----------------------------------------------------------------------------- normalising
def clean_name(name: str) -> str:
    return str(name).strip().lower().rstrip(".")


def clean_value(rtype: str, text: str) -> str:
    """One stable spelling per value: addresses compressed, host names lower case without the final dot."""
    text = text.strip()
    if rtype in ("A", "AAAA"):
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return text
    if rtype in ("CNAME", "NS", "PTR"):
        return clean_name(text)
    if rtype == "MX":  # the mail server; its priority isn't kept, so a lookup by host name finds it
        parts = text.split()
        return clean_name(parts[-1]) if parts else ""
    if rtype == "TXT":
        return text
    return text.lower() if rtype in ("SRV", "SOA", "CAA") else text


def _txt(rdata: Any) -> str:
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(strings).decode("utf-8", "replace")
    return str(rdata.to_text()).strip('"')


def zone_of(name: str) -> str:
    """The registered domain a name is under (``www.acme.co.uk`` -> ``acme.co.uk``)."""
    from argus.intel.lookalikes import registrable

    try:
        return registrable(name)
    except ValueError:
        return name


@dataclass
class _Seen:
    first: datetime
    last: datetime
    count: int
    ttl: int
    source: str


# ----------------------------------------------------------------------------- the store
class DnsHistory:
    def __init__(self, db: Database, keys: Any, *, enabled: bool = True, keep_days: int = 365):
        self.db = db
        self.keys = keys  # the knowledge graph (its per-workspace lookup key)
        self.enabled = enabled
        self.keep = timedelta(days=keep_days)
        self.buffer: dict[tuple[str, str, str, str, str], _Seen] = {}
        self._lock = asyncio.Lock()
        self._pruned_at: datetime | None = None

    # -------------------------------------------------------------- recording
    def observe(self, name: str, rtype: str, values: Iterable[str], ttl: int = 0, *, workspace: str | None = None,
                investigation: str | None = None, source: str | None = None) -> int:  # fmt: skip
        """Note answers for the workspace in context (or ``workspace``). Returns how many were noted."""
        if not self.enabled:
            return 0
        ws = workspace or current_workspace.get()
        if not ws or rtype not in TYPES:
            return 0
        inv = investigation if investigation is not None else (current_investigation.get() or "")
        run = current_run.get()
        src = source or current_source.get() or (run.module if run is not None else "argus")
        name = clean_name(name)
        now = datetime.now(UTC)
        noted = 0
        for raw in values:
            value = clean_value(rtype, raw)[:1000]
            if not name or not value:
                continue
            key = (ws, inv, name, rtype, value)
            seen = self.buffer.get(key)
            if seen is None:
                self.buffer[key] = _Seen(now, now, 1, int(ttl), src[:64])
            else:
                seen.last, seen.count, seen.ttl, seen.source = now, seen.count + 1, int(ttl), src[:64]
            noted += 1
        if len(self.buffer) >= MAX_BUFFER:
            asyncio.get_running_loop().create_task(self.flush())
        return noted

    def observe_answer(self, answer: Any) -> None:
        """Every record set in a dnspython answer: the CNAME chain, then the records asked for."""
        response = getattr(answer, "response", None)
        rrsets = list(getattr(response, "answer", None) or []) or [answer.rrset]
        for rrset in rrsets:
            if rrset is None:
                continue
            rtype = dns.rdatatype.to_text(rrset.rdtype)
            values = [_txt(r) if rtype == "TXT" else r.to_text() for r in rrset]
            self.observe(rrset.name.to_text(), rtype, values, int(rrset.ttl or 0))

    async def _hashes(self, workspace: str) -> tuple[bytes, Any]:
        key = await self.keys.key(workspace)
        return key, lambda kind, text: hmac.new(key, f"dns-{kind}\x00{text}".encode(), hashlib.sha256).hexdigest()

    async def flush(self) -> int:
        """Write what was noted since the last flush. Returns how many records were written."""
        async with self._lock:
            pending, self.buffer = self.buffer, {}
            if not pending:
                return 0
            scans = {key[1] for key in pending} - {""}
            if scans:  # a scan deleted since it saw an answer leaves nothing behind
                async with self.db.session() as s:
                    live = set(
                        (await s.scalars(select(InvestigationRow.id).where(InvestigationRow.id.in_(scans)))).all()
                    )
                pending = {key: seen for key, seen in pending.items() if not key[1] or key[1] in live}
            by_workspace: dict[str, list[tuple[tuple[str, str, str, str, str], _Seen]]] = {}
            for key, seen in pending.items():
                by_workspace.setdefault(key[0], []).append((key, seen))
            insert = pg_insert if self.db.dialect == "postgresql" else sqlite_insert
            written = 0
            for ws, items in by_workspace.items():
                _key, digest = await self._hashes(ws)
                rows = [{
                    "id": f"dh_{secrets.token_hex(8)}", "workspace_id": ws, "investigation_id": inv,
                    "name_key": digest("name", name), "value_key": digest("value", value),
                    "zone_key": digest("zone", zone_of(name)), "rtype": rtype, "data": {"name": name, "value": value},
                    "first_seen": seen.first, "last_seen": seen.last, "seen": seen.count, "ttl": seen.ttl,
                    "source": seen.source,
                } for (_ws, inv, name, rtype, value), seen in items]  # fmt: skip
                async with self.db.session() as s, s.begin():
                    for i in range(0, len(rows), 500):
                        stmt = insert(DnsHistoryRow).values(rows[i : i + 500])
                        stmt = stmt.on_conflict_do_update(
                            index_elements=["workspace_id", "investigation_id", "name_key", "rtype", "value_key"],
                            set_={"last_seen": stmt.excluded.last_seen, "ttl": stmt.excluded.ttl,
                                  "source": stmt.excluded.source, "seen": DnsHistoryRow.seen + stmt.excluded.seen},
                        )  # fmt: skip
                        await s.execute(stmt)
                written += len(rows)
            return written

    async def prune(self) -> int:
        """Forget answers seen outside a scan (brand watch triage) longer ago than the retention period."""
        cutoff = datetime.now(UTC) - self.keep
        async with self.db.session() as s, s.begin():
            result = await s.execute(delete(DnsHistoryRow).where(DnsHistoryRow.investigation_id == "",
                                                                 DnsHistoryRow.last_seen < cutoff))  # fmt: skip
        return max(int(getattr(result, "rowcount", 0) or 0), 0)

    async def run_forever(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_SECONDS)
            try:
                await self.flush()
                now = datetime.now(UTC)
                if self._pruned_at is None or now - self._pruned_at > timedelta(days=1):
                    self._pruned_at = now
                    await self.prune()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Writing the DNS history failed")

    async def forget_scan(self, investigation_id: str) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(delete(DnsHistoryRow).where(DnsHistoryRow.investigation_id == investigation_id))

    # -------------------------------------------------------------- reading
    async def lookup(self, workspace: str, hidden: set[str], *, name: str = "", value: str = "",
                     zone: str = "") -> list[dict[str, Any]]:  # fmt: skip
        """What the workspace saw for a name, pointing to a value, or under a registered domain, newest first.

        One record per (name, type, value) with the first and last time any visible scan saw it."""
        await self.flush()
        _key, digest = await self._hashes(workspace)
        if name:
            where = DnsHistoryRow.name_key == digest("name", clean_name(name))
        elif zone:
            where = DnsHistoryRow.zone_key == digest("zone", zone_of(clean_name(zone)))
        else:
            text = value.strip()
            spellings = {clean_value("A", text), clean_name(text), text}  # an address, a host name, or text
            where = DnsHistoryRow.value_key.in_({digest("value", v) for v in spellings if v})
        async with self.db.session() as s:
            rows = (await s.scalars(select(DnsHistoryRow).where(DnsHistoryRow.workspace_id == workspace, where)
                                    .order_by(DnsHistoryRow.last_seen.desc()).limit(MAX_ROWS * 4))).all()  # fmt: skip
        merged: dict[tuple[str, str, str], dict[str, Any]] = {}
        for row in rows:
            if row.investigation_id and row.investigation_id in hidden:
                continue
            data = row.data or {}
            key = (str(data.get("name", "")), row.rtype, str(data.get("value", "")))
            first, last = _utc(row.first_seen), _utc(row.last_seen)
            item = merged.get(key)
            if item is None:
                merged[key] = {"name": key[0], "type": row.rtype, "value": key[2], "first_seen": first,
                               "last_seen": last, "seen": row.seen, "ttl": row.ttl, "sources": {row.source},
                               "scans": {row.investigation_id} - {""}}  # fmt: skip
                continue
            item["first_seen"], item["last_seen"] = min(item["first_seen"], first), max(item["last_seen"], last)
            item["seen"] += row.seen
            item["sources"].add(row.source)
            if row.investigation_id:
                item["scans"].add(row.investigation_id)
        out = sorted(merged.values(), key=lambda r: (r["last_seen"], r["name"]), reverse=True)[:MAX_ROWS]
        return [{**r, "first_seen": r["first_seen"].isoformat(), "last_seen": r["last_seen"].isoformat(),
                 "sources": sorted(r["sources"]), "scans": len(r["scans"])} for r in out]  # fmt: skip

    async def names_under(self, domain: str) -> set[str]:
        """Names under ``domain`` the running scan's workspace saw before (1.222.0: the subdomain finder).

        A scan acts for no one person, so answers seen only by scans in a restricted case are left out, unless
        it is this scan's own. Outside a scan, nothing."""
        workspace, scan = current_workspace.get(), current_investigation.get() or ""
        domain = clean_name(domain)
        if not self.enabled or not workspace or not domain:
            return set()
        from argus.knowledge import access

        hidden = await access.restricted_scans(self.db, workspace) - {scan}
        rows = await self.lookup(workspace, hidden, zone=domain)
        return {r["name"] for r in rows if r["name"].endswith("." + domain)}


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)
