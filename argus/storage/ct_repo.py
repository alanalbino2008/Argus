"""The Certificate Transparency follower's state (1.214.0): the logs it reads, and what it found per brand watch.

A log's position and the findings from the entries read are saved in one transaction, so a crash or a
restart neither skips an entry nor records one twice. Findings get increasing ids, written by one writer at
a time, so a brand watch reading "everything after id N" never misses one committed later.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from argus.collect.ct import LogInfo
from argus.storage.db import BrandWatchRow, CtHitRow, CtLogRow, CtWatchRow, Database

UNSTARTED = -1  # a log first seen when the follower started: it begins at the tree size, not at entry 0
DROPPED = "dropped"  # no longer in the list of logs that take certificates issued now


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Hit:
    watch_id: str
    workspace_id: str
    name: str
    cert_key: str
    issuer: str
    not_before: str
    log_id: str
    entry: int
    logged_at: datetime


def log_view(row: CtLogRow) -> dict[str, Any]:
    return {
        "id": row.id, "name": row.name, "operator": row.operator, "kind": row.kind, "url": row.url,
        "state": row.state, "interval_end": _utc(row.interval_end), "followed": row.followed,
        "position": row.position, "tree_size": row.tree_size, "reached_at": _utc(row.reached_at),
        "covers_from": _utc(row.covers_from), "errors": row.errors, "last_error": row.last_error,
        "wait_until": _utc(row.wait_until), "entries_read": row.entries_read, "added_at": _utc(row.added_at),
    }  # fmt: skip


class CtRepository:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------ logs
    async def logs(self) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CtLogRow).order_by(CtLogRow.operator, CtLogRow.name))).all()
        return [log_view(r) for r in rows]

    async def sync_logs(self, active: list[LogInfo], wanted: set[str], now: datetime) -> dict[str, int]:
        """Record the logs that can take certificates issued now (``active``), reading those in ``wanted``.

        A log seen for the first time starts at entry 0 when it is new to the list and small (a new shard);
        otherwise, as when the follower first starts, it starts where it is now (see ``started``). Logs left
        out of ``wanted`` are kept, unread, so coverage knows a certificate could be there."""
        known = {i.id for i in active}
        added = 0
        async with self.db.session() as s, s.begin():
            rows = {r.id: r for r in (await s.scalars(select(CtLogRow))).all()}
            first_start = not rows
            for info in active:
                row = rows.get(info.id)
                follow = info.id in wanted
                if row is None:
                    s.add(CtLogRow(
                        id=info.id, name=info.name[:200], operator=info.operator[:100], kind=info.kind,
                        url=info.url[:500], state=info.state[:16], interval_end=info.end, followed=follow,
                        position=UNSTARTED if first_start or not follow else 0, tree_size=0, reached_at=None,
                        covers_from=None, errors=0, last_error="", wait_until=None, entries_read=0,
                        added_at=now, updated_at=now,
                    ))  # fmt: skip
                    added += 1
                    continue
                row.name, row.operator, row.kind = info.name[:200], info.operator[:100], info.kind
                row.url, row.state, row.interval_end, row.followed = info.url[:500], info.state[:16], info.end, follow
            dropped = [r for i, r in rows.items() if i not in known and r.state != DROPPED]
            for row in dropped:  # retired, or past its window: no certificate issued now goes there
                row.followed, row.state = False, DROPPED
        return {"active": len(active), "followed": len(wanted & known), "added": added, "dropped": len(dropped)}

    async def started(self, log_id: str, size: int, now: datetime) -> None:
        """A log not read yet: read from here on (entries before now are left to crt.sh's history)."""
        async with self.db.session() as s, s.begin():
            await s.execute(update(CtLogRow).where(CtLogRow.id == log_id, CtLogRow.position <= 0,
                                                   CtLogRow.entries_read == 0).values(
                position=size, tree_size=size, reached_at=now, covers_from=now, errors=0, last_error="",
                wait_until=None, updated_at=now))  # fmt: skip

    async def advance(
        self, log_id: str, *, position: int, tree_size: int, read: int, hits: Iterable[Hit], now: datetime,
        reached_at: datetime | None,
    ) -> int:  # fmt: skip
        """Save the position reached and the findings of the entries read up to it. Returns findings saved."""
        values = [asdict(h) | {"created_at": now} for h in hits]
        async with self.db.session() as s, s.begin():
            saved = 0
            if values:
                insert = pg_insert if self.db.dialect == "postgresql" else sqlite_insert
                for i in range(0, len(values), 500):
                    result = await s.execute(insert(CtHitRow).values(values[i : i + 500]).on_conflict_do_nothing())
                    saved += max(int(getattr(result, "rowcount", 0) or 0), 0)
            changes: dict[str, Any] = {"position": position, "tree_size": tree_size, "errors": 0, "last_error": "",
                                       "wait_until": None, "updated_at": now,
                                       "entries_read": CtLogRow.entries_read + read}  # fmt: skip
            if reached_at is not None:
                changes["reached_at"] = reached_at
            await s.execute(update(CtLogRow).where(CtLogRow.id == log_id).values(**changes))
        return saved

    async def failed(self, log_id: str, message: str, now: datetime, wait_until: datetime | None) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(update(CtLogRow).where(CtLogRow.id == log_id).values(
                errors=CtLogRow.errors + 1, last_error=message[:300], wait_until=wait_until, updated_at=now))  # fmt: skip

    # ------------------------------------------------------------------ brand watches
    async def watches(self, now: datetime) -> list[dict[str, Any]]:
        """Every brand watch (paused ones too, so pausing leaves no gap), with since when it is matched."""
        async with self.db.session() as s, s.begin():
            rows = (await s.scalars(select(BrandWatchRow))).all()
            since = {w: _utc(t) for w, t in (await s.execute(select(CtWatchRow.watch_id, CtWatchRow.since))).all()}
            for row in rows:
                if row.id not in since:
                    s.add(CtWatchRow(watch_id=row.id, since=now))
                    since[row.id] = now
        return [{"id": r.id, "workspace_id": r.workspace_id, "domain": r.domain,
                 "allow": list((r.data or {}).get("allow") or []), "since": since[r.id]} for r in rows]  # fmt: skip

    async def since(self, watch_id: str) -> datetime | None:
        async with self.db.session() as s:
            return _utc(await s.scalar(select(CtWatchRow.since).where(CtWatchRow.watch_id == watch_id)))

    async def hits(self, watch_id: str, after: int, limit: int) -> list[dict[str, Any]]:
        """The watch's findings after id ``after``, oldest first."""
        async with self.db.session() as s:
            rows = (await s.scalars(select(CtHitRow).where(CtHitRow.watch_id == watch_id, CtHitRow.id > after)
                                    .order_by(CtHitRow.id).limit(limit))).all()  # fmt: skip
        return [{"id": r.id, "name": r.name, "issuer": r.issuer, "not_before": r.not_before, "log_id": r.log_id,
                 "entry": r.entry, "logged_at": _utc(r.logged_at)} for r in rows]  # fmt: skip

    async def prune(self, before: datetime) -> int:
        async with self.db.session() as s, s.begin():
            result = await s.execute(delete(CtHitRow).where(CtHitRow.created_at < before))
        return max(int(getattr(result, "rowcount", 0) or 0), 0)
