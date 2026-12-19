"""Customers take their data away, and close their workspace (1.140.0).

**Export.** Everything the workspace holds, in one zip: a JSON Lines file per kind of record (cases, scans and
their findings, evidence records, monitors, alerts, watches, reports, notes, the workspace's audit log...),
evidence files as the files themselves, and the people in it. Secrets are left out: API keys, notification
and audit-stream settings, and sealed secrets. Hashes that prove integrity (the audit and custody chains)
are kept in the export.

**Closing.** The workspace's customer asks to close it: its subscription is cancelled at once (no more
charges), it becomes read-only, and after a waiting time (``ARGUS_CLOSURE_GRACE_DAYS``, 14 days by default)
everything in it is deleted for good. Until then it can be reopened, or exported. Deleted with it: the
sign-in accounts of the people in it who belong to no other workspace.

**Kept**, by law or because it was never the customer's to delete:

* the billing account and its payments (``subscriber_accounts``, ``billing_payments``): tax law needs them,
  and Stripe holds the invoices;
* the workspace's entries in the audit log: the log is hash-chained, and removing entries would break the
  proof that nothing in it was changed;
* the AI usage records (model, tokens, cost, credits): the server's accounts.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import re
import tempfile
import zipfile
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import Table, delete, func, select

from argus import __version__
from argus.storage.db import (
    Base,
    Database,
    EvidenceCaptureRow,
    EvidenceFileRow,
    UserRow,
    WorkspaceMemberRow,
    WorkspaceRow,
)

logger = logging.getLogger("argus.accounts.closure")
LOCK = 0x4152_4755_434C_4F53  # "ARGUCLOS": one replica deletes at a time
POLL_SECONDS = 3600.0
KEPT = {"audit_events", "ai_usage", "paid_lookups"}  # never deleted with a workspace (see above)
NOT_EXPORTED = {
    "api_keys",
    "ws_tickets",
    "audit_streams",
    "notification_channels",
    "notification_deliveries",
    "kg_keys",
    "data_keys",  # 1.243.0: wrapped keys (the files they seal are exported opened)
    "index_pages",
    "index_terms",
}  # fmt: skip (the index is rebuilt from the evidence)
SECRET_COLUMNS = {"sealed", "password_hash", "totp_sealed", "recovery_hashes", "ticket_hash"}
README = """This is everything your Argus workspace "{name}" held on {when}.

data/<kind>.jsonl   one record per line, as JSON (open with any text editor, or jq)
evidence/           evidence files, in a folder per capture
members.json        the people in the workspace and their roles
manifest.json       what is in this file, and how many of each

Left out on purpose: API keys and other secrets (they would only be a risk in a download).
"""


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------- which tables
def _workspace_tables() -> tuple[list[Table], dict[str, tuple[Table, Any, Any]]]:
    """(tables with a ``workspace_id``, {child table: (parent, child column, parent column)}) in an order safe
    to delete in: children before their parents."""
    tables = [t for t in reversed(Base.metadata.sorted_tables) if t.name != "workspaces"]
    owned = [t for t in tables if "workspace_id" in t.c]
    owned_names = {t.name for t in owned}
    children: dict[str, tuple[Table, Any, Any]] = {}
    for t in tables:
        if t.name in owned_names:
            continue
        for fk in t.foreign_keys:
            if fk.column.table.name in owned_names:
                children[t.name] = (fk.column.table, fk.parent, fk.column)
                break
    return [t for t in tables if t.name in owned_names or t.name in children], children


def _rows_stmt(table: Table, workspace_id: str, children: dict[str, tuple[Table, Any, Any]]) -> Any:
    if table.name in children:
        parent, column, parent_column = children[table.name]
        return select(table).where(column.in_(select(parent_column).where(parent.c.workspace_id == workspace_id)))
    return select(table).where(table.c.workspace_id == workspace_id)


def _plain(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"base64": base64.b64encode(bytes(value)).decode()}
    return value


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")[:120] or "file"


# ---------------------------------------------------------------------------- export
async def export(db: Database, workspace: dict[str, Any], members: list[dict[str, Any]],
                 objects: Any = None, open_file: Any = None) -> Path:  # fmt: skip
    """Write the workspace's data to a zip in a temporary file and return its path (the caller deletes it).
    Evidence files kept in object storage (1.206.0) are fetched from ``objects`` and included like the rest;
    files sealed with their case's key (1.243.0) are opened with ``open_file``."""
    tables, children = _workspace_tables()
    handle = tempfile.NamedTemporaryFile(prefix="argus-export-", suffix=".zip", delete=False)  # noqa: SIM115
    handle.close()
    path = Path(handle.name)
    counts: dict[str, int] = {}
    files = 0
    try:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            async with db.session() as s:
                for table in sorted(tables, key=lambda t: t.name):
                    if table.name in NOT_EXPORTED:
                        continue
                    columns = [c.name for c in table.columns if c.name not in SECRET_COLUMNS]
                    lines: list[str] = []
                    result = await s.stream(_rows_stmt(table, workspace["id"], children))
                    async for row in result.mappings():
                        record = {c: row[c] for c in columns}
                        if table.name == "evidence_files":
                            key = record.pop("object_key", None)
                            data = record.pop("data", None)
                            if key and objects is not None:
                                data = await objects.get(key)  # a store that's down fails the export: try later
                            if data is not None and open_file is not None:
                                data = await open_file(bytes(data))
                            if data is not None:
                                name = f"evidence/{_safe(record['capture_id'])}/{_safe(record['name'])}"
                                zf.writestr(name, bytes(data))
                                record["file"] = name
                                files += 1
                        lines.append(json.dumps({k: _plain(v) for k, v in record.items()}, default=str))
                    if lines:
                        zf.writestr(f"data/{table.name}.jsonl", "\n".join(lines) + "\n")
                        counts[table.name] = len(lines)
            when = _now()
            zf.writestr("members.json", json.dumps(members, indent=2, default=str))
            zf.writestr("manifest.json", json.dumps({
                "workspace": {"id": workspace["id"], "name": workspace["name"]}, "exported_at": when.isoformat(),
                "argus_version": __version__, "records": counts, "evidence_files": files,
            }, indent=2))  # fmt: skip
            zf.writestr("README.txt", README.format(name=workspace["name"], when=when.strftime("%d %B %Y")))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    return path


# ---------------------------------------------------------------------------- deletion
async def purge(db: Database, workspace_id: str, *, owner_email: str = "", objects: Any = None) -> dict[str, int]:
    """Delete everything in a workspace, the workspace, and the accounts of people only it had. Idempotent.
    Its evidence files in object storage (1.206.0) are deleted too; any the store refuses now, the hourly sweep
    deletes later."""
    tables, children = _workspace_tables()
    counts: dict[str, int] = {}
    async with db.session() as s:
        keys = list((await s.scalars(select(EvidenceFileRow.object_key).join(
            EvidenceCaptureRow, EvidenceCaptureRow.id == EvidenceFileRow.capture_id,
        ).where(EvidenceCaptureRow.workspace_id == workspace_id, EvidenceFileRow.object_key.is_not(None)))).all())  # fmt: skip
    async with db.session() as s, s.begin():
        members = [u for (u,) in (await s.execute(
            select(WorkspaceMemberRow.user_id).where(WorkspaceMemberRow.workspace_id == workspace_id))).all()]  # fmt: skip
    for table in tables:  # children first
        if table.name in KEPT:
            continue
        if table.name in children:
            parent, column, parent_column = children[table.name]
            if parent.name in KEPT:
                continue
            where = column.in_(select(parent_column).where(parent.c.workspace_id == workspace_id))
        else:
            where = table.c.workspace_id == workspace_id
        async with db.session() as s, s.begin():
            result = await s.execute(delete(table).where(where))
        if result.rowcount:  # type: ignore[attr-defined]
            counts[table.name] = int(result.rowcount)  # type: ignore[attr-defined]
    owner = owner_email.strip().lower()
    removed_users = 0
    async with db.session() as s, s.begin():
        for user_id in members:
            elsewhere = (await s.execute(select(func.count()).select_from(WorkspaceMemberRow)
                                         .where(WorkspaceMemberRow.user_id == user_id))).scalar_one()  # fmt: skip
            user = await s.get(UserRow, user_id)
            if user is None or elsewhere or user.role == "admin" or (owner and (user.email or "").lower() == owner):
                continue
            await s.delete(user)  # its sessions and linked sign-ins go with it
            removed_users += 1
        await s.execute(delete(WorkspaceRow).where(WorkspaceRow.id == workspace_id))
    counts["users"] = removed_users
    if keys and objects is not None:
        await objects.delete(keys)
    return counts


async def legal_holds(db: Database, workspace_id: str) -> list[str]:
    """Titles of the workspace's cases on legal hold (a workspace with one can't be closed)."""
    from argus.storage.db import CaseRow

    async with db.session() as s:
        rows = (await s.execute(select(CaseRow.title).where(CaseRow.workspace_id == workspace_id,
                                                            CaseRow.legal_hold.is_(True)))).all()  # fmt: skip
    return [t for (t,) in rows]


def delete_after(settings: Any) -> datetime:
    return _now() + timedelta(days=int(settings.closure_grace_days))


class Closures:
    """Deletes closed workspaces once their waiting time is over (every hour, one replica at a time)."""

    def __init__(self, app: Any):
        self.app = app

    async def run_once(self, now: datetime | None = None) -> list[str]:
        state = self.app.state
        done = []
        async with state.db.cluster_lock(LOCK):
            for ws in await state.workspaces.due_for_deletion(now):
                counts = await purge(state.db, ws["id"], owner_email=state.settings.owner_email or "",
                                     objects=getattr(state, "evidence_objects", None))  # fmt: skip
                from argus.api.scheduler import SCHEDULER

                await state.audit.record(SCHEDULER, "workspace.deleted", ws["id"],
                                         details={"name": ws["name"], "closed_by": (ws["closing"] or {}).get("by"),
                                                  "records": sum(counts.values())})  # fmt: skip
                logger.info("Closed workspace %s deleted: %s", ws["id"], counts)
                done.append(ws["id"])
        if done:
            from argus.accounts import hosted

            hosted.forget()
        return done

    async def run_forever(self, poll_seconds: float = POLL_SECONDS) -> None:
        import asyncio

        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Deleting closed workspaces failed")
            await asyncio.sleep(poll_seconds)


__all__ = ["Closures", "delete_after", "export", "legal_holds", "purge"]
