"""Automatic backups: when they run, where they go, and how they're doing.

* **A server on SQLite**: ``ARGUS_BACKUP_DIR`` and ``ARGUS_BACKUP_PASSWORD`` (plus how often and how
  many to keep). Restoring is ``argus backup restore``.
* **A server on PostgreSQL**: its database provider's backups.

Every run is recorded (when, how big, or what went wrong) so Settings, the owner console and
the owner's alerts can say plainly whether backups are working.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from argus.storage import backup

logger = logging.getLogger("argus.backup")
STATE_KEY = "backups"
CHECK_EVERY = 300  # seconds between "is a backup due?" checks
DRILL_EVERY = timedelta(days=7)  # a restore drill of the newest backup (Phase 97)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class BackupService:
    def __init__(self, settings: Any, app_state: Any, secret_box: Any):
        self.settings, self.state, self.box = settings, app_state, secret_box
        self.running = False
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ configuration
    @property
    def available(self) -> bool:
        return backup.sqlite_path(self.settings.database_url) is not None

    async def _stored(self) -> dict[str, Any]:
        return await self.state.get(STATE_KEY) or {}

    async def config(self) -> dict[str, Any]:
        s = self.settings
        return {"enabled": bool(s.backup_dir and s.backup_password) and self.available, "folder": s.backup_dir,
                "every_hours": s.backup_every_hours, "keep": s.backup_keep, "managed": True}  # fmt: skip

    async def _key(self) -> dict[str, Any] | None:
        if not self.settings.backup_password:
            return None
        if not hasattr(self, "_server_key"):  # derived once per start (it's deliberately slow)
            self._server_key = await asyncio.to_thread(backup.new_key, self.settings.backup_password.get_secret_value())
        return self._server_key

    # ------------------------------------------------------------------ running
    async def run_now(self, reason: str = "manual") -> dict[str, Any]:
        """Make a backup now and record how it went (raises BackupError with a plain reason)."""
        async with self._lock:
            self.running = True
            started = _now()
            try:
                conf = await self.config()
                key = await self._key()
                if not conf["folder"] or key is None:
                    raise backup.BackupError("Backups aren't set up yet: choose a folder and a backup password")
                result = await asyncio.to_thread(backup.create, self.settings, Path(conf["folder"]), key,
                                                 label=reason)  # fmt: skip
                removed = await asyncio.to_thread(backup.prune, Path(conf["folder"]), conf["keep"])
                await self._record(ok=True, at=started, result={**result, "removed": len(removed)})
                return result
            except backup.BackupError as exc:
                await self._record(ok=False, at=started, error=str(exc))
                raise
            except Exception as exc:
                logger.exception("Backup failed")
                await self._record(ok=False, at=started, error=f"Unexpected problem: {type(exc).__name__}")
                raise backup.BackupError(f"The backup failed unexpectedly ({type(exc).__name__}); see the log") from exc
            finally:
                self.running = False

    # ------------------------------------------------------------------ restore drills (Phase 97)
    async def drill(self, reason: str = "scheduled") -> dict[str, Any]:
        """Restore the newest backup into a scratch folder and prove it works; record how it went."""
        import time

        from argus.observability import metrics

        conf = await self.config()
        key = await self._key()
        listing = await asyncio.to_thread(backup.list_backups, Path(conf["folder"])) if conf["folder"] else []
        started = _now()
        try:
            if not listing or key is None:
                raise backup.BackupError("There is no backup to test yet")
            db = backup.sqlite_path(self.settings.database_url)
            result = await asyncio.to_thread(backup.drill, Path(listing[0]["file"]),
                                             work_dir=db.parent if db else Path.home(), backup_key=key)  # fmt: skip
        except backup.BackupError as exc:
            await self._record_drill({"ok": False, "at": started.isoformat(), "reason": reason, "error": str(exc),
                                      "backup": listing[0]["name"] if listing else None})  # fmt: skip
            metrics.BACKUP_DRILL_OK.set(0)
            raise
        await self._record_drill({"ok": True, "at": started.isoformat(), "reason": reason, **result})
        metrics.BACKUP_DRILL_OK.set(1)
        metrics.BACKUP_DRILL_LAST_SUCCESS.set(time.time())
        return result

    async def _record_drill(self, outcome: dict[str, Any]) -> None:
        stored = await self._stored()
        stored["last_drill"] = outcome
        await self.state.set(STATE_KEY, stored)

    async def drill_due(self, now: datetime | None = None) -> bool:
        stored = await self._stored()
        if not stored.get("last_success_at"):
            return False  # nothing to test yet
        last = (stored.get("last_drill") or {}).get("at")
        return not last or (now or _now()) - datetime.fromisoformat(last) >= DRILL_EVERY

    async def _record(self, *, ok: bool, at: datetime, result: dict[str, Any] | None = None,
                      error: str | None = None) -> None:  # fmt: skip
        stored = await self._stored()
        stored["last_attempt_at"] = at.isoformat()
        if ok and result:
            stored.update({"last_success_at": at.isoformat(), "last_error": None, "failures": 0,
                           "last_backup": {k: result.get(k) for k in ("name", "size", "counts", "removed")}})  # fmt: skip
        else:
            stored.update({"last_error": error, "failures": int(stored.get("failures", 0)) + 1})
        await self.state.set(STATE_KEY, stored)

    async def due(self, now: datetime | None = None) -> bool:
        conf = await self.config()
        if not conf["enabled"] or not self.available:
            return False
        stored = await self._stored()
        last = stored.get("last_attempt_at")
        if not last:
            return True
        wait = timedelta(hours=conf["every_hours"])
        if stored.get("last_error"):  # after a failure, try again sooner (a USB drive plugged back in...)
            wait = min(wait, timedelta(hours=1))
        return (now or _now()) - datetime.fromisoformat(last) >= wait

    async def run_forever(self) -> None:
        await asyncio.sleep(60)  # let Argus finish starting first
        while True:
            try:
                if await self.due():
                    await self.run_now("scheduled")
                if await self.drill_due():
                    try:
                        await self.drill("scheduled")
                    except backup.BackupError as exc:
                        logger.error("Backup restore drill failed: %s", exc)
            except asyncio.CancelledError:
                raise
            except backup.BackupError as exc:
                logger.warning("Scheduled backup failed: %s", exc)
            except Exception:
                logger.exception("Backup scheduler failed")
            await asyncio.sleep(CHECK_EVERY)

    # ------------------------------------------------------------------ how it's going
    async def health(self, now: datetime | None = None) -> tuple[str, str]:
        """(ok | warn | error | off, a plain sentence) for Settings, the owner console and alerts."""
        if not self.available:
            return "off", "The database is PostgreSQL: backups are your database provider's (check they're switched on)"
        conf = await self.config()
        if not conf["enabled"]:
            return (
                "warn",
                "Automatic backups are off (ARGUS_BACKUP_DIR, ARGUS_BACKUP_PASSWORD): if the disk fails, cases are lost too",
            )
        stored = await self._stored()
        now = now or _now()
        last_ok = stored.get("last_success_at")
        if stored.get("last_error"):
            return "error", f"The last backup failed: {stored['last_error']}"
        if not last_ok:
            return "warn", "Set up: the first backup runs within a few minutes"
        age = now - datetime.fromisoformat(last_ok)
        if age > timedelta(hours=conf["every_hours"] * 2 + 1):
            return (
                "warn",
                f"No backup for {age.days or round(age.total_seconds() / 3600)} {'days' if age.days else 'hours'}",
            )
        return "ok", f"Last backup {datetime.fromisoformat(last_ok).strftime('%Y-%m-%d %H:%M')} UTC"

    async def status(self) -> dict[str, Any]:
        conf = await self.config()
        stored = await self._stored()
        level, text = await self.health()
        listing = await asyncio.to_thread(backup.list_backups, Path(conf["folder"])) if conf["folder"] else []
        return {
            "available": self.available, **conf, "running": self.running, "health": level, "summary": text,
            "last_success_at": stored.get("last_success_at"), "last_attempt_at": stored.get("last_attempt_at"),
            "last_error": stored.get("last_error"), "last_backup": stored.get("last_backup"),
            "last_drill": stored.get("last_drill"),
            "password_set": bool(self.settings.backup_password),
            "backups": listing[:50], "restore_pending": backup.pending_restore(self.settings),
        }  # fmt: skip
