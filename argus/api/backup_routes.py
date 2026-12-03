"""Backups: their status, backing up now, checking a backup, and cancelling a prepared restore.

Only an administrator of the whole installation can use these. Backups are set up in the server's
configuration (``ARGUS_BACKUP_DIR``, ``ARGUS_BACKUP_PASSWORD``) and restored with ``argus backup restore``. Every action is in the audit log; passwords never are.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.api.deps import audit, require_platform_admin
from argus.security.auth import Principal
from argus.storage import backup

router = APIRouter(prefix="/api/backups", tags=["backups"])
ADMIN = Depends(require_platform_admin)


class BackupFile(BaseModel):
    file: str = Field(min_length=1, max_length=2000)
    password: str = Field(min_length=1, max_length=256)


def _problem(exc: backup.BackupError, status: int = 422) -> HTTPException:
    return HTTPException(status_code=status, detail=str(exc))


def _backup_file(raw: str) -> Path:
    path = Path(raw.strip().strip('"')).expanduser()
    if not path.is_absolute() or not path.name.endswith(backup.SUFFIX) or not path.is_file():
        raise HTTPException(
            status_code=422, detail=f"Choose an Argus backup file (a {backup.SUFFIX} file, its full path)"
        )
    return path


@router.get("")
async def backup_status(request: Request, _principal: Principal = ADMIN):
    """Whether backups are set up and working, and the backups in the folder."""
    return await request.app.state.backups.status()


@router.post("/run")
async def backup_run(request: Request, principal: Principal = ADMIN):
    """Make a backup now."""
    service = request.app.state.backups
    if service.running:
        raise HTTPException(status_code=409, detail="A backup is already running")
    try:
        result = await service.run_now("manual")
    except backup.BackupError as exc:
        await audit(request, principal, "backup.created", None, outcome="failure", details={"error": str(exc)})
        raise _problem(exc) from exc
    await audit(request, principal, "backup.created", result["name"], details={"size": result["size"]})
    return await service.status()


@router.post("/check")
async def backup_check(body: BackupFile, request: Request, principal: Principal = ADMIN):
    """Open a backup completely with its password and check every file (nothing is changed)."""
    path = _backup_file(body.file)
    work = backup.sqlite_path(request.app.state.settings.database_url)
    try:
        info = await asyncio.to_thread(backup.check, path, body.password,
                                       work_dir=work.parent if work else Path.home(),
                                       known_revisions=backup.known_revisions())  # fmt: skip
    except backup.BackupError as exc:
        await audit(request, principal, "backup.checked", path.name, outcome="failure", details={"error": str(exc)})
        raise _problem(exc) from exc
    await audit(request, principal, "backup.checked", path.name)
    return {"ok": True, "backup": info}


@router.post("/drill")
async def backup_drill(request: Request, principal: Principal = ADMIN):
    """Restore the newest backup into a scratch folder and prove it works (nothing is changed or kept)."""
    try:
        result = await request.app.state.backups.drill("manual")
    except backup.BackupError as exc:
        await audit(request, principal, "backup.drill", None, outcome="failure", details={"error": str(exc)})
        raise _problem(exc) from exc
    await audit(request, principal, "backup.drill", result["backup"], details={"counts": result["counts"]})
    return await request.app.state.backups.status()


@router.post("/restore/cancel")
async def backup_restore_cancel(request: Request, principal: Principal = ADMIN):
    """Forget a prepared restore that hasn't happened yet."""
    backup.cancel_restore(request.app.state.settings)
    await audit(request, principal, "backup.restore_cancelled", None)
    return await request.app.state.backups.status()
