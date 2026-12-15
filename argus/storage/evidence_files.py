"""Where evidence files are kept, moving them between the database and object storage, and the sweep (1.206.0).

* :func:`counts`: how many files (and bytes) are in each place.
* :func:`move`: move every file to where ``ARGUS_EVIDENCE_STORE`` says they now belong, in small batches. A file is
  uploaded first and the database changed after, so a move that stops half-way (the worker restarted) loses
  nothing: run it again and it carries on.
* :func:`sweep`: delete objects no file in the database points to any more. Evidence goes when its case, workspace
  or account is deleted; the database forgets it at once, and the objects are deleted straight after. Any that
  couldn't be (the store was down) are found here. An object is left alone for an hour after it was written,
  so a capture still being saved is never swept.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select

from argus.security import vault
from argus.storage.db import Database, EvidenceCaptureRow, EvidenceFileRow
from argus.storage.objects import EvidenceObjects, ObjectDamaged, ObjectStoreError

logger = logging.getLogger("argus.evidence_files")

PREFIX = "evidence/"
GRACE = timedelta(hours=1)
SWEEP_EVERY = 3600.0
BATCH = 25


async def counts(db: Database) -> dict[str, dict[str, int]]:
    async with db.session() as s:
        rows = (await s.execute(
            select(EvidenceFileRow.object_key.is_not(None), func.count(), func.coalesce(func.sum(EvidenceFileRow.size), 0))
            .group_by(EvidenceFileRow.object_key.is_not(None))
        )).all()  # fmt: skip
    out = {"database": {"files": 0, "bytes": 0}, "objects": {"files": 0, "bytes": 0}}
    for in_objects, files, size in rows:
        out["objects" if in_objects else "database"] = {"files": int(files), "bytes": int(size)}
    return out


async def move(db: Database, objects: EvidenceObjects | None, to: str, *, stop: asyncio.Event | None = None,
               batch: int = BATCH) -> dict[str, int]:  # fmt: skip
    """Move every evidence file into ``to`` ("s3" or "database"). Returns what was moved, what is left (a stop
    was asked for), and the files whose object is missing or damaged, which stay where they are."""
    if objects is None:
        raise ValueError("Object storage isn't configured (ARGUS_EVIDENCE_STORE=s3 and the ARGUS_S3_* settings)")
    if to == "s3" and vault.STATE.enabled:
        raise ValueError("While the case vault is set up, evidence stays in the database")
    moved, skipped = 0, set[tuple[str, str]]()
    want_objects = to == "s3"
    while not (stop and stop.is_set()):
        async with db.session() as s:
            query = (select(EvidenceFileRow, EvidenceCaptureRow.workspace_id)
                     .join(EvidenceCaptureRow, EvidenceCaptureRow.id == EvidenceFileRow.capture_id)
                     .where(EvidenceFileRow.object_key.is_(None) if want_objects else EvidenceFileRow.object_key.is_not(None))
                     .order_by(EvidenceFileRow.capture_id, EvidenceFileRow.name))  # fmt: skip
            rows = [(r, ws) for r, ws in (await s.execute(query.limit(batch + len(skipped)))).all()
                    if (r.capture_id, r.name) not in skipped][:batch]  # fmt: skip
        if not rows:
            break
        for row, workspace_id in rows:
            if stop and stop.is_set():
                break
            outcome = await (_upload(db, objects, row, workspace_id) if want_objects else _download(db, objects, row))
            if outcome == "moved":
                moved += 1
            elif outcome == "unreadable":
                skipped.add((row.capture_id, row.name))
    left = (await counts(db))["database" if want_objects else "objects"]["files"] - len(skipped)
    return {"moved": moved, "left": max(0, left), "unreadable": len(skipped)}


async def _upload(db: Database, objects: EvidenceObjects, row: EvidenceFileRow, workspace_id: str) -> str:
    if row.data is None:
        return "unreadable"
    key = objects.new_key(workspace_id, row.capture_id)
    await objects.put(key, row.data)
    try:
        async with db.session() as s, s.begin():
            current = await s.get(EvidenceFileRow, (row.capture_id, row.name))
            taken = current is not None and current.object_key is None
            if taken:
                current.object_key, current.data = key, None  # type: ignore[union-attr]
    except BaseException:
        await objects.delete([key])
        raise
    if not taken:  # deleted, or moved by another worker meanwhile
        await objects.delete([key])
        return "gone"
    return "moved"


async def _download(db: Database, objects: EvidenceObjects, row: EvidenceFileRow) -> str:
    key = row.object_key
    if key is None:
        return "gone"
    try:
        data = await objects.get(key)
    except ObjectDamaged:
        logger.error("An evidence file's object is damaged; it stays in object storage")
        return "unreadable"
    if data is None:
        logger.error("An evidence file's object is missing; its row stays as it is")
        return "unreadable"
    async with db.session() as s, s.begin():
        current = await s.get(EvidenceFileRow, (row.capture_id, row.name))
        if current is None or current.object_key != key:
            return "gone"
        current.object_key, current.data = None, data
    await objects.delete([key])
    return "moved"


async def sweep(db: Database, objects: EvidenceObjects, *, now: datetime | None = None,
                grace: timedelta = GRACE) -> int:  # fmt: skip
    """Delete objects under ``evidence/`` that no file points to and that are older than ``grace``."""
    cutoff = (now or datetime.now(timezone.utc)) - grace
    deleted = 0
    page: list[str] = []

    async def settle() -> int:
        async with db.session() as s:
            known = set((await s.scalars(select(EvidenceFileRow.object_key)
                                         .where(EvidenceFileRow.object_key.in_(page)))).all())  # fmt: skip
        orphans = [k for k in page if k not in known]
        failed = await objects.delete(orphans) if orphans else 0
        page.clear()
        return len(orphans) - failed

    async for item in objects.store.list(PREFIX):
        if item.last_modified < cutoff:
            page.append(item.key)
        if len(page) >= 500:
            deleted += await settle()
    if page:
        deleted += await settle()
    if deleted:
        logger.info("Deleted %d evidence object(s) no longer in the database", deleted)
    return deleted


class Sweeper:
    """The hourly sweep, run by the elected scheduler (one server at a time)."""

    def __init__(self, db: Database, objects: EvidenceObjects):
        self.db, self.objects = db, objects
        self.last: dict[str, Any] = {}

    async def run_forever(self) -> None:
        while True:
            try:
                self.last = {
                    "at": datetime.now(timezone.utc).isoformat(),
                    "deleted": await sweep(self.db, self.objects),
                }
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the store is down: try again next time
                self.last = {"at": datetime.now(timezone.utc).isoformat(), "error": type(exc).__name__}
                logger.warning("The evidence object sweep failed (%s); it runs again in an hour", type(exc).__name__)
            await asyncio.sleep(SWEEP_EVERY)


async def health(db: Database, objects: EvidenceObjects | None, store: str) -> dict[str, str] | None:
    """The owner console's Evidence storage line: None while everything is in the database, as by default."""
    found = await counts(db)
    in_db, in_objects = found["database"]["files"], found["objects"]["files"]
    line = {"name": "Evidence storage"}
    if objects is None:
        if not in_objects:
            return None
        return {**line, "status": "error",
                "detail": f"{in_objects} evidence file(s) are in object storage, which isn't configured",
                "fix": "Set the ARGUS_S3_* settings again so they can be read"}  # fmt: skip
    where = objects.store.describe()
    try:
        await objects.store.check()
    except ObjectStoreError as exc:
        return {**line, "status": "error", "detail": f"Can't use the {where}: {exc}",
                "fix": "Check ARGUS_S3_ENDPOINT, ARGUS_S3_BUCKET and the access key's permissions"}  # fmt: skip
    if store == "s3" and in_db:
        return {**line, "status": "warn", "detail": f"New files go to the {where}; {in_db} older file(s) are still in "
                                                    "the database", "fix": "Move them under Evidence storage"}  # fmt: skip
    if store == "database" and in_objects:
        return {**line, "status": "warn", "detail": f"New files stay in the database; {in_objects} file(s) are still "
                                                    f"in the {where}", "fix": "Move them under Evidence storage"}  # fmt: skip
    return {**line, "status": "ok", "detail": f"{in_objects} file(s) in the {where}, encrypted before upload"}
