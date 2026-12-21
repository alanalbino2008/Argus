"""Cases, their items, and preserved evidence with its chain of custody.

**Who can see a case.** Every member of the workspace, unless the case is *restricted*: then only
its owner and the people listed as members. There is no administrator exception, because a
journalist protecting a source needs the case to be invisible even to colleagues. A restricted
case someone may not open answers "not found", exactly like a case that does not exist. Since
1.241.0 a workspace can allow break-glass: an administrator's read-only access for a few hours,
audited, alerted and told to the case's people (see :mod:`argus.security.case_access`).

**Chain of custody.** Every action on a piece of evidence (captured, viewed, downloaded,
exported, verified) is an entry whose hash covers the previous entry's hash. Altering or
removing any entry breaks every hash after it, which :meth:`verify_custody` detects.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, or_, select

from argus.evidence.capture import Capture, canonical, sha256
from argus.security import vault
from argus.storage.db import (
    CaseItemRow,
    CaseRow,
    CaseScanRow,
    Database,
    EvidenceCaptureRow,
    EvidenceCustodyRow,
    EvidenceFileRow,
)
from argus.storage.objects import EvidenceObjects, ObjectDamaged, ObjectStoreError

GENESIS = "0" * 64
CASE_FIELDS = (
    "title",
    "purpose",
    "summary",
    "status",
    "restricted",
    "members",
    "tags",
    "egress",
    "opsec_mode",
    "authorization",
    "lawful_basis",
)
ITEM_FIELDS = ("title", "body", "data", "occurred_at")


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _case(row: CaseRow) -> dict[str, Any]:
    return {
        "id": row.id, "workspace_id": row.workspace_id, "title": row.title, "purpose": row.purpose,
        "summary": row.summary, "status": row.status, "restricted": bool(row.restricted),
        "members": list(row.members or []), "tags": list(row.tags or []), "egress": row.egress or "",
        "opsec_mode": row.opsec_mode or "standard", "created_by": row.created_by,
        "created_at": _iso(row.created_at), "updated_at": _iso(row.updated_at),
        "legal_hold": bool(row.legal_hold), "legal_hold_note": row.legal_hold_note, "legal_hold_by": row.legal_hold_by,
        "authorization": row.authorization or "", "lawful_basis": row.lawful_basis or "",
    }  # fmt: skip


def _item(row: CaseItemRow) -> dict[str, Any]:
    return {
        "id": row.id, "case_id": row.case_id, "kind": row.kind, "title": row.title, "body": row.body,
        "data": row.data or {}, "occurred_at": _iso(row.occurred_at), "created_by": row.created_by,
        "created_at": _iso(row.created_at), "updated_at": _iso(row.updated_at),
    }  # fmt: skip


def _capture(row: EvidenceCaptureRow) -> dict[str, Any]:
    m = row.manifest or {}
    return {
        "id": row.id, "case_id": row.case_id, "kind": row.kind, "url": row.url, "final_url": m.get("final_url"),
        "title": row.title, "note": row.note, "digest": row.digest, "status": m.get("status"),
        "browser": m.get("browser"), "route": m.get("route"), "files": m.get("files", []), "timestamped": row.timestamp_token is not None,
        "warnings": list(row.warnings or []), "captured_by": row.captured_by, "captured_at": _iso(row.captured_at),
        **({"data_import": m["data_import"]} if m.get("data_import") else {}),
    }  # fmt: skip


def custody_hash(prev: str, seq: int, at: str, by: str, action: str, detail: str, digest: str) -> str:
    return hashlib.sha256("|".join([prev, str(seq), at, by, action, detail, digest]).encode()).hexdigest()


async def link_scan(s: Any, item: CaseItemRow, workspace_id: str) -> None:
    """Record, as plain ids, which scan a case's scan item holds (1.210.0); see :class:`CaseScanRow`."""
    await s.flush()  # the item first: the link refers to it
    await s.execute(delete(CaseScanRow).where(CaseScanRow.item_id == item.id))
    scan = str((item.data or {}).get("investigation_id") or "") if item.kind == "scan" else ""
    if scan:
        s.add(CaseScanRow(item_id=item.id, case_id=item.case_id, workspace_id=workspace_id, investigation_id=scan[:32]))


def visible(case: CaseRow | dict[str, Any], who: str) -> bool:
    get = case.get if isinstance(case, dict) else lambda k: getattr(case, k)
    return not get("restricted") or who == get("created_by") or who in (get("members") or [])


class CaseRepository:
    def __init__(self, db: Database):
        self.db = db
        self.quotas: Any = None  # set at start-up: evidence storage is held to the workspace's quota
        self.objects: EvidenceObjects | None = None  # 1.206.0: set at start-up when object storage is configured
        self.write_objects = False  # ARGUS_EVIDENCE_STORE=s3: new files go there
        self.glass: Any = None  # 1.241.0: set at start-up, the break-glass grants (argus.security.case_access)
        self.file_keys: Any = None  # 1.243.0: set at start-up, per-case keys for evidence files (key_store)

    @property
    def to_objects(self) -> bool:
        """Whether new evidence files go to object storage. Not while a case vault is set up: the vault keeps
        everything in the one database file, encrypted with the investigator's passphrase."""
        return self.write_objects and self.objects is not None and not vault.STATE.enabled

    def _store(self) -> EvidenceObjects:
        if self.objects is None:
            raise ObjectStoreError("This evidence is in object storage, which isn't configured (ARGUS_EVIDENCE_STORE)")
        return self.objects

    async def _read(self, rows: Any) -> dict[Any, bytes | None]:
        """Each row's file, by row: from the database or the object store (None if its object is gone), opened
        with its case's key if it was sealed with one (1.243.0)."""
        keys = [r.object_key for r in rows if r.object_key]
        fetched = await self._store().get_many(keys) if keys else {}
        out: dict[Any, bytes | None] = {}
        for r in rows:
            data = fetched[r.object_key] if r.object_key else r.data
            out[id(r)] = await self.open_file(data) if data is not None else None
        return out

    async def open_file(self, data: bytes) -> bytes:
        """An evidence file as it was added (unchanged unless it was sealed with a case key)."""
        if self.file_keys is None:
            return bytes(data)
        return await self.file_keys.open_file(bytes(data))

    # ------------------------------------------------------------------ cases
    async def create(self, *, workspace_id: str, by: str, **fields: Any) -> dict[str, Any]:
        moment = _now()
        row = CaseRow(id=f"case_{secrets.token_hex(8)}", workspace_id=workspace_id, created_by=by, created_at=moment,
                      updated_at=moment, **{"summary": "", "status": "open", "restricted": False, "members": [],
                                            "tags": [], "egress": "", "opsec_mode": "standard", **fields})  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(row)
        return _case(row)

    async def list_cases(self, *, workspace_id: str, who: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseRow).where(CaseRow.workspace_id == workspace_id)
                                    .order_by(CaseRow.updated_at.desc()))).all()  # fmt: skip
        return await self.as_seen_by(rows, workspace_id=workspace_id, who=who)

    async def as_seen_by(self, rows: Sequence[CaseRow], *, workspace_id: str, who: str) -> list[dict[str, Any]]:
        """These cases as ``who`` sees them, in the same order, with how many items of each kind they hold: the
        restricted ones they aren't on are left out, unless they hold a break-glass grant now (v1 and v2 lists)."""
        hidden = [r.id for r in rows if not visible(r, who)]
        granted = await self._granted(workspace_id, who, hidden)
        cases = [self._as_seen(r, who, granted) for r in rows if visible(r, who) or r.id in granted]
        ids = [c["id"] for c in cases]
        counts: dict[str, dict[str, int]] = {i: {} for i in ids}
        if ids:
            async with self.db.session() as s:
                for case_id, kind, n in (await s.execute(select(CaseItemRow.case_id, CaseItemRow.kind, func.count())
                                                         .where(CaseItemRow.case_id.in_(ids))
                                                         .group_by(CaseItemRow.case_id, CaseItemRow.kind))).all():  # fmt: skip
                    counts[case_id][kind] = n
                for case_id, n in (await s.execute(select(EvidenceCaptureRow.case_id, func.count())
                                                   .where(EvidenceCaptureRow.case_id.in_(ids))
                                                   .group_by(EvidenceCaptureRow.case_id))).all():  # fmt: skip
                    counts[case_id]["evidence"] = n
        return [{**c, "counts": counts[c["id"]]} for c in cases]

    async def get(self, case_id: str, *, workspace_id: str, who: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(CaseRow, case_id)
        if row is None or row.workspace_id != workspace_id:
            return None
        granted = {} if visible(row, who) else await self._granted(workspace_id, who, [row.id])
        if not visible(row, who) and row.id not in granted:
            return None
        return self._as_seen(row, who, granted)

    async def _granted(self, workspace_id: str, who: str, case_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Break-glass grants ``who`` holds now on these (otherwise hidden) cases."""
        if self.glass is None or not case_ids:
            return {}
        return dict(await self.glass.active(workspace_id, who, case_ids))

    @staticmethod
    def _as_seen(row: CaseRow, who: str, granted: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """The case with how ``who`` reaches it: owner, member, workspace (not restricted) or break-glass."""
        case = _case(row)
        if who == row.created_by:
            case["access"] = "owner"
        elif row.restricted and who in (row.members or []):
            case["access"] = "member"
        elif not row.restricted:
            case["access"] = "workspace"
        else:
            case["access"], case["break_glass"] = "break_glass", granted[row.id]
        return case

    async def info(self, case_id: str) -> dict[str, Any] | None:
        """The case without a visibility check: for Argus's own background work, never for a person."""
        async with self.db.session() as s:
            row = await s.get(CaseRow, case_id)
        return _case(row) if row is not None else None

    async def update(self, case_id: str, *, workspace_id: str, who: str, **changes: Any) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseRow, case_id)
            if row is None or row.workspace_id != workspace_id or not visible(row, who):
                return None
            for key, value in changes.items():
                if key in CASE_FIELDS:
                    setattr(row, key, value)
            row.updated_at = _now()
            case = _case(row)
        await self.changed(case_id)
        return case

    async def delete(self, case_id: str, *, workspace_id: str, who: str) -> bool:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseRow, case_id)
            if row is None or row.workspace_id != workspace_id or not visible(row, who):
                return False
            keys = await self._object_keys(s, EvidenceCaptureRow.case_id == case_id)
            await s.delete(row)
        await self.forget_objects(keys)
        return True

    @staticmethod
    async def _object_keys(s: Any, where: Any) -> list[str]:
        return list((await s.scalars(select(EvidenceFileRow.object_key).join(
            EvidenceCaptureRow, EvidenceCaptureRow.id == EvidenceFileRow.capture_id,
        ).where(where, EvidenceFileRow.object_key.is_not(None)))).all())  # fmt: skip

    async def forget_objects(self, keys: list[str]) -> None:
        """Delete the objects of evidence that is gone from the database. Any that can't be deleted now are
        found and deleted by the hourly sweep (:func:`argus.storage.evidence_files.sweep`)."""
        if keys and self.objects is not None:
            await self.objects.delete(keys)

    async def set_legal_hold(
        self, case_id: str, *, workspace_id: str, hold: bool, note: str, by: str
    ) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseRow, case_id)
            if row is None or row.workspace_id != workspace_id:
                return None
            row.legal_hold = hold
            row.legal_hold_note, row.legal_hold_by = (note[:200] or None, by) if hold else (None, None)
            row.updated_at = _now()
            return _case(row)

    async def touch(self, case_id: str) -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseRow, case_id)
            if row is not None:
                row.updated_at = _now()
        await self.changed(case_id)

    async def changed(self, case_id: str) -> None:
        """Tell everyone with the case open that it changed (1.235.0): their page offers to refresh."""
        signals = getattr(self.db, "signals", None)
        if signals is not None:
            await signals.publish("case", {"id": case_id})

    # ------------------------------------------------------------------ items
    async def add_item(self, case_id: str, *, by: str, kind: str, **fields: Any) -> dict[str, Any]:
        moment = _now()
        row = CaseItemRow(id=f"item_{secrets.token_hex(8)}", case_id=case_id, kind=kind, created_by=by,
                          created_at=moment, updated_at=moment,
                          **{"body": "", "data": {}, "occurred_at": None, **fields})  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(row)
            case = await s.get(CaseRow, case_id)
            if case is not None:
                case.updated_at = moment
                await link_scan(s, row, case.workspace_id)
        await self.changed(case_id)
        return _item(row)

    async def items(self, case_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseItemRow).where(CaseItemRow.case_id == case_id)
                                    .order_by(CaseItemRow.created_at))).all()  # fmt: skip
        return [_item(r) for r in rows]

    async def get_item(self, item_id: str, case_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(CaseItemRow, item_id)
        return _item(row) if row and row.case_id == case_id else None

    async def update_item(self, item_id: str, case_id: str, **changes: Any) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseItemRow, item_id)
            if row is None or row.case_id != case_id:
                return None
            for key, value in changes.items():
                if key in ITEM_FIELDS:
                    setattr(row, key, value)
            row.updated_at = _now()
            if row.kind == "scan" and "data" in changes:
                case = await s.get(CaseRow, case_id)
                if case is not None:
                    await link_scan(s, row, case.workspace_id)
            item = _item(row)
        await self.changed(case_id)
        return item

    async def delete_item(self, item_id: str, case_id: str) -> bool:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseItemRow, item_id)
            if row is None or row.case_id != case_id:
                return False
            await s.delete(row)
            # Links pointing at the removed item go with it.
            for link in (await s.scalars(select(CaseItemRow).where(CaseItemRow.case_id == case_id,
                                                                   CaseItemRow.kind == "link"))).all():  # fmt: skip
                if item_id in ((link.data or {}).get("from"), (link.data or {}).get("to")):
                    await s.delete(link)
            case = await s.get(CaseRow, case_id)
            if case is not None:
                case.updated_at = _now()
        await self.changed(case_id)
        return True

    # ------------------------------------------------------------------ evidence
    async def add_capture(
        self, case_id: str, workspace_id: str, capture: Capture, *, by: str, note: str = ""
    ) -> dict[str, Any]:
        if self.quotas is not None:
            size = sum(len(data) for _, data in capture.files.values())
            await self.quotas.check(workspace_id, "evidence_mb", size / (1024 * 1024))
        moment = _now()
        m = capture.manifest
        capture_id = f"ev_{secrets.token_hex(8)}"
        uploaded: dict[str, str] = {}  # file name -> object key
        stored: dict[str, bytes] = {}  # file name -> what is kept: sealed with the case's key when encryption is on
        for name, (_media, data) in capture.files.items():
            stored[name] = await self.file_keys.seal_file(case_id, data) if self.file_keys is not None else data
        if self.to_objects:
            store = self._store()
            try:
                for name in capture.files:
                    key = store.new_key(workspace_id, capture_id)
                    await store.put(key, stored[name])
                    uploaded[name] = key
            except BaseException:
                await store.delete(list(uploaded.values()))
                raise
        row = EvidenceCaptureRow(
            id=capture_id, case_id=case_id, workspace_id=workspace_id,
            kind="web" if m.get("kind") == "web_capture" else "upload", url=m.get("url"),
            title=(m.get("title") or m.get("original_filename") or m.get("url") or "")[:300], note=note[:1000],
            digest=capture.digest, manifest=m, timestamp_token=capture.timestamp_token, warnings=capture.warnings,
            captured_by=by, captured_at=moment,
        )  # fmt: skip
        try:
            async with self.db.session() as s, s.begin():
                s.add(row)
                await s.flush()
                for name, (media, data) in capture.files.items():
                    s.add(EvidenceFileRow(capture_id=row.id, name=name, media_type=media, sha256=sha256(data),
                                          size=len(data), data=None if name in uploaded else stored[name],
                                          object_key=uploaded.get(name)))  # fmt: skip
                await self._custody(s, row, by, "captured", f"{len(capture.files)} file(s), digest {capture.digest}")
                case = await s.get(CaseRow, case_id)
                if case is not None:
                    case.updated_at = moment
        except BaseException:
            await self.forget_objects(list(uploaded.values()))
            raise
        await self.changed(case_id)
        return _capture(row)

    async def captures(self, case_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(EvidenceCaptureRow).where(EvidenceCaptureRow.case_id == case_id)
                                    .order_by(EvidenceCaptureRow.captured_at))).all()  # fmt: skip
        return [_capture(r) for r in rows]

    async def capture(
        self, capture_id: str, *, workspace_id: str, who: str
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """(capture, its case), if ``who`` may see the case."""
        async with self.db.session() as s:
            row = await s.get(EvidenceCaptureRow, capture_id)
            case = await s.get(CaseRow, row.case_id) if row else None
        if row is None or case is None or case.workspace_id != workspace_id:
            return None
        granted = {} if visible(case, who) else await self._granted(workspace_id, who, [case.id])
        if not visible(case, who) and case.id not in granted:
            return None
        return {**_capture(row), "manifest": row.manifest}, self._as_seen(case, who, granted)

    async def file(self, capture_id: str, name: str, *, by: str, action: str) -> tuple[str, bytes] | None:
        async with self.db.session() as s:
            row = await s.get(EvidenceFileRow, (capture_id, name))
        if row is None:
            return None
        data = (await self._read([row]))[id(row)]  # before the custody entry: a file that can't be read wasn't
        if data is None:
            return None
        async with self.db.session() as s, s.begin():
            capture = await s.get(EvidenceCaptureRow, capture_id)
            if capture is None:
                return None
            await self._custody(s, capture, by, action, name)
        return row.media_type, data

    async def timestamp_token(self, capture_id: str) -> bytes | None:
        async with self.db.session() as s:
            row = await s.get(EvidenceCaptureRow, capture_id)
        return row.timestamp_token if row else None

    async def files(self, capture_id: str) -> dict[str, tuple[str, bytes]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(EvidenceFileRow).where(EvidenceFileRow.capture_id == capture_id))).all()
        data = await self._read(rows)
        return {r.name: (r.media_type, found) for r in rows if (found := data[id(r)]) is not None}

    async def image_files(self, capture_ids: list[str]) -> list[tuple[str, str, bytes]]:
        """(capture id, name, data) of the images people added or captured (not Argus's own screenshots).

        For Argus's own reading (photo locations and dates on the map and timeline): not a viewing,
        so nothing is written to the custody log.
        """
        if not capture_ids:
            return []
        async with self.db.session() as s:
            rows = (await s.scalars(select(EvidenceFileRow).where(
                EvidenceFileRow.capture_id.in_(capture_ids), EvidenceFileRow.name != "screenshot.png",
                or_(EvidenceFileRow.media_type.like("image/%"),
                    *(func.lower(EvidenceFileRow.name).like(f"%.{ext}") for ext in ("jpg", "jpeg", "png", "tif", "tiff", "webp")))
            ))).all()  # fmt: skip
        data = await self._read(rows)
        return [(r.capture_id, r.name, found) for r in rows if (found := data[id(r)]) is not None]

    async def log(self, capture_id: str, *, by: str, action: str, detail: str = "") -> None:
        async with self.db.session() as s, s.begin():
            row = await s.get(EvidenceCaptureRow, capture_id)
            if row is not None:
                await self._custody(s, row, by, action, detail)

    async def _custody(self, s: Any, capture: EvidenceCaptureRow, by: str, action: str, detail: str) -> None:
        last = await s.scalar(select(EvidenceCustodyRow).where(EvidenceCustodyRow.capture_id == capture.id)
                              .order_by(EvidenceCustodyRow.seq.desc()).limit(1))  # fmt: skip
        seq = (last.seq + 1) if last else 1
        prev = last.hash if last else GENESIS
        at = _now()
        detail = detail[:500]
        s.add(EvidenceCustodyRow(
            id=f"cus_{secrets.token_hex(8)}", capture_id=capture.id, seq=seq, at=at, by=by[:128], action=action,
            detail=detail, prev_hash=prev,
            hash=custody_hash(prev, seq, _iso(at) or "", by[:128], action, detail, capture.digest),
        ))  # fmt: skip

    async def custody(self, capture_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(EvidenceCustodyRow).where(EvidenceCustodyRow.capture_id == capture_id)
                                    .order_by(EvidenceCustodyRow.seq))).all()  # fmt: skip
        return [{"seq": r.seq, "at": _iso(r.at), "by": r.by, "action": r.action, "detail": r.detail,
                 "prev_hash": r.prev_hash, "hash": r.hash} for r in rows]  # fmt: skip

    async def verify(self, capture_id: str) -> dict[str, Any]:
        """Recompute every file hash, the manifest digest and the custody chain."""
        async with self.db.session() as s:
            row = await s.get(EvidenceCaptureRow, capture_id)
            stored = (await s.scalars(select(EvidenceFileRow).where(EvidenceFileRow.capture_id == capture_id))).all()
        if row is None:
            return {"intact": False, "problems": ["The capture does not exist"]}
        problems = []
        listed = {f["name"]: f["sha256"] for f in (row.manifest or {}).get("files", [])}
        present: dict[str, str] = {}
        for f in stored:
            try:
                data = (await self._read([f]))[id(f)]
            except ObjectDamaged:
                problems.append(f"{f.name} has changed (its stored copy is not the one Argus saved)")
                present[f.name] = ""
                continue
            if data is not None:
                present[f.name] = sha256(data)
        for name, expected in listed.items():
            if name not in present:
                problems.append(f"{name} is missing")
            elif present[name] and present[name] != expected:
                problems.append(f"{name} has changed (its SHA-256 no longer matches the manifest)")
        problems += [f"{name} is not in the manifest" for name in present.keys() - listed.keys()]
        if sha256(canonical(row.manifest or {})) != row.digest:
            problems.append("The manifest no longer matches the recorded digest")
        prev = GENESIS
        for entry in await self.custody(capture_id):
            if entry["prev_hash"] != prev or entry["hash"] != custody_hash(
                prev, entry["seq"], entry["at"], entry["by"], entry["action"], entry["detail"], row.digest
            ):
                problems.append(f"Custody entry {entry['seq']} was altered or removed")
                break
            prev = entry["hash"]
        return {"intact": not problems, "problems": problems, "digest": row.digest, "files": len(present),
                "timestamped": row.timestamp_token is not None}  # fmt: skip
