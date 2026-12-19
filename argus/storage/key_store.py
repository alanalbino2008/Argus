"""Field keys and case keys (1.243.0): loading them at start, turning field encryption on and off, rotating,
re-wrapping, and the pass that rewrites values under the active key.

**At start** every process unwraps the field keys stored in ``data_keys`` with the key service (no passphrase,
no person): the keys exist only in its memory. If the service doesn't answer, Argus waits (its API answers
503 and readiness fails) and keeps trying, rather than run without being able to read what it stored.

**Changing keys without stopping.** A value names the key that sealed it, so every key stays readable while
values move. Rotating makes a new key *pending*; every process loads it within a minute (:data:`REFRESH`),
then the elected process makes it *active*, and new values are written with it. The pass then rewrites, a
batch at a time, every value still under an earlier key, under row locks on PostgreSQL so nothing anyone
saves meanwhile is lost. The earlier key is *retiring* until a sweep finds no value left under it, then
*retired*: still kept, so older backups can be read, until the owner destroys it.

**Re-wrapping** is for the key service's key: when ``ARGUS_KMS_KEY`` (or the service) changes, each field key
is unwrapped with the key it was stored under and wrapped with the new one. No value is rewritten.

**Turning it off** (``ARGUS_FIELD_ENCRYPTION=false`` on the elected process) demotes the active key and the
pass writes every value back as it is. Evidence files stay sealed with their case keys, which stay readable.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, tuple_, type_coerce, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import attributes

from argus.security import keyring, kms, vault
from argus.storage.db import Database, DataKeyRow
from argus.storage.subscriber_repo import AppStateRepository
from argus.storage.vault_store import encrypted_columns

logger = logging.getLogger("argus.field_keys")

REFRESH = 30.0  # every process re-reads the stored keys this often
PROMOTE_AFTER = timedelta(seconds=75)  # a pending key becomes active once every process has had time to load it
MAINTAIN = 60.0  # the elected process checks keys and runs the pass this often
BATCH = 100
SWEEPS = 3  # the pass repeats until a sweep rewrites nothing (values saved meanwhile under an earlier key)
STATE_KEY = "field_keys"


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


class KeyService:
    def __init__(self, db: Database, app_state: AppStateRepository, settings: Any, box: Any, vault_service: Any = None):
        self.db, self.app_state, self.settings, self.box = db, app_state, settings, box
        self.vault_service = vault_service  # its waiting tasks run once the keys are in memory
        self._providers: dict[tuple[str, str], kms.Provider] = {}
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.settings.field_encryption)

    # ------------------------------------------------------------------ providers
    def provider(self, name: str, ref: str) -> kms.Provider:
        cached = self._providers.get((name, ref))
        if cached is None:
            cached = self._providers[(name, ref)] = kms.build(self.settings, self.box, name, ref)
        return cached

    def configured(self) -> kms.Provider:
        name = self.settings.kms_provider
        if name == "local":
            return self.provider("local", "")
        if not self.settings.kms_key:
            raise kms.KeyServiceError(f"ARGUS_KMS_PROVIDER={name} needs ARGUS_KMS_KEY")
        return self.provider(name, self.settings.kms_key)

    async def close(self) -> None:
        for provider in self._providers.values():
            await provider.close()
        self._providers.clear()

    # ------------------------------------------------------------------ loading
    async def load(self) -> None:
        """At start: every stored field key into memory, and (with field encryption on) an active key."""
        keyring.reset()
        keyring.RING.required = self.enabled
        if self.enabled and vault.STATE.enabled:
            raise RuntimeError("ARGUS_FIELD_ENCRYPTION and the case vault can't both be on: the vault already "
                               "encrypts this computer's data with its passphrase")  # fmt: skip
        await self.refresh()
        if self.enabled and not keyring.missing():
            try:
                await self._ensure_active()
            except kms.KeyServiceError as exc:
                keyring.RING.problem = str(exc)
                logger.error("Field encryption: no active key yet (%s)", exc)

    async def _rows(self, purpose: str = "field") -> list[DataKeyRow]:
        async with self.db.session() as s:
            return list((await s.scalars(select(DataKeyRow).where(DataKeyRow.purpose == purpose)
                                         .order_by(DataKeyRow.created_at, DataKeyRow.id))).all())  # fmt: skip

    async def refresh(self) -> None:
        """Re-read the stored field keys: unwrap new ones, forget destroyed ones, follow the active one."""
        was_waiting = keyring.waiting()
        rows = await self._rows()
        ring = keyring.RING
        ring.expected = {r.id for r in rows}
        problems = []
        for row in rows:
            if row.id in ring.keys:
                continue
            try:
                ring.keys[row.id] = await self.provider(row.provider, row.kek).unwrap(row.wrapped, row.id)
            except kms.KeyServiceError as exc:
                problems.append(str(exc))
        for kid in list(ring.keys):
            if kid not in ring.expected:
                del ring.keys[kid]
        active = [r for r in rows if r.state == "active"]
        ring.active = active[0].id if active else None
        ring.case_keys.clear()  # a deleted case's key doesn't stay in memory
        ring.problem = problems[0] if problems else ("" if not keyring.waiting() else ring.problem)
        if problems:
            logger.error("Field encryption: %d key(s) couldn't be unwrapped: %s", len(problems), problems[0])
        if was_waiting and not keyring.waiting() and self.vault_service is not None:
            waiting, self.vault_service.on_unlock = self.vault_service.on_unlock, []
            for callback in waiting:
                await self.vault_service._run(callback)

    async def run_refresh(self) -> None:
        """Every process: keep the keys in memory current (another process may have rotated them)."""
        while True:
            await asyncio.sleep(REFRESH if not keyring.waiting() else 5.0)
            try:
                await self.refresh()
                if self.enabled and keyring.RING.active is None and not keyring.missing():
                    await self._ensure_active()  # the key service didn't answer at start
            except kms.KeyServiceError as exc:
                keyring.RING.problem = str(exc)
            except Exception:
                logger.exception("Field keys: refresh failed")

    async def _add(self, *, state: str, not_before: datetime | None = None) -> DataKeyRow:
        provider = self.configured()
        kid, key = keyring.new_kid(), keyring.new_key()
        wrapped = await provider.wrap(key, kid)
        row = DataKeyRow(id=kid, purpose="field", case_id=None, state=state, provider=provider.name, kek=provider.ref,
                         wrapped=wrapped, created_at=_now(), not_before=not_before)  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(row)
        keyring.RING.keys[kid] = key
        keyring.RING.expected.add(kid)
        return row

    async def _ensure_active(self) -> None:
        async with self._lock:
            rows = await self._rows()
            if any(r.state == "active" for r in rows):
                return
            await self._add(state="active")
            # two processes starting together may both add one: the earliest stays active
            active = [r for r in await self._rows() if r.state == "active"]
            if len(active) > 1:
                async with self.db.session() as s, s.begin():
                    await s.execute(update(DataKeyRow).where(DataKeyRow.id.in_([r.id for r in active[1:]]))
                                    .values(state="retiring"))  # fmt: skip
            await self._record(target=active[0].id, complete=False)
            await self.refresh()

    # ------------------------------------------------------------------ owner actions
    async def rotate(self) -> dict[str, Any]:
        """A new field key, active once every process has loaded it; the pass then moves values onto it."""
        if not self.enabled:
            raise ValueError("Field encryption is off (ARGUS_FIELD_ENCRYPTION)")
        if keyring.waiting():
            raise ValueError("Argus is waiting for its keys: rotate once the key service answers")
        if any(r.state == "pending" for r in await self._rows()):
            raise ValueError("A new key is already waiting to become active")
        row = await self._add(state="pending", not_before=_now() + PROMOTE_AFTER)
        return {"id": row.id, "state": row.state, "active_from": _iso(row.not_before)}

    async def rewrap(self) -> dict[str, int]:
        """Every field key wrapped again with the configured key service's key (no value is rewritten)."""
        provider = self.configured()
        done = skipped = 0
        for row in await self._rows():
            key = keyring.RING.keys.get(row.id)
            if key is None:
                skipped += 1
                continue
            wrapped = await provider.wrap(key, row.id)
            async with self.db.session() as s, s.begin():
                await s.execute(update(DataKeyRow).where(DataKeyRow.id == row.id)
                                .values(provider=provider.name, kek=provider.ref, wrapped=wrapped))  # fmt: skip
            done += 1
        return {"rewrapped": done, "skipped": skipped}

    async def destroy(self, kid: str) -> None:
        """Delete a retired field key, only if no value and no case key still needs it."""
        rows = {r.id: r for r in await self._rows()}
        row = rows.get(kid)
        if row is None:
            raise LookupError("No such key")
        if row.state != "retired":
            raise ValueError("Only a retired key can be destroyed: values may still need this one")
        used = (await self.usage()).get(kid, 0)
        cases = sum(1 for r in await self._rows("case") if r.kek == kid)
        if used or cases:
            raise ValueError(f"{used} value(s) and {cases} case key(s) still need this key: let the pass finish")
        async with self.db.session() as s, s.begin():
            await s.execute(delete(DataKeyRow).where(DataKeyRow.id == kid, DataKeyRow.purpose == "field"))
        keyring.RING.keys.pop(kid, None)
        keyring.RING.expected.discard(kid)

    # ------------------------------------------------------------------ the elected process
    async def run_forever(self) -> None:
        while True:
            try:
                await self.maintain()
            except Exception:
                logger.exception("Field keys: maintenance failed")
            await asyncio.sleep(MAINTAIN)

    async def maintain(self, stop: asyncio.Event | None = None) -> dict[str, Any]:
        """Promote a pending key, follow the setting, re-wrap keys stored under another KEK, run the pass."""
        await self.refresh()
        if vault.STATE.enabled:
            return {"waiting": False}
        if self.enabled and keyring.RING.active is None and not keyring.missing():
            try:
                await self._ensure_active()  # the key service didn't answer before
            except kms.KeyServiceError as exc:
                keyring.RING.problem = str(exc)
        if keyring.waiting():
            return {"waiting": True}
        rows = await self._rows()
        if not rows:
            return {"keys": 0}
        changed = False
        async with self.db.session() as s, s.begin():
            if self.enabled:
                pending = [r for r in rows if r.state == "pending" and (r.not_before is None or
                           (r.not_before if r.not_before.tzinfo else r.not_before.replace(tzinfo=UTC)) <= _now())]  # fmt: skip
                if pending:
                    await s.execute(update(DataKeyRow).where(DataKeyRow.purpose == "field",
                                                             DataKeyRow.state == "active").values(state="retiring"))  # fmt: skip
                    await s.execute(update(DataKeyRow).where(DataKeyRow.id == pending[0].id).values(state="active"))
                    changed = True
            elif any(r.state in ("active", "pending") for r in rows):
                await s.execute(update(DataKeyRow).where(DataKeyRow.purpose == "field",
                                                         DataKeyRow.state.in_(("active", "pending")))
                                .values(state="retiring"))  # fmt: skip
                changed = True
        if changed:
            await self.refresh()
            await self._record(target=keyring.RING.active, complete=False)
        if self.enabled:
            await self._rewrap_moved()
        record = await self.app_state.get(STATE_KEY) or {}
        if record.get("complete") and record.get("target") == keyring.RING.active:
            return {"complete": True}
        return await self.reencrypt(stop)

    async def _rewrap_moved(self) -> None:
        """Keys stored under another KEK than the configured one (``ARGUS_KMS_KEY`` changed): wrapped again."""
        try:
            provider = self.configured()
        except kms.KeyServiceError:
            return
        if any((r.provider, r.kek) != (provider.name, provider.ref) for r in await self._rows()):
            done = await self.rewrap()
            logger.info("Field keys: %d key(s) wrapped with %s", done["rewrapped"], provider.describe())

    async def _record(self, **values: Any) -> None:
        record = await self.app_state.get(STATE_KEY) or {}
        if "target" in values and (values["target"] != record.get("target") or not record.get("since")):
            values["since"] = _now().isoformat()  # when writes moved to this key (or to none)
        await self.app_state.set(STATE_KEY, {**record, **values, "at": _now().isoformat()})

    async def _settled(self) -> bool:
        """Whether every process has followed the current target for long enough that none still writes with an
        earlier key (each re-reads the keys every :data:`REFRESH` seconds)."""
        since = (await self.app_state.get(STATE_KEY) or {}).get("since")
        return isinstance(since, str) and datetime.fromisoformat(since) <= _now() - timedelta(seconds=2 * REFRESH)

    # ------------------------------------------------------------------ the pass
    async def reencrypt(self, stop: asyncio.Event | None = None) -> dict[str, Any]:
        """Rewrite every value not under the active key (or, with no active key, every sealed value as it is),
        sweeping until a sweep finds nothing; then retire the keys no value uses."""
        target = keyring.RING.active
        rewritten, usage, finished = 0, Counter[str](), False
        for _ in range(SWEEPS):
            sweep, usage, stopped = await self._sweep(target, stop)
            rewritten += sweep
            if stopped:
                break
            sweep += await self._rewrap_case_keys(target)
            if sweep == 0:
                finished = True
                break
        if finished and not await self._settled():
            finished = False  # swept clean, but a process may still write with the earlier key: again later
        if finished:
            still = set(usage) | {r.kek for r in await self._rows("case")}
            async with self.db.session() as s, s.begin():
                await s.execute(update(DataKeyRow).where(DataKeyRow.purpose == "field", DataKeyRow.state == "retiring",
                                                         DataKeyRow.id.not_in(still or {""}))
                                .values(state="retired", retired_at=_now()))  # fmt: skip
        await self._record(target=target, complete=finished, rewritten=rewritten,
                           usage={k or "plain": n for k, n in usage.items()})  # fmt: skip
        if rewritten:
            logger.info("Field keys: %d value(s) rewritten under %s", rewritten, target or "no key (decrypted)")
        return {"rewritten": rewritten, "finished": finished, "target": target}

    @staticmethod
    def _columns(model: type, names: list[str]) -> list[Any]:
        return [getattr(model, n).property.columns[0] for n in names]

    async def _sweep(self, target: str | None, stop: asyncio.Event | None) -> tuple[int, Counter[str], bool]:
        rewritten, usage = 0, Counter[str]()
        postgres = self.db.url.get_backend_name() == "postgresql"
        for model, names in encrypted_columns():
            table: Any = model.__table__  # type: ignore[attr-defined]
            pk = list(table.primary_key.columns)
            pk_keys = [model.__mapper__.get_property_by_column(c).key for c in pk]  # type: ignore[attr-defined]
            raw = [
                type_coerce(c, c.type.impl_instance).label(f"_raw{i}")
                for i, c in enumerate(self._columns(model, names))
            ]
            last: list[Any] | None = None
            while True:
                if stop is not None and stop.is_set():
                    return rewritten, usage, True
                async with self.db.session() as s, s.begin():
                    query = select(model, *raw).order_by(*pk).limit(BATCH)
                    if last is not None:
                        query = query.where(tuple_(*pk) > tuple_(*last))
                    if postgres:
                        query = query.with_for_update(of=table)
                    rows = (await s.execute(query)).all()
                    for row in rows:
                        obj = row[0]
                        for name, value in zip(names, row[1:], strict=True):
                            if value is None:
                                continue
                            sealed_by = keyring.key_of(value)
                            usage[sealed_by or ""] += 1
                            if sealed_by != target and not _vault_value(value):
                                attributes.flag_modified(obj, name)
                                rewritten += 1
                    if rows:
                        last = [getattr(rows[-1][0], k) for k in pk_keys]
                if len(rows) < BATCH:
                    break
        return rewritten, usage, False

    async def usage(self) -> Counter[str]:
        """How many stored values each field key seals (without decrypting anything)."""
        usage = Counter[str]()
        for model, names in encrypted_columns():
            table: Any = model.__table__  # type: ignore[attr-defined]
            pk = list(table.primary_key.columns)
            raw = [type_coerce(c, c.type.impl_instance) for c in self._columns(model, names)]
            last: list[Any] | None = None
            while True:
                async with self.db.session() as s:
                    query = select(*pk, *raw).order_by(*pk).limit(BATCH * 5)
                    if last is not None:
                        query = query.where(tuple_(*pk) > tuple_(*last))
                    rows = (await s.execute(query)).all()
                for row in rows:
                    for value in row[len(pk) :]:
                        if value is not None and (kid := keyring.key_of(value)):
                            usage[kid] += 1
                if rows:
                    last = list(rows[-1][: len(pk)])
                if len(rows) < BATCH * 5:
                    break
        return usage

    async def _rewrap_case_keys(self, target: str | None) -> int:
        if target is None:
            return 0  # with encryption off, case keys stay wrapped by the field key they have (kept readable)
        moved = 0
        for row in await self._rows("case"):
            if row.kek == target or row.case_id is None:
                continue
            key = keyring.unwrap_case_key(row.wrapped, row.id, row.case_id, row.kek)
            async with self.db.session() as s, s.begin():
                await s.execute(update(DataKeyRow).where(DataKeyRow.id == row.id, DataKeyRow.kek == row.kek).values(
                    kek=target, wrapped=keyring.wrap_case_key(key, row.id, row.case_id, target)))  # fmt: skip
            moved += 1
        return moved

    # ------------------------------------------------------------------ case keys (evidence files)
    async def _case_key(self, case_id: str, *, create: bool) -> tuple[str, bytes] | None:
        async with self.db.session() as s:
            row = await s.scalar(select(DataKeyRow).where(DataKeyRow.purpose == "case", DataKeyRow.case_id == case_id))
        if row is not None:
            return row.id, self._open_case_row(row)
        if not create:
            return None
        target = keyring.writing_key()
        if target is None:
            return None
        kid, key = keyring.new_case_kid(), keyring.new_key()
        try:
            async with self.db.session() as s, s.begin():
                s.add(DataKeyRow(id=kid, purpose="case", case_id=case_id, state="case", provider="field", kek=target,
                                 wrapped=keyring.wrap_case_key(key, kid, case_id, target), created_at=_now()))  # fmt: skip
        except IntegrityError:  # another capture for the same case made one first
            return await self._case_key(case_id, create=False)
        keyring.remember_case_key(kid, key)
        return kid, key

    def _open_case_row(self, row: DataKeyRow) -> bytes:
        cached = keyring.RING.case_keys.get(row.id)
        if cached is not None:
            return cached
        key = keyring.unwrap_case_key(row.wrapped, row.id, row.case_id or "", row.kek)
        keyring.remember_case_key(row.id, key)
        return key

    async def seal_file(self, case_id: str, data: bytes) -> bytes:
        """An evidence file sealed with its case's key (made on first use); as it is with encryption off."""
        found = await self._case_key(case_id, create=True)
        if found is None:
            return data
        return keyring.seal_file(data, *found)

    async def open_file(self, blob: bytes) -> bytes:
        """An evidence file as it was added. A file sealed with a case key that is gone (its case was deleted)
        raises :class:`keyring.KeysUnavailable`."""
        kid = keyring.file_kid(blob)
        if kid is None or not all(c in "0123456789abcdef" for c in kid):
            return blob
        cached = keyring.RING.case_keys.get(kid)
        if cached is None:
            async with self.db.session() as s:
                row = await s.get(DataKeyRow, kid)
            if row is None or row.purpose != "case":
                raise keyring.KeysUnavailable("This file's case key is gone: its case was deleted")
            cached = self._open_case_row(row)
        return keyring.open_file(blob, cached)

    # ------------------------------------------------------------------ status
    async def status(self) -> dict[str, Any]:
        rows = await self._rows()
        record = await self.app_state.get(STATE_KEY) or {}
        usage = record.get("usage") or {}
        try:
            provider = self.configured().describe()
        except kms.KeyServiceError as exc:
            provider = f"not configured: {exc}"
        async with self.db.session() as s:
            cases = len((await s.scalars(select(DataKeyRow.id).where(DataKeyRow.purpose == "case"))).all())
        return {
            "enabled": self.enabled, "provider": self.settings.kms_provider, "key_service": provider,
            "waiting": keyring.waiting(), "problem": keyring.RING.problem, "case_keys": cases,
            "pass": {"complete": bool(record.get("complete")), "rewritten": record.get("rewritten", 0),
                     "at": record.get("at"), "plain_values": usage.get("plain", 0)},
            "keys": [{"id": r.id, "state": r.state, "provider": r.provider, "kek": r.kek, "in_memory": r.id in
                      keyring.RING.keys, "values": usage.get(r.id, 0), "created_at": _iso(r.created_at),
                      "active_from": _iso(r.not_before) if r.state == "pending" else None,
                      "retired_at": _iso(r.retired_at)} for r in rows],
        }  # fmt: skip


def _vault_value(value: Any) -> bool:
    """A value sealed by the passphrase vault (left alone: the vault and field encryption are never both on)."""
    if isinstance(value, str):
        return value.startswith(vault.TEXT_PREFIX)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[:4]) == vault.BYTES_PREFIX
    return False
