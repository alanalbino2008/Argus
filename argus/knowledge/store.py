"""The workspace knowledge graph (1.208.0): every scan's findings, kept as dated, sourced claims.

v1 keeps each scan's graph to itself. The knowledge graph keeps one graph per workspace, built from all of them:

* an **entity** is one thing (an email address, a domain, a phone number), found by a keyed hash of its normalised
  value. Identifiers are shared across the workspace's scans; names stay per scan (see
  :mod:`argus.knowledge.normalise`);
* a **claim** is what one source said in one scan: that it found the entity (``seen``) or that two are linked
  (``link``, with the link's type). Each records the module that collected it, when, when the fact was true where
  the source said (``valid_from``/``valid_to``: an officer appointed in 2004 and resigned in 2012), the source's
  reliability grade (A-F, as in 1.169.0), the scan's confidence and the source's own details.

Adding a scan is idempotent: each claim has a fingerprint, so adding the same scan twice changes nothing. Deleting
a scan deletes its claims, and entities no other claim mentions go with them.

Values are searched by an HMAC of their normalised form under the workspace's own random key, so a copy of the
database can't be searched by hashing guesses, and the same value means nothing across workspaces.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

import anyio
from sqlalchemy import and_, delete, exists, func, or_, select, true, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from argus.core.graph import IntelligenceGraph
from argus.intel.grading import source_reliability
from argus.knowledge.normalise import normalise, shared, validity
from argus.security.crypto import SecretBox, SecretBoxError
from argus.storage.db import Database, KnowledgeClaimRow, KnowledgeEntityRow, KnowledgeKeyRow

logger = logging.getLogger("argus.knowledge")

Ident = tuple[str, str, str]  # an entity's key in the graph: (type, lookup hash, scope)
THREAD_PLAN = 2000  # entities: a scan larger than this is worked out in a thread
CHUNK = 400  # rows per statement: well under SQLite's and asyncpg's limits on bound values
PLAIN = "plain:"  # a key stored without the encryption key (no ARGUS_ENCRYPTION_KEY): still per workspace


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


def _chunks(items: Sequence[Any], size: int = CHUNK) -> Iterable[Sequence[Any]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


class KnowledgeGraph:
    def __init__(self, db: Database, box: SecretBox | None = None):
        self.db = db
        self.box = box
        self._keys: dict[str, bytes] = {}

    # ------------------------------------------------------------------ keys
    def _seal(self, key: bytes, workspace_id: str) -> str:
        raw = base64.b64encode(key).decode()
        if self.box is not None and self.box.available:
            return self.box.seal({"k": raw}, f"kg-lookup-key:{workspace_id}")
        return PLAIN + raw

    def _open(self, sealed: str, workspace_id: str) -> bytes:
        if sealed.startswith(PLAIN):
            return base64.b64decode(sealed[len(PLAIN) :])
        if self.box is None:
            raise SecretBoxError("the knowledge graph's key is sealed, and no encryption key is configured")
        return base64.b64decode(self.box.open(sealed, f"kg-lookup-key:{workspace_id}")["k"])

    async def key(self, workspace_id: str) -> bytes:
        """The workspace's lookup key, made on first use. Two processes making it at once agree on one."""
        if workspace_id in self._keys:
            return self._keys[workspace_id]
        async with self.db.session() as s, s.begin():
            row = await s.get(KnowledgeKeyRow, workspace_id)
            if row is None:
                await s.execute(self._insert(KnowledgeKeyRow).values(
                    workspace_id=workspace_id, sealed=self._seal(os.urandom(32), workspace_id), created_at=_now(),
                ).on_conflict_do_nothing(index_elements=["workspace_id"]))  # fmt: skip
                row = await s.get(KnowledgeKeyRow, workspace_id, populate_existing=True)
            if row is None:  # pragma: no cover - inserted just above, or by whoever got there first
                raise RuntimeError("The knowledge graph's key could not be made")
            key = self._open(row.sealed, workspace_id)
            plain = row.sealed.startswith(PLAIN)
            if self.box is not None and self.box.available and (plain or self.box.needs_rotation(row.sealed)):
                row.sealed = self._seal(key, workspace_id)  # sealed under an older encryption key, or none
        self._keys[workspace_id] = key
        return key

    @staticmethod
    def hash(key: bytes, entity_type: str, normalised: str) -> str:
        return hmac.new(key, f"{entity_type}\x00{normalised}".encode(), hashlib.sha256).hexdigest()

    def _insert(self, model: type[Any]) -> Any:
        return (pg_insert if self.db.dialect == "postgresql" else sqlite_insert)(model)

    # ------------------------------------------------------------------ adding a scan
    def plan(self, key: bytes, workspace_id: str, investigation_id: str,
             graph: IntelligenceGraph) -> tuple[dict[Ident, dict[str, Any]], list[dict[str, Any]]]:  # fmt: skip
        """What a scan adds, worked out from the scan alone: the entities, by their key in the graph, and the
        claims, which name their entities by that key (``subject``/``object``) until they are written. A claim's
        fingerprint is made from those keys, never from row ids, so it stays the same however often the scan is
        added, and :meth:`check` can recompute it."""
        now = _now()
        wanted: dict[Ident, dict[str, Any]] = {}
        idents: dict[str, Ident] = {}  # the scan's entity id -> its key in the knowledge graph
        for entity in graph.get_all_entities():
            kind = entity.type.value
            value = normalise(kind, entity.value)
            if not value:
                continue
            ident = (kind, self.hash(key, kind, value), "" if shared(kind) else investigation_id)
            idents[entity.id] = ident
            seen = _aware(entity.first_seen) or now
            row = wanted.get(ident)
            if row is None:
                wanted[ident] = {"id": _new_id("ke"), "workspace_id": workspace_id, "type": kind, "lookup": ident[1],
                                 "scope": ident[2], "value": value, "label": (entity.label or entity.value)[:2048],
                                 "first_seen": seen, "last_seen": seen}  # fmt: skip
            else:
                row["first_seen"], row["last_seen"] = min(row["first_seen"], seen), max(row["last_seen"], seen)

        claims: dict[str, dict[str, Any]] = {}  # by fingerprint: the same fact twice in one scan is one claim

        def claim(kind: str, predicate: str, subject: Ident, obj: Ident | None, module: str, when: datetime,
                  metadata: dict[str, Any], confidence: float, extra: dict[str, Any]) -> None:  # fmt: skip
            began, ended = validity(metadata)
            parts = (workspace_id, investigation_id, kind, predicate, *subject, *(obj or ("", "", "")), module)
            fingerprint = hashlib.sha256("|".join(parts).encode()).hexdigest()
            claims.setdefault(fingerprint, {
                "id": _new_id("kc"), "workspace_id": workspace_id, "subject": subject, "kind": kind,
                "predicate": predicate[:64], "object": obj, "investigation_id": investigation_id,
                "source_module": module[:64], "retrieved_at": when, "valid_from": began, "valid_to": ended,
                "reliability": source_reliability({"source": module})[0], "credibility": "", "confidence": confidence,
                "data": {"metadata": metadata, **extra}, "fingerprint": fingerprint, "created_at": now})  # fmt: skip

        modules: dict[str, str] = {}
        for entity in graph.get_all_entities():
            if (found := idents.get(entity.id)) is None:
                continue
            modules[entity.id] = entity.source_module
            claim("seen", "seen", found, None, entity.source_module, _aware(entity.first_seen) or now,
                  dict(entity.metadata or {}), entity.confidence, {"label": entity.label, "depth": entity.depth})  # fmt: skip
        for relation in graph.get_all_relations():
            a, b = idents.get(relation.source_id), idents.get(relation.target_id)
            if a is None or b is None:
                continue
            # A link is the work of whichever module found the entity it leads to.
            module = str((relation.metadata or {}).get("source_module") or modules.get(relation.target_id) or "core")
            claim("link", relation.type.value, a, b, module, _aware(relation.discovered_at) or now,
                  dict(relation.metadata or {}), relation.confidence, {"label": relation.label})  # fmt: skip
        return wanted, list(claims.values())

    async def _plan(self, workspace_id: str, investigation_id: str,
                    graph: IntelligenceGraph) -> tuple[dict[Ident, dict[str, Any]], list[dict[str, Any]]]:  # fmt: skip
        key = await self.key(workspace_id)
        if graph.node_count > THREAD_PLAN:  # a large scan is worked out off the event loop
            return await anyio.to_thread.run_sync(self.plan, key, workspace_id, investigation_id, graph)
        return self.plan(key, workspace_id, investigation_id, graph)

    async def ingest(self, workspace_id: str, investigation_id: str, graph: IntelligenceGraph) -> dict[str, int]:
        """Add a finished scan's findings. Returns how many entities it mentions, how many were new to the
        workspace, and how many claims were added (0 when the scan was added before)."""
        return await self._write(workspace_id, *await self._plan(workspace_id, investigation_id, graph))

    async def _write(self, workspace_id: str, wanted: dict[Ident, dict[str, Any]],
                     claims: list[dict[str, Any]]) -> dict[str, int]:  # fmt: skip
        ids, new = await self._entities(workspace_id, list(wanted.values()))
        rows = []
        for c in claims:
            subject, obj = ids.get(c["subject"]), ids.get(c["object"]) if c["object"] else None
            if subject is None or (c["object"] and obj is None):  # pragma: no cover - entity deleted meanwhile
                continue
            rows.append({k: v for k, v in c.items() if k not in ("subject", "object")}
                        | {"subject_id": subject, "object_id": obj})  # fmt: skip
        added = 0
        async with self.db.session() as s, s.begin():
            for part in _chunks(rows):
                result = await s.execute(
                    self._insert(KnowledgeClaimRow).values(list(part))
                    .on_conflict_do_nothing(index_elements=["fingerprint"]).returning(KnowledgeClaimRow.id)
                )  # fmt: skip
                added += len(result.all())
        return {"entities": len(ids), "new_entities": new, "claims": added}

    async def _present(self, investigation_id: str) -> set[str]:
        async with self.db.session() as s:
            return set((await s.scalars(select(KnowledgeClaimRow.fingerprint).where(
                KnowledgeClaimRow.investigation_id == investigation_id))).all())  # fmt: skip

    async def check(self, workspace_id: str, investigation_id: str, graph: IntelligenceGraph) -> dict[str, int]:
        """Whether the graph holds every claim this scan should have given it: {expected, present, missing}."""
        _, claims = await self._plan(workspace_id, investigation_id, graph)
        expected = {c["fingerprint"] for c in claims}
        present = expected & await self._present(investigation_id)
        return {"expected": len(expected), "present": len(present), "missing": len(expected) - len(present)}

    async def reconcile(self, workspace_id: str, investigation_id: str, graph: IntelligenceGraph) -> dict[str, int]:
        """Check a scan against the graph, add whatever is missing, and check again (the backfill, 1.209.0):
        {expected, missing_before, added, missing}. A scan that's complete is only read."""
        wanted, claims = await self._plan(workspace_id, investigation_id, graph)
        expected = {c["fingerprint"] for c in claims}
        before = len(expected - await self._present(investigation_id))
        if not before:
            return {"expected": len(expected), "missing_before": 0, "added": 0, "missing": 0}
        written = await self._write(workspace_id, wanted, claims)
        after = len(expected - await self._present(investigation_id))
        return {"expected": len(expected), "missing_before": before, "added": written["claims"], "missing": after}

    async def _entities(self, workspace_id: str, rows: list[dict[str, Any]]) -> tuple[dict[Ident, str], int]:
        """Add the entities not yet in the workspace and widen the first/last seen of those that are. Returns
        {(type, lookup, scope): id} and how many were added."""
        ids: dict[Ident, str] = {}
        new = 0
        async with self.db.session() as s, s.begin():
            for part in _chunks(rows):
                result = await s.execute(
                    self._insert(KnowledgeEntityRow).values(list(part))
                    .on_conflict_do_nothing(index_elements=["workspace_id", "type", "lookup", "scope"])
                    .returning(KnowledgeEntityRow.id)
                )  # fmt: skip
                new += len(result.all())
                lookups = {r["lookup"] for r in part}
                found = (await s.execute(
                    select(KnowledgeEntityRow.id, KnowledgeEntityRow.type, KnowledgeEntityRow.lookup,
                           KnowledgeEntityRow.scope, KnowledgeEntityRow.first_seen, KnowledgeEntityRow.last_seen)
                    .where(KnowledgeEntityRow.workspace_id == workspace_id, KnowledgeEntityRow.lookup.in_(lookups))
                )).all()  # fmt: skip
                existing = {(f.type, f.lookup, f.scope): f for f in found}
                for row in part:
                    have = existing.get((row["type"], row["lookup"], row["scope"]))
                    if have is None:  # pragma: no cover - just inserted, or by a concurrent writer
                        continue
                    ids[(row["type"], row["lookup"], row["scope"])] = have.id
                    first, last = _aware(have.first_seen), _aware(have.last_seen)
                    if first and last and (row["first_seen"] < first or row["last_seen"] > last):
                        await s.execute(update(KnowledgeEntityRow).where(KnowledgeEntityRow.id == have.id).values(
                            first_seen=min(first, row["first_seen"]), last_seen=max(last, row["last_seen"])))  # fmt: skip
        return ids, new

    # ------------------------------------------------------------------ deleting a scan
    async def forget(self, investigation_id: str) -> int:
        """Delete a scan's claims, and every entity no other claim mentions. Returns how many entities went."""
        async with self.db.session() as s, s.begin():
            return await self.forget_in(s, investigation_id)

    @staticmethod
    async def forget_in(s: Any, investigation_id: str) -> int:
        """:meth:`forget` inside the caller's transaction (deleting the scan itself)."""
        claim = KnowledgeClaimRow
        touched = {i for pair in (await s.execute(select(claim.subject_id, claim.object_id)
                                                  .where(claim.investigation_id == investigation_id))).all()
                   for i in pair if i}  # fmt: skip
        await s.execute(delete(claim).where(claim.investigation_id == investigation_id))
        gone = 0
        for part in _chunks(sorted(touched)):
            mentioned = exists().where(
                or_(claim.subject_id == KnowledgeEntityRow.id, claim.object_id == KnowledgeEntityRow.id)
            )
            result = await s.execute(delete(KnowledgeEntityRow).where(KnowledgeEntityRow.id.in_(part), ~mentioned))
            gone += result.rowcount or 0
        return gone

    # ------------------------------------------------------------------ reading
    async def find(self, workspace_id: str, entity_type: str, value: str) -> list[dict[str, Any]]:
        """The entities with this value (one for an identifier; one per scan for a name), each with its claims."""
        normalised = normalise(entity_type, value)
        if not normalised:
            return []
        lookup = self.hash(await self.key(workspace_id), entity_type, normalised)
        async with self.db.session() as s:
            rows = (await s.scalars(select(KnowledgeEntityRow).where(
                KnowledgeEntityRow.workspace_id == workspace_id, KnowledgeEntityRow.type == entity_type,
                KnowledgeEntityRow.lookup == lookup))).all()  # fmt: skip
            out = []
            for row in rows:
                claims = (await s.scalars(select(KnowledgeClaimRow).where(
                    or_(KnowledgeClaimRow.subject_id == row.id, KnowledgeClaimRow.object_id == row.id))
                    .order_by(KnowledgeClaimRow.retrieved_at))).all()  # fmt: skip
                out.append({**_entity(row), "claims": [_claim(c) for c in claims]})
        return out

    # ------------------------------------------------------------------ reading, with need-to-know (1.210.0)
    # ``hidden`` is the set of scans the reader may not see (see :mod:`argus.knowledge.access`): their claims are
    # left out of everything below, and an entity with no other claim is not found.

    async def lookup_key(self, workspace_id: str, entity_type: str, value: str) -> str | None:
        """The lookup hash for a value, or None when it has nothing to look up."""
        normalised = normalise(entity_type, value)
        return self.hash(await self.key(workspace_id), entity_type, normalised) if normalised else None

    @staticmethod
    def _seen_by(hidden: set[str]) -> Any:
        c = KnowledgeClaimRow
        return or_(c.investigation_id.is_(None), c.investigation_id.not_in(sorted(hidden))) if hidden else true()

    async def summaries(self, workspace_id: str, hidden: set[str], *, entity_type: str | None = None,
                        lookup: str | None = None, entity_id: str | None = None, limit: int = 50,
                        after: tuple[datetime, str] | None = None) -> list[dict[str, Any]]:  # fmt: skip
        """Entities with what the reader may see of them: ``claims`` and ``scans`` counted, ``first_seen`` and
        ``last_seen`` from those claims alone. Most recently seen first; ``after`` is the (last_seen, id) of the
        previous page's last entity."""
        e, c = KnowledgeEntityRow, KnowledgeClaimRow
        last = func.max(c.retrieved_at)
        stmt = (select(e, func.count(c.id), func.count(func.distinct(c.investigation_id)), func.min(c.retrieved_at), last)
                .join(c, or_(c.subject_id == e.id, c.object_id == e.id))
                .where(e.workspace_id == workspace_id, self._seen_by(hidden))
                .group_by(e.id).order_by(last.desc(), e.id.desc()).limit(limit))  # fmt: skip
        if entity_type is not None:
            stmt = stmt.where(e.type == entity_type)
        if lookup is not None:
            stmt = stmt.where(e.lookup == lookup)
        if entity_id is not None:
            stmt = stmt.where(e.id == entity_id)
        if after is not None:
            stmt = stmt.having(or_(last < after[0], and_(last == after[0], e.id < after[1])))
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).all()
        return [{**_entity(row), "claims": int(n), "scans": int(scans), "first_seen": _iso(first),
                 "last_seen": _iso(latest), "_last": _aware(latest)} for row, n, scans, first, latest in rows]  # fmt: skip

    async def claims_of(self, workspace_id: str, entity_id: str, hidden: set[str], *, limit: int = 50,
                        after: tuple[datetime, str] | None = None) -> list[dict[str, Any]]:  # fmt: skip
        """An entity's claims the reader may see, newest first, each with the entity at its other end (``other``)
        for a link. ``after`` is the (retrieved_at, id) of the previous page's last claim."""
        c = KnowledgeClaimRow
        stmt = (select(c).where(c.workspace_id == workspace_id, or_(c.subject_id == entity_id, c.object_id == entity_id),
                                self._seen_by(hidden))
                .order_by(c.retrieved_at.desc(), c.id.desc()).limit(limit))  # fmt: skip
        if after is not None:
            stmt = stmt.where(or_(c.retrieved_at < after[0], and_(c.retrieved_at == after[0], c.id < after[1])))
        async with self.db.session() as s:
            rows = (await s.scalars(stmt)).all()
            others = {cid for r in rows for cid in (r.subject_id, r.object_id) if cid and cid != entity_id}
            linked = {o.id: o for o in (await s.scalars(select(KnowledgeEntityRow).where(
                KnowledgeEntityRow.id.in_(sorted(others)), KnowledgeEntityRow.workspace_id == workspace_id))).all()}  # fmt: skip
        out = []
        for r in rows:
            other_id = r.object_id if r.subject_id == entity_id else r.subject_id
            other = linked.get(other_id) if other_id else None
            out.append({**_claim(r), "direction": "out" if r.subject_id == entity_id else "in",
                        "other": {"id": other.id, "type": other.type, "value": other.value, "label": other.label}
                        if other else None, "_at": _aware(r.retrieved_at)})  # fmt: skip
        return out

    async def sightings(self, workspace_id: str, entity_type: str, value: str, hidden: set[str],
                        *, limit: int = 500) -> list[dict[str, Any]]:  # fmt: skip
        """Every scan the reader may see in which this value was found, most recent first: ``{investigation_id,
        sources, first, last, claims, shared}``. ``shared`` is false for a name, found per scan: the same name
        in two scans isn't necessarily the same person or company."""
        lookup = await self.lookup_key(workspace_id, entity_type, value)
        if lookup is None:
            return []
        e = KnowledgeEntityRow
        return await self._sightings(workspace_id, hidden, and_(e.type == entity_type, e.lookup == lookup), limit)

    async def sightings_of(self, workspace_id: str, entity_id: str, hidden: set[str],
                           *, limit: int = 500) -> list[dict[str, Any]]:  # fmt: skip
        """As :meth:`sightings`, for one entity."""
        return await self._sightings(workspace_id, hidden, KnowledgeEntityRow.id == entity_id, limit)

    async def _sightings(self, workspace_id: str, hidden: set[str], which: Any, limit: int) -> list[dict[str, Any]]:
        e, c = KnowledgeEntityRow, KnowledgeClaimRow
        stmt = (select(c.investigation_id, c.source_module, e.scope, func.count(c.id), func.min(c.retrieved_at),
                       func.max(c.retrieved_at))
                .join(e, or_(c.subject_id == e.id, c.object_id == e.id))
                .where(e.workspace_id == workspace_id, which, c.investigation_id.is_not(None), self._seen_by(hidden))
                .group_by(c.investigation_id, c.source_module, e.scope).limit(limit))  # fmt: skip
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).all()
        scans: dict[str, dict[str, Any]] = {}
        for inv, source, scope, n, earliest, newest in rows:
            first, latest = _aware(earliest), _aware(newest)
            one = scans.setdefault(str(inv), {"investigation_id": inv, "sources": [], "claims": 0, "first": first,
                                         "last": latest, "shared": not scope})  # fmt: skip
            if source not in one["sources"]:
                one["sources"].append(source)
            one["claims"] += int(n)
            one["first"] = min(one["first"], first) if one["first"] and first else one["first"] or first
            one["last"] = max(one["last"], latest) if one["last"] and latest else one["last"] or latest
        epoch = datetime.min.replace(tzinfo=UTC)
        out = sorted(scans.values(), key=lambda x: x["last"] or epoch, reverse=True)
        return [{**x, "sources": sorted(x["sources"]), "first": _iso(x["first"]), "last": _iso(x["last"])} for x in out]

    async def counts(self, workspace_id: str | None = None) -> dict[str, int]:
        """How many entities and claims there are, in one workspace or in all."""
        async with self.db.session() as s:

            def where(model: Any) -> Any:
                return model.workspace_id == workspace_id if workspace_id else true()

            entities = await s.scalar(
                select(func.count()).select_from(KnowledgeEntityRow).where(where(KnowledgeEntityRow))
            )
            claims = await s.scalar(select(func.count()).select_from(KnowledgeClaimRow).where(where(KnowledgeClaimRow)))
            scans = await s.scalar(select(func.count(func.distinct(KnowledgeClaimRow.investigation_id)))
                                   .where(where(KnowledgeClaimRow)))  # fmt: skip
        return {"entities": int(entities or 0), "claims": int(claims or 0), "scans": int(scans or 0)}


def _iso(value: datetime | None) -> str | None:
    value = _aware(value)
    return value.isoformat() if value else None


def _entity(row: KnowledgeEntityRow) -> dict[str, Any]:
    return {"id": row.id, "type": row.type, "value": row.value, "label": row.label, "shared": not row.scope,
            "first_seen": _iso(row.first_seen), "last_seen": _iso(row.last_seen)}  # fmt: skip


def _claim(row: KnowledgeClaimRow) -> dict[str, Any]:
    return {"id": row.id, "kind": row.kind, "predicate": row.predicate, "subject_id": row.subject_id,
            "object_id": row.object_id, "investigation_id": row.investigation_id, "source": row.source_module,
            "retrieved_at": _iso(row.retrieved_at), "valid_from": row.valid_from, "valid_to": row.valid_to,
            "reliability": row.reliability, "credibility": row.credibility, "confidence": row.confidence,
            "data": row.data}  # fmt: skip
