"""Repository: the only place in Argus that speaks SQL.

The API and recorder call intent-level methods (``save_investigation``,
``load_graph``, ``search_entities``...) and never build queries themselves,
so swapping SQLite for PostgreSQL - or adding caching - touches one file.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import anyio
from sqlalchemy import Table, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, Investigation, InvestigationStatus, Relation
from argus.observability import metrics
from argus.security import vault
from argus.storage.db import (
    Database,
    DnsHistoryRow,
    EntityRow,
    IntelMatchRow,
    InvestigationRow,
    RelationRow,
    SearchCostRow,
)

logger = logging.getLogger("argus.storage")

UPSERT_CHUNK = 400
ACTIVE_STATUSES = (InvestigationStatus.INITIALIZING.value, InvestigationStatus.RUNNING.value)


def _entity_row(investigation_id: str, entity: dict[str, Any]) -> dict[str, Any]:
    return {
        "investigation_id": investigation_id,
        "entity_id": entity["id"],
        "type": entity["type"],
        "value": entity["value"][:2048],
        "label": entity.get("label", entity["value"])[:2048],
        "data": entity,
    }


def _relation_row(investigation_id: str, relation: dict[str, Any]) -> dict[str, Any]:
    return {
        "investigation_id": investigation_id,
        "relation_id": relation["id"],
        "source_id": relation["source_id"],
        "target_id": relation["target_id"],
        "type": relation["type"],
        "data": relation,
    }


def _investigation_row(inv: Investigation) -> dict[str, Any]:
    return {
        "id": inv.id,
        "target": inv.config.target[:512],
        "target_type": inv.config.target_type.value,
        "status": inv.status.value,
        "created_at": inv.created_at,
        "completed_at": inv.completed_at,
        "node_count": inv.node_count,
        "edge_count": inv.edge_count,
        "workspace_id": inv.workspace_id,
        "data": inv.model_dump(mode="json"),
    }


def _cost_row(inv: Investigation) -> dict[str, Any] | None:
    """What a finished scan cost (1.221.0), from what its engine counted; None for a scan saved before that."""
    stats = inv.http_stats or {}
    cost = stats.get("cost")
    if not isinstance(cost, dict) or inv.status.value not in FINISHED_STATUSES:
        return None
    finished = inv.completed_at or datetime.now(UTC)
    started = inv.created_at if inv.created_at.tzinfo else inv.created_at.replace(tzinfo=UTC)
    ended = finished if finished.tzinfo else finished.replace(tzinfo=UTC)
    detail = {k: {str(n): int(v) for n, v in (cost.get(k) or {}).items()} for k in ("local", "api", "paid")}
    return {
        "investigation_id": inv.id, "workspace_id": inv.workspace_id, "target_type": inv.config.target_type.value,
        "status": inv.status.value, "finished_at": finished,
        "duration_seconds": round(max(0.0, (ended - started).total_seconds()), 3),
        "requests": int(stats.get("requests") or 0), "retries": int(stats.get("retries") or 0),
        "throttled": int(stats.get("throttled") or 0), "paid": sum(detail["paid"].values()),
        "local": sum(detail["local"].values()), "api": sum(detail["api"].values()), "detail": detail,
    }  # fmt: skip


# Finished scans never change, so their graphs can be shared by read-only views.
FINISHED_STATUSES = frozenset(
    {InvestigationStatus.COMPLETED.value, InvestigationStatus.CANCELLED.value, InvestigationStatus.FAILED.value}
)
THREAD_BUILD_THRESHOLD = 1500  # rows: larger graphs are built off the event loop


def _build_graph(investigation_id: str, ents: Sequence[Any], rels: Sequence[Any]) -> IntelligenceGraph:
    graph = IntelligenceGraph(investigation_id)
    entities = sorted((Entity.model_validate(e) for e in ents), key=lambda e: e.depth)
    for ent in entities:
        graph.add_entity(ent, is_seed=ent.depth == 0)
    for rel in rels:
        graph.add_relation(Relation.model_validate(rel))
    return graph


class InvestigationRepository:
    def __init__(self, db: Database, *, graph_cache_size: int = 16):
        self.db = db
        self.graph_cache_size = graph_cache_size
        # investigation id -> (row version, graph). The version is checked against the database on
        # every read, so a graph is never served after its investigation changed or was deleted.
        self._graph_cache: OrderedDict[str, tuple[tuple[Any, ...], IntelligenceGraph]] = OrderedDict()

    # ---------------------------------------------------------------- writes
    async def save_investigation(self, inv: Investigation) -> None:
        """Insert or update the investigation record."""
        cost = _cost_row(inv)
        async with self.db.session() as s, s.begin():
            await self._upsert(s, _table(InvestigationRow), [_investigation_row(inv)], ["id"])
            if cost is not None:
                await self._upsert(s, _table(SearchCostRow), [cost], ["investigation_id"])

    async def upsert_entities(self, investigation_id: str, entities: Iterable[dict[str, Any]]) -> int:
        rows = [_entity_row(investigation_id, e) for e in entities]
        if rows:
            async with self.db.session() as s, s.begin():
                await self._upsert(s, _table(EntityRow), rows, ["investigation_id", "entity_id"])
        return len(rows)

    async def upsert_relations(self, investigation_id: str, relations: Iterable[dict[str, Any]]) -> int:
        rows = [_relation_row(investigation_id, r) for r in relations]
        if rows:
            async with self.db.session() as s, s.begin():
                await self._upsert(s, _table(RelationRow), rows, ["investigation_id", "relation_id"])
        return len(rows)

    async def save_graph(self, graph: IntelligenceGraph) -> None:
        """Full snapshot of a graph (captures metadata merged into existing nodes)."""
        await self.upsert_entities(
            graph.investigation_id, (e.model_dump(mode="json") for e in graph.get_all_entities())
        )
        await self.upsert_relations(
            graph.investigation_id, (r.model_dump(mode="json") for r in graph.get_all_relations())
        )

    async def delete_investigation(self, investigation_id: str) -> bool:
        self._graph_cache.pop(investigation_id, None)
        async with self.db.session() as s, s.begin():
            # Explicit child deletes keep this portable even where FK cascades are off.
            # The scan's claims in the knowledge graph go too, with entities nothing else mentions (1.208.0).
            # Imported here: the knowledge graph builds on storage, so storage must not import it when it loads.
            from argus.knowledge.store import KnowledgeGraph

            await KnowledgeGraph.forget_in(s, investigation_id)
            await s.execute(delete(DnsHistoryRow).where(DnsHistoryRow.investigation_id == investigation_id))
            await s.execute(delete(IntelMatchRow).where(IntelMatchRow.investigation_id == investigation_id))
            await s.execute(delete(RelationRow).where(RelationRow.investigation_id == investigation_id))
            await s.execute(delete(EntityRow).where(EntityRow.investigation_id == investigation_id))
            result = await s.execute(delete(InvestigationRow).where(InvestigationRow.id == investigation_id))
        return (cast("CursorResult[Any]", result).rowcount or 0) > 0

    # ------------------------------------------------------- cluster coordination
    async def claim(self, investigation_id: str, owner: str) -> None:
        """Record which instance runs a scan; its heartbeat starts now."""
        async with self.db.session() as s, s.begin():
            await s.execute(
                update(InvestigationRow)
                .where(InvestigationRow.id == investigation_id)
                .values(owner=owner, heartbeat_at=datetime.now(UTC), cancel_requested=False)
            )

    async def heartbeat(self, investigation_id: str) -> bool:
        """Refresh a running scan's heartbeat; returns True if another replica asked to cancel it."""
        async with self.db.session() as s, s.begin():
            await s.execute(
                update(InvestigationRow)
                .where(InvestigationRow.id == investigation_id)
                .values(heartbeat_at=datetime.now(UTC))
            )
            flag = await s.scalar(
                select(InvestigationRow.cancel_requested).where(InvestigationRow.id == investigation_id)
            )
        return bool(flag)

    async def request_cancel(self, investigation_id: str) -> bool:
        """Ask whichever replica owns a running scan to stop it (it hears at once, or at its next heartbeat)."""
        async with self.db.session() as s, s.begin():
            result = await s.execute(
                update(InvestigationRow)
                .where(InvestigationRow.id == investigation_id, InvestigationRow.status.in_(ACTIVE_STATUSES))
                .values(cancel_requested=True)
            )
        asked = (cast("CursorResult[Any]", result).rowcount or 0) > 0
        if asked:
            await self.db.signals.publish("scan.cancel", {"id": investigation_id})  # its server stops it at once
        return asked

    async def save_progress(self, investigation_id: str, done: Iterable[str]) -> None:
        """Record which entities the scan has finished with (1.202.0, for resuming it elsewhere)."""
        async with self.db.session() as s, s.begin():
            await s.execute(update(InvestigationRow).where(InvestigationRow.id == investigation_id)
                            .values(done_entities=sorted(done)))  # fmt: skip

    async def resume_state(self, investigation_id: str) -> tuple[IntelligenceGraph, set[str]] | None:
        """What a scan had found and finished when its worker stopped: its graph so far and the entities done.
        None when nothing was saved yet."""
        async with self.db.session() as s:
            done = await s.scalar(select(InvestigationRow.done_entities).where(InvestigationRow.id == investigation_id))
        graph = await self.load_graph(investigation_id)
        if graph is None or graph.node_count == 0:
            return None
        return graph, set(done or ())

    async def active_scans(self, stale_seconds: float) -> list[dict[str, Any]]:
        """Scans running anywhere in the cluster (owner alive = heartbeat within ``stale_seconds``)."""
        cutoff = datetime.now(UTC) - timedelta(seconds=stale_seconds)
        async with self.db.session() as s:
            rows = (
                await s.execute(
                    select(InvestigationRow.id, InvestigationRow.owner, InvestigationRow.heartbeat_at).where(
                        InvestigationRow.status.in_(ACTIVE_STATUSES)
                    )
                )
            ).all()
        return [
            {"id": r.id, "owner": r.owner}
            for r in rows
            if r.heartbeat_at is not None and _aware(r.heartbeat_at) >= cutoff
        ]

    async def progress(self, investigation_id: str) -> tuple[str, int, int] | None:
        """Cheap poll for replicas tailing a scan they don't run: (status, nodes, edges)."""
        async with self.db.session() as s:
            row = (
                await s.execute(
                    select(InvestigationRow.status, InvestigationRow.node_count, InvestigationRow.edge_count).where(
                        InvestigationRow.id == investigation_id
                    )
                )
            ).first()
        return (row.status, row.node_count, row.edge_count) if row else None

    async def mark_interrupted(
        self,
        *,
        owned_by: str | None = None,
        stale_seconds: float | None = None,
        exclude: Iterable[str] = (),
        reason: str = "Interrupted: server stopped before the scan finished.",
    ) -> int:
        """Mark scans that can never finish as failed.

        With no arguments every active scan is affected (single-instance restart). In a cluster,
        pass ``owned_by`` (this instance's earlier scans, e.g. after a restart with the same name)
        and/or ``stale_seconds`` (scans whose owner stopped sending heartbeats - it crashed).
        Scans in ``exclude`` (running locally right now) are never touched.
        """
        skip = set(exclude)
        cutoff = datetime.now(UTC) - timedelta(seconds=stale_seconds) if stale_seconds is not None else None
        everything = owned_by is None and stale_seconds is None

        def dead(row: InvestigationRow) -> bool:
            if row.id in skip:
                return False
            if everything or row.owner is None:
                return True
            if owned_by is not None and row.owner == owned_by:
                return True
            beat = _aware(row.heartbeat_at) if row.heartbeat_at else None
            return cutoff is not None and (beat is None or beat < cutoff)

        async with self.db.session() as s, s.begin():
            candidates = (
                (await s.execute(select(InvestigationRow).where(InvestigationRow.status.in_(ACTIVE_STATUSES))))
                .scalars()
                .all()
            )
            rows = [r for r in candidates if dead(r)]
            now = datetime.now(UTC)
            for row in rows:
                data = dict(row.data)
                data["status"] = InvestigationStatus.FAILED.value
                data["completed_at"] = now.isoformat()
                data["errors"] = [*data.get("errors", []), reason]
                await s.execute(
                    update(InvestigationRow)
                    .where(InvestigationRow.id == row.id)
                    # cancel_requested fences the old owner: if it was only frozen, it stops on its
                    # next heartbeat instead of carrying on with a scan the cluster gave up on.
                    .values(status=InvestigationStatus.FAILED.value, completed_at=now, data=data, cancel_requested=True)
                )
        return len(rows)

    # ----------------------------------------------------------------- reads
    async def get_investigation(self, investigation_id: str) -> Investigation | None:
        async with self.db.session() as s:
            row = await s.get(InvestigationRow, investigation_id)
        return Investigation.model_validate(row.data) if row else None

    async def list_investigations(
        self,
        *,
        workspace_id: str,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        target: str | None = None,
    ) -> list[dict[str, Any]]:
        stmt = (
            select(InvestigationRow)
            .where(InvestigationRow.workspace_id == workspace_id)
            .order_by(InvestigationRow.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        if status:
            stmt = stmt.where(InvestigationRow.status == status)
        if target and vault.values_encrypted():  # encrypted targets: filtered here, after decryption
            stmt = stmt.limit(None).offset(None)
        elif target:
            stmt = stmt.where(func.lower(InvestigationRow.target).contains(target.lower()))
        async with self.db.session() as s:
            rows: Any = (await s.execute(stmt)).scalars().all()
        if target and vault.values_encrypted():
            rows = [r for r in rows if target.lower() in (r.target or "").lower()][offset : offset + limit]
        return [
            {
                "id": r.id,
                "name": r.data.get("name"),
                "status": r.status,
                "target": r.target,
                "target_type": r.target_type,
                "nodes_count": r.node_count,
                "edges_count": r.edge_count,
                "created_at": _iso(r.created_at),
                "completed_at": _iso(r.completed_at),
                "threat_exposure_score": (r.data.get("analytics") or {}).get("threat_exposure_score"),
            }
            for r in rows
        ]

    async def find_previous(self, inv: Investigation) -> Investigation | None:
        """Most recent *completed* investigation of the same target (and workspace) before this one started."""
        stmt = (
            select(InvestigationRow)
            .where(
                InvestigationRow.workspace_id == inv.workspace_id,
                InvestigationRow.target_type == inv.config.target_type.value,
                InvestigationRow.status == InvestigationStatus.COMPLETED.value,
                InvestigationRow.id != inv.id,
                InvestigationRow.created_at < inv.created_at,
            )
            .order_by(InvestigationRow.created_at.desc())
        )
        row = await self._first_for_target(stmt, inv.config.target)
        return Investigation.model_validate(row.data) if row else None

    async def _first_for_target(self, stmt: Any, target: str) -> InvestigationRow | None:
        """The first row of ``stmt`` whose target is ``target`` (any case); by SQL, or after decryption."""
        wanted = target.strip().lower()
        async with self.db.session() as s:
            if not vault.values_encrypted():
                return (
                    (await s.execute(stmt.where(func.lower(InvestigationRow.target) == wanted).limit(1)))
                    .scalars()
                    .first()
                )
            row: InvestigationRow
            for row in (await s.execute(stmt)).scalars():
                if (row.target or "").strip().lower() == wanted:
                    return row
        return None

    async def latest_completed(self, target: str, *, workspace_id: str) -> Investigation | None:
        """The most recent completed investigation of ``target`` in this workspace (scheduled reports)."""
        stmt = (
            select(InvestigationRow)
            .where(
                InvestigationRow.workspace_id == workspace_id,
                InvestigationRow.status == InvestigationStatus.COMPLETED.value,
            )
            .order_by(InvestigationRow.created_at.desc())
        )
        row = await self._first_for_target(stmt, target)
        return Investigation.model_validate(row.data) if row else None

    async def load_graph(self, investigation_id: str, *, shared: bool = False) -> IntelligenceGraph | None:
        """The investigation's graph, or None if it does not exist.

        ``shared=True`` is for read-only views: a finished investigation's graph may then be served
        from an in-memory cache and **must not be modified**. Without it, the caller gets its own copy.
        Large graphs are rebuilt in a worker thread so the server stays responsive.
        """
        async with self.db.session() as s:
            row = await s.get(InvestigationRow, investigation_id)
            if row is None:
                self._graph_cache.pop(investigation_id, None)
                return None
            version = (row.status, row.node_count, row.edge_count, row.completed_at)
            cacheable = shared and self.graph_cache_size > 0 and row.status in FINISHED_STATUSES
            if cacheable:
                cached = self._graph_cache.get(investigation_id)
                if cached is not None and cached[0] == version:
                    self._graph_cache.move_to_end(investigation_id)
                    metrics.GRAPH_CACHE.labels("hit").inc()
                    return cached[1]
            ents: Sequence[Any] = (
                (await s.execute(select(EntityRow.data).where(EntityRow.investigation_id == investigation_id)))
                .scalars()
                .all()
            )
            rels: Sequence[Any] = (
                (await s.execute(select(RelationRow.data).where(RelationRow.investigation_id == investigation_id)))
                .scalars()
                .all()
            )

        if len(ents) + len(rels) > THREAD_BUILD_THRESHOLD:
            graph = await anyio.to_thread.run_sync(_build_graph, investigation_id, ents, rels)
        else:
            graph = _build_graph(investigation_id, ents, rels)
        if cacheable:
            metrics.GRAPH_CACHE.labels("miss").inc()
            self._graph_cache[investigation_id] = (version, graph)
            self._graph_cache.move_to_end(investigation_id)
            while len(self._graph_cache) > self.graph_cache_size:
                self._graph_cache.popitem(last=False)
        return graph

    async def search_entities(
        self, query: str, *, workspace_id: str, entity_type: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Cross-investigation pivot within one workspace: where else have we seen this IP / email / domain?"""
        stmt = (
            select(EntityRow, InvestigationRow.target, InvestigationRow.created_at)
            .join(InvestigationRow, InvestigationRow.id == EntityRow.investigation_id)
            .where(InvestigationRow.workspace_id == workspace_id)
            .order_by(InvestigationRow.created_at.desc())
        )
        if not vault.values_encrypted():  # encrypted values are matched after decryption instead
            stmt = stmt.where(func.lower(EntityRow.value).contains(query.lower())).limit(limit)
        if entity_type:
            stmt = stmt.where(EntityRow.type == entity_type)
        async with self.db.session() as s:
            rows: Any = (await s.execute(stmt)).all()
        if vault.values_encrypted():
            rows = [r for r in rows if query.lower() in (r[0].value or "").lower()][:limit]
        return [
            {
                "investigation_id": ent.investigation_id,
                "investigation_target": target,
                "investigation_created_at": _iso(created),
                "entity": ent.data,
            }
            for ent, target, created in rows
        ]

    # -------------------------------------------------------------- helpers
    async def _upsert(self, s: AsyncSession, table: Table, rows: Sequence[dict[str, Any]], keys: list[str]) -> None:
        dialect = self.db.dialect
        insert: Any
        if dialect == "sqlite":
            insert = sqlite_insert
        elif dialect == "postgresql":
            insert = pg_insert
        else:  # pragma: no cover - generic fallback for other backends
            for row in rows:
                await s.merge(_row_to_orm(table, row))
            return

        # Update only the columns this write supplies: columns managed elsewhere (e.g. a scan's
        # owner and heartbeat) must survive a checkpoint of the investigation document.
        supplied = set(rows[0]) if rows else set()
        update_cols = [c.name for c in table.columns if c.name not in keys and c.name in supplied]
        for i in range(0, len(rows), UPSERT_CHUNK):
            stmt = insert(table).values(list(rows[i : i + UPSERT_CHUNK]))
            stmt = stmt.on_conflict_do_update(index_elements=keys, set_={c: stmt.excluded[c] for c in update_cols})
            await s.execute(stmt)


def _row_to_orm(table: Table, row: dict[str, Any]):  # pragma: no cover
    model = {t.__table__: t for t in (InvestigationRow, EntityRow, RelationRow)}[table]
    return model(**row)


def _table(model: type[Any]) -> Table:
    """ORM class -> its Table (typed, so the upsert helper can accept it)."""
    return cast(Table, model.__table__)


def _aware(value: datetime) -> datetime:
    """SQLite returns naive datetimes; everything Argus stores is UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:  # SQLite drops tzinfo; values are always stored in UTC
        value = value.replace(tzinfo=UTC)
    return value.isoformat()
