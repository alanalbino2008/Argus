"""Write-behind persistence for a running investigation.

Writing every discovered entity to the database the instant it appears would
put disk I/O on the engine's hot path. Instead the recorder:

1. listens to the event bus and buffers new entities/relations in memory,
2. flushes the buffer in one batched transaction every ``flush_interval``
   seconds (so a crash loses at most ~1 second of findings), and
3. writes a full, authoritative snapshot when the scan ends.

A database hiccup is logged and retried on the next flush - it never fails the
scan itself.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from argus.core.engine import ArgusEngine
from argus.core.events import Event, EventType
from argus.observability import metrics
from argus.storage.repository import InvestigationRepository

logger = logging.getLogger("argus.storage.recorder")


class InvestigationRecorder:
    def __init__(
        self,
        repo: InvestigationRepository,
        engine: ArgusEngine,
        flush_interval: float = 1.0,
        owner: str | None = None,
    ):
        self.owner = owner
        self._last_saved: tuple[Any, int, int] | None = None
        self.repo = repo
        self.engine = engine
        self.flush_interval = flush_interval
        self._entities: dict[str, dict[str, Any]] = {}
        self._relations: dict[str, dict[str, Any]] = {}
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()
        self.flushes = 0
        self._done_saved = -1  # how many finished entities the last saved progress listed
        self._told: tuple[Any, int, int] | None = None  # the state last signalled to the other servers
        self._unsubscribe: Any = None
        self._checks: set[asyncio.Task[None]] = set()

    async def start(self) -> None:
        await self.repo.save_investigation(self.engine.investigation)
        if self.owner:
            await self.repo.claim(self.engine.investigation_id, self.owner)
        self.engine.bus.subscribe_all(self._on_event)
        if self.owner:  # a cancel asked through another server is heard at once (1.204.0)
            self._unsubscribe = self.repo.db.signals.subscribe("scan.cancel", self._heard_cancel)
        self._task = asyncio.create_task(self._flush_loop(), name=f"recorder-{self.engine.investigation_id}")

    async def finish(self) -> None:
        """Stop periodic flushing and persist the final, complete state."""
        self.engine.bus.unsubscribe_all(self._on_event)
        if self._unsubscribe is not None:
            self._unsubscribe()
            self._unsubscribe = None
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        async with self._lock:
            self._entities.clear()
            self._relations.clear()
            await self.repo.save_graph(self.engine.graph)
            await self.repo.save_investigation(self.engine.investigation)
            await self._save_progress(set(self.engine.done_ids))
            self.flushes += 1
        await self._tell(final=True)

    async def _on_event(self, event: Event) -> None:
        if event.investigation_id != self.engine.investigation_id:
            return
        if event.type == EventType.ENTITY_DISCOVERED:
            ent = event.data["entity"]
            self._entities[ent["id"]] = ent
        elif event.type == EventType.RELATION_DISCOVERED:
            rel = event.data["relation"]
            self._relations[rel["id"]] = rel

    def _heard_cancel(self, data: dict[str, Any]) -> None:
        if data.get("id") != self.engine.investigation_id and not data.get("resync"):
            return
        check = asyncio.get_running_loop().create_task(self._check_cancel())  # the database has the last word
        self._checks.add(check)
        check.add_done_callback(self._checks.discard)

    async def _check_cancel(self) -> None:
        try:
            if await self.repo.heartbeat(self.engine.investigation_id) and self.engine.is_running:
                logger.info("Cancellation of %s requested via another replica", self.engine.investigation_id)
                self.engine.cancel()
        except Exception:
            logger.exception("Could not check whether %s was cancelled", self.engine.investigation_id)

    async def _tell(self, *, final: bool = False) -> None:
        """Signal a saved checkpoint, so browsers following this scan through another server update at once."""
        inv = self.engine.investigation
        state = (inv.status, inv.node_count, inv.edge_count)
        if state == self._told and not final:
            return
        self._told = state
        status = getattr(inv.status, "value", inv.status)
        await self.repo.db.signals.publish("scan", {"id": self.engine.investigation_id, "status": status,
                                                    "nodes": inv.node_count, "edges": inv.edge_count})  # fmt: skip

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(self.flush_interval)
            started = time.perf_counter()
            try:
                await self.flush()
                metrics.CHECKPOINT_DURATION.observe(time.perf_counter() - started)
                # Heartbeat: proves to other replicas this scan is alive, and carries
                # cancellation requests made through any replica.
                cancel = bool(self.owner) and await self.repo.heartbeat(self.engine.investigation_id)
                if cancel and self.engine.is_running:
                    logger.info("Cancellation of %s requested via another replica", self.engine.investigation_id)
                    self.engine.cancel()
            except asyncio.CancelledError:
                raise
            except Exception:
                metrics.CHECKPOINT_FAILURES.inc()
                logger.exception("Checkpoint failed for %s; will retry", self.engine.investigation_id)

    async def _save_progress(self, done: set[str]) -> None:
        """The entities the scan has finished with, saved only after everything they led to (so a scan resumed
        from here misses nothing)."""
        if len(done) != self._done_saved:
            await self.repo.save_progress(self.engine.investigation_id, done)
            self._done_saved = len(done)

    async def flush(self) -> None:
        async with self._lock:
            done = set(self.engine.done_ids)  # before taking the batch: their findings are all in it
            await self._flush()
            await self._save_progress(done)
        await self._tell()

    async def _flush(self) -> None:
        inv = self.engine.investigation
        state = (inv.status, self.engine.graph.node_count, self.engine.graph.edge_count)
        if not self._entities and not self._relations:
            # Nothing new found, but other replicas still need status changes (e.g. running).
            if state != self._last_saved:
                inv.node_count, inv.edge_count = state[1], state[2]
                await self.repo.save_investigation(inv)
                self._last_saved = state
            return
        entities, self._entities = self._entities, {}
        relations, self._relations = self._relations, {}
        try:
            # Entities first: relations reference them.
            await self.repo.upsert_entities(self.engine.investigation_id, entities.values())
            await self.repo.upsert_relations(self.engine.investigation_id, relations.values())
            inv = self.engine.investigation
            inv.node_count, inv.edge_count = self.engine.graph.node_count, self.engine.graph.edge_count
            await self.repo.save_investigation(inv)
            self._last_saved = (inv.status, inv.node_count, inv.edge_count)
            self.flushes += 1
        except Exception:
            # Put the batch back so nothing is lost; newer copies win.
            self._entities = {**entities, **self._entities}
            self._relations = {**relations, **self._relations}
            raise
