"""The change feed (1.213.0): what the knowledge graph learned, in the order it learned it, for one entity or the
whole workspace.

Every claim is a change: a scan found something, or found a link between two things. Each is said to be:

* **new**: the first time this is known (the entity, or the link between those two, of that kind);
* **again**: another scan or source says what was known already;
* **ended**: a source says a link ended (an officer resigned, a certificate expired), for the first time.

The feed is read oldest first, with a cursor: keep the last one and ask again with it to get what changed since.
By default ``again`` is left out, so the feed is what's actually new.

"First" is as the reader sees it. Need-to-know holds (1.210.0): a claim from a scan the reader can't see isn't
shown, and doesn't make a later one "again". Merged entities (1.211.0) are one: a link already known for one of
them is "again" for the other.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import aliased

from argus.knowledge.store import KnowledgeGraph
from argus.storage.db import KnowledgeClaimRow, KnowledgeEntityRow

BATCH = 200  # claims read at a time
MAX_READ = 5000  # claims read for one page: a page with fewer changes than asked still moves the cursor on
KINDS = ("new", "again", "ended")


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _root(alias: Any) -> Any:
    return func.coalesce(alias.merged_into, alias.id)


async def feed(kg: KnowledgeGraph, workspace_id: str, hidden: set[str], *, after: tuple[datetime, str] | None = None,
               entity_id: str | None = None, entity_type: str | None = None, include: tuple[str, ...] = ("new", "ended"),
               limit: int = 50) -> tuple[list[dict[str, Any]], tuple[datetime, str] | None]:  # fmt: skip
    """Changes after ``after`` (the (created_at, id) of the last claim read), oldest first, and where to carry on
    from. The second value is the cursor to keep: it moves past everything read, even when nothing in it was a
    change asked for, so polling never reads the same claims twice."""
    c = KnowledgeClaimRow
    sub, obj = aliased(KnowledgeEntityRow), aliased(KnowledgeEntityRow)
    a, b = _root(sub), _root(obj)
    where = [c.workspace_id == workspace_id, kg._seen_by(hidden)]
    if entity_id is not None:
        root = await kg.root(workspace_id, entity_id)
        if root is None:
            return [], after
        group = await kg.group(workspace_id, root)
        where.append(or_(c.subject_id.in_(group), c.object_id.in_(group)))
    if entity_type is not None:
        where.append(or_(sub.type == entity_type, obj.type == entity_type))
    out: list[dict[str, Any]] = []
    read = 0
    cursor = after
    while len(out) < limit and read < MAX_READ:
        stmt = (select(c.id, c.created_at, c.kind, c.predicate, a, b, c.source_module, c.reliability,
                       c.investigation_id, c.retrieved_at, c.valid_from, c.valid_to)
                .join(sub, c.subject_id == sub.id).outerjoin(obj, c.object_id == obj.id)
                .where(*where).order_by(c.created_at, c.id).limit(BATCH))  # fmt: skip
        if cursor is not None:
            stmt = stmt.where(or_(c.created_at > cursor[0], and_(c.created_at == cursor[0], c.id > cursor[1])))
        async with kg.db.session() as s:
            rows = (await s.execute(stmt)).all()
        if not rows:
            break
        read += len(rows)
        firsts = await _firsts(kg, workspace_id, hidden, rows)
        for r in rows:
            cursor = (r.created_at, r.id)
            fact = (r[4], r.predicate, r[5])
            first, first_end = firsts.get(fact, (None, None))
            if (r.created_at, r.id) == first:
                change = "new"
            elif r.valid_to and (r.created_at, r.id) == first_end:
                change = "ended"
            else:
                change = "again"
            if change in include:
                out.append({"row": r, "change": change})
                if len(out) >= limit:
                    break
        if len(rows) < BATCH:
            break
    return await _describe(kg, out), cursor


async def _firsts(kg: KnowledgeGraph, workspace_id: str, hidden: set[str],
                  rows: Sequence[Any]) -> dict[tuple[str, str, str | None], tuple[Any, Any]]:  # fmt: skip
    """For each fact in ``rows``: the (created_at, id) of its first claim the reader may see, and of its first claim
    that gives an end."""
    c = KnowledgeClaimRow
    sub, obj = aliased(KnowledgeEntityRow), aliased(KnowledgeEntityRow)
    a, b = _root(sub), _root(obj)
    roots = sorted({r[4] for r in rows})
    found: dict[tuple[str, str, str | None], list[Any]] = {}
    for ended in (False, True):
        stmt = (select(a, c.predicate, b, c.created_at, c.id)
                .join(sub, c.subject_id == sub.id).outerjoin(obj, c.object_id == obj.id)
                .where(c.workspace_id == workspace_id, kg._seen_by(hidden),
                       or_(sub.id.in_(roots), sub.merged_into.in_(roots)),
                       c.predicate.in_(sorted({r.predicate for r in rows}))))  # fmt: skip
        if ended:
            stmt = stmt.where(c.valid_to.is_not(None))
        # The earliest time for each fact, then the lowest id at that time: claims of one scan share a time.
        earliest = stmt.with_only_columns(a, c.predicate, b, func.min(c.created_at)).group_by(a, c.predicate, b)
        async with kg.db.session() as s:
            times = {(x[0], x[1], x[2]): x[3] for x in (await s.execute(earliest)).all()}
            wanted = {(r[4], r.predicate, r[5]) for r in rows}
            ties = (await s.execute(stmt.where(c.created_at.in_(sorted({t for f, t in times.items() if f in wanted})))
                                    .with_only_columns(a, c.predicate, b, c.created_at, func.min(c.id))
                                    .group_by(a, c.predicate, b, c.created_at))).all()  # fmt: skip
        for x in ties:
            fact = (x[0], x[1], x[2])
            if fact in wanted and times.get(fact) == x[3]:
                found.setdefault(fact, [None, None])[1 if ended else 0] = (x[3], x[4])
    return {k: (v[0], v[1]) for k, v in found.items()}


async def _describe(kg: KnowledgeGraph, picked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ids = sorted({x for p in picked for x in (p["row"][4], p["row"][5]) if x})
    entities: dict[str, KnowledgeEntityRow] = {}
    if ids:
        async with kg.db.session() as s:
            entities = {e.id: e for e in (await s.scalars(select(KnowledgeEntityRow)
                                                          .where(KnowledgeEntityRow.id.in_(ids)))).all()}  # fmt: skip

    def entity(entity_id: str | None) -> dict[str, Any] | None:
        e = entities.get(entity_id or "")
        return {"id": e.id, "type": e.type, "label": e.label or e.value} if e else None

    out = []
    for p in picked:
        r = p["row"]
        item: dict[str, Any] = {"id": r.id, "at": _aware(r.created_at).isoformat(), "change": p["change"],
                                "kind": r.kind, "entity": entity(r[4]), "source": r.source_module,
                                "grade": r.reliability, "scan": r.investigation_id,
                                "found": _aware(r.retrieved_at).isoformat()}  # fmt: skip
        if r.kind == "link":
            item["link"] = {"type": r.predicate, "to": entity(r[5]), "valid_from": r.valid_from, "valid_to": r.valid_to}
        out.append(item)
    return out
