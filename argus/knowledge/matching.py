"""Matching in the knowledge graph (1.211.0): which people and organisations may be the same, for an analyst to
decide.

Identifiers (an email, a phone number, a domain) are one entity across the workspace already. People and
organisations are kept per scan, because a name isn't proof: two scans that found "Alice Smith" may have found
two people. This module suggests which of them may be the same, and **only an analyst merges them**:

* **A suggestion needs evidence beyond the name.** The two are linked to the same email address, phone number,
  username or wallet (strong), the same domain or web address, or to an organisation or person of the same name.
  The same name alone is never suggested.
* **A merge is a pointer, not a rewrite.** The merged entity points at the one it was merged into and is read as
  part of it; no claim changes. So a merge can be **undone** exactly, and each one is recorded (who, when, on what
  evidence, and why) and audited.
* **"Not the same"** is recorded too, so the pair isn't suggested again.

Need-to-know holds: suggestions and their evidence come only from what the analyst may see, and an analyst can only
merge entities they can see.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select, update

from argus.knowledge.normalise import shared
from argus.knowledge.store import KnowledgeGraph
from argus.storage.db import KnowledgeClaimRow, KnowledgeEntityRow, KnowledgeMergeRow

MERGEABLE = frozenset({"person", "organization"})
STRONG = frozenset({"email", "phone", "username", "social_profile", "crypto_wallet"})  # what people own
WEIGHT = {"strong": 3, "identifier": 2, "name": 1}
MIN_SCORE = 2
CANDIDATES = 50
LABEL = {"email": "email address", "phone": "phone number", "username": "username", "social_profile": "profile",
         "crypto_wallet": "wallet", "domain": "domain", "subdomain": "domain", "url": "web address",
         "organization": "organisation", "person": "person", "location": "place"}  # fmt: skip


class MatchError(ValueError):
    """A merge that can't be made (the message says why)."""


def _now() -> datetime:
    return datetime.now(UTC)


async def _neighbours(kg: KnowledgeGraph, workspace_id: str, ids: set[str], hidden: set[str]) -> dict[tuple, str]:
    """What a group is linked to, as the reader may see it: ``{key: label}``. An identifier's key is its group
    (``("id", root)``); a name's is its type and lookup (``("name", type, lookup)``), since names are per scan."""
    c, e = KnowledgeClaimRow, KnowledgeEntityRow
    async with kg.db.session() as s:
        rows = (await s.execute(select(c.subject_id, c.object_id).where(
            c.workspace_id == workspace_id, c.kind == "link", kg._seen_by(hidden),
            or_(c.subject_id.in_(sorted(ids)), c.object_id.in_(sorted(ids)))))).all()  # fmt: skip
        others = {b if a in ids else a for a, b in rows} - ids - {None}
        found = (await s.scalars(select(e).where(e.id.in_(sorted(others))))).all() if others else []
    out: dict[tuple, str] = {}
    for x in found:
        key = ("id", x.merged_into or x.id) if shared(x.type) else ("name", x.type, x.lookup)
        out.setdefault(key, f"{x.type}\x00{x.label or x.value}")
    return out


def _evidence(mine: dict[tuple, str], theirs: dict[tuple, str], same_name: bool) -> tuple[int, list[str]]:
    score, why = 0, []

    def strength(key: tuple) -> tuple[int, str]:  # the strongest evidence first
        kind = mine[key].split("\x00", 1)[0]
        return (0 if key[0] == "id" and kind in STRONG else 1 if key[0] == "id" else 2, mine[key])

    for key in sorted(set(mine) & set(theirs), key=strength):
        kind, label = mine[key].split("\x00", 1)
        noun = LABEL.get(kind, kind.replace("_", " "))
        if key[0] == "id":
            score += WEIGHT["strong" if kind in STRONG else "identifier"]
            why.append(f"The same {noun}: {label}")
        else:
            score += WEIGHT["name"]
            why.append(f"Both linked to {'an' if noun[0] in 'aeiou' else 'a'} {noun} called {label}")
    if same_name and why:
        score += WEIGHT["name"]
        why.append("The same name")
    return score, why


async def _visible_roots(kg: KnowledgeGraph, workspace_id: str, roots: set[str], hidden: set[str]) -> set[str]:
    if not roots:
        return set()
    e, c = KnowledgeEntityRow, KnowledgeClaimRow
    async with kg.db.session() as s:
        found = (await s.scalars(select(kg.root_of()).select_from(e)
                                 .join(c, or_(c.subject_id == e.id, c.object_id == e.id))
                                 .where(e.workspace_id == workspace_id, kg.root_of().in_(sorted(roots)),
                                        kg._seen_by(hidden)).distinct())).all()  # fmt: skip
    return set(found)


async def _decided(kg: KnowledgeGraph, workspace_id: str, ids: set[str]) -> set[str]:
    """Entities an analyst said aren't the same as any of ``ids``."""
    m = KnowledgeMergeRow
    async with kg.db.session() as s:
        rows = (await s.execute(select(m.entity_id, m.into_id).where(
            m.workspace_id == workspace_id, m.kind == "distinct", m.undone_at.is_(None),
            or_(m.entity_id.in_(sorted(ids)), m.into_id.in_(sorted(ids)))))).all()  # fmt: skip
    return {b if a in ids else a for a, b in rows}


async def suggestions(kg: KnowledgeGraph, workspace_id: str, entity_id: str, hidden: set[str],
                      *, limit: int = 10) -> list[dict[str, Any]]:  # fmt: skip
    """People or organisations that may be the same as this one, best first, each with its ``evidence``."""
    root = await kg.root(workspace_id, entity_id)
    if root is None:
        return []
    ids = set(await kg.group(workspace_id, root))
    e, c = KnowledgeEntityRow, KnowledgeClaimRow
    async with kg.db.session() as s:
        members = (await s.scalars(select(e).where(e.id.in_(sorted(ids))))).all()
    kind = members[0].type if members else ""
    if kind not in MERGEABLE or not await _visible_roots(kg, workspace_id, {root}, hidden):
        return []
    mine = await _neighbours(kg, workspace_id, ids, hidden)
    names = {m.lookup for m in members}
    shared_ids = [k[1] for k in mine if k[0] == "id"]
    linked_names = [(k[1], k[2]) for k in mine if k[0] == "name"]
    async with kg.db.session() as s:
        # Same name, or linked to the same identifier, or to something of the same name.
        found = set((await s.scalars(select(kg.root_of()).where(
            e.workspace_id == workspace_id, e.type == kind, e.lookup.in_(sorted(names))))).all())  # fmt: skip
        if shared_ids:
            groups = select(e.id).where(e.workspace_id == workspace_id, kg.root_of().in_(shared_ids))
            ends = (await s.execute(select(c.subject_id, c.object_id).where(
                c.workspace_id == workspace_id, c.kind == "link", kg._seen_by(hidden),
                or_(c.subject_id.in_(groups), c.object_id.in_(groups))))).all()  # fmt: skip
            touching = {x for pair in ends for x in pair if x}
            found |= set((await s.scalars(select(kg.root_of()).where(
                e.id.in_(sorted(touching)), e.type == kind))).all())  # fmt: skip
        for other_type, lookup in linked_names[:20]:
            near = select(e.id).where(e.workspace_id == workspace_id, e.type == other_type, e.lookup == lookup)
            ends = (await s.execute(select(c.subject_id, c.object_id).where(
                c.workspace_id == workspace_id, c.kind == "link", kg._seen_by(hidden),
                or_(c.subject_id.in_(near), c.object_id.in_(near))))).all()  # fmt: skip
            touching = {x for pair in ends for x in pair if x}
            found |= set((await s.scalars(select(kg.root_of()).where(
                e.id.in_(sorted(touching)), e.type == kind))).all())  # fmt: skip
    found.discard(root)
    found -= await _decided(kg, workspace_id, ids)
    candidates = sorted(await _visible_roots(kg, workspace_id, found, hidden))[:CANDIDATES]
    out: list[dict[str, Any]] = []
    for other in candidates:
        group = set(await kg.group(workspace_id, other))
        if await _decided(kg, workspace_id, group) & ids:
            continue
        async with kg.db.session() as s:
            theirs = (await s.scalars(select(e).where(e.id.in_(sorted(group))))).all()
        score, why = _evidence(mine, await _neighbours(kg, workspace_id, group, hidden),
                               bool(names & {t.lookup for t in theirs}))  # fmt: skip
        if score >= MIN_SCORE and why:
            head = next(t for t in theirs if t.id == other)
            out.append({"id": other, "type": head.type, "value": head.value, "label": head.label,
                        "score": score, "evidence": why})  # fmt: skip
    out.sort(key=lambda x: (-x["score"], x["label"]))
    return out[:limit]


async def merge(kg: KnowledgeGraph, workspace_id: str, entity_id: str, into_id: str, *, by: str, hidden: set[str],
                reason: str = "") -> dict[str, Any]:  # fmt: skip
    """Merge ``entity_id`` (and anything merged into it) into ``into_id``'s group. Both must be people or both
    organisations, and both visible to the analyst."""
    a, b = await kg.root(workspace_id, entity_id), await kg.root(workspace_id, into_id)
    if a is None or b is None or await _visible_roots(kg, workspace_id, {a, b}, hidden) != {a, b}:
        raise LookupError("No such entity")
    if a == b:
        raise MatchError("These are already one")
    e = KnowledgeEntityRow
    async with kg.db.session() as s:
        kinds = set((await s.scalars(select(e.type).where(e.id.in_([a, b])))).all())
    if len(kinds) != 1 or not kinds <= MERGEABLE:
        raise MatchError("Only two people, or two organisations, can be merged")
    group = await kg.group(workspace_id, a)
    _score, why = _evidence(await _neighbours(kg, workspace_id, set(group), hidden),
                           await _neighbours(kg, workspace_id, set(await kg.group(workspace_id, b)), hidden), False)  # fmt: skip
    now = _now()
    row = KnowledgeMergeRow(id=f"km_{secrets.token_hex(8)}", workspace_id=workspace_id, kind="merge", entity_id=a,
                            into_id=b, moved=[{"id": i, "was": None if i == a else a} for i in group],
                            evidence=why, reason=reason[:500], created_by=by, created_at=now)  # fmt: skip
    async with kg.db.session() as s, s.begin():
        await s.execute(update(e).where(e.id.in_(group)).values(merged_into=b))
        s.add(row)
    return _record(row)


async def undo(kg: KnowledgeGraph, workspace_id: str, merge_id: str, *, by: str) -> dict[str, Any]:
    """Undo a merge: everything it moved goes back to where it was, unless a later decision moved it since."""
    async with kg.db.session() as s, s.begin():
        row = await s.get(KnowledgeMergeRow, merge_id)
        if row is None or row.workspace_id != workspace_id or row.kind != "merge":
            raise LookupError("No such merge")
        if row.undone_at is not None:
            raise MatchError("This merge was undone already")
        for moved in row.moved:
            await s.execute(update(KnowledgeEntityRow).where(
                KnowledgeEntityRow.id == moved["id"], KnowledgeEntityRow.merged_into == row.into_id)
                .values(merged_into=moved["was"]))  # fmt: skip
        row.undone_by, row.undone_at = by, _now()
        return _record(row)


async def distinct(kg: KnowledgeGraph, workspace_id: str, entity_id: str, other_id: str, *, by: str,
                   hidden: set[str], reason: str = "") -> dict[str, Any]:  # fmt: skip
    """Record that two aren't the same, so they aren't suggested again (undone like a merge)."""
    a, b = await kg.root(workspace_id, entity_id), await kg.root(workspace_id, other_id)
    if a is None or b is None or await _visible_roots(kg, workspace_id, {a, b}, hidden) != {a, b}:
        raise LookupError("No such entity")
    if a == b:
        raise MatchError("These were merged: undo the merge instead")
    row = KnowledgeMergeRow(id=f"km_{secrets.token_hex(8)}", workspace_id=workspace_id, kind="distinct",
                            entity_id=a, into_id=b, moved=[], evidence=[], reason=reason[:500], created_by=by,
                            created_at=_now())  # fmt: skip
    async with kg.db.session() as s, s.begin():
        s.add(row)
    return _record(row)


async def history(kg: KnowledgeGraph, workspace_id: str, root: str) -> list[dict[str, Any]]:
    """The decisions about a group, newest first: merges into it or out of it, and "not the same"."""
    ids = await kg.group(workspace_id, root) or [root]
    m = KnowledgeMergeRow
    async with kg.db.session() as s:
        rows = (await s.scalars(select(m).where(m.workspace_id == workspace_id,
                                                or_(m.into_id.in_(ids), m.entity_id.in_(ids)))
                                .order_by(m.created_at.desc()).limit(50))).all()  # fmt: skip
    return [_record(r) for r in rows]


def _record(row: KnowledgeMergeRow) -> dict[str, Any]:
    def iso(v: datetime | None) -> str | None:
        return (v if v.tzinfo else v.replace(tzinfo=UTC)).isoformat() if v else None

    return {"id": row.id, "kind": row.kind, "entity_id": row.entity_id, "into_id": row.into_id,
            "moved": len(row.moved or []), "evidence": list(row.evidence or []), "reason": row.reason or "",
            "by": row.created_by, "at": iso(row.created_at), "undone_by": row.undone_by,
            "undone_at": iso(row.undone_at)}  # fmt: skip
