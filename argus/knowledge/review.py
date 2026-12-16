"""Sources that disagree (1.211.0): contradictions in the knowledge graph, as items for an analyst to review.

Two kinds are found, for one entity together with everything merged into it:

* **dates**: two sources give different dates for the same link: Companies House says an officer was appointed
  on 2004-05-01, another register says 2004-06-01. A date given less precisely ("2004") agrees with any date in
  it. The item is kept on the link's subject (the person for "officer of", the domain for "resolves to"), so
  it's one item, not two.
* **facts**: two sources give different values for something there is only one of: a date of birth, a
  nationality, a company number, a date of incorporation, a jurisdiction.

Each becomes a review item, open until an analyst resolves it (with a note of which is right) or dismisses it.
The same contradiction found again is the same item, so a dismissed one stays dismissed. One that no longer holds
(a merge was undone) is removed while it's still open.

**Need-to-know:** an item names the claims it rests on, and is shown only to someone who can see every one of
them; otherwise its values would give the hidden scans away.

Items are looked for when a scan is added (for the entities it gave dated links or facts to), after a merge or
its undo, and when an entity is opened.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, or_, select

from argus.knowledge.normalise import shared
from argus.knowledge.store import KnowledgeGraph
from argus.storage.db import KnowledgeClaimRow, KnowledgeEntityRow, KnowledgeReviewRow

FACTS = {"date_of_birth": "date of birth", "birth_date": "date of birth", "dob": "date of birth",
         "born": "date of birth", "nationality": "nationality", "company_number": "company number",
         "registration_number": "company number", "incorporation_date": "date of incorporation",
         "incorporated": "date of incorporation", "jurisdiction": "jurisdiction"}  # fmt: skip
DATES = {"valid_from": "from", "valid_to": "to"}
PER_SCAN = 200  # entities looked at when a scan is added


def _norm(value: Any) -> str:
    return " ".join(str(value).split()).casefold()


def _agree(a: str, b: str) -> bool:
    """Equal, or one a less precise date of the other ("2004" and "2004-05-01")."""
    return a == b or a.startswith(b + "-") or b.startswith(a + "-")


def _disagree(values: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]] | None:
    """The values if at least two of them can't both be right, else None."""
    distinct = sorted({v for v, _ in values})
    if not any(not _agree(a, b) for i, a in enumerate(distinct) for b in distinct[i + 1 :]):
        return None
    return [{"value": v, **who} for v, who in sorted(values, key=lambda x: (x[0], x[1]["source"]))]


def _iso(v: datetime | None) -> str | None:
    return (v if v.tzinfo else v.replace(tzinfo=UTC)).isoformat() if v else None


async def find(kg: KnowledgeGraph, workspace_id: str, root: str) -> list[dict[str, Any]]:
    """The contradictions about a group, from all of its claims (need-to-know is applied when they're shown)."""
    ids = set(await kg.group(workspace_id, root))
    if not ids:
        return []
    c, e = KnowledgeClaimRow, KnowledgeEntityRow
    async with kg.db.session() as s:
        claims = (await s.scalars(select(c).where(
            c.workspace_id == workspace_id, or_(c.subject_id.in_(sorted(ids)), c.object_id.in_(sorted(ids)))))).all()  # fmt: skip
        others = {x for r in claims for x in (r.subject_id, r.object_id) if x and x not in ids}
        ends = {x.id: x for x in (await s.scalars(select(e).where(e.id.in_(sorted(others))))).all()} if others else {}
    found: list[dict[str, Any]] = []
    facts: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    links: dict[tuple[str, str, str], dict[str, list[tuple[str, dict[str, Any]]]]] = {}
    for r in claims:
        who = {"source": r.source_module, "claim_id": r.id, "scan": r.investigation_id}
        if r.kind == "seen" and r.subject_id in ids:
            for key, value in ((r.data or {}).get("metadata") or {}).items():
                if key in FACTS and value not in (None, "", [], {}):
                    facts.setdefault(FACTS[key], []).append((_norm(value), who))
        elif r.kind == "link" and r.subject_id in ids:  # on the link's subject only, so it's one item, not two
            outgoing = True
            end = ends.get((r.object_id if outgoing else r.subject_id) or "")
            if end is None:
                continue
            # The other end: one entity for an identifier; for a name (per scan), the name, so Acme Ltd found in
            # two scans is one company here, as in the matching evidence.
            far = end.merged_into or (end.id if shared(end.type) else f"{end.type}:{end.lookup}")
            key = ("out" if outgoing else "in", r.predicate, far)
            for field, name in DATES.items():
                if value := getattr(r, field):
                    links.setdefault(key, {}).setdefault(name, []).append((value, {**who, "other": end.label}))
    for fact, values in sorted(facts.items()):
        if (shown := _disagree(values)) is not None:
            found.append({"kind": "fact", "about": fact, "values": shown,
                          "key": f"fact|{fact}|{'|'.join(sorted({v['value'] for v in shown}))}"})  # fmt: skip
    for (direction, predicate, other), fields in sorted(links.items()):
        for name, values in sorted(fields.items()):
            if (shown := _disagree(values)) is not None:
                found.append({"kind": "dates", "about": f"{predicate} {name}", "predicate": predicate,
                              "direction": direction, "other": other, "other_label": shown[0].get("other", ""),
                              "field": name, "values": shown,
                              "key": f"dates|{direction}|{predicate}|{other}|{name}|"
                                     f"{'|'.join(sorted({v['value'] for v in shown}))}"})  # fmt: skip
    return found


async def refresh(kg: KnowledgeGraph, workspace_id: str, root: str) -> int:
    """Record the group's contradictions as review items (new ones open; known ones as they were), and remove
    open items that no longer hold. Returns how many are open."""
    found = await find(kg, workspace_id, root)
    now = datetime.now(UTC)
    wanted = {hashlib.sha256(f"{workspace_id}|{root}|{x['key']}".encode()).hexdigest(): x for x in found}
    r = KnowledgeReviewRow
    async with kg.db.session() as s, s.begin():
        current = {x.fingerprint: x for x in (await s.scalars(select(r).where(
            r.workspace_id == workspace_id, r.entity_id == root))).all()}  # fmt: skip
        stale = [x.id for fp, x in current.items() if fp not in wanted and x.status == "open"]
        if stale:
            await s.execute(delete(r).where(r.id.in_(stale)))
        for fp, item in wanted.items():
            if fp in current:
                continue
            detail = {k: v for k, v in item.items() if k not in ("key", "kind")}
            s.add(r(id=f"kr_{secrets.token_hex(8)}", workspace_id=workspace_id, entity_id=root, kind=item["kind"],
                    fingerprint=fp, detail=detail, claim_ids=sorted({v["claim_id"] for v in item["values"]}),
                    status="open", note="", created_at=now, updated_at=now))  # fmt: skip
    return sum(1 for fp in wanted if fp not in current or current[fp].status == "open")


async def refresh_scan(kg: KnowledgeGraph, workspace_id: str, investigation_id: str) -> int:
    """After a scan is added: look again at the entities it gave a dated link or a fact to."""
    c = KnowledgeClaimRow
    async with kg.db.session() as s:
        rows = (await s.execute(select(c.kind, c.subject_id, c.object_id, c.valid_from, c.valid_to, c.data).where(
            c.investigation_id == investigation_id))).all()  # fmt: skip
    touched: set[str] = set()
    for kind, subject, obj, began, ended, data in rows:
        if kind == "link" and (began or ended):
            touched |= {subject, obj} - {None}
        elif kind == "seen" and any(k in FACTS for k in ((data or {}).get("metadata") or {})):
            touched.add(subject)
    roots = set()
    for entity_id in sorted(touched)[:PER_SCAN]:
        if (root := await kg.root(workspace_id, entity_id)) is not None:
            roots.add(root)
    return sum([await refresh(kg, workspace_id, root) for root in sorted(roots)])


async def _visible(kg: KnowledgeGraph, rows: list[KnowledgeReviewRow], hidden: set[str]) -> list[KnowledgeReviewRow]:
    if not hidden or not rows:
        return rows
    ids = sorted({i for r in rows for i in r.claim_ids or []})
    async with kg.db.session() as s:
        secret = set((await s.scalars(select(KnowledgeClaimRow.id).where(
            KnowledgeClaimRow.id.in_(ids), KnowledgeClaimRow.investigation_id.in_(sorted(hidden))))).all())  # fmt: skip
    return [r for r in rows if not secret & set(r.claim_ids or [])]


async def items(kg: KnowledgeGraph, workspace_id: str, hidden: set[str], *, entity_id: str | None = None,
                status: str | None = "open", limit: int = 50,
                after: tuple[datetime, str] | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Review items the reader may see, newest first."""
    r = KnowledgeReviewRow
    out: list[KnowledgeReviewRow] = []
    while len(out) < limit:
        stmt = select(r).where(r.workspace_id == workspace_id).order_by(r.created_at.desc(), r.id.desc()).limit(limit)
        if entity_id is not None:
            stmt = stmt.where(r.entity_id == entity_id)
        if status is not None:
            stmt = stmt.where(r.status == status)
        if after is not None:
            stmt = stmt.where(or_(r.created_at < after[0], (r.created_at == after[0]) & (r.id < after[1])))
        async with kg.db.session() as s:
            batch = list((await s.scalars(stmt)).all())
        out += await _visible(kg, batch, hidden)
        if len(batch) < limit:
            break
        after = (batch[-1].created_at, batch[-1].id)
    return [view(x) for x in out[:limit]]


async def get(kg: KnowledgeGraph, workspace_id: str, review_id: str, hidden: set[str]) -> KnowledgeReviewRow | None:
    async with kg.db.session() as s:
        row = await s.get(KnowledgeReviewRow, review_id)
    if row is None or row.workspace_id != workspace_id or not await _visible(kg, [row], hidden):
        return None
    return row


async def decide(kg: KnowledgeGraph, review_id: str, *, status: str, note: str, by: str) -> dict[str, Any]:
    async with kg.db.session() as s, s.begin():
        row = await s.get(KnowledgeReviewRow, review_id)
        if row is None:
            raise LookupError("No such review item")
        row.status, row.note, row.resolved_by, row.updated_at = status, note[:500], by, datetime.now(UTC)
        if status == "open":
            row.resolved_by = None
        return view(row)


def view(row: KnowledgeReviewRow) -> dict[str, Any]:
    detail = dict(row.detail or {})
    return {"id": row.id, "entity_id": row.entity_id, "kind": row.kind, "status": row.status, "note": row.note or "",
            "resolved_by": row.resolved_by, "created_at": _iso(row.created_at), "updated_at": _iso(row.updated_at),
            **detail, "_at": row.created_at}  # fmt: skip
