"""AQL over the knowledge graph (1.212.0): one query across every scan in the workspace, as of a time, from sources
of a grade.

The language is the investigation graph's (see ``argus.intel.query``): filters, relation patterns, paths and
``| sort``, ``| limit``, ``| count``, ``| group``. Three clauses go at the end, before any ``|``:

* ``AT 2019`` (or ``2019-05``, ``2019-05-01``): only what held then. A claim with dates from its source
  (``valid_from``/``valid_to``: an officer appointed in 2004 and resigned in 2012) holds over them; a date given
  less precisely covers its whole year or month. A claim without dates holds when it was found.
* ``DURING 2018..2020``: only what held at some time in that span. Either end may be left open (``2018..``).
* ``GRADE A-B`` (or ``GRADE B``): only what sources of those reliability grades said (A best, F unknown).

Everything is read as the reader may see it (need-to-know, as in 1.210.0), and merged entities (1.211.0) as one.

**What a query looks at.** A workspace graph can be far larger than one investigation's, so a query never loads
all of it. It reads the entities its first step can match (a ``type:`` there narrows this, in the database), and
then only the links within as many hops as the query needs: the pattern's steps, or a path's ``max``. Limits on how
many it reads and for how long keep it bounded; when one is reached the answer says so (``complete`` is false) and
why, rather than being silently partial.

Fields: the investigation graph's (``type``, ``value``, ``label``, ``source``, ``confidence``, ``degree``, metadata
keys), and ``scans`` (how many scans found it), ``grade`` (the best grade of what found it), ``first_seen`` and
``last_seen``, all from what the clauses let count. Link-analysis scores, ``seed``, ``tag`` and ``note`` belong to one investigation and aren't available.
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

import anyio
from sqlalchemy import and_, exists, func, or_, select, true
from sqlalchemy.orm import aliased

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Relation, RelationType
from argus.intel import query as aql
from argus.intel.query import ANALYTIC_FIELDS, TYPE_ALIASES, QueryContext, QueryError, Token, tokenize
from argus.knowledge.store import CHUNK, KnowledgeGraph
from argus.storage.db import KnowledgeClaimRow, KnowledgeEntityRow

SCAN_BATCH = 1000  # entities read at a time while looking for the first step's matches
MAX_SCANNED = 100_000  # entities looked at for the first step
MAX_SEEDS = 5000  # first-step matches followed outwards
MAX_VIEW = 20_000  # entities loaded in all
SECONDS = 20.0  # time to read the graph, before the query itself
GRADES = "ABCDEF"
CLAUSES = {"AT", "DURING", "GRADE"}
_WHEN = re.compile(r"^\d{4}(-(0[1-9]|1[0-2])(-(0[1-9]|[12]\d|3[01]))?)?$")
_GRADE = re.compile(r"^([A-Fa-f])(?:-([A-Fa-f]))?$")
_KNOWN_TYPES = {t.value for t in EntityType}
_KNOWN_RELATIONS = {r.value for r in RelationType}
_UNAVAILABLE = ANALYTIC_FIELDS | {"seed", "tag", "note"}


@dataclass
class Scope:
    """The clauses: when (as text bounds that compare correctly with dates of any precision) and which grades."""

    start: str | None = None  # "2019": anything from 2019 on
    end: str | None = None  # "2019~": anything up to the end of 2019 ('~' sorts after digits and '-')
    grades: str = ""
    said: list[str] = field(default_factory=list)  # the clauses as written, for the answer
    position: int | None = None  # where they start in the query

    @property
    def timed(self) -> bool:
        return self.start is not None or self.end is not None


def _first_day(when: str) -> datetime:
    parts = [int(x) for x in when.split("-")]
    return datetime(parts[0], parts[1] if len(parts) > 1 else 1, parts[2] if len(parts) > 2 else 1, tzinfo=UTC)


def _day_after(when: str) -> datetime:
    parts = [int(x) for x in when.split("-")]
    if len(parts) == 1:
        return datetime(parts[0] + 1, 1, 1, tzinfo=UTC)
    if len(parts) == 2:
        y, m = (parts[0] + 1, 1) if parts[1] == 12 else (parts[0], parts[1] + 1)
        return datetime(y, m, 1, tzinfo=UTC)
    return datetime.combine(date(*parts) + timedelta(days=1), datetime.min.time(), tzinfo=UTC)


def _check_when(text: str, pos: int) -> str:
    if not _WHEN.match(text):
        raise QueryError(f"expected a year, year-month or date (2019, 2019-05, 2019-05-01), found {text!r}", pos)
    try:
        _day_after(text)
        _first_day(text)
    except ValueError as exc:
        raise QueryError(f"{text!r} isn't a date", pos) from exc
    return text


def split(text: str) -> tuple[str, Scope]:
    """The query without its clauses, and the clauses. Raises :class:`QueryError` on a malformed clause."""
    tokens = tokenize(text)
    depth, cut, pipe = 0, None, None
    for i, tok in enumerate(tokens):
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth -= 1
        elif tok.kind == "PIPE" and depth == 0:
            pipe = tok
            break
        elif (cut is None and depth == 0 and tok.kind == "WORD" and tok.text.upper() in CLAUSES
              and (i == 0 or tokens[i - 1].kind != "OP")):  # fmt: skip
            cut = i
    if cut is None:
        return text, Scope()
    end = pipe.pos if pipe else len(text)
    clause_tokens = [t for t in tokens[cut:] if t.pos < end and t.kind != "EOF"]
    scope = _clauses(clause_tokens)
    scope.position = tokens[cut].pos
    start = tokens[cut].pos  # the clauses become spaces, so positions in errors still point into the query
    if text[:start].strip():
        return text[:start] + " " * (end - start) + text[end:], scope
    return "*" + " " * (end - start - 1) + text[end:], scope


def _clauses(tokens: list[Token]) -> Scope:
    scope = Scope()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        word = tok.text.upper()
        if tok.kind != "WORD" or word not in CLAUSES:
            raise QueryError(f"expected AT, DURING or GRADE, found {tok.text!r}", tok.pos)
        if i + 1 >= len(tokens) or tokens[i + 1].kind != "WORD":
            raise QueryError(f"{word} needs a value", tok.pos)
        arg = tokens[i + 1]
        if word in ("AT", "DURING"):
            if scope.timed:
                raise QueryError("only one AT or DURING", tok.pos)
            if word == "AT":
                when = _check_when(arg.text, arg.pos)
                scope.start, scope.end = when, when + "~"
            else:
                if ".." not in arg.text:
                    raise QueryError("DURING needs a span: DURING 2018..2020 (either end may be left open)", arg.pos)
                a, b = arg.text.split("..", 1)
                if not a and not b:
                    raise QueryError("DURING needs at least one end", arg.pos)
                scope.start = _check_when(a, arg.pos) if a else None
                scope.end = _check_when(b, arg.pos) + "~" if b else None
                if a and b and _first_day(a) >= _day_after(b):
                    raise QueryError("DURING's span ends before it starts", arg.pos)
        else:
            if scope.grades:
                raise QueryError("only one GRADE", tok.pos)
            m = _GRADE.match(arg.text)
            if not m:
                raise QueryError("GRADE takes a grade or a range: GRADE B, GRADE A-C", arg.pos)
            lo, hi = m.group(1).upper(), (m.group(2) or m.group(1)).upper()
            if lo > hi:
                lo, hi = hi, lo
            scope.grades = GRADES[GRADES.index(lo) : GRADES.index(hi) + 1]
        scope.said.append(f"{word} {arg.text}")
        i += 2
    return scope


def seed_types(text: str) -> set[str] | None:
    """The entity types the first step (a path's ``from``) can match, when the query says so plainly: every
    alternative at its top level names a type it isn't negating. None when it doesn't."""
    tokens = tokenize(text)
    i = 0
    if tokens and tokens[0].kind == "WORD" and tokens[0].text.lower() == "path":
        i = 2  # path from
    stops = {"ARROW_OUT", "ARROW_IN", "ARROW_ANY", "EDGE_OPEN", "EDGE_IN_OPEN", "PIPE", "EOF"}
    branches: list[list[Token]] = [[]]
    depth = 0
    while i < len(tokens):
        tok = tokens[i]
        if depth == 0 and (tok.kind in stops or (tok.kind == "WORD" and tok.text.lower() in {"to", "max"} and
                                                  tokens[0].text.lower() == "path")):  # fmt: skip
            break
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth -= 1
        elif depth == 0 and tok.kind == "WORD" and tok.text.upper() == "OR":
            branches.append([])
            i += 1
            continue
        branches[-1].append(tok if depth == 0 else Token("NESTED", "", tok.pos))
        i += 1
    found: set[str] = set()
    for branch in branches:
        types = set()
        for j, tok in enumerate(branch):
            negated = j > 0 and branch[j - 1].kind == "WORD" and branch[j - 1].text.upper() == "NOT"
            if tok.kind != "WORD" or negated:
                continue
            name = None
            if (tok.text.lower() == "type" and j + 2 < len(branch) and branch[j + 1].kind == "OP"
                    and branch[j + 1].text in (":", "=")):  # fmt: skip
                name = branch[j + 2].text.lower()
            elif j == 0 or branch[j - 1].kind != "OP":
                if j + 1 < len(branch) and branch[j + 1].kind == "OP":
                    continue  # a field name
                name = tok.text.lower() if tok.text.lower() in TYPE_ALIASES.keys() | _KNOWN_TYPES else None
            if name:
                name = TYPE_ALIASES.get(name, name)
                if name in _KNOWN_TYPES:
                    types.add(name)
        if not types:
            return None
        found |= types
    return found or None


class _Context(QueryContext):
    """Field lookup for the workspace: no link analysis, seeds or annotations, and whether ``degree`` is used (it
    depends on what's loaded, so it can't narrow the first step)."""

    def __init__(self) -> None:
        super().__init__(IntelligenceGraph())
        self.uses_degree = False

    def field_predicate(self, name: str, op: str, raw: str, pos: int) -> Any:
        key = name.lower()
        if key in _UNAVAILABLE:
            raise QueryError(f"{name} belongs to one investigation: run the query there", pos)
        if key == "degree":
            self.uses_degree = True
        return super().field_predicate(name, op, raw, pos)


# ----------------------------------------------------------------------------- reading the graph
def _holds(scope: Scope) -> Any:
    """SQL: the claim held at some time in the scope."""
    c = KnowledgeClaimRow
    if not scope.timed:
        return true()
    dated_parts: list[Any] = [or_(c.valid_from.is_not(None), c.valid_to.is_not(None))]
    undated_parts: list[Any] = [c.valid_from.is_(None), c.valid_to.is_(None)]
    if scope.end is not None:
        dated_parts.append(or_(c.valid_from.is_(None), c.valid_from <= scope.end))
        undated_parts.append(c.retrieved_at < _day_after(scope.end[:-1]))
    if scope.start is not None:
        dated_parts.append(or_(c.valid_to.is_(None), (c.valid_to + "~") >= scope.start))
        undated_parts.append(c.retrieved_at >= _first_day(scope.start))
    return or_(and_(*dated_parts), and_(*undated_parts))


@dataclass
class _Reader:
    kg: KnowledgeGraph
    workspace_id: str
    hidden: set[str]
    scope: Scope
    started: float = field(default_factory=time.perf_counter)
    stopped: list[str] = field(default_factory=list)

    def ok(self) -> Any:
        c = KnowledgeClaimRow
        parts = [c.workspace_id == self.workspace_id, self.kg._seen_by(self.hidden), _holds(self.scope)]
        if self.scope.grades:
            parts.append(c.reliability.in_(list(self.scope.grades)))
        return and_(*parts)

    def late(self) -> bool:
        if time.perf_counter() - self.started > SECONDS:
            if "time" not in self.stopped:
                self.stopped.append("time")
            return True
        return False

    async def scan(self, types: set[str] | None, after: str, limit: int) -> tuple[list[str], str]:
        """The next entities with a claim the reader may count, in id order, as their groups (root ids, which may
        repeat across calls), and where to carry on from."""
        e, c = KnowledgeEntityRow, KnowledgeClaimRow
        touched = or_(
            exists(select(c.id).where(c.subject_id == e.id, self.ok())),
            exists(select(c.id).where(c.object_id == e.id, c.kind == "link", self.ok())),
        )
        stmt = (select(e.id, e.merged_into).where(e.workspace_id == self.workspace_id, e.id > after, touched)
                .order_by(e.id).limit(limit))  # fmt: skip
        if types:
            stmt = stmt.where(e.type.in_(sorted(types)))
        async with self.kg.db.session() as s:
            rows = (await s.execute(stmt)).all()
        return list(dict.fromkeys(r[1] or r[0] for r in rows)), (rows[-1][0] if rows else "")

    async def describe(self, roots: Sequence[str]) -> dict[str, Entity]:
        """Entities for groups, with what the reader may count of them: sources, scans, best grade, dates, and the
        details their sources gave (the latest wins)."""
        e, c = KnowledgeEntityRow, KnowledgeClaimRow
        out: dict[str, Entity] = {}
        for chunk in _chunks(roots):
            async with self.kg.db.session() as s:
                heads = (await s.scalars(select(e).where(e.id.in_(chunk)))).all()
                member = aliased(KnowledgeEntityRow)
                root = func.coalesce(member.merged_into, member.id)
                in_chunk = or_(member.id.in_(chunk), member.merged_into.in_(chunk))
                seen = (await s.execute(
                    select(root, c.source_module, c.investigation_id, c.reliability, c.retrieved_at, c.confidence,
                           c.data).join(member, c.subject_id == member.id)
                    .where(in_chunk, c.kind == "seen", self.ok()).order_by(c.retrieved_at))).all()  # fmt: skip
                links: list[Any] = []
                for side in (c.subject_id, c.object_id):
                    links += (await s.execute(
                        select(root, c.source_module, c.investigation_id, c.reliability, c.retrieved_at)
                        .join(member, side == member.id).where(in_chunk, c.kind == "link", self.ok()))).all()  # fmt: skip
            facts: dict[str, dict[str, Any]] = {}
            sighted = {r[0] for r in seen}
            # What found it says where it was found, and how well; a link (credited to whatever found its far end)
            # only stands in when nothing else counts, say a dated link AT a time it wasn't seen.
            for r in [*seen, *(r for r in links if r[0] not in sighted)]:
                f = facts.setdefault(r[0], {"sources": set(), "scans": set(), "grades": set(), "times": [],
                                            "metadata": {}, "confidence": 0.0})  # fmt: skip
                f["sources"].add(r[1])
                if r[2]:
                    f["scans"].add(r[2])
                if r[3]:
                    f["grades"].add(r[3])
                f["times"].append(r[4])
            for r in seen:
                f = facts[r[0]]
                f["confidence"] = max(f["confidence"], float(r[5] or 0))
                details = (r[6] or {}).get("metadata") or {}
                f["metadata"].update({k: v for k, v in details.items() if k not in ("sources",)})
            for head in heads:
                if head.id not in facts or head.type not in _KNOWN_TYPES:
                    continue
                f = facts[head.id]
                times = sorted(_aware(t) for t in f["times"] if t is not None)
                metadata = {**f["metadata"], "sources": sorted(f["sources"]), "scans": len(f["scans"]),
                            "grade": min(f["grades"]) if f["grades"] else "",
                            "first_seen": times[0].isoformat() if times else None,
                            "last_seen": times[-1].isoformat() if times else None}  # fmt: skip
                out[head.id] = Entity(id=head.id, type=EntityType(head.type), value=head.value,
                                      label=head.label or head.value, metadata=metadata,
                                      source_module=metadata["sources"][0] if metadata["sources"] else "core",
                                      confidence=min(1.0, f["confidence"] or 1.0))  # fmt: skip
        return out

    async def links(self, roots: Sequence[str]) -> list[tuple[str, str, str, dict[str, Any]]]:
        """The links the reader may count that touch these groups: (from, to, type, details), by group."""
        c = KnowledgeClaimRow
        sub, obj = aliased(KnowledgeEntityRow), aliased(KnowledgeEntityRow)
        a, b = func.coalesce(sub.merged_into, sub.id), func.coalesce(obj.merged_into, obj.id)
        found: dict[tuple[str, str, str], dict[str, Any]] = {}
        for chunk in _chunks(roots):
            rows: dict[str, Any] = {}  # by claim: a link with both ends in the chunk is found from each
            async with self.kg.db.session() as s:
                for end in (sub, obj):
                    stmt = (select(a, b, c.predicate, c.source_module, c.valid_from, c.valid_to, c.reliability,
                                   c.confidence, c.id)
                            .join(sub, c.subject_id == sub.id).join(obj, c.object_id == obj.id)
                            .where(c.kind == "link", self.ok(), or_(end.id.in_(chunk), end.merged_into.in_(chunk))))  # fmt: skip
                    rows.update({r[8]: r for r in (await s.execute(stmt)).all()})
            for r in rows.values():
                if r[0] == r[1] or r[2] not in _KNOWN_RELATIONS:
                    continue  # within one merged group
                d = found.setdefault((r[0], r[1], r[2]), {"sources": set(), "from": [], "to": [], "grades": set(),
                                                          "confidence": 0.0})  # fmt: skip
                d["sources"].add(r[3])
                if r[4]:
                    d["from"].append(r[4])
                if r[5]:
                    d["to"].append(r[5])
                if r[6]:
                    d["grades"].add(r[6])
                d["confidence"] = max(d["confidence"], float(r[7] or 0))
        return [(k[0], k[1], k[2], {"sources": sorted(d["sources"]), "valid_from": min(d["from"], default=None),
                 "valid_to": max(d["to"], default=None), "grade": min(d["grades"], default=""),
                 "confidence": d["confidence"]}) for k, d in found.items()]  # fmt: skip


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _chunks(items: Sequence[str], size: int = CHUNK) -> list[list[str]]:
    items = list(items)
    return [items[i : i + size] for i in range(0, len(items), size)]


async def run(kg: KnowledgeGraph, workspace_id: str, hidden: set[str], text: str) -> dict[str, Any]:
    """Run an AQL query over the workspace's knowledge graph, as the reader may see it."""
    started = time.perf_counter()
    text = (text or "").strip()
    if not text:
        raise QueryError("empty query", 0)
    if len(text) > aql.MAX_QUERY_LENGTH:
        raise QueryError(f"queries are limited to {aql.MAX_QUERY_LENGTH} characters", aql.MAX_QUERY_LENGTH)
    body, scope = split(text)
    context = _Context()
    parsed = aql.parse(body, context)
    if parsed.uses_analytics:
        raise QueryError("link-analysis scores belong to one investigation: run the query there", 0)
    hops = parsed.max_hops if parsed.kind == "path" else len(parsed.edges)
    first = parsed.selectors[0]
    reader = _Reader(kg, workspace_id, hidden, scope)

    # The first step: everything it can match, read in batches.
    types = seed_types(body)
    seeds: dict[str, Entity] = {}
    looked: set[str] = set()
    scanned, after = 0, ""
    while not reader.late():
        batch, after = await reader.scan(types, after, SCAN_BATCH)
        if not after:
            break
        fresh = [r for r in batch if r not in looked]
        looked.update(fresh)
        scanned += len(fresh)
        described = await reader.describe(fresh)
        # degree depends on what's loaded, so a query that uses it decides afterwards
        seeds.update({r: x for r, x in described.items() if context.uses_degree or first(x)})
        if hops and len(seeds) >= MAX_SEEDS:  # a plain filter's matches are its answer: only links are capped
            reader.stopped.append("matches")
            break
        if scanned >= MAX_SCANNED:
            reader.stopped.append("size")
            break

    # Then outwards, as far as the query needs.
    loaded = dict(seeds)
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    frontier = list(seeds)
    for _ in range(hops):
        if not frontier or reader.late():
            break
        found = await reader.links(frontier)
        new: list[str] = []
        for a, b, kind, details in found:
            edges[(a, b, kind)] = details
            for end in (a, b):
                if end not in loaded and end not in new:
                    new.append(end)
        room = MAX_VIEW - len(loaded)
        if len(new) > room:
            new = new[:room]
            reader.stopped.append("size")
        loaded.update(await reader.describe(new))
        frontier = new
        if "size" in reader.stopped:
            break

    graph = IntelligenceGraph()
    for entity in loaded.values():
        graph.add_entity(entity)
    relations: dict[str, dict[str, Any]] = {}
    for (a, b, kind), details in edges.items():
        if a in loaded and b in loaded:
            rel = Relation.create(a, b, RelationType(kind), metadata=details, confidence=details["confidence"] or 1.0)
            graph.add_relation(rel)
            relations[rel.id] = {"from": a, "to": b, "type": kind, **{k: details[k] for k in
                                 ("sources", "valid_from", "valid_to", "grade")}}  # fmt: skip
    context.graph = graph
    result = await anyio.to_thread.run_sync(aql.execute, parsed, context)  # CPU work, off the event loop

    def node(entity_id: str) -> dict[str, Any]:
        entity = loaded[entity_id]
        return {"id": entity_id, "type": entity.type.value, "label": entity.label}

    for row in result["rows"]:
        meta = loaded[row["id"]].metadata
        row.update({k: meta.get(k) for k in ("sources", "scans", "grade", "first_seen", "last_seen")})
    paths = [{"nodes": [node(n) for n in p["nodes"]], "links": [relations[r] for r in p["edges"] if r in relations],
              "hops": len(p["edges"])} for p in result["paths"]]  # fmt: skip
    why = {"time": f"it stopped reading after {SECONDS:.0f} seconds",
           "matches": f"the first step matched more than {MAX_SEEDS:,} entities",
           "size": "it reached the most it reads at once"}  # fmt: skip
    return {"kind": result["kind"], "count": result["count"], "data": result["rows"], "groups": result["groups"],
            "paths": paths, "links": list(relations.values()) if parsed.edges or parsed.kind == "path" else [],
            "scope": scope.said, "complete": not reader.stopped,
            "incomplete_because": [why[x] for x in dict.fromkeys(reader.stopped)],
            "read": {"entities": len(loaded), "links": len(relations)},
            "truncated": result["truncated"], "query": text,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2)}  # fmt: skip


EXAMPLES = [
    {
        "query": "type:person -[OFFICER_OF]-> type:organization AT 2012",
        "explains": "Who was an officer of which company in 2012",
    },
    {"query": "type:email scans>=2", "explains": "Email addresses found by more than one scan"},
    {
        "query": "type:domain -[RESOLVES_TO]-> type:ip_address DURING 2020..2021",
        "explains": "What the domains resolved to in 2020 and 2021",
    },
    {"query": "type:person GRADE A-B", "explains": "People found by official registers and archives"},
    {
        "query": "path from type:email to type:organization max 4",
        "explains": "How the email addresses connect to organisations",
    },
    {"query": "* | group type", "explains": "How many of each kind, across every scan"},
]


def syntax() -> list[dict[str, str]]:
    return [
        *aql.syntax()[:-1],
        {"form": "AT 2019   AT 2019-05-01", "means": "only what held then (dated by its source, or when found)"},
        {"form": "DURING 2018..2020   DURING 2018..", "means": "only what held at some time in the span"},
        {"form": "GRADE A-B   GRADE B", "means": "only what sources of those reliability grades said"},
        {
            "form": "fields",
            "means": "type value label id confidence degree source, any metadata key, and scans "
            "grade first_seen last_seen",
        },
    ]
