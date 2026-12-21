"""Personal-data requests (1.242.0): find everything a workspace holds about one person, export it, or erase it.

Data-protection law gives people the right to a copy of the personal data an organisation holds about them
(access, GDPR Article 15) and, in some cases, to have it erased (Article 17). Investigators often have grounds to
refuse or limit either (the journalism exemption, crime prevention, legal claims); that decision is the
organisation's. What Argus does is make the answer complete and the action safe:

* **find** looks through the whole workspace, by the person's names, email addresses, phone numbers, usernames
  and wallets: the people researched in cases, the things in cases (entities, notes, events), preserved evidence,
  comments, the scans about them and the scans that mention them (through the knowledge graph's keyed lookups),
  and the knowledge graph itself. A name alone is weak (two people share it), so matches on a name only are marked;
* **need-to-know still holds**: a match in a restricted case the person handling the request can't open is
  listed by case and count only, never its content, so they know to ask the case's owner;
* **legal hold wins**: nothing in a case on hold is exported for erasure or erased; it is listed as kept, and why;
* **export** gives the matches the handler may see, in one JSON document, to answer an access request;
* **erase** deletes what is plainly *about* the person (their records in cases, the things confirmed as theirs,
  the scans whose target is them, their identifiers in the knowledge graph and in other scans' graphs), and lists
  what only *mentions* them (notes, comments, evidence) for someone to deal with by hand, because cutting a name
  out of a note automatically could destroy records about other people.

Nothing here reaches the network.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import phonenumbers
from sqlalchemy import delete, or_, select, update

from argus.knowledge.normalise import normalise
from argus.storage.case_repo import visible
from argus.storage.db import (
    CaseCommentRow,
    CaseItemRow,
    CaseRow,
    CaseScanRow,
    EntityRow,
    EvidenceCaptureRow,
    IntelMatchRow,
    InvestigationRow,
    KnowledgeClaimRow,
    KnowledgeEntityRow,
    RelationRow,
    SubjectRow,
)

# What the person can be found by, and the knowledge graph's type for each.
FIELDS: dict[str, str] = {
    "names": "person",
    "emails": "email",
    "phones": "phone",
    "usernames": "username",
    "wallets": "crypto_wallet",
}
# Case entity items' types for each (see argus.api.case_routes.ENTITY_TYPES).
ITEM_TYPES: dict[str, str] = {"person": "names", "email": "emails", "phone": "phones", "username": "usernames",
                              "account": "usernames", "wallet": "wallets"}  # fmt: skip
SCAN_TYPES: dict[str, str] = {"email": "emails", "phone": "phones", "username": "usernames",
                              "crypto_wallet": "wallets", "person": "names"}  # fmt: skip
MAX_EACH = 20  # identifiers of each kind in one request
MIN_NAME = 4  # a name shorter than this would match half the workspace
MIN_DIGITS = 7  # a phone number's significant digits


class RequestError(ValueError):
    pass


def _fold(text: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().casefold()


@dataclass
class Person:
    """The person a request is about: their identifiers, normalised, and how to spot them in free text."""

    values: dict[str, list[str]] = field(default_factory=dict)  # field -> normalised values
    _patterns: list[tuple[str, re.Pattern[str]]] = field(default_factory=list)
    _digits: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def of(cls, identifiers: dict[str, list[str]]) -> Person:
        values: dict[str, list[str]] = {}
        for name, etype in FIELDS.items():
            given = [str(v).strip() for v in identifiers.get(name) or [] if str(v).strip()]
            if len(given) > MAX_EACH:
                raise RequestError(f"At most {MAX_EACH} {name} in one request")
            seen: list[str] = []
            for raw in given:
                value = normalise(etype, raw)
                if name == "names" and len(value) < MIN_NAME:
                    raise RequestError(f"“{raw}” is too short to search for: give the full name")
                if name == "phones" and len(re.sub(r"\D", "", value)) < MIN_DIGITS:
                    raise RequestError(f"“{raw}” is not a full phone number: give it with the country code")
                if value and value not in seen:
                    seen.append(value)
            if seen:
                values[name] = seen
        if not values:
            raise RequestError("Give at least one name, email address, phone number, username or wallet")
        person = cls(values=values)
        for name, found in values.items():
            for value in found:
                if name == "phones":
                    person._digits.append((value, _significant(value)))
                    continue
                if name == "usernames":
                    pattern = re.compile(rf"(?<![\w.-])@?{re.escape(value.lstrip('@'))}(?![\w-])", re.I)
                elif name == "names":
                    pattern = re.compile(r"\s+".join(re.escape(w) for w in value.split()), re.I)
                else:
                    pattern = re.compile(re.escape(value), re.I)
                person._patterns.append((value, pattern))
        return person

    @property
    def names_only(self) -> bool:
        return set(self.values) == {"names"}

    def has(self, name: str, raw: str) -> bool:
        """Whether a value of this kind (a field of FIELDS) is one of the person's."""
        return bool(raw) and normalise(FIELDS[name], str(raw)) in self.values.get(name, [])

    def mentions(self, *texts: Any) -> list[str]:
        """The person's identifiers that appear in these texts."""
        blob = "\n".join(str(t) for t in texts if t)
        if not blob:
            return []
        found = [value for value, pattern in self._patterns if pattern.search(blob)]
        if self._digits:
            digits = re.sub(r"\D", "", blob)
            found += [value for value, sig in self._digits if sig and sig in digits]
        return found

    def strong(self, matched: list[str]) -> bool:
        """Whether a match rests on more than a name (which two people can share)."""
        names = set(self.values.get("names", []))
        return any(m not in names for m in matched)


def _significant(e164: str) -> str:
    """A phone's national significant digits, which appear however it was written (+44 20..., 020...)."""
    try:
        return str(phonenumbers.parse(e164 if e164.startswith("+") else f"+{e164}").national_number)
    except phonenumbers.NumberParseException:
        return re.sub(r"\D", "", e164)


def _known_values(known: dict[str, Any]) -> dict[str, list[str]]:
    return {name: [str(v) for v in known.get(name) or []] for name in FIELDS if name != "names"} | {
        "names": [str(v) for v in known.get("names") or []]
    }


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


class Finder:
    """Finds, exports and erases one person's data in one workspace. ``who`` is the person handling the request:
    restricted cases they can't open are counted, never shown."""

    def __init__(self, app: Any):
        self.app = app
        self.db = app.state.db

    # ------------------------------------------------------------------ find
    async def find(self, workspace_id: str, who: str, person: Person) -> dict[str, Any]:
        out: dict[str, Any] = {"cases": {}, "subjects": [], "items": [], "evidence": [], "comments": [], "scans": [],
                               "knowledge": [], "names_only": person.names_only}  # fmt: skip
        async with self.db.session() as s:
            cases = {c.id: c for c in (await s.scalars(select(CaseRow).where(CaseRow.workspace_id == workspace_id)))}
            case_of_scan: dict[str, set[str]] = defaultdict(set)
            for scan_id, case_id in (await s.execute(select(CaseScanRow.investigation_id, CaseScanRow.case_id).where(
                    CaseScanRow.workspace_id == workspace_id))).all():  # fmt: skip
                case_of_scan[scan_id].add(case_id)

            def note_case(case_id: str) -> bool:
                """Record the case in the answer; whether its content may be shown to the handler."""
                case = cases[case_id]
                shown = visible(case, who)
                out["cases"].setdefault(case_id, {
                    "id": case_id, "visible": shown, "owner": case.created_by, "restricted": bool(case.restricted),
                    "legal_hold": bool(case.legal_hold), "status": case.status, "matches": 0,
                    **({"title": case.title, "lawful_basis": case.lawful_basis} if shown else {}),
                })["matches"] += 1  # fmt: skip
                return shown

            ids = list(cases)
            matched_subjects: set[str] = set()
            if ids:
                for row in (await s.scalars(select(SubjectRow).where(SubjectRow.case_id.in_(ids)))).all():
                    known = (row.data or {}).get("known") or {}
                    matched = [v for name, raws in _known_values(known).items() for v in raws if person.has(name, v)]
                    if person.has("names", row.name):
                        matched.append(normalise("person", row.name))
                    if not matched:
                        continue
                    matched_subjects.add(row.id)
                    entry: dict[str, Any] = {"id": row.id, "case_id": row.case_id,
                                             "strong": person.strong(matched)}  # fmt: skip
                    if entry.setdefault("shown", note_case(row.case_id)):
                        entry |= {"name": row.name, "matched": sorted(set(matched)), "known": known}
                    out["subjects"].append(entry)

                for item in (await s.scalars(select(CaseItemRow).where(CaseItemRow.case_id.in_(ids)))).all():
                    data = item.data or {}
                    about = item.kind == "entity" and (
                        (ITEM_TYPES.get(str(data.get("type"))) and person.has(ITEM_TYPES[str(data.get("type"))],
                                                                               str(data.get("value") or "")))
                        or str((data.get("attributes") or {}).get("subject") or "") in matched_subjects)  # fmt: skip
                    matched = person.mentions(item.title, item.body, data.get("value"), data.get("attributes"))
                    if not about and not matched:
                        continue
                    entry = {"id": item.id, "case_id": item.case_id, "kind": item.kind, "about": bool(about),
                             "strong": bool(about) or person.strong(matched)}  # fmt: skip
                    if entry.setdefault("shown", note_case(item.case_id)):
                        entry |= {"title": item.title, "matched": matched, "body": item.body, "data": data,
                                  "created_at": _iso(item.created_at)}  # fmt: skip
                    out["items"].append(entry)

                for cap in (await s.scalars(select(EvidenceCaptureRow).where(
                        EvidenceCaptureRow.workspace_id == workspace_id))).all():  # fmt: skip
                    if cap.case_id not in cases:
                        continue
                    matched = person.mentions(cap.url, cap.title, cap.note)
                    if not matched:
                        continue
                    entry = {"id": cap.id, "case_id": cap.case_id, "strong": person.strong(matched)}
                    if entry.setdefault("shown", note_case(cap.case_id)):
                        entry |= {"title": cap.title, "url": cap.url, "note": cap.note, "matched": matched,
                                  "digest": cap.digest, "captured_at": _iso(cap.captured_at)}  # fmt: skip
                    out["evidence"].append(entry)

                for com in (await s.scalars(select(CaseCommentRow).where(
                        CaseCommentRow.workspace_id == workspace_id, CaseCommentRow.deleted_at.is_(None)))).all():  # fmt: skip
                    if com.case_id not in cases:
                        continue
                    matched = person.mentions(com.body)
                    if not matched:
                        continue
                    entry = {"id": com.id, "case_id": com.case_id, "strong": person.strong(matched)}
                    if entry.setdefault("shown", note_case(com.case_id)):
                        entry |= {"body": com.body, "by": com.created_by, "matched": matched,
                                  "created_at": _iso(com.created_at)}  # fmt: skip
                    out["comments"].append(entry)

            # Scans: whose target is the person, and those whose findings mention them (the knowledge graph).
            scans: dict[str, dict[str, Any]] = {}
            for inv in (await s.execute(select(InvestigationRow.id, InvestigationRow.target, InvestigationRow.target_type,
                                               InvestigationRow.created_at).where(
                    InvestigationRow.workspace_id == workspace_id))).all():  # fmt: skip
                name = SCAN_TYPES.get(str(inv.target_type))
                if name and person.has(name, inv.target):
                    scans[inv.id] = {"id": inv.id, "about": True, "claims": 0, "sources": [],
                                     "target": inv.target, "created_at": _iso(inv.created_at)}  # fmt: skip
        knowledge = self.app.state.knowledge
        entities: list[dict[str, Any]] = []
        for name, values in person.values.items():
            for value in values:
                for entity in await knowledge.find(workspace_id, FIELDS[name], value):
                    entities.append(entity)
                    for claim in entity["claims"]:
                        inv = claim.get("investigation_id")
                        if not inv:
                            continue
                        scan = scans.setdefault(inv, {"id": inv, "about": False, "claims": 0, "sources": []})
                        scan["claims"] += 1
                        if claim.get("source") and claim["source"] not in scan["sources"]:
                            scan["sources"].append(claim["source"])
                        scan.setdefault("by_name_only", True)
                        if name != "names":
                            scan["by_name_only"] = False
        for scan in scans.values():
            in_cases = sorted(case_of_scan.get(scan["id"], set()) & set(cases))
            shown = True
            for case_id in in_cases:
                shown = note_case(case_id) and shown
            scan["case_ids"] = in_cases
            scan["strong"] = scan["about"] or not scan.pop("by_name_only", False)
            scan["shown"] = shown
            if not shown:
                scan = {k: scan[k] for k in ("id", "case_ids", "about", "strong", "shown")}
            out["scans"].append(scan)
        hidden = {s["id"] for s in out["scans"] if not s["shown"]}
        for entity in entities:
            claims = [c for c in entity["claims"] if c.get("investigation_id") not in hidden]
            out["knowledge"].append({"id": entity["id"], "type": entity["type"], "value": entity["value"],
                                     "claims": len(claims), "withheld": len(entity["claims"]) - len(claims)})  # fmt: skip
        out["counts"] = {k: len(out[k]) for k in ("subjects", "items", "evidence", "comments", "scans", "knowledge")}
        out["counts"]["cases"] = len(out["cases"])
        out["counts"]["restricted_cases"] = sum(1 for c in out["cases"].values() if not c["visible"])
        out["counts"]["held_cases"] = sum(1 for c in out["cases"].values() if c["legal_hold"])
        return out

    # ------------------------------------------------------------------ export
    async def export(self, workspace_id: str, who: str, person: Person) -> dict[str, Any]:
        """What an access request is answered with: the matches the handler may see, with their content, and the
        knowledge graph's claims about the person's identifiers (where and when each was found)."""
        found = await self.find(workspace_id, who, person)
        hidden_scans = {s["id"] for s in found["scans"] if not s["shown"]}
        claims: list[dict[str, Any]] = []
        knowledge = self.app.state.knowledge
        for name, values in person.values.items():
            for value in values:
                for entity in await knowledge.find(workspace_id, FIELDS[name], value):
                    for c in entity["claims"]:
                        if c.get("investigation_id") in hidden_scans:
                            continue
                        claims.append({"value": entity["value"], "type": entity["type"], "kind": c.get("kind"),
                                       "predicate": c.get("predicate"), "source": c.get("source"),
                                       "retrieved_at": c.get("retrieved_at"), "valid_from": c.get("valid_from"),
                                       "valid_to": c.get("valid_to"), "reliability": c.get("reliability"),
                                       "scan": c.get("investigation_id")})  # fmt: skip
        withheld = [{"case_id": c["id"], "owner": c["owner"], "matches": c["matches"]}
                    for c in found["cases"].values() if not c["visible"]]  # fmt: skip
        shown = {k: [e for e in found[k] if e["shown"]] for k in ("subjects", "items", "evidence", "comments")}
        return {
            "format": "argus-personal-data/1",
            "identifiers": person.values,
            "cases": [c for c in found["cases"].values() if c["visible"]],
            **shown,
            "scans": [s for s in found["scans"] if s["shown"]],
            "findings": claims,
            "withheld_restricted": withheld,
            "names_only": found["names_only"],
        }

    # ------------------------------------------------------------------ erase
    async def plan_erasure(self, workspace_id: str, who: str, person: Person) -> dict[str, Any]:
        """What :meth:`erase` would delete, what it leaves for a person to deal with, and what it keeps and why."""
        found = await self.find(workspace_id, who, person)
        cases = found["cases"]

        def blocked(case_ids: list[str]) -> str | None:
            for case_id in case_ids:
                case = cases[case_id]
                if case["legal_hold"]:
                    return "legal_hold"
                if not case["visible"]:
                    return "restricted"
            return None

        plan: dict[str, Any] = {"delete": defaultdict(list), "review": defaultdict(list), "kept": defaultdict(list)}

        def place(kind: str, entry: dict[str, Any], case_ids: list[str], erase: bool) -> None:
            why = blocked(case_ids)
            if why:
                plan["kept"][why].append({"kind": kind, "id": entry["id"], "case_ids": case_ids})
            elif erase and entry.get("strong", True):
                plan["delete"][kind].append(entry["id"])
            else:
                plan["review"][kind].append({"id": entry["id"], "case_ids": case_ids})

        for e in found["subjects"]:
            place("subjects", e, [e["case_id"]], True)
        for e in found["items"]:
            place("items", e, [e["case_id"]], bool(e.get("about")))
        for e in found["evidence"]:
            place("evidence", e, [e["case_id"]], False)
        for e in found["comments"]:
            place("comments", e, [e["case_id"]], False)
        for e in found["scans"]:
            if e.get("about"):
                place("scans", e, e["case_ids"], True)
            elif blocked(e["case_ids"]):
                plan["kept"][blocked(e["case_ids"]) or ""].append({"kind": "mentions", "id": e["id"],
                                                                   "case_ids": e["case_ids"]})  # fmt: skip
            elif e.get("strong"):
                plan["delete"]["mentions"].append(e["id"])  # the person's identifiers come out of that scan's graph
            else:
                plan["review"]["scans"].append({"id": e["id"], "case_ids": e["case_ids"]})
        out = {k: dict(v) for k, v in plan.items()}
        out["counts"] = {k: sum(len(x) for x in out[k].values()) for k in ("delete", "review", "kept")}
        out["names_only"] = found["names_only"]
        return out

    async def erase(self, workspace_id: str, who: str, person: Person) -> dict[str, Any]:
        """Delete what the plan lists. Legal hold and visibility are checked again, row by row, as it goes."""
        plan = await self.plan_erasure(workspace_id, who, person)
        todo = plan["delete"]
        done: dict[str, int] = defaultdict(int)
        repo = self.app.state.repo
        held_scans = {k["id"] for why, rows in plan["kept"].items() for k in rows if k["kind"] in ("scans", "mentions")}

        async def open_case(s: Any, case_id: str) -> bool:
            case = await s.get(CaseRow, case_id)
            return bool(case is not None and case.workspace_id == workspace_id and not case.legal_hold
                        and visible(case, who))  # fmt: skip

        async with self.db.session() as s, s.begin():
            for subject_id in todo.get("subjects", []):
                row = await s.get(SubjectRow, subject_id)
                if row is not None and await open_case(s, row.case_id):
                    await s.delete(row)
                    done["subjects"] += 1
            changed: set[str] = set()
            for item_id in todo.get("items", []):
                row = await s.get(CaseItemRow, item_id)
                if row is not None and await open_case(s, row.case_id):
                    await s.delete(row)
                    changed.add(row.case_id)
                    done["items"] += 1
            for case_id in changed:  # links to what was removed go with it
                for link in (await s.scalars(select(CaseItemRow).where(CaseItemRow.case_id == case_id,
                                                                       CaseItemRow.kind == "link"))).all():  # fmt: skip
                    ends = {(link.data or {}).get("from"), (link.data or {}).get("to")}
                    if ends & set(todo.get("items", [])):
                        await s.delete(link)
        for scan_id in todo.get("scans", []):
            if scan_id in held_scans or not await self._scan_free(workspace_id, who, scan_id):
                continue
            async with self.db.session() as s, s.begin():
                for item in (await s.scalars(select(CaseItemRow).join(CaseScanRow, CaseScanRow.item_id == CaseItemRow.id)
                                             .where(CaseScanRow.investigation_id == scan_id))).all():  # fmt: skip
                    await s.delete(item)
            if await repo.delete_investigation(scan_id):
                done["scans"] += 1
        for scan_id in todo.get("mentions", []):
            if scan_id in held_scans or not await self._scan_free(workspace_id, who, scan_id):
                continue
            done["mentions"] += await self._cut_from_scan(scan_id, person)
        done["knowledge"] = await self._forget_identifiers(workspace_id, person, held_scans)
        return {"erased": dict(done), "review": plan["review"], "kept": plan["kept"], "counts": plan["counts"]}

    async def _scan_free(self, workspace_id: str, who: str, scan_id: str) -> bool:
        """Whether a scan is in no case on hold and no case the handler can't open (checked again just before)."""
        async with self.db.session() as s:
            inv = await s.get(InvestigationRow, scan_id)
            if inv is None or inv.workspace_id != workspace_id:
                return False
            rows = (await s.scalars(select(CaseRow).join(CaseScanRow, CaseScanRow.case_id == CaseRow.id)
                                    .where(CaseScanRow.investigation_id == scan_id))).all()  # fmt: skip
        return all(not c.legal_hold and visible(c, who) for c in rows)

    async def _cut_from_scan(self, scan_id: str, person: Person) -> int:
        """Take the person's identifiers (and their links) out of one scan's graph; returns how many entities."""
        removed: list[str] = []
        async with self.db.session() as s, s.begin():
            for row in (await s.scalars(select(EntityRow).where(EntityRow.investigation_id == scan_id))).all():
                name = SCAN_TYPES.get(str(row.type))
                if name and name != "names" and person.has(name, row.value):
                    removed.append(row.entity_id)
                    await s.delete(row)
            if removed:
                await s.execute(delete(RelationRow).where(RelationRow.investigation_id == scan_id, or_(
                    RelationRow.source_id.in_(removed), RelationRow.target_id.in_(removed))))  # fmt: skip
                await s.execute(delete(IntelMatchRow).where(IntelMatchRow.investigation_id == scan_id,
                                                            IntelMatchRow.entity_id.in_(removed)))  # fmt: skip
        if removed:
            cache = getattr(self.app.state.repo, "_graph_cache", None)
            if isinstance(cache, dict):
                cache.pop(scan_id, None)
        return len(removed)

    async def _forget_identifiers(self, workspace_id: str, person: Person, held_scans: set[str]) -> int:
        """Delete the knowledge graph's claims about the person's identifiers, except those from scans that are
        kept (on hold or restricted), and the entities left with none. Names are left: they are per scan, and go
        with the scans and graphs above."""
        knowledge = self.app.state.knowledge
        gone = 0
        for name, values in person.values.items():
            if name == "names":
                continue
            for value in values:
                lookup = await knowledge.lookup_key(workspace_id, FIELDS[name], value)
                if lookup is None:
                    continue
                async with self.db.session() as s, s.begin():
                    rows = (await s.scalars(select(KnowledgeEntityRow).where(
                        KnowledgeEntityRow.workspace_id == workspace_id, KnowledgeEntityRow.type == FIELDS[name],
                        KnowledgeEntityRow.lookup == lookup))).all()  # fmt: skip
                    for row in rows:
                        c = KnowledgeClaimRow
                        mine = or_(c.subject_id == row.id, c.object_id == row.id)
                        keep = c.investigation_id.in_(sorted(held_scans)) if held_scans else None
                        stmt = delete(c).where(mine) if keep is None else delete(c).where(mine, ~keep)
                        await s.execute(stmt)
                        left = (await s.scalars(select(c.id).where(mine).limit(1))).first()
                        if left is None:
                            # what was merged into it stands on its own again (as when its scans are deleted)
                            await s.execute(update(KnowledgeEntityRow).where(KnowledgeEntityRow.merged_into == row.id)
                                            .values(merged_into=None))  # fmt: skip
                            await s.delete(row)
                            gone += 1
        return gone
