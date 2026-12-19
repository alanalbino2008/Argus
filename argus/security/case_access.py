"""Need-to-know access to cases (1.241.0): a lawful basis for the work, and break-glass.

**A lawful basis.** Every case already states its purpose. A case can also record the lawful basis for
processing people's data in it (UK and EU data-protection law, Article 6, plus the special-purposes and
law-enforcement regimes). A workspace chooses how strictly it is needed (:data:`REQUIRE_LEVELS`):

* ``off``: optional (workspaces made before 1.241.0 start here, so nothing changes under them);
* ``people``: needed before a person is added to the case or researched in it (new workspaces start here);
* ``all``: needed for every case, from the moment it is opened.

**Break-glass.** A restricted case is open only to its owner and the members listed, with no administrator
exception: a journalist protecting a source needs the case hidden even from colleagues. Some organisations
need a way in when the owner is unreachable (an incident, a legal demand, someone who has left). A workspace
can allow that (off by default). An administrator then opens the case by giving a reason, for a few hours at
most, and:

* the access is **read only**: they can look, not change, add or delete;
* it is **never silent**: the audit log records it, the workspace gets a high-severity alert, and the case's
  owner and members are told in their inbox;
* the owner or a member can **end it early**, and the case keeps a record of every opening;
* it can need **a second administrator's approval** (protect ``case.break_glass`` in the approval policy);
* it reaches **only the case itself**, never the cross-case lookups in the knowledge graph or the Index.
"""

from __future__ import annotations

import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from argus.storage.db import CaseAccessGrantRow, CasePolicyRow, Database

LAWFUL_BASES: dict[str, str] = {
    "consent": "Consent of the person",
    "contract": "A contract with the person",
    "legal_obligation": "A legal obligation",
    "vital_interests": "Someone's vital interests",
    "public_task": "A public task or official authority",
    "legitimate_interests": "Legitimate interests (with a balancing test)",
    "journalism": "Journalism in the public interest (special purposes)",
    "law_enforcement": "Law enforcement",
    "legal_claims": "Establishing, exercising or defending legal claims",
    "other": "Other (explained in the authorisation)",
}
REQUIRE_LEVELS = ("off", "people", "all")
NEW_WORKSPACE_LEVEL = "people"
MAX_HOURS = 24
MIN_REASON = 20
CACHE_SECONDS = 30.0


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _iso(value: datetime | None) -> str | None:
    return _aware(value).isoformat() if value is not None else None


class BasisMissing(ValueError):
    """The workspace's policy needs a lawful basis on the case for what was asked."""


def basis_problem(basis: str | None, authorization: str | None) -> str | None:
    """Why a lawful basis as given cannot be used, or None."""
    if basis and basis not in LAWFUL_BASES:
        return f"Lawful basis must be one of: {', '.join(LAWFUL_BASES)}"
    if basis == "other" and not (authorization or "").strip():
        return "With the lawful basis \u201cother\u201d, explain it in the authorisation"
    return None


def _policy(row: CasePolicyRow | None) -> dict[str, Any]:
    return {
        "require_basis": row.require_basis if row else "off",
        "break_glass": bool(row.break_glass) if row else False,
        "break_glass_hours": int(row.break_glass_hours) if row else 4,
        "updated_at": _iso(row.updated_at) if row else None,
        "updated_by": row.updated_by if row else None,
    }


def _grant(row: CaseAccessGrantRow, now: datetime | None = None) -> dict[str, Any]:
    now = now or _now()
    active = row.ended_at is None and _aware(row.expires_at) > now
    return {"id": row.id, "case_id": row.case_id, "who": row.who, "reason": row.reason,
            "granted_at": _iso(row.granted_at), "expires_at": _iso(row.expires_at), "ended_at": _iso(row.ended_at),
            "ended_by": row.ended_by, "active": active}  # fmt: skip


class CasePolicies:
    """Each workspace's case policy, read through a short cache so a change reaches every replica quickly."""

    def __init__(self, db: Database):
        self.db = db
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    async def get(self, workspace_id: str) -> dict[str, Any]:
        cached = self._cache.get(workspace_id)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        async with self.db.session() as s:
            policy = _policy(await s.get(CasePolicyRow, workspace_id))
        self._cache[workspace_id] = (time.monotonic() + CACHE_SECONDS, policy)
        return policy

    async def set(self, workspace_id: str, by: str, **changes: Any) -> dict[str, Any]:
        if "require_basis" in changes and changes["require_basis"] not in REQUIRE_LEVELS:
            raise ValueError(f"require_basis must be one of: {', '.join(REQUIRE_LEVELS)}")
        if "break_glass_hours" in changes and not 1 <= int(changes["break_glass_hours"]) <= MAX_HOURS:
            raise ValueError(f"break_glass_hours must be between 1 and {MAX_HOURS}")
        async with self.db.session() as s, s.begin():
            row = await s.get(CasePolicyRow, workspace_id)
            if row is None:
                row = CasePolicyRow(workspace_id=workspace_id, require_basis="off", break_glass=False,
                                    break_glass_hours=4, updated_at=_now())  # fmt: skip
                s.add(row)
            for key in ("require_basis", "break_glass", "break_glass_hours"):
                if changes.get(key) is not None:
                    setattr(row, key, changes[key])
            row.updated_at, row.updated_by = _now(), by[:128]
            policy = _policy(row)
        self._cache.pop(workspace_id, None)
        return policy

    async def needs_basis(self, workspace_id: str, case: dict[str, Any], *, for_people: bool) -> None:
        """Raise :class:`BasisMissing` when the policy needs a lawful basis this case doesn't have."""
        level = (await self.get(workspace_id))["require_basis"]
        if case.get("lawful_basis") or level == "off" or (level == "people" and not for_people):
            return
        if for_people:
            raise BasisMissing("This workspace needs a lawful basis on the case before a person is researched in "
                               "it: record one in the case's details")  # fmt: skip
        raise BasisMissing("This workspace needs a lawful basis on every case: choose one")


def new_workspace_policy(workspace_id: str, by: str | None) -> CasePolicyRow:
    """The policy a workspace made from 1.241.0 on starts with: a basis before researching a person."""
    return CasePolicyRow(workspace_id=workspace_id, require_basis=NEW_WORKSPACE_LEVEL, break_glass=False,
                         break_glass_hours=4, updated_at=_now(), updated_by=(by or None))  # fmt: skip


class BreakGlass:
    """Administrators' time-limited, read-only access to restricted cases, and the record of it."""

    def __init__(self, db: Database):
        self.db = db

    async def open(self, *, workspace_id: str, case_id: str, who: str, reason: str, hours: int) -> dict[str, Any]:
        now = _now()
        row = CaseAccessGrantRow(id=f"bg_{secrets.token_hex(8)}", workspace_id=workspace_id, case_id=case_id,
                                 who=who[:128], reason=reason.strip()[:500], granted_at=now,
                                 expires_at=now + timedelta(hours=max(1, min(int(hours), MAX_HOURS))))  # fmt: skip
        async with self.db.session() as s, s.begin():
            for old in (await s.scalars(select(CaseAccessGrantRow).where(
                    CaseAccessGrantRow.case_id == case_id, CaseAccessGrantRow.who == row.who,
                    CaseAccessGrantRow.ended_at.is_(None), CaseAccessGrantRow.expires_at > now))).all():  # fmt: skip
                old.ended_at, old.ended_by = now, row.who  # a new opening replaces their earlier one
            s.add(row)
        return _grant(row, now)

    async def active(self, workspace_id: str, who: str, case_ids: list[str] | None = None) -> dict[str, dict[str, Any]]:
        """This person's live grants, by case."""
        now = _now()
        stmt = select(CaseAccessGrantRow).where(CaseAccessGrantRow.workspace_id == workspace_id,
                                                CaseAccessGrantRow.who == who, CaseAccessGrantRow.ended_at.is_(None),
                                                CaseAccessGrantRow.expires_at > now)  # fmt: skip
        if case_ids is not None:
            if not case_ids:
                return {}
            stmt = stmt.where(CaseAccessGrantRow.case_id.in_(case_ids))
        async with self.db.session() as s:
            rows = (await s.scalars(stmt)).all()
        return {r.case_id: _grant(r, now) for r in rows}

    async def history(self, case_id: str, limit: int = 50) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseAccessGrantRow).where(CaseAccessGrantRow.case_id == case_id)
                                    .order_by(CaseAccessGrantRow.granted_at.desc()).limit(limit))).all()  # fmt: skip
        now = _now()
        return [_grant(r, now) for r in rows]

    async def end(self, *, case_id: str, grant_id: str, by: str) -> dict[str, Any] | None:
        """End a live grant early; None when there is no such live grant on this case."""
        now = _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseAccessGrantRow, grant_id)
            if row is None or row.case_id != case_id or row.ended_at is not None or _aware(row.expires_at) <= now:
                return None
            row.ended_at, row.ended_by = now, by[:128]
            return _grant(row, now)

    async def end_all(self, case_id: str, by: str, *, who: list[str] | None = None) -> int:
        """End every live grant on a case (or those of the people given): when it stops being restricted or
        someone joins as a member, their grant has no more purpose."""
        now = _now()
        stmt = select(CaseAccessGrantRow).where(CaseAccessGrantRow.case_id == case_id,
                                                CaseAccessGrantRow.ended_at.is_(None),
                                                CaseAccessGrantRow.expires_at > now)  # fmt: skip
        if who is not None:
            if not who:
                return 0
            stmt = stmt.where(CaseAccessGrantRow.who.in_(who))
        async with self.db.session() as s, s.begin():
            rows = (await s.scalars(stmt)).all()
            for row in rows:
                row.ended_at, row.ended_by = now, by[:128]
        return len(rows)


__all__ = ["LAWFUL_BASES", "REQUIRE_LEVELS", "BasisMissing", "BreakGlass", "CasePolicies", "basis_problem",
           "new_workspace_policy"]  # fmt: skip
