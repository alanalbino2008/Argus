"""AI usage: one row per AI analyst request, and the month's totals for the owner console."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from argus.storage.db import AiUsageRow, Database, WorkspaceAiRow


def _month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(UTC)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


class AiUsageRepository:
    def __init__(self, db: Database):
        self.db = db

    async def record(self, *, workspace_id: str, task: str, model: str, via: str, input_tokens: int,
                     output_tokens: int, cost_usd: float | None, credits: int) -> None:  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(AiUsageRow(id=f"ai_{secrets.token_hex(8)}", workspace_id=workspace_id, task=task[:16],
                             model=(model or "")[:100], via=(via or "")[:16], input_tokens=int(input_tokens or 0),
                             output_tokens=int(output_tokens or 0), cost_usd=cost_usd, credits=int(credits or 0),
                             created_at=datetime.now(UTC)))  # fmt: skip

    async def month(self, now: datetime | None = None, *, workspace_id: str | None = None) -> dict[str, Any]:
        """This month's AI requests: totals, by task, by model, and the workspaces that used most."""
        since = _month_start(now)
        cols = (func.count(AiUsageRow.id), func.coalesce(func.sum(AiUsageRow.input_tokens), 0),
                func.coalesce(func.sum(AiUsageRow.output_tokens), 0), func.coalesce(func.sum(AiUsageRow.cost_usd), 0.0),
                func.coalesce(func.sum(AiUsageRow.credits), 0))  # fmt: skip

        def where(q: Any) -> Any:
            q = q.where(AiUsageRow.created_at >= since)
            return q.where(AiUsageRow.workspace_id == workspace_id) if workspace_id else q

        def shape(row: Any) -> dict[str, Any]:
            return {"requests": int(row[0]), "input_tokens": int(row[1]), "output_tokens": int(row[2]),
                    "cost_usd": round(float(row[3]), 4), "credits": int(row[4])}  # fmt: skip

        async with self.db.session() as s:
            total = (await s.execute(where(select(*cols)))).one()
            tasks = (await s.execute(where(select(AiUsageRow.task, *cols)).group_by(AiUsageRow.task))).all()
            models = (await s.execute(where(select(AiUsageRow.model, *cols)).group_by(AiUsageRow.model))).all()
            top = (await s.execute(where(select(AiUsageRow.workspace_id, *cols)).group_by(AiUsageRow.workspace_id)
                                   .order_by(func.sum(AiUsageRow.cost_usd).desc()).limit(10))).all()  # fmt: skip
        return {"since": since.isoformat(), **shape(total),
                "by_task": {r[0]: shape(r[1:]) for r in tasks}, "by_model": {r[0]: shape(r[1:]) for r in models},
                "top_workspaces": [{"workspace_id": r[0], **shape(r[1:])} for r in top]}  # fmt: skip


class AiPolicyRepository:
    """Whether each workspace uses AI, and its monthly budget (1.229.0). A workspace with no row follows the
    server's default (``ARGUS_AI_DEFAULT``, off unless set)."""

    def __init__(self, db: Database, settings: Any = None):
        self.db, self.settings = db, settings  # read on every call: the owner console can change the default

    @property
    def default_on(self) -> bool:
        return str(getattr(self.settings, "ai_default", "off")) == "on"

    async def get(self, workspace_id: str) -> dict[str, Any]:
        async with self.db.session() as s:
            row = await s.get(WorkspaceAiRow, workspace_id)
        if row is None:
            return {"enabled": self.default_on, "monthly_budget_usd": None, "updated_at": None, "updated_by": None,
                    "default": True}  # fmt: skip
        return {"enabled": bool(row.enabled), "monthly_budget_usd": row.monthly_budget_usd,
                "updated_at": row.updated_at.isoformat() if row.updated_at else None, "updated_by": row.updated_by,
                "default": False}  # fmt: skip

    async def set(self, workspace_id: str, *, enabled: bool, monthly_budget_usd: float | None,
                  by: str) -> dict[str, Any]:  # fmt: skip
        async with self.db.session() as s, s.begin():
            row = await s.get(WorkspaceAiRow, workspace_id)
            if row is None:
                row = WorkspaceAiRow(workspace_id=workspace_id)
                s.add(row)
            row.enabled, row.monthly_budget_usd = enabled, monthly_budget_usd
            row.updated_at, row.updated_by = datetime.now(UTC), by[:128]
        return await self.get(workspace_id)
