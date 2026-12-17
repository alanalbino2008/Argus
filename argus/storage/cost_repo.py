"""Cost per search (1.221.0): the finished scans of a period, compared with the period before.

Read from ``search_costs``: one row of numbers per finished scan (see :mod:`argus.core.costs`). A "search" is a
scan, whatever started it (a person search runs several).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from argus.storage.db import Database, SearchCostRow

MAX_ROWS = 100_000  # per period; beyond that the report says it is a sample


def _summary(rows: list[Any]) -> dict[str, Any]:
    n = len(rows)
    requests = sorted(r.requests for r in rows)
    local = sum(r.local for r in rows)
    api = sum(r.api for r in rows)

    def per(total: float) -> float:
        return round(total / n, 2) if n else 0.0

    def pct(q: float) -> int:
        return requests[min(n - 1, int(q * n))] if n else 0

    return {
        "searches": n, "requests_per_search": per(sum(requests)), "requests_median": pct(0.5),
        "requests_p90": pct(0.9), "paid_per_search": per(sum(r.paid for r in rows)),
        "retries_per_search": per(sum(r.retries for r in rows)),
        "throttled_per_search": per(sum(r.throttled for r in rows)),
        "local_answers": local, "api_answers": api,
        "local_share": round(local / (local + api), 3) if local + api else None,
        "seconds_per_search": per(sum(r.duration_seconds for r in rows)),
    }  # fmt: skip


def _change(now: float, before: float) -> float | None:
    """The relative change (-0.25 is a quarter less); None without a baseline."""
    return round((now - before) / before, 3) if before else None


async def report(db: Database, *, days: int = 30, workspace_id: str | None = None,
                 now: datetime | None = None) -> dict[str, Any]:  # fmt: skip
    now = now or datetime.now(UTC)
    start, before = now - timedelta(days=days), now - timedelta(days=2 * days)
    cols = (SearchCostRow.finished_at, SearchCostRow.target_type, SearchCostRow.requests, SearchCostRow.retries,
            SearchCostRow.throttled, SearchCostRow.paid, SearchCostRow.local, SearchCostRow.api,
            SearchCostRow.duration_seconds, SearchCostRow.detail)  # fmt: skip

    async def rows(since: datetime, until: datetime) -> list[Any]:
        query = select(*cols).where(SearchCostRow.finished_at >= since, SearchCostRow.finished_at < until)
        if workspace_id:
            query = query.where(SearchCostRow.workspace_id == workspace_id)
        async with db.session() as s:
            return list((await s.execute(query.order_by(SearchCostRow.finished_at.desc()).limit(MAX_ROWS))).all())

    current, previous = await rows(start, now), await rows(before, start)
    this, last = _summary(current), _summary(previous)
    sources: dict[str, Counter[str]] = {"local": Counter(), "api": Counter(), "paid": Counter()}
    by_type: dict[str, list[Any]] = defaultdict(list)
    by_day: dict[str, list[Any]] = defaultdict(list)
    for r in current:
        for kind, counter in sources.items():
            counter.update({k: int(v) for k, v in ((r.detail or {}).get(kind) or {}).items()})
        by_type[r.target_type].append(r)
        when = r.finished_at if r.finished_at.tzinfo else r.finished_at.replace(tzinfo=UTC)
        by_day[when.date().isoformat()].append(r)
    return {
        "days": days, "since": start.isoformat(), "until": now.isoformat(), "current": this, "previous": last,
        "change": {k: _change(this[k], last[k]) for k in ("requests_per_search", "paid_per_search")
                   if last["searches"] and this["searches"]},
        "sampled": len(current) >= MAX_ROWS,
        "by_source": {kind: dict(counter.most_common(20)) for kind, counter in sources.items()},
        "by_type": {t: {k: v for k, v in _summary(rs).items() if k in ("searches", "requests_per_search",
                                                                       "paid_per_search", "local_share")}
                    for t, rs in sorted(by_type.items(), key=lambda kv: -len(kv[1]))},
        "daily": [{"day": d, **{k: v for k, v in _summary(rs).items() if k in ("searches", "requests_per_search",
                                                                              "paid_per_search", "local_share")}}
                  for d, rs in sorted(by_day.items())],
    }  # fmt: skip
