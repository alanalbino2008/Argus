"""The kinds of job workers run. Importing this module registers them."""

from __future__ import annotations

from typing import Any

from argus.jobs.worker import Context, job

SOURCE_HEALTH_CHECK = "source_health.check"


@job(SOURCE_HEALTH_CHECK, timeout=900, max_attempts=2, priority=50)
async def check_sources(ctx: Context) -> dict[str, Any]:
    """The owner's "Check now" in the console: ask every data source about its known public record."""
    state = await ctx.app.state.source_health.run()
    statuses = [s.get("status") for s in (state.get("sources") or {}).values()]
    return {"checked": len(statuses), "failing": statuses.count("failing"), "working": statuses.count("working")}
