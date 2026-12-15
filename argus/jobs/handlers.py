"""The kinds of job workers run. Importing this module registers them."""

from __future__ import annotations

import asyncio
from typing import Any

from argus.jobs.worker import Context, Released, job

SOURCE_HEALTH_CHECK = "source_health.check"


@job(SOURCE_HEALTH_CHECK, timeout=900, max_attempts=2, priority=50)
async def check_sources(ctx: Context) -> dict[str, Any]:
    """The owner's "Check now" in the console: ask every data source about its known public record."""
    state = await ctx.app.state.source_health.run()
    statuses = [s.get("status") for s in (state.get("sources") or {}).values()]
    return {"checked": len(statuses), "failing": statuses.count("failing"), "working": statuses.count("working")}


@job("scan.run", timeout=12 * 3600, max_attempts=3, priority=100)
async def run_scan(ctx: Context) -> dict[str, Any]:
    """A scan, on a worker (1.202.0, ``ARGUS_SCANS_ON_WORKERS``): resumed by another worker if this one stops."""
    from argus.api import scan_jobs

    return await scan_jobs.run(ctx)


EVIDENCE_MOVE = "evidence.move"


@job(EVIDENCE_MOVE, timeout=6 * 3600, max_attempts=3, priority=150)
async def move_evidence(ctx: Context) -> dict[str, Any]:
    """The owner's "Move" in Evidence storage (1.206.0): every evidence file to where ``ARGUS_EVIDENCE_STORE`` now
    says. Batches commit as they go, so a move that stops is carried on by its next attempt."""
    from argus.storage import evidence_files

    stop = asyncio.Event()

    async def either() -> None:
        waits = [asyncio.create_task(ctx.stop.wait()), asyncio.create_task(ctx.leaving.wait())]
        try:
            await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            stop.set()
        finally:
            for waiting in waits:
                waiting.cancel()

    watcher = asyncio.create_task(either())
    try:
        to = "s3" if ctx.app.state.settings.evidence_store == "s3" else "database"
        done = await evidence_files.move(ctx.app.state.db, ctx.app.state.evidence_objects, to, stop=stop)
    finally:
        watcher.cancel()
    if ctx.leaving.is_set() and done["left"]:
        raise Released("The worker is stopping: another carries on with the move")
    return {"to": to, **done}
