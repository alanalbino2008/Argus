"""``argus --worker`` and ``argus --scheduler``: processes that serve nothing.

Both start the server's state exactly as the web server does and run until they get SIGTERM or SIGINT.

* ``--worker`` (1.201.0, ``ARGUS_ROLE=worker``) runs queued jobs only. On stopping it finishes, or gives back,
  the jobs it is running.
* ``--scheduler`` (1.203.0, ``ARGUS_ROLE=scheduler``) runs the scheduled background checks only, while it is
  the elected leader (see ``argus.jobs.leader``). On stopping it gives up the lease so a standby takes over.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

logger = logging.getLogger("argus.jobs")


async def run_worker(stop: asyncio.Event | None = None) -> int:
    return await _run("worker", stop)


async def run_scheduler(stop: asyncio.Event | None = None) -> int:
    return await _run("scheduler", stop)


async def _run(role: str, stop: asyncio.Event | None) -> int:
    from argus.core.settings import get_settings

    get_settings.cache_clear()  # ARGUS_ROLE was set just before
    from argus.api.server import app, lifespan

    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):  # Windows has no signal handlers
            loop.add_signal_handler(sig, stop.set)
    await _wait_for_database(stop)
    if stop.is_set():
        return 0
    async with lifespan(app):
        if role == "worker":
            worker = app.state.worker
            logger.info("Worker %s is running %d job(s) at a time", worker.id if worker else "-",
                        worker.concurrency if worker else 0)  # fmt: skip
        else:
            background = app.state.background
            logger.info("Scheduler %s is %s", background.holder if background else "-",
                        "running the scheduled checks" if background and background.leader
                        else "standing by for the scheduled checks")  # fmt: skip
        await stop.wait()
        logger.info("Stopping: %s", "finishing or giving back the jobs this worker is running" if role == "worker"
                    else "stopping the scheduled checks and giving up the lease")  # fmt: skip
    return 0


async def _wait_for_database(stop: asyncio.Event) -> None:
    """In a fresh deployment the database may still be starting: wait for it (up to
    ``ARGUS_MIGRATE_WAIT_SECONDS``, 90 by default) rather than exit and be restarted with a growing back-off."""
    import os
    import time

    from sqlalchemy import text

    from argus.core.settings import get_settings
    from argus.storage import Database

    deadline = time.monotonic() + float(os.environ.get("ARGUS_MIGRATE_WAIT_SECONDS", "90"))
    while not stop.is_set():
        db = Database(get_settings().database_url)
        try:
            async with db.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return
        except (OSError, ConnectionError) as exc:  # refused / DNS not ready / reset
            if time.monotonic() >= deadline:
                raise
            logger.warning("Database not reachable yet (%s); retrying...", type(exc).__name__)
            await asyncio.sleep(2)
        finally:
            await db.dispose()
