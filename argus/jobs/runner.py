"""``argus --worker``: a process that runs queued jobs and serves nothing (1.201.0).

It starts the server's state exactly as the web server does (``ARGUS_ROLE=worker`` leaves out the website and
the scheduled background checks) and runs until it gets SIGTERM or SIGINT, then finishes or gives back the jobs
it is running before it exits.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

logger = logging.getLogger("argus.jobs")


async def run_worker(stop: asyncio.Event | None = None) -> int:
    from argus.core.settings import get_settings

    get_settings.cache_clear()  # ARGUS_ROLE was set just before
    from argus.api.server import app, lifespan

    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):  # Windows has no signal handlers
            loop.add_signal_handler(sig, stop.set)
    async with lifespan(app):
        worker = app.state.worker
        logger.info("Worker %s is running %d job(s) at a time", worker.id if worker else "-",
                    worker.concurrency if worker else 0)  # fmt: skip
        await stop.wait()
        logger.info("Stopping: finishing or giving back the jobs this worker is running")
    return 0
