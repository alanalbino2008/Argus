"""Pushed signals between the servers of one deployment (1.204.0).

Servers used to find out about each other's work by looking at the database every so often: a worker every few
seconds for new jobs, a browser following a scan on another server every second, a running scan for a cancel
at its next heartbeat, a server for the owner's new settings every half minute. A signal tells them at once.

* **PostgreSQL**: ``NOTIFY`` on one channel. Each process keeps one connection listening (``LISTEN``), and
  starts it again, with a back-off, if it drops.
* **SQLite** (one computer): the signal goes straight to the listeners in this process.

A signal is only a nudge: "job X is done", "scan Y saved a checkpoint". The work itself is always read from the
database, so a missed signal costs only time. Everything that listens still looks every so often, just much
less often. After the listening connection comes back, every listener is nudged once (``{"resync": True}``),
for whatever it may have missed meanwhile.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import weakref
from collections.abc import Callable
from typing import Any

from sqlalchemy import text

logger = logging.getLogger("argus.signals")

CHANNEL = "argus_signals"
MAX_PAYLOAD = 7900  # PostgreSQL refuses a NOTIFY payload of 8000 bytes or more
KEEPALIVE = 30.0  # seconds between checks that the listening connection is still there
RETRY_MAX = 30.0

Listener = Callable[[dict[str, Any]], None]

# SQLite: the Signals of every Database on one file in this process hear each other (one computer, one server)
_LOCAL: dict[str, weakref.WeakSet[Signals]] = {}


class Signals:
    def __init__(self, db: Any):
        self.db = db
        self.postgres = db.dialect == "postgresql"
        self._listeners: dict[str, list[Listener]] = {}
        self._task: asyncio.Task[None] | None = None
        self.connected = not self.postgres  # SQLite: always "connected"
        self.sent = self.received = self.reconnects = 0
        if not self.postgres:
            _LOCAL.setdefault(str(db.url), weakref.WeakSet()).add(self)

    # ------------------------------------------------------------------ listening
    def subscribe(self, topic: str, listener: Listener) -> Callable[[], None]:
        """Call ``listener(data)`` for every signal on ``topic`` (and ``{"resync": True}`` after a reconnect).
        Returns the function that stops it. Listeners run on the event loop and must not block."""
        self._listeners.setdefault(topic, []).append(listener)
        if self.postgres and self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._listen(), name="signals-listener")

        def unsubscribe() -> None:
            listeners = self._listeners.get(topic, [])
            if listener in listeners:
                listeners.remove(listener)

        return unsubscribe

    async def wait(self, topic: str, match: Callable[[dict[str, Any]], bool], timeout: float) -> bool:
        """Wait up to ``timeout`` seconds for a signal on ``topic`` that ``match`` accepts (or a resync)."""
        heard = asyncio.Event()

        def listener(data: dict[str, Any]) -> None:
            if data.get("resync") or match(data):
                heard.set()

        stop = self.subscribe(topic, listener)
        try:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(heard.wait(), timeout)
            return heard.is_set()
        finally:
            stop()

    def _deliver(self, topic: str, data: dict[str, Any]) -> None:
        self.received += 1
        for listener in list(self._listeners.get(topic, [])):
            try:
                listener(data)
            except Exception:  # noqa: PERF203 - one broken listener must not keep the signal from the others
                logger.exception("A listener for %s signals failed", topic)

    def _resync(self) -> None:
        for topic in list(self._listeners):
            self._deliver(topic, {"resync": True})

    def _on_notify(self, _conn: Any, _pid: int, _channel: str, payload: str) -> None:
        try:
            message = json.loads(payload)
            topic, data = str(message["t"]), dict(message.get("d") or {})
        except (ValueError, KeyError, TypeError):
            logger.warning("Ignored a signal that could not be read")
            return
        self._deliver(topic, data)

    async def _listen(self) -> None:
        delay = 1.0
        while True:
            try:
                async with self.db.engine.connect() as conn:
                    raw = await conn.get_raw_connection()
                    pg = raw.driver_connection  # asyncpg's own connection: LISTEN needs it
                    await pg.add_listener(CHANNEL, self._on_notify)
                    self.connected, delay = True, 1.0
                    self._resync()  # anything sent while this process was not listening
                    try:
                        while True:
                            await asyncio.sleep(KEEPALIVE)
                            await pg.execute("SELECT 1")
                    finally:
                        self.connected = False
                        with contextlib.suppress(Exception):
                            await pg.remove_listener(CHANNEL, self._on_notify)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the database went away: listen again when it is back
                logger.warning("Lost the connection that listens for signals (%s); trying again in %.0f s",
                               type(exc).__name__, delay)  # fmt: skip
            self.reconnects += 1
            await asyncio.sleep(delay)
            delay = min(RETRY_MAX, delay * 2)

    # ------------------------------------------------------------------ sending
    async def publish(self, topic: str, data: dict[str, Any] | None = None) -> None:
        """Tell every server of the deployment (this one included). Never raises: a signal is only a nudge."""
        data = data or {}
        self.sent += 1
        if not self.postgres:
            for signals in list(_LOCAL.get(str(self.db.url), ())):
                asyncio.get_running_loop().call_soon(signals._deliver, topic, data)
            return
        payload = json.dumps({"t": topic, "d": data}, separators=(",", ":"), default=str)
        if len(payload.encode()) > MAX_PAYLOAD:
            payload = json.dumps({"t": topic, "d": {}}, separators=(",", ":"))  # listeners re-read the database
        try:
            async with self.db.engine.connect() as conn:
                await conn.execute(
                    text("SELECT pg_notify(:channel, :payload)"), {"channel": CHANNEL, "payload": payload}
                )
                await conn.commit()
        except Exception as exc:  # noqa: BLE001 - the others find out at their next look instead
            logger.debug("Could not send a %s signal: %r", topic, exc)

    def state(self) -> dict[str, Any]:
        return {"mode": "postgres" if self.postgres else "local", "connected": self.connected,
                "sent": self.sent, "received": self.received, "reconnects": self.reconnects}  # fmt: skip

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.connected = not self.postgres
