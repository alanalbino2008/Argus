"""Testing a plugin without the network: recorded answers, replayed, through the same host checks as in Argus.

Record once, against the live service::

    recording = await testing.record(MyCollector, EntityType.PERSON, "Ada Lovelace")
    testing.save(Path("tests/recordings/my_collector.recording.json.gz"), recording)

then test on the recording, as often as you like, offline::

    async def test_finds_what_it_found_live():
        result = await testing.replay(MyCollector, testing.load(PATH))
        assert result["missed"] == [] and testing.found_count(result) >= 1

Both run the collector the way Argus does: a request to a host its manifest doesn't name raises
:class:`~argus.sdk.egress.PluginEgressRefused`, so a test fails where Argus would refuse. Keys in query strings and
headers are never saved in a recording (``argus.intel.source_recordings``).
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from argus import __version__
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run
from argus.intel.source_recordings import Recorder, RecordingError, Replay, found_count, load, save
from argus.modules.base import BaseModule
from argus.sdk.egress import GuardedHttp, PluginEgressRefused
from argus.sdk.manifest import HostRules, target_host, validate

__all__ = ["PluginEgressRefused", "RecordingError", "check", "found_count", "load", "record", "replay", "run", "save"]


def check(cls: type[BaseModule]) -> None:
    """Raise AssertionError if Argus would refuse to load this collector (its manifest, its declarations)."""
    from argus.modules import ALL_MODULE_CLASSES
    from argus.modules.plugins import _validate

    builtin = {c.name for c in ALL_MODULE_CLASSES if c.origin == "builtin"}
    problem = _validate(cls, builtin)
    if problem:
        raise AssertionError(f"Argus would refuse {cls.__name__}: {problem}")


async def run(cls: type[BaseModule], kind: EntityType, value: str, http: Any) -> dict[str, Any]:
    """Run the collector once, its requests checked against its manifest: the entity it ran on (with what it
    added), what it yielded, its errors and the hosts it was refused."""
    problem = validate(getattr(cls, "manifest", None))
    if problem:
        raise AssertionError(problem)
    entity = Entity.create(kind, value, depth=0)
    guarded: Any = GuardedHttp(http, HostRules(tuple(cls.manifest.hosts), target_host(value)), cls.name)
    report = ModuleRunReport(module=cls.name, entity=value)
    token = current_run.set(report)
    try:
        items = [
            item
            async for item in cls().run(
                entity,
                guarded,
                ScanConfig(target=value, target_type=kind),
            )
        ]
    finally:
        current_run.reset(token)
    return {"entity": entity, "found": [x for x in items if isinstance(x, Entity)], "items": items,
            "errors": report.errors, "refused": guarded.refused}  # fmt: skip


async def record(cls: type[BaseModule], kind: EntityType, value: str, http: Any = None) -> dict[str, Any]:
    """Run the collector live and keep every request and answer (``http``: a client of your own, or Argus's)."""
    if http is None:
        import aiohttp

        from argus.core.http import HttpClient

        async with aiohttp.ClientSession() as session:
            return await record(cls, kind, value, HttpClient(session))
    recorder = Recorder(http)
    started = time.monotonic()
    result = await run(cls, kind, value, recorder)
    return {"module": cls.name, "type": kind.value, "value": value, "argus": __version__,
            "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "seconds": round(time.monotonic() - started, 1), "found_then": found_count(result),
            "errors_then": result["errors"], "exchanges": recorder.exchanges}  # fmt: skip


async def replay(cls: type[BaseModule], recording: dict[str, Any] | Path) -> dict[str, Any]:
    """Run the collector on a recording: what it finds now, from the answers it got then, and any request it made
    that wasn't recorded (``missed``)."""
    data = load(recording) if isinstance(recording, Path) else recording
    session = Replay(data["exchanges"])
    result = await run(cls, EntityType(data["type"]), str(data["value"]), session)
    return {**result, "missed": session.missed}
