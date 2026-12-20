"""Recordings of a source's real answers, to check its parsing against real data and to replay it in tests.

A source that reads a page or an API is only as good as its reading of the real thing, and the samples in its
tests are written by hand. A recording is the real thing: every request a source made for one search and every
answer it got, saved to a file (gzipped JSON). Replayed, the source reads exactly what it read live, without the
network, so the tests can check what it finds in real answers, and a site that changes can be recorded again to
see what broke.

* ``argus --record-source MODULE [--probe VALUE] [--recording FILE]`` runs the source once against the live site
  (by default about the public figure its daily health check uses) and saves the recording.
* ``argus --replay-source FILE`` replays one and prints what the source finds in it.

Keys are never saved: query parameters and headers that carry them are left out of the recording, and requests
are matched without them. Sources that some networks cannot reach (the FAA register, PatentsView) can be recorded
wherever they can be, and the recording replayed anywhere.
"""

from __future__ import annotations

import base64
import gzip
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from multidict import CIMultiDict

from argus import __version__
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run
from argus.modules.base import BaseModule

SECRET_PARAMS = {"api_key", "apikey", "key", "token", "access_token", "auth"}
MAX_BODY = 4 * 1024 * 1024  # a page bigger than this is saved cut short


class RecordingError(ValueError):
    pass


def request_key(method: str, url: str, params: Any = None) -> str:
    """The request without its keys, its query in a fixed order: how a replay finds the answer."""
    parts = urlsplit(str(url))
    query = parse_qsl(parts.query, keep_blank_values=True)
    if isinstance(params, dict):
        query += [(str(k), str(v)) for k, v in params.items()]
    elif params:
        query += [(str(k), str(v)) for k, v in params]
    query = sorted((k, v) for k, v in query if k.lower() not in SECRET_PARAMS)
    return f"{method.upper()} {parts.scheme}://{parts.netloc}{parts.path}" + (f"?{urlencode(query)}" if query else "")


class ReplayContent:
    def __init__(self, body: bytes):
        self._body, self._at = body, 0

    async def read(self, n: int = -1) -> bytes:
        end = len(self._body) if n < 0 else self._at + n
        chunk, self._at = self._body[self._at : end], min(end, len(self._body))
        return chunk

    async def iter_chunked(self, n: int):
        for i in range(0, len(self._body), max(1, n)):
            yield self._body[i : i + n]


class ReplayResponse:
    """An answer as a source reads it: status, headers, text, JSON or bytes (all at once or in chunks)."""

    def __init__(self, status: int, body: bytes, content_type: str = ""):
        self.status = status
        self._body = body
        self.headers = CIMultiDict({"Content-Type": content_type} if content_type else {})
        self.content = ReplayContent(body)

    async def read(self) -> bytes:
        return self._body

    async def text(self, encoding: str | None = None, errors: str = "strict") -> str:
        return self._body.decode(encoding or "utf-8", errors="replace" if errors == "strict" else errors)

    async def json(self, content_type: str | None = None, **_: Any) -> Any:
        return json.loads(self._body.decode("utf-8", errors="replace"))

    def release(self) -> None:
        pass


class _Answer:
    def __init__(self, get_response: Any):
        self._get = get_response

    async def __aenter__(self) -> ReplayResponse:
        return await self._get()

    async def __aexit__(self, *exc: Any) -> None:
        return None


class _RecordingContent:
    def __init__(self, real: Any, kept: bytearray):
        self._real, self._kept = real, kept

    async def read(self, n: int = -1) -> bytes:
        chunk = bytes(await self._real.read(n))
        self._kept += chunk
        return chunk

    async def iter_chunked(self, n: int):
        async for chunk in self._real.iter_chunked(n):
            self._kept += chunk
            yield chunk


class _RecordingResponse:
    """The real answer, keeping exactly the bytes the source reads (a feed read for its first 64 KB is saved as
    those 64 KB, not the whole feed)."""

    def __init__(self, real: Any):
        self._real = real
        self.status = real.status
        self.headers = real.headers
        self.kept = bytearray()
        self.content = _RecordingContent(real.content, self.kept)

    async def read(self) -> bytes:
        body = bytes(await self._real.read())[:MAX_BODY]
        self.kept[:] = body
        return body

    async def text(self, encoding: str | None = None, errors: str = "strict") -> str:
        body = await self.read()
        charset = encoding or (self._real.get_encoding() if hasattr(self._real, "get_encoding") else "utf-8")
        return body.decode(charset, errors=errors)

    async def json(self, content_type: str | None = None, **_: Any) -> Any:
        return json.loads((await self.read()).decode("utf-8", errors="replace"))

    def release(self) -> None:
        self._real.release()


class _Recording:
    def __init__(self, recorder: Recorder, method: str, url: str, kwargs: dict[str, Any]):
        self.recorder, self.method, self.url, self.kwargs = recorder, method, url, kwargs
        self._ctx: Any = None
        self._resp: _RecordingResponse | None = None

    async def __aenter__(self) -> _RecordingResponse:
        self._ctx = self.recorder.http.request(self.method, self.url, **self.kwargs)
        self._resp = _RecordingResponse(await self._ctx.__aenter__())
        return self._resp

    async def __aexit__(self, *exc: Any) -> None:
        resp = self._resp
        if resp is not None:
            self.recorder.exchanges.append({
                "method": self.method.upper(), "key": request_key(self.method, self.url, self.kwargs.get("params")),
                "status": resp.status, "content_type": resp.headers.get("Content-Type", ""),
                "body": base64.b64encode(bytes(resp.kept)).decode(),
            })  # fmt: skip
        await self._ctx.__aexit__(*exc)


class Recorder:
    """Passes every request to the real client and keeps it, with what the source read of its answer."""

    def __init__(self, http: Any):
        self.http = http
        self.exchanges: list[dict[str, Any]] = []

    def __getattr__(self, name: str) -> Any:  # the limiter, the stats: the real client's
        return getattr(self.http, name)

    def request(self, method: str, url: str, **kwargs: Any) -> _Recording:
        return _Recording(self, method, url, kwargs)

    def get(self, url: str, **kwargs: Any) -> _Recording:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _Recording:
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> _Recording:
        return self.request("HEAD", url, **kwargs)


class Replay:
    """Answers each request from a recording, in the order recorded; anything not recorded is a 404."""

    def __init__(self, exchanges: list[dict[str, Any]]):
        self.exchanges = exchanges
        self.used: set[int] = set()
        self.missed: list[str] = []

    def request(self, method: str, url: str, **kwargs: Any) -> _Answer:
        key = request_key(method, url, kwargs.get("params"))

        async def answer() -> ReplayResponse:
            for i, e in enumerate(self.exchanges):
                if i not in self.used and e["key"] == key:
                    self.used.add(i)
                    return ReplayResponse(int(e["status"]), base64.b64decode(e["body"]), e.get("content_type", ""))
            self.missed.append(key)
            return ReplayResponse(404, b"not in the recording", "text/plain")

        return _Answer(answer)

    def get(self, url: str, **kwargs: Any) -> _Answer:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _Answer:
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> _Answer:
        return self.request("HEAD", url, **kwargs)


async def run_source(cls: type[BaseModule], kind: EntityType, value: str, http: Any) -> dict[str, Any]:
    """Run one source about one value: the person or account it ran on, what it yielded, and its errors."""
    from argus.sdk.egress import guard_for

    entity = Entity.create(kind, value, depth=0)
    report = ModuleRunReport(module=cls.name, entity=value)
    token = current_run.set(report)
    module = cls()
    try:
        items = [item async for item in module.run(entity, guard_for(module, entity, http),
                                                   ScanConfig(target=value, target_type=kind))]  # fmt: skip
    finally:
        current_run.reset(token)
    return {"entity": entity, "found": [x for x in items if isinstance(x, Entity)], "errors": report.errors}


def found_count(result: dict[str, Any]) -> int:
    """What a run found: the accounts and the like it yielded, and the records it added to the person."""
    records = sum(len(v) for v in result["entity"].metadata.values() if isinstance(v, list))
    return len(result["found"]) + records


def save(path: Path, recording: dict[str, Any]) -> None:
    path.write_bytes(gzip.compress(json.dumps(recording, indent=1).encode(), mtime=0))


def load(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(gzip.decompress(path.read_bytes()))
    except (OSError, ValueError) as exc:
        raise RecordingError(f"{path} is not a recording: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("exchanges"), list) or not data.get("module"):
        raise RecordingError(f"{path} is not a recording")
    return data


def module_class(name: str) -> type[BaseModule]:
    from argus.modules import ALL_MODULE_CLASSES

    for cls in ALL_MODULE_CLASSES:
        if cls.name == name:
            return cls
    raise RecordingError(f"there is no source called {name}")


async def record(name: str, kind: EntityType, value: str, http: Any) -> dict[str, Any]:
    """Run the source live through a recorder; the recording, with what it found then."""
    cls = module_class(name)
    if not cls.is_configured():
        raise RecordingError(f"{name} is not set up here (its key or setting is missing)")
    recorder = Recorder(http)
    started = time.monotonic()
    result = await run_source(cls, kind, value, recorder)
    return {"module": name, "type": kind.value, "value": value, "argus": __version__,
            "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "seconds": round(time.monotonic() - started, 1), "found_then": found_count(result),
            "errors_then": result["errors"], "exchanges": recorder.exchanges}  # fmt: skip


async def replay(recording: dict[str, Any]) -> dict[str, Any]:
    """Run the source on a recording: what it finds now, from the answers it got then."""
    cls = module_class(str(recording["module"]))
    session = Replay(recording["exchanges"])
    result = await run_source(cls, EntityType(recording["type"]), str(recording["value"]), session)
    return {**result, "missed": session.missed}
