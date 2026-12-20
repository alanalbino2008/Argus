"""Sandboxed plugins: each run of a third-party collector in a child process of its own.

The child (``python -I``, running this module) starts with an empty environment: no database address, no keys, no
Argus settings, only the settings the plugin itself requires, handed over its stdin. Before it imports the plugin it
gives itself a network of its own with nothing in it (a Linux network namespace, where the host allows one), limits
its memory, files and CPU time, and turns its standard output into the channel to Argus. Every request the plugin
makes goes over that channel to Argus, which checks the host against the manifest (``argus.sdk.egress``) and sends
it with the shared client; the answer comes back the same way. Entities and relations come back as JSON and are
validated like any module's.

The channel is JSON lines. Argus to child: ``run`` (once), ``http`` answers. Child to Argus: ``ready``, ``http``
requests, ``item`` (an entity or relation), ``done`` (with the input entity's metadata and the run's error
bookkeeping) or ``failed``.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import importlib
import inspect
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, ClassVar

from argus.core.models import Entity, Relation, ScanConfig
from argus.core.runctx import current_run
from argus.core.settings import get_settings
from argus.modules.base import BaseModule

logger = logging.getLogger("argus.plugins")

MAX_LINE = 24 * 1024 * 1024  # one message: an answer of up to 16 MiB, base64 and JSON around it
MAX_BODY = 16 * 1024 * 1024
MAX_ITEMS = 10_000
MEMORY_LIMIT = 2 * 1024**3
CPU_SECONDS = 900
OPEN_FILES = 256
CLONE_NEWUSER, CLONE_NEWNET = 0x10000000, 0x40000000
PR_SET_DUMPABLE = 4


class SandboxError(RuntimeError):
    pass


# ---------------------------------------------------------------------------- Argus's side
def _package_root(cls: type) -> str | None:
    """The directory to put on the child's path so ``import <cls.__module__>`` finds the plugin."""
    try:
        path = Path(inspect.getfile(cls)).resolve()
    except (TypeError, OSError):
        return None
    depth = cls.__module__.count(".") + (1 if path.name == "__init__.py" else 0)
    root = path.parent
    for _ in range(depth):
        root = root.parent
    return str(root)


def _decode_kwargs(raw: dict[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if raw.get("params") is not None:
        kwargs["params"] = [(str(k), str(v)) for k, v in raw["params"]]
    if raw.get("headers"):
        kwargs["headers"] = {str(k): str(v) for k, v in raw["headers"]}
    if "json" in raw:
        kwargs["json"] = raw["json"]
    if raw.get("data_b64") is not None:
        kwargs["data"] = base64.b64decode(raw["data_b64"])
    elif raw.get("form") is not None:
        kwargs["data"] = [(str(k), str(v)) for k, v in raw["form"]]
    if raw.get("allow_redirects") is False:
        kwargs["allow_redirects"] = False
    return kwargs


def sandboxed(cls: type[BaseModule], entrypoint: str) -> type[BaseModule]:
    """A stand-in collector with the plugin's name and declarations whose runs happen in a sandbox."""

    class Sandboxed(BaseModule):
        plugin_class: ClassVar[type[BaseModule]] = cls
        plugin_entrypoint: ClassVar[str] = entrypoint
        sandboxed: ClassVar[bool] = True

        async def run(self, entity: Entity, session: Any, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
            async for item in run_in_sandbox(cls, entrypoint, entity, session, config):
                yield item

    for attr in ("name", "description", "supported_entity_types", "attack_techniques", "active",
                 "direct_connections", "timeout_factor", "requires_settings", "rate_limits", "enrichment",
                 "third_party_safe", "manifest"):  # fmt: skip
        if hasattr(cls, attr):
            setattr(Sandboxed, attr, getattr(cls, attr))
    Sandboxed.__name__ = Sandboxed.__qualname__ = f"Sandboxed{cls.__name__}"
    return Sandboxed


async def run_in_sandbox(
    cls: type[BaseModule], entrypoint: str, entity: Entity, http: Any, config: ScanConfig
) -> AsyncIterator[Entity | Relation]:
    settings = get_settings()
    values = {}
    for name in cls.requires_settings:
        raw = getattr(settings, name, None)
        getter = getattr(raw, "get_secret_value", None)
        values[f"ARGUS_{name.upper()}"] = (getter() if getter else str(raw)) if raw is not None else ""
    workdir = tempfile.mkdtemp(prefix="argus-plugin-")
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": workdir, "TMPDIR": workdir, "LANG": "C.UTF-8",
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "random"}  # fmt: skip
    proc = await asyncio.create_subprocess_exec(
        *_python("import runpy\nrunpy.run_module('argus.sdk.sandbox', run_name='__main__', alter_sys=True)"),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env=env, cwd=workdir, limit=MAX_LINE, start_new_session=True,
    )  # fmt: skip
    if proc.stdin is None or proc.stdout is None or proc.stderr is None:  # unreachable: all three are pipes
        raise SandboxError("the plugin's process has no channel")
    stdin, stdout, stderr = proc.stdin, proc.stdout, proc.stderr
    stderr_tail = bytearray()

    async def drain_stderr() -> None:
        while chunk := await stderr.read(4096):
            stderr_tail.extend(chunk)
            del stderr_tail[:-4000]

    drainer = asyncio.create_task(drain_stderr())

    async def send(message: dict[str, Any]) -> None:
        stdin.write(json.dumps(message).encode() + b"\n")
        await stdin.drain()

    pending: set[asyncio.Task[None]] = set()

    async def answer(request: dict[str, Any]) -> None:
        reply: dict[str, Any] = {"op": "http", "id": request.get("id")}
        try:
            kwargs = _decode_kwargs(request.get("kwargs") or {})
            async with http.request(str(request["method"]), str(request["url"]), **kwargs) as resp:
                body = bytearray()
                while len(body) < MAX_BODY:
                    chunk = await resp.content.read(min(65536, MAX_BODY - len(body)))
                    if not chunk:
                        break
                    body += chunk
                reply.update(status=resp.status, headers=[[k, v] for k, v in resp.headers.items()],
                             url=str(getattr(resp, "url", request["url"])),
                             body=base64.b64encode(bytes(body)).decode())  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - the plugin sees the failure as its request's
            reply["error"] = f"{type(exc).__name__}: {exc}"[:500]
        with contextlib.suppress(ConnectionError, RuntimeError):
            await send(reply)

    items = 0
    try:
        await send({"op": "run", "entrypoint": entrypoint, "path": _package_root(cls), "settings": values,
                    "entity": entity.model_dump(mode="json"), "config": config.model_dump(mode="json"),
                    "network": settings.plugin_network_isolation})  # fmt: skip
        while True:
            line = await stdout.readline()
            if not line:
                raise SandboxError(f"the plugin's process ended unexpectedly: {_tail(stderr_tail)}")
            message = json.loads(line)
            op = message.get("op")
            if op == "http":
                task = asyncio.create_task(answer(message))
                pending.add(task)
                task.add_done_callback(pending.discard)
            elif op == "item":
                items += 1
                if items > MAX_ITEMS:
                    raise SandboxError(f"the plugin yielded more than {MAX_ITEMS} items")
                data = message.get("data") or {}
                yield (
                    Relation.model_validate(data) if message.get("kind") == "relation" else Entity.model_validate(data)
                )
            elif op == "done":
                if isinstance(message.get("metadata"), dict):
                    entity.metadata.clear()
                    entity.metadata.update(message["metadata"])
                report = current_run.get()
                if report is not None:
                    for error in message.get("errors") or []:
                        report.record_error("plugin", str(error))
                    report.source_ok += int(message.get("ok") or 0)
                return
            elif op == "failed":
                raise SandboxError(str(message.get("error") or "the plugin failed")[:500])
            elif op == "ready" and not message.get("network_isolated") and not _warned:
                _warned.append(True)
                logger.warning("No network namespace on this host: plugins' own sockets aren't blocked (their "
                               "requests through Argus still are). ARGUS_PLUGIN_NETWORK_ISOLATION=require refuses "
                               "to run them instead.")  # fmt: skip
    finally:
        for task in pending:
            task.cancel()
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), 5)
        drainer.cancel()
        await asyncio.to_thread(shutil.rmtree, workdir, True)


_warned: list[bool] = []


def protect_server() -> bool:
    """Make this (the server's) process non-dumpable, so a plugin running as the same user can't read its
    environment, keys included, through /proc/<pid>/environ or attach a debugger to it. Also turns off core dumps,
    which would hold the same secrets. Linux only; True when done."""
    import ctypes

    try:
        return int(ctypes.CDLL(None, use_errno=True).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) == 0
    except (OSError, AttributeError):
        return False


# ``-I`` ignores PYTHONPATH and the working directory, so the child is told where Argus itself lives: the directory
# that holds the ``argus`` package (site-packages when installed, the checkout when run from source). It goes at the
# end of the path, after the standard library and the installed packages, so it can shadow nothing.
_ARGUS_HOME = str(Path(__file__).resolve().parents[2])


def _python(code: str) -> list[str]:
    """The command line of an isolated child interpreter that can import Argus and then runs ``code``."""
    boot = f"import sys\nif {_ARGUS_HOME!r} not in sys.path: sys.path.append({_ARGUS_HOME!r})\n{code}"
    return [sys.executable, "-I", "-c", boot]


@functools.cache
def network_isolation_available() -> bool:
    """Whether this host gives a plugin's process a network namespace (asked once, in a throwaway process)."""
    code = "import sys; from argus.sdk.sandbox import _isolate_network; sys.exit(0 if _isolate_network() else 3)"
    try:
        done = subprocess.run(_python(code), capture_output=True, timeout=30, check=False)  # noqa: S603 - our own code
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _tail(data: bytearray) -> str:
    text = data.decode(errors="replace").strip().splitlines()
    return (text[-1] if text else "no message")[:300]


# ---------------------------------------------------------------------------- the child's side
def _isolate_network() -> bool:
    """A network namespace with nothing in it: the plugin can open no connection of its own."""
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        return False
    # unprivileged (a user namespace too) first, then a bare network namespace where Argus runs as root
    return any(libc.unshare(flags) == 0 for flags in (CLONE_NEWUSER | CLONE_NEWNET, CLONE_NEWNET))


def _limit_resources() -> None:
    import resource

    for limit, value in ((resource.RLIMIT_AS, MEMORY_LIMIT), (resource.RLIMIT_CPU, CPU_SECONDS),
                         (resource.RLIMIT_NOFILE, OPEN_FILES), (resource.RLIMIT_CORE, 0)):  # fmt: skip
        with contextlib.suppress(ValueError, OSError):
            _soft, hard = resource.getrlimit(limit)
            cap = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (cap, cap))


class _ChildResponse:
    """An answer as the plugin reads it (the shape of an aiohttp response)."""

    def __init__(self, reply: dict[str, Any], method: str, url: str):
        from multidict import CIMultiDict

        from argus.intel.source_recordings import ReplayContent

        self.status = int(reply.get("status") or 0)
        self.headers = CIMultiDict([(str(k), str(v)) for k, v in reply.get("headers") or []])
        self._body = base64.b64decode(reply.get("body") or "")
        self.content = ReplayContent(self._body)
        self.url = reply.get("url") or url
        self.method = method
        self.ok = self.status < 400
        self.reason = ""

    async def read(self) -> bytes:
        return self._body

    async def text(self, encoding: str | None = None, errors: str = "strict") -> str:
        return self._body.decode(encoding or "utf-8", errors="replace" if errors == "strict" else errors)

    async def json(self, content_type: str | None = None, **_: Any) -> Any:
        return json.loads(self._body.decode("utf-8", errors="replace"))

    def raise_for_status(self) -> None:
        if self.status >= 400:
            import aiohttp
            from multidict import CIMultiDict, CIMultiDictProxy
            from yarl import URL

            info = aiohttp.RequestInfo(URL(str(self.url)), self.method, CIMultiDictProxy(CIMultiDict()),
                                       URL(str(self.url)))  # fmt: skip
            raise aiohttp.ClientResponseError(info, (), status=self.status, message=f"HTTP {self.status}")

    def release(self) -> None:
        return None


class _ChildRequest:
    def __init__(self, http: _ChildHttp, method: str, url: str, kwargs: dict[str, Any]):
        self.http, self.method, self.url, self.kwargs = http, method.upper(), str(url), kwargs

    async def _send(self) -> _ChildResponse:
        reply = await self.http.ask(self.method, self.url, self.kwargs)
        if reply.get("error"):
            import aiohttp

            raise aiohttp.ClientConnectionError(reply["error"])
        return _ChildResponse(reply, self.method, self.url)

    async def __aenter__(self) -> _ChildResponse:
        return await self._send()

    async def __aexit__(self, *exc: Any) -> None:
        return None

    def __await__(self):
        return self._send().__await__()


class _ChildHttp:
    """What the plugin gets as ``session``: every request goes to Argus."""

    def __init__(self, channel: _Channel):
        self.channel = channel
        self.next_id = 0
        self.waiting: dict[int, asyncio.Future[dict[str, Any]]] = {}

    async def ask(self, method: str, url: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.waiting[self.next_id] = future
        await self.channel.send({"op": "http", "id": self.next_id, "method": method, "url": url,
                                 "kwargs": self._kwargs(kwargs)})  # fmt: skip
        return await future

    @staticmethod
    def _kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        params = kwargs.get("params")
        if params is not None:
            out["params"] = [[k, v] for k, v in (params.items() if isinstance(params, dict) else params)]
        if kwargs.get("headers"):
            out["headers"] = [[k, v] for k, v in dict(kwargs["headers"]).items()]
        if "json" in kwargs:
            out["json"] = kwargs["json"]
        data = kwargs.get("data")
        if isinstance(data, (bytes, bytearray)):
            out["data_b64"] = base64.b64encode(bytes(data)).decode()
        elif isinstance(data, str):
            out["data_b64"] = base64.b64encode(data.encode()).decode()
        elif isinstance(data, dict):
            out["form"] = [[k, v] for k, v in data.items()]
        elif data is not None:
            out["form"] = [[k, v] for k, v in data]
        if kwargs.get("allow_redirects") is False:
            out["allow_redirects"] = False
        return out

    def request(self, method: str, url: str, **kwargs: Any) -> _ChildRequest:
        return _ChildRequest(self, method, url, kwargs)

    def get(self, url: str, **kwargs: Any) -> _ChildRequest:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> _ChildRequest:
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _ChildRequest:
        return self.request("POST", url, **kwargs)


class _Channel:
    def __init__(self, out_fd: int):
        self.out = os.fdopen(out_fd, "wb", buffering=0)
        self.lock = asyncio.Lock()

    async def send(self, message: dict[str, Any]) -> None:
        data = json.dumps(message, default=str).encode() + b"\n"
        async with self.lock:
            await asyncio.to_thread(self.out.write, data)


async def _child_main() -> int:
    # The channel is the real stdout; anything the plugin prints goes to stderr instead.
    channel = _Channel(os.dup(1))
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=MAX_LINE)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    first = await reader.readline()
    if not first:
        return 1
    job = json.loads(first)
    isolated = _isolate_network()
    if job.get("network") == "require" and not isolated:
        await channel.send({"op": "failed", "error": "this host gives plugins no network namespace, and "
                            "ARGUS_PLUGIN_NETWORK_ISOLATION=require"})  # fmt: skip
        return 1
    _limit_resources()
    for key, value in (job.get("settings") or {}).items():
        if key.startswith("ARGUS_"):
            os.environ[key] = str(value)
    await channel.send({"op": "ready", "network_isolated": isolated})
    http = _ChildHttp(channel)

    async def replies() -> None:
        while line := await reader.readline():
            message = json.loads(line)
            future = http.waiting.pop(int(message.get("id") or 0), None)
            if future is not None and not future.done():
                future.set_result(message)

    listener = asyncio.create_task(replies())
    from argus.core.runctx import ModuleRunReport

    report = ModuleRunReport(module="plugin", entity="")
    token = current_run.set(report)
    try:
        path = job.get("path")
        if path and path not in sys.path:
            sys.path.insert(0, path)
        module_name, _, attr = str(job["entrypoint"]).partition(":")
        cls = getattr(importlib.import_module(module_name), attr)
        entity = Entity.model_validate(job["entity"])
        config = ScanConfig.model_validate(job["config"])
        async for item in cls().run(entity, http, config):
            kind = "relation" if isinstance(item, Relation) else "entity"
            await channel.send({"op": "item", "kind": kind, "data": item.model_dump(mode="json")})
        await channel.send({"op": "done", "metadata": entity.metadata, "errors": report.errors,
                            "ok": report.source_ok})  # fmt: skip
        return 0
    except Exception as exc:  # noqa: BLE001 - reported to Argus as the run's failure
        await channel.send({"op": "failed", "error": f"{type(exc).__name__}: {exc}"})
        return 1
    finally:
        current_run.reset(token)
        listener.cancel()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_child_main()))
