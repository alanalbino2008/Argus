"""Resilient HTTP client used by every Argus reconnaissance module.

Wraps a single shared ``aiohttp.ClientSession`` and adds the behaviour that
real-world OSINT collection needs but raw aiohttp does not provide:

* **Automatic retries** with exponential backoff + jitter on transient
  failures (connection resets, timeouts, HTTP 429/5xx).
* **Retry-After awareness** - when a server says "slow down", we listen.
* **Per-host rate limiting** - a minimum interval between requests to the same
  host, so we never hammer a single data source (crt.sh, GitHub, ...).
* **Per-host and global concurrency caps** - bounded parallelism.
* **Telemetry** - counters for requests, retries, throttles and failures.

The public surface mirrors aiohttp (``client.get(...)`` used as an async
context manager), so modules can switch between the two without changes.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from argus import __version__
from argus.core.runctx import report_error, report_ok
from argus.observability import metrics, tracing
from argus.security.network import BlockedDestinationError, assert_public_host

logger = logging.getLogger("argus.http")

RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
RETRYABLE_EXCEPTIONS = (
    aiohttp.ClientConnectionError,
    aiohttp.ClientPayloadError,
    asyncio.TimeoutError,
)
DEFAULT_USER_AGENT = f"Argus-OSINT/{__version__} (+https://github.com/alanalbino2008/Argus)"
# Used on routed (Tor / VPN) work: a plain desktop Chrome, so nothing names the tool or its owner.
NEUTRAL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


@dataclass
class HttpStats:
    """Aggregate request telemetry for a single investigation."""

    requests: int = 0
    retries: int = 0
    throttled: int = 0
    failures: int = 0
    blocked: int = 0
    status_counts: dict[int, int] = field(default_factory=lambda: defaultdict(int))

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "retries": self.retries,
            "throttled": self.throttled,
            "failures": self.failures,
            "blocked": self.blocked,
            "status_counts": dict(self.status_counts),
        }


class HostRateLimiter:
    """Enforces a minimum spacing between requests and a concurrency cap per host."""

    def __init__(self, min_interval: float, per_host_concurrency: int):
        self.min_interval = max(0.0, min_interval)
        self.per_host_concurrency = max(1, per_host_concurrency)
        self._locks: dict[str, asyncio.Lock] = {}
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._next_slot: dict[str, float] = {}
        self._penalty_until: dict[str, float] = {}
        self.host_intervals: dict[str, float] = {}

    def set_host_interval(self, host: str, seconds: float) -> None:
        """Slower spacing for a specific host (e.g. an API with a per-minute quota)."""
        self.host_intervals[host] = max(seconds, self.host_intervals.get(host, 0.0))

    def semaphore(self, host: str) -> asyncio.Semaphore:
        if host not in self._semaphores:
            self._semaphores[host] = asyncio.Semaphore(self.per_host_concurrency)
        return self._semaphores[host]

    async def wait_turn(self, host: str) -> None:
        """Sleep until this host may receive another request."""
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            start = max(now, self._next_slot.get(host, 0.0), self._penalty_until.get(host, 0.0))
            self._next_slot[host] = start + self.host_intervals.get(host, self.min_interval)
        delay = start - now
        if delay > 0:
            await asyncio.sleep(delay)

    def penalize(self, host: str, seconds: float) -> None:
        """Back off an entire host (e.g. after a 429) for every caller."""
        until = time.monotonic() + seconds
        if until > self._penalty_until.get(host, 0.0):
            self._penalty_until[host] = until


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


async def read_limited(resp: Any, limit: int) -> bytes | None:
    """Read at most ``limit`` bytes of a body; None if it is larger (documents, archives)."""
    content = getattr(resp, "content", None)
    data = await content.read(limit + 1) if content is not None and hasattr(content, "read") else await resp.read()
    return None if len(data) > limit else bytes(data)


class _RetryingRequest:
    """Async context manager returned by ``HttpClient.request``."""

    def __init__(self, client: HttpClient, method: str, url: str, kwargs: dict[str, Any]):
        self._client = client
        self._method = method
        self._url = url
        self._kwargs = kwargs
        self._response: aiohttp.ClientResponse | None = None

    async def __aenter__(self) -> aiohttp.ClientResponse:
        self._response = await self._client._send(self._method, self._url, self._kwargs)
        return self._response

    async def __aexit__(self, *exc: Any) -> None:
        if self._response is not None:
            self._response.release()

    def __await__(self):
        return self._client._send(self._method, self._url, self._kwargs).__await__()


class HttpClient:
    """Retrying, rate-limited facade over an ``aiohttp.ClientSession``."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        backoff_cap: float = 20.0,
        min_host_interval: float = 0.05,
        per_host_concurrency: int = 6,
        global_concurrency: int = 50,
        max_retry_after: float = 30.0,
        allow_private: bool = False,
        proxy: str | None = None,
        user_agent: str | None = None,
    ):
        """``proxy``: every request leaves through it (an egress route's guard proxy).
        ``user_agent``: replaces every User-Agent, including ones a module sets itself."""
        self.session = session
        self.allow_private = allow_private
        self.proxy = proxy
        self.user_agent = user_agent
        self.max_retries = max(0, max_retries)
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self.max_retry_after = max_retry_after
        self.limiter = HostRateLimiter(min_host_interval, per_host_concurrency)
        self._global = asyncio.Semaphore(max(1, global_concurrency))
        self.stats = HttpStats()

    # aiohttp-compatible verbs ------------------------------------------------
    def request(self, method: str, url: str, **kwargs: Any) -> _RetryingRequest:
        return _RetryingRequest(self, method.upper(), str(url), kwargs)

    def get(self, url: str, **kwargs: Any) -> _RetryingRequest:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> _RetryingRequest:
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _RetryingRequest:
        return self.request("POST", url, **kwargs)

    # internals ---------------------------------------------------------------
    def _backoff(self, attempt: int) -> float:
        exp = min(self.backoff_cap, self.backoff_base * (2**attempt))
        return random.uniform(0, exp)  # "full jitter" (AWS architecture blog)

    async def _send(self, method: str, url: str, kwargs: dict[str, Any]) -> aiohttp.ClientResponse:
        host = urlsplit(url).hostname or "unknown"
        headers = dict(kwargs.pop("headers", None) or {})
        headers = {k: v for k, v in headers.items() if not (self.user_agent and k.lower() == "user-agent")}
        headers.setdefault("User-Agent", self.user_agent or DEFAULT_USER_AGENT)
        kwargs["headers"] = headers
        if self.proxy:
            kwargs["proxy"] = self.proxy

        if not self.allow_private:
            try:
                assert_public_host(host)
            except BlockedDestinationError as exc:
                self.stats.blocked += 1
                metrics.OUTBOUND_REQUESTS.labels("blocked").inc()
                report_error(host, exc)
                raise

        attempt = 0
        while True:
            async with self.limiter.semaphore(host):
                await self.limiter.wait_turn(host)
                self.stats.requests += 1
                try:
                    # 1.205.0: inside a sampled trace, a span per attempt: the method, status and attempt, never
                    # the URL or host (they name what is investigated)
                    with tracing.span(f"HTTP {method}", kind=tracing.SpanKind.CLIENT, child_only=True,
                                      attributes={"http.request.method": method, "argus.http.attempt": attempt + 1}
                                      ) as current:  # fmt: skip
                        async with self._global:
                            resp = await self.session.request(method, url, **kwargs)
                        if current.is_recording():
                            current.set_attribute("http.response.status_code", resp.status)
                except RETRYABLE_EXCEPTIONS as exc:
                    os_error = getattr(exc, "os_error", None)
                    if isinstance(os_error, BlockedDestinationError):
                        # Egress guard refused the resolved address: retrying cannot help.
                        self.stats.blocked += 1
                        metrics.OUTBOUND_REQUESTS.labels("blocked").inc()
                        report_error(host, os_error)
                        raise
                    if attempt >= self.max_retries:
                        self.stats.failures += 1
                        metrics.OUTBOUND_REQUESTS.labels("network_error").inc()
                        report_error(host, exc)
                        raise
                    error: BaseException | None = exc
                    resp = None
                except Exception as exc:
                    # Non-transient (TLS failure, proxy refusal, bad URL...): count and surface.
                    self.stats.failures += 1
                    metrics.OUTBOUND_REQUESTS.labels("network_error").inc()
                    report_error(host, exc)
                    raise
                else:
                    error = None

            if resp is not None:
                self.stats.status_counts[resp.status] += 1
                if resp.status not in RETRYABLE_STATUS:
                    metrics.OUTBOUND_REQUESTS.labels("http_error" if resp.status >= 400 else "ok").inc()
                    report_ok()
                    return resp
                if attempt >= self.max_retries:
                    metrics.OUTBOUND_REQUESTS.labels("http_error").inc()
                    report_error(host, f"HTTP {resp.status} after {attempt} retries")
                    return resp
                retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
                if resp.status == 429:
                    self.stats.throttled += 1
                    metrics.OUTBOUND_REQUESTS.labels("throttled").inc()
                resp.release()
                delay = min(retry_after, self.max_retry_after) if retry_after is not None else self._backoff(attempt)
                if resp.status == 429:
                    self.limiter.penalize(host, delay)
                logger.debug("HTTP %s from %s, retrying in %.2fs", resp.status, host, delay)
            else:
                delay = self._backoff(attempt)
                logger.debug("%s on %s, retrying in %.2fs", type(error).__name__, host, delay)

            attempt += 1
            self.stats.retries += 1
            metrics.OUTBOUND_REQUESTS.labels("retried").inc()
            await asyncio.sleep(delay)
