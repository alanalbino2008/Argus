"""Per-request observability: request id, metrics and a structured access log.

Pure ASGI (not BaseHTTPMiddleware) so it adds no buffering and leaves WebSockets
untouched. Metrics use the *route template* (``/api/investigation/{inv_id}``), never
the concrete path, so label cardinality stays bounded; the access log likewise never
records query strings, which may carry single-use WebSocket tickets.
"""

from __future__ import annotations

import contextlib
import logging
import time
from typing import Any

from opentelemetry import trace

from argus.observability import metrics, tracing
from argus.observability.logs import new_request_id, request_id

access_log = logging.getLogger("argus.access")
KNOWN_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
QUIET_ROUTES = {"/api/health", "/api/live", "/metrics"}  # probes and scrapes: DEBUG, not INFO


def route_template(scope: dict[str, Any]) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None)
    if path:
        return str(path)
    return "unmatched"  # 404s: one series, not one per probed URL


class ObservabilityMiddleware:
    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = dict(scope.get("headers") or []).get(b"x-request-id", b"").decode("latin-1")
        rid = new_request_id(incoming)
        token = request_id.set(rid)
        status = 500
        started = time.perf_counter()

        async def send_with_id(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message["headers"] = [*message.get("headers", []), (b"x-request-id", rid.encode())]
            await send(message)

        metrics.HTTP_IN_FLIGHT.inc()
        quiet = scope.get("path") in QUIET_ROUTES  # probes and scrapes make no traces
        parent = None if quiet else dict(scope.get("headers") or []).get(b"traceparent", b"").decode("latin-1")
        traced = contextlib.nullcontext(trace.INVALID_SPAN) if quiet or not tracing.enabled() else tracing.span(
            "HTTP", kind=tracing.SpanKind.SERVER, parent=parent or None)  # fmt: skip
        with traced as current:
            try:
                await self.app(scope, receive, send_with_id)
            finally:
                self._finish(scope, status, started, current, token)

    @staticmethod
    def _finish(scope: dict[str, Any], status: int, started: float, current: Any, token: Any) -> None:
        metrics.HTTP_IN_FLIGHT.dec()
        elapsed = time.perf_counter() - started
        method = scope.get("method", "GET") if scope.get("method") in KNOWN_METHODS else "OTHER"
        route = route_template(scope)
        if current.is_recording():  # named after the route template: never the path or query
            current.update_name(f"{method} {route}")
            current.set_attributes({"http.request.method": method, "http.route": route,
                                    "http.response.status_code": status})  # fmt: skip
            if status >= 500:
                tracing.failed(current, str(status))
        metrics.HTTP_REQUESTS.labels(method, route, str(status)).inc()
        metrics.HTTP_DURATION.labels(method, route).observe(elapsed)
        level = logging.DEBUG if route in QUIET_ROUTES and status < 500 else logging.INFO
        access_log.log(
            level,
            "%s %s %s %.1fms",
            method,
            route,
            status,
            elapsed * 1000,
            extra={"method": method, "route": route, "status": status, "duration_ms": round(elapsed * 1000, 1)},
        )
        request_id.reset(token)
