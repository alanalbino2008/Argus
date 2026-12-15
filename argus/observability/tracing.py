"""Distributed tracing with OpenTelemetry (1.205.0).

Off by default. With ``ARGUS_TRACING_ENABLED=true`` (and the ``otel`` extra, which the container image has)
Argus sends a sample of traces over OTLP/HTTP to a collector (Jaeger, Tempo, Honeycomb, Datadog, ...):

* every HTTP request (``GET /api/investigation/{inv_id}``: the route template, never the path or query);
* every queued job, continuing the trace of the request that queued it, on whichever worker runs it;
* every scan, with a span per module run and per data-source request;
* database statements and outbound requests made inside those.

**What a span never carries**: what is being investigated. No target, entity value, URL, host name, query
string, statement parameter, exception message or user detail goes into a span: only route templates, ids
Argus made up (investigation, job, workspace), module names, entity *types*, counts, outcomes and error *types*.
A trace collector is often run by another team or company; it learns how Argus spent its time, not on what.

The code below uses only the OpenTelemetry API, which is always installed and does nothing until a tracer
provider is set: with tracing off, a span costs next to nothing.
"""

from __future__ import annotations

import atexit
import contextlib
import logging
from collections.abc import Iterator
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import propagate, trace
from opentelemetry.trace import Span, SpanKind, Status, StatusCode

from argus import __version__

logger = logging.getLogger("argus.tracing")

TRACER = trace.get_tracer("argus", __version__)
_provider: Any = None
state: dict[str, Any] = {"status": "off", "endpoint": "", "ratio": 0.0}


def setup(settings: Any) -> str:
    """Start sending traces if the settings ask for it. Returns "on", "off" or "missing" (the SDK isn't
    installed: ``pip install 'argus-osint[otel]'``)."""
    global _provider
    if not settings.tracing_enabled:
        return "off"
    if _provider is not None:
        return "on"
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ParentBased, TraceIdRatioBased
    except ImportError:
        logger.warning("ARGUS_TRACING_ENABLED is set but OpenTelemetry's SDK isn't installed: "
                       "pip install 'argus-osint[otel]' (the container image has it)")  # fmt: skip
        state.update(status="missing")
        return "missing"
    ratio = float(settings.tracing_sample_ratio)
    sampled = TraceIdRatioBased(ratio)
    # A trace started by a caller (a gateway's traceparent header) keeps its trace id, but Argus's own ratio
    # decides whether it is recorded: a caller can't make every request expensive by asking for it.
    sampler = ParentBased(root=sampled, remote_parent_sampled=sampled, remote_parent_not_sampled=ALWAYS_OFF)
    resource = Resource.create({"service.name": settings.tracing_service_name, "service.version": __version__,
                                "service.instance.id": settings.instance_id,
                                "argus.role": settings.role})  # fmt: skip
    endpoint = (settings.tracing_endpoint or "").rstrip("/")
    exporter = OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces") if endpoint else OTLPSpanExporter()
    provider = TracerProvider(resource=resource, sampler=sampler)
    provider.add_span_processor(BatchSpanProcessor(_watched(exporter)))
    trace.set_tracer_provider(provider)
    atexit.register(provider.shutdown)
    _provider = provider
    state.update(status="on", endpoint=endpoint, ratio=ratio)
    logger.info("Sending %.0f%% of traces to %s", ratio * 100, endpoint or "the OTEL_EXPORTER_OTLP_ENDPOINT")
    return "on"


def _watched(exporter: Any) -> Any:
    """The exporter, counting what reaches the collector, for the owner console's health check."""
    from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

    class Watched(SpanExporter):
        def export(self, spans: Any) -> SpanExportResult:
            try:
                result = exporter.export(spans)
            except Exception:  # noqa: BLE001 - counted as a failed export, as the SDK would
                result = SpanExportResult.FAILURE
            ok = result == SpanExportResult.SUCCESS
            state["sent" if ok else "failed"] = state.get("sent" if ok else "failed", 0) + len(spans)
            state["last_ok"] = ok
            return result

        def shutdown(self) -> None:
            exporter.shutdown()

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            return bool(exporter.force_flush(timeout_millis))

    return Watched()


def health() -> dict[str, str] | None:
    """The owner console's line about tracing, when it is asked for."""
    status = state["status"]
    if status == "off":
        return None
    if status == "missing":
        return {"name": "Tracing", "status": "warn", "detail": "OpenTelemetry's SDK isn't installed",
                "fix": "pip install 'argus-osint[otel]' (the container image has it), or turn ARGUS_TRACING_ENABLED off"}  # fmt: skip
    where = state["endpoint"] or "the OTEL_EXPORTER_OTLP_ENDPOINT"
    if state.get("last_ok") is False:
        return {"name": "Tracing", "status": "warn", "detail": f"The collector at {where} isn't taking traces",
                "fix": "Check ARGUS_TRACING_ENDPOINT and that the collector is running"}  # fmt: skip
    return {"name": "Tracing", "status": "ok",
            "detail": f"Sending {state['ratio']:.0%} of traces to {where} ({state.get('sent', 0)} spans so far)"}  # fmt: skip


def flush() -> None:
    """Send what is waiting (when a server stops)."""
    if _provider is not None:
        with contextlib.suppress(Exception):
            _provider.force_flush(5000)


def recording() -> bool:
    """Whether the current code runs inside a sampled span (child spans are only worth making then)."""
    return trace.get_current_span().is_recording()


@contextlib.contextmanager
def span(name: str, *, kind: SpanKind = SpanKind.INTERNAL, attributes: dict[str, Any] | None = None,
         parent: str | None = None, child_only: bool = False) -> Iterator[Span]:  # fmt: skip
    """A span around a block. An exception marks it failed with its *type* only (messages may carry what is
    investigated); a cancellation is not a failure. ``parent`` continues a trace from a ``carrier()`` string;
    ``child_only`` makes nothing outside a sampled trace (database and outbound requests of background loops)."""
    if child_only and not recording():
        yield trace.INVALID_SPAN
        return
    ctx = propagate.extract({"traceparent": parent}) if parent else None
    with TRACER.start_as_current_span(name, context=ctx, kind=kind, attributes=attributes, record_exception=False,
                                      set_status_on_exception=False) as current:  # fmt: skip
        try:
            yield current
        except BaseException as exc:
            if isinstance(exc, Exception) and current.is_recording():
                failed(current, exc)
            elif current.is_recording():
                current.set_attribute("argus.cancelled", True)
            raise


def failed(current: Span, exc: BaseException | str) -> None:
    kind = exc if isinstance(exc, str) else type(exc).__name__
    current.set_attribute("error.type", kind)
    current.set_status(Status(StatusCode.ERROR, kind))


def carrier() -> str | None:
    """The current trace as a W3C ``traceparent`` string, to continue it elsewhere (a queued job)."""
    found: dict[str, str] = {}
    propagate.inject(found)
    return found.get("traceparent")


def ids() -> tuple[str, str] | None:
    """The current sampled trace and span ids (hex), for log lines."""
    context = trace.get_current_span().get_span_context()
    if not context.is_valid or not context.trace_flags.sampled:
        return None
    return format(context.trace_id, "032x"), format(context.span_id, "016x")


# ----------------------------------------------------------------------------- database statements
def instrument_database(engine: Any, system: str) -> None:
    """A span per SQL statement run inside a sampled trace: the operation and the statement's text (its
    parameters, which hold the data, are never recorded)."""
    from sqlalchemy import event

    def before(conn: Any, _cursor: Any, statement: str, _params: Any, ctx: Any, _many: bool) -> None:
        if not recording():
            return
        operation = (statement.lstrip().split(None, 1) or ["SQL"])[0].upper()
        current = TRACER.start_span(f"db {operation}", kind=SpanKind.CLIENT, attributes={
            "db.system.name": system, "db.operation.name": operation, "db.query.text": statement[:1000]})  # fmt: skip
        ctx._argus_span = current

    def after(_conn: Any, _cursor: Any, _statement: str, _params: Any, ctx: Any, _many: bool) -> None:
        current = getattr(ctx, "_argus_span", None)
        if current is not None:
            current.end()

    def error(exception_context: Any) -> None:
        ctx = exception_context.execution_context
        current = getattr(ctx, "_argus_span", None) if ctx is not None else None
        if current is not None:
            failed(current, exception_context.original_exception)
            current.end()

    event.listen(engine, "before_cursor_execute", before)
    event.listen(engine, "after_cursor_execute", after)
    event.listen(engine, "handle_error", error)


def enabled() -> bool:
    return _provider is not None


__all__ = ["TRACER", "SpanKind", "carrier", "enabled", "failed", "flush", "ids", "instrument_database",
           "otel_context", "recording", "setup", "span", "state"]  # fmt: skip
