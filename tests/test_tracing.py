"""1.205.0: OpenTelemetry tracing: what is traced, how a trace crosses the job queue, and what never goes in it."""

from __future__ import annotations

import asyncio
import json
import logging
import sys

import aiohttp
import pytest
from aiohttp import web
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ALWAYS_ON, Sampler
from opentelemetry.trace import StatusCode

from argus.api import server
from argus.core.engine import ArgusEngine
from argus.core.events import EventBus
from argus.core.http import HttpClient
from argus.core.models import EntityType, ScanConfig
from argus.jobs import worker as W
from argus.jobs.queue import JobQueue
from argus.observability import logs, tracing
from argus.storage import Database
from argus.storage.migrate import upgrade_database
from argus.storage.recorder import InvestigationRecorder
from argus.storage.repository import InvestigationRepository
from tests.conftest import database_url
from tests.test_engine import FanOutModule
from tests.test_http import make_server
from tests.test_jobs import kinds, settled  # noqa: F401 - fixture

TARGET = "secret-target.example"


class Switch(Sampler):
    """Records only while a test asks for it: the provider is global to the process, the tests aren't."""

    on = False

    def should_sample(self, *args, **kwargs):
        return (ALWAYS_ON if Switch.on else ALWAYS_OFF).should_sample(*args, **kwargs)

    def get_description(self) -> str:
        return "switch"


EXPORTER = InMemorySpanExporter()
PROVIDER = TracerProvider(sampler=Switch())
PROVIDER.add_span_processor(SimpleSpanProcessor(EXPORTER))
trace.set_tracer_provider(PROVIDER)  # (once per process: OpenTelemetry allows no other)


@pytest.fixture
def spans(monkeypatch):
    monkeypatch.setattr(tracing, "_provider", PROVIDER)  # tracing is on
    Switch.on = True
    EXPORTER.clear()
    yield EXPORTER
    Switch.on = False
    EXPORTER.clear()


def named(exporter, prefix: str) -> list:
    return [s for s in exporter.get_finished_spans() if s.name.startswith(prefix)]


def nothing_names_the_target(exporter, *secrets: str) -> None:
    for s in exporter.get_finished_spans():
        text = json.dumps({"name": s.name, "attributes": dict(s.attributes or {}),
                           "status": s.status.description or "",
                           "events": [dict(e.attributes or {}) for e in s.events]}, default=str)  # fmt: skip
        for secret in secrets:
            assert secret not in text, f"{secret!r} leaked into span {s.name}"


# ------------------------------------------------------------------ setting it up
def test_setup(monkeypatch):
    class Settings:
        tracing_enabled, tracing_endpoint, tracing_sample_ratio = False, "http://collector:4318/", 0.25
        tracing_service_name, instance_id, role = "argus", "pod-a", "all"

    monkeypatch.setattr(tracing, "_provider", None)
    monkeypatch.setattr(tracing, "state", {"status": "off", "endpoint": "", "ratio": 0.0})
    assert tracing.setup(Settings) == "off" and tracing.health() is None
    Settings.tracing_enabled = True
    monkeypatch.setitem(sys.modules, "opentelemetry.sdk.trace.export", None)  # the otel extra isn't installed
    assert tracing.setup(Settings) == "missing" and tracing.health()["status"] == "warn"
    monkeypatch.delitem(sys.modules, "opentelemetry.sdk.trace.export")
    chosen: list = []
    monkeypatch.setattr(trace, "set_tracer_provider", chosen.append)  # (keep the tests' own provider)
    monkeypatch.setattr("atexit.register", lambda *_a: None)
    assert tracing.setup(Settings) == "on" and tracing.enabled() and len(chosen) == 1
    provider = chosen[0]
    assert provider.resource.attributes["service.instance.id"] == "pod-a"
    assert "0.25" in provider.sampler.get_description()
    line = tracing.health()
    assert line["status"] == "ok" and "25% of traces to http://collector:4318" in line["detail"]
    assert tracing.setup(Settings) == "on" and len(chosen) == 1  # once
    tracing.state["last_ok"] = False
    assert "isn't taking traces" in tracing.health()["detail"]
    provider.shutdown()


async def test_the_exporter_is_watched(monkeypatch):
    from opentelemetry.sdk.trace.export import SpanExportResult

    monkeypatch.setattr(tracing, "state", {"status": "on", "endpoint": "x", "ratio": 1.0})

    class Flaky:
        result = SpanExportResult.SUCCESS

        def export(self, spans):
            if self.result is None:
                raise ConnectionError("collector down")
            return self.result

    inner = Flaky()
    watched = tracing._watched(inner)
    assert watched.export([1, 2]) == SpanExportResult.SUCCESS and tracing.state["sent"] == 2
    inner.result = None
    assert watched.export([1]) == SpanExportResult.FAILURE and tracing.state["failed"] == 1
    assert tracing.state["last_ok"] is False


def test_nothing_is_recorded_when_tracing_is_off():
    assert not tracing.enabled()
    with tracing.span("anything") as current:
        assert not current.is_recording()
    with tracing.span("child", child_only=True) as current:
        assert current is trace.INVALID_SPAN


# ------------------------------------------------------------------ requests
def test_a_request_is_traced_by_its_route(make_client, spans):
    c = make_client()
    tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    r = c.get(f"/api/investigation/inv_{TARGET.replace('.', '_')}?q={TARGET}", headers={"traceparent": tp})
    assert r.status_code == 404
    c.get("/api/live")  # probes make no traces
    found = named(spans, "GET /api/investigation")
    [request] = found
    assert request.name == "GET /api/investigation/{inv_id}" and request.kind == trace.SpanKind.SERVER
    assert request.attributes["http.route"] == "/api/investigation/{inv_id}"
    assert request.attributes["http.response.status_code"] == 404
    assert format(request.context.trace_id, "032x") == "0af7651916cd43dd8448eb211c80319c"  # the caller's trace
    assert not named(spans, "GET /api/live")
    nothing_names_the_target(spans, TARGET, "secret-target")


# ------------------------------------------------------------------ jobs
@pytest.fixture
async def db(tmp_path, spans):
    d = Database(database_url(tmp_path, "tracing.db"))  # made while tracing is on: its statements are traced
    await upgrade_database(d)
    yield d
    await d.dispose()


async def test_a_job_continues_the_trace_that_queued_it(db, kinds, spans):  # noqa: F811
    @W.job("demo.traced")
    async def traced(ctx):
        with tracing.span("inside the handler"):
            pass
        if ctx.job.payload.get("fail"):
            raise ValueError(f"no such thing as {TARGET}")
        return {}

    q = JobQueue(db)
    with tracing.span("POST /api/something") as request:
        ok = await q.enqueue("demo.traced", {"target": TARGET})
        bad = await q.enqueue("demo.traced", {"fail": True}, max_attempts=1)
    worker = W.Worker(q, None, instance_id="pod-b", role="worker", concurrency=2)
    task = asyncio.create_task(worker.run_forever())
    assert (await settled(q, ok["id"]))["status"] == "done"
    assert (await settled(q, bad["id"]))["status"] == "dead"
    await worker.drain(timeout=1)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    jobs = {s.attributes["argus.job.id"]: s for s in named(spans, "job demo.traced")}
    done, failed = jobs[ok["id"]], jobs[bad["id"]]
    for span in (done, failed):  # one trace from the request to the job, on another server
        assert span.context.trace_id == request.get_span_context().trace_id
        assert span.parent.span_id == request.get_span_context().span_id
        assert span.kind == trace.SpanKind.CONSUMER
    assert done.attributes["argus.job.outcome"] == "done" and done.status.status_code != StatusCode.ERROR
    assert failed.attributes["argus.job.outcome"] == "failed" and failed.status.status_code == StatusCode.ERROR
    inner = named(spans, "inside the handler")
    assert {s.parent.span_id for s in inner} == {done.context.span_id, failed.context.span_id}
    assert named(spans, "db ")  # the queue's statements, inside the trace
    nothing_names_the_target(spans, TARGET)


# ------------------------------------------------------------------ scans
async def test_a_scan_its_modules_and_its_statements(db, spans):
    config = ScanConfig(target=TARGET, target_type=EntityType.DOMAIN, max_depth=2)
    engine = ArgusEngine(config, bus=EventBus(), modules={"fan_out": FanOutModule(fan=2, delay=0)})
    recorder = InvestigationRecorder(InvestigationRepository(db), engine, flush_interval=0.05, owner="pod-a")
    with tracing.span("POST /api/scan") as request:
        await server._run_scan(engine, recorder)
    [scan] = named(spans, "scan")
    assert scan.parent.span_id == request.get_span_context().span_id
    assert scan.attributes["argus.scan.target_type"] == "domain" and scan.attributes["argus.scan.status"] == "completed"
    assert scan.attributes["argus.scan.nodes"] == engine.graph.node_count
    modules = named(spans, "module fan_out")
    assert modules and all(m.context.trace_id == scan.context.trace_id for m in modules)
    assert {m.attributes["argus.entity.type"] for m in modules} <= {t.value for t in EntityType}
    statements = named(spans, "db ")
    assert any(s.attributes["db.operation.name"] == "INSERT" for s in statements)
    assert all(s.context.trace_id == scan.context.trace_id for s in statements)
    nothing_names_the_target(spans, TARGET, "secret-target")


async def test_background_work_outside_a_trace_makes_no_spans(db, spans):
    await InvestigationRepository(db).active_scans(60)  # e.g. a heartbeat or a scheduled check
    assert not spans.get_finished_spans()


async def test_outbound_requests_name_neither_url_nor_host(spans):
    async def handler(request):
        return web.Response(status=503 if request.query.get("n") == "1" else 200, text="ok")

    srv = await make_server(handler)
    try:
        async with aiohttp.ClientSession() as session:
            client = HttpClient(session, allow_private=True, max_retries=0, min_host_interval=0)
            with tracing.span("module whois"):
                async with client.get(str(srv.make_url(f"/lookup/{TARGET}?n=2"))) as resp:
                    assert resp.status == 200
            async with client.get(str(srv.make_url("/outside"))) as resp:  # outside a trace: no span
                assert resp.status == 200
    finally:
        await srv.close()
    [call] = named(spans, "HTTP GET")
    assert call.kind == trace.SpanKind.CLIENT and call.attributes["http.response.status_code"] == 200
    nothing_names_the_target(spans, TARGET, "lookup", "127.0.0.1", "localhost")


def test_log_lines_carry_the_trace(spans):
    record = logging.LogRecord("argus", logging.INFO, "", 0, "hello", (), None)
    logs.ContextFilter("pod-a").filter(record)
    assert record.trace_id is None
    with tracing.span("work") as current:
        logs.ContextFilter("pod-a").filter(record)
    assert record.trace_id == format(current.get_span_context().trace_id, "032x")
    assert json.loads(logs.JsonFormatter().format(record))["span_id"] == record.span_id
