# Following one request through every server

Since 1.201.0 a single action can cross several processes. An analyst starts a scan on one web server, a worker
on another computer runs it, each module calls outside sources, and the results land in PostgreSQL. When that is
slow or fails, the logs of each process tell part of the story, and nothing ties the parts together.

1.205.0 adds **OpenTelemetry tracing**. Every request gets a trace id, and each step it causes records a timed
**span** under it: the request, the job it queued (whichever worker picks it up), the scan, each module, each
outside call and each database statement. A tracing back end (Jaeger, Grafana Tempo, Honeycomb, Datadog, any
OTLP collector) shows them as one timeline.

Tracing is off unless you turn it on.

## What is traced

| Span | Kind | Recorded with |
|---|---|---|
| `GET /api/investigation/{inv_id}` | server | Method, route **template**, status code |
| `job scan.run` | consumer | Job id, kind, attempt, outcome (done, failed, cancelled, timed out, released, lost) |
| `scan` | internal | Investigation id, target **type**, depth, final status, entity and link counts, resumed or not |
| `module dns_recon` | internal | Module name, entity **type**, items found, outcome |
| `HTTP GET` | client | Method, attempt number, status code |
| `db SELECT` | client | Database, operation, the statement with its `?`/`$1` placeholders |

A job keeps the trace of whoever queued it. The queue stores the request's `traceparent` with the job, and the
worker that claims it, on any computer and after any number of retries, continues that trace. A browser click
that starts a scan on a worker shows as one trace.

Spans for modules, outside calls and database statements are recorded only inside a traced request, job or
scan. Background checks and start-up queries do not fill the back end with traces of their own.

Each log line in JSON format also carries `trace_id` and `span_id`, so a log search can jump to the trace and a
trace can jump to its logs.

## What is never recorded

Traces leave Argus for another system, often run by another team or company. So they follow the same rule as
metrics: **nothing that names what is investigated.** Spans never hold:

- targets, entity values, names, emails, phone numbers or addresses;
- URLs, host names, paths or query strings, inbound or outbound;
- request or statement parameters (statements are recorded with their placeholders, never the values);
- exception messages, which often quote the value that failed. Only the error's type is recorded, such as
  `TimeoutError`.

Recent FastAPI versions can record its own OpenTelemetry spans, which include the full path and query string.
Argus turns that off and records requests itself, by route template only. The health checks (`/api/health`,
`/api/live`) and `/metrics` are not traced.

## Sampling

`ARGUS_TRACING_SAMPLE_RATIO` (default `0.1`) keeps one new trace in ten. The choice is made once, when a
trace starts, and every span in it follows: a trace is kept whole or not at all.

When the caller already has a trace (a `traceparent` header from a proxy, gateway or another service), Argus
follows the caller's decision instead: a sampled trace continues inside Argus, an unsampled one is not
recorded.

## Turning it on

The Docker image already has OpenTelemetry's SDK and OTLP exporter. A source install needs them too:

```bash
pip install "opentelemetry-sdk<1.46" "opentelemetry-exporter-otlp-proto-http<1.46"
```

(or the `otel` extra: `pip install ".[otel]"`)

Then set:

| Setting | Default | What it does |
|---|---|---|
| `ARGUS_TRACING_ENABLED` | `false` | Record and send traces |
| `ARGUS_TRACING_ENDPOINT` | — | The collector's OTLP/HTTP address, such as `http://otel-collector:4318`. Without it, OpenTelemetry's own `OTEL_EXPORTER_OTLP_ENDPOINT` (or `http://localhost:4318`) is used |
| `ARGUS_TRACING_SAMPLE_RATIO` | `0.1` | Share of new traces kept, 0 to 1 |
| `ARGUS_TRACING_SERVICE_NAME` | `argus` | The service name traces show under |

Every span also names the Argus version, the instance and its role (web, worker or scheduler), so a trace shows
which computer did each step.

With Helm:

```yaml
tracing:
  enabled: true
  endpoint: http://otel-collector.observability:4318
  sampleRatio: 0.1
networkPolicy:
  internalEgress: [{cidr: 10.96.0.0/12, port: 4318}]   # a collector inside the cluster
```

The network policy blocks private ranges, so a collector inside the cluster needs the `internalEgress` entry.

## Checking it works

The owner console's Overview has a **Tracing** health line when tracing is on:

- **ok**: "Sending 10% of traces to http://otel-collector:4318 (1234 spans so far)";
- **warning**: the collector isn't taking traces (the last batch failed), or `ARGUS_TRACING_ENABLED` is set but
  the SDK isn't installed. In both cases Argus carries on as normal; it never waits on the collector.

Spans are sent in batches in the background, and what is still queued is sent when the process stops.
