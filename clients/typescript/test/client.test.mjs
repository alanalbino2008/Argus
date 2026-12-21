// Runtime tests of the built client (dist/) with a fake fetch: `npm test`.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";

import {
  ArgusClient, ArgusError, Conflict, NotFound, PreconditionFailed, RateLimited, ValidationError,
  WebhookVerificationError, fillPath, verifyWebhook,
} from "../dist/index.js";

/** A fake fetch answering from a list of responders; records every request. */
function fake(...answers) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method, headers: new Headers(init.headers), body: init.body, redirect: init.redirect });
    const answer = answers.shift();
    if (!answer) throw new Error("unexpected request");
    if (answer instanceof Error) throw answer;
    return typeof answer === "function" ? answer(url, init) : answer;
  };
  return { fetch, calls };
}

const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const client = (fetch, extra = {}) =>
  new ArgusClient({ baseUrl: "https://argus.example.com/", apiKey: "argus_k", fetch, maxWait: 0, ...extra });

test("sends the key, workspace and JSON, and parses the answer", async () => {
  const { fetch, calls } = fake(json({ id: "c1" }, 201));
  const argus = client(fetch, { workspace: "acme" });
  const made = await argus.call("POST /api/cases", { body: { title: "T", purpose: "P" } });
  assert.deepEqual(made, { id: "c1" });
  const [call] = calls;
  assert.equal(call.url, "https://argus.example.com/api/cases");
  assert.equal(call.method, "POST");
  assert.equal(call.headers.get("authorization"), "Bearer argus_k");
  assert.equal(call.headers.get("x-argus-workspace"), "acme");
  assert.equal(call.headers.get("content-type"), "application/json");
  assert.match(call.headers.get("idempotency-key"), /^[0-9a-f]{32}$/);
  assert.equal(call.redirect, "manual");
  assert.deepEqual(JSON.parse(call.body), { title: "T", purpose: "P" });
});

test("fills and encodes path parameters, and builds the query", async () => {
  const { fetch, calls } = fake(json({ data: [], next_cursor: null }), json({}));
  const argus = client(fetch);
  await argus.call("GET /api/v2/cases", { query: { limit: 5, cursor: null } });
  await argus.call("GET /api/cases/{case_id}", { path: { case_id: "a/../b" } });
  assert.equal(calls[0].url, "https://argus.example.com/api/v2/cases?limit=5");
  assert.equal(calls[1].url, "https://argus.example.com/api/cases/a%2F..%2Fb");
  assert.throws(() => fillPath("/api/cases/{case_id}", {}), /Missing path parameter case_id/);
});

test("keeps one Idempotency-Key across retries of the same write", async () => {
  const { fetch, calls } = fake(new TypeError("fetch failed"), json({}, 503, { "retry-after": "0" }), json({ ok: true }));
  const argus = client(fetch);
  assert.deepEqual(await argus.post("/api/cases", { title: "T" }), { ok: true });
  assert.equal(calls.length, 3);
  const keys = new Set(calls.map((c) => c.headers.get("idempotency-key")));
  assert.equal(keys.size, 1);
});

test("uses the caller's Idempotency-Key, and sends none on GET", async () => {
  const { fetch, calls } = fake(json({}), json({}));
  const argus = client(fetch);
  await argus.post("/api/cases", {}, { idempotencyKey: "order-42" });
  await argus.get("/api/cases");
  assert.equal(calls[0].headers.get("idempotency-key"), "order-42");
  assert.equal(calls[1].headers.get("idempotency-key"), null);
});

test("gives up on a rate limit after maxRetries, with retryAfter", async () => {
  const limited = () => json({ detail: "Slow down" }, 429, { "retry-after": "0" });
  const { fetch, calls } = fake(limited, limited, limited);
  const argus = client(fetch, { maxRetries: 2 });
  const error = await argus.get("/api/me").catch((e) => e);
  assert.ok(error instanceof RateLimited);
  assert.equal(error.retryAfter, 0);
  assert.equal(error.detail, "Slow down");
  assert.equal(calls.length, 3);
});

test("does not retry when the caller aborted", async () => {
  const controller = new AbortController();
  controller.abort();
  const { fetch, calls } = fake(new DOMException("aborted", "AbortError"));
  const argus = client(fetch);
  await assert.rejects(argus.request("GET", "/api/me", { signal: controller.signal }), /aborted/);
  assert.equal(calls.length, 1);
});

test("gives up on an attempt after timeoutMs, then retries", async () => {
  // Like a real connection, it keeps the process alive (AbortSignal.timeout's timer doesn't) until aborted.
  const hang = (url, init) => new Promise((_, reject) => {
    const alive = setTimeout(() => {}, 5000);
    init.signal.addEventListener("abort", () => { clearTimeout(alive); reject(init.signal.reason); });
  });
  const { fetch, calls } = fake(hang, json({ ok: true }));
  assert.deepEqual(await client(fetch, { timeoutMs: 20 }).get("/api/me"), { ok: true });
  assert.equal(calls.length, 2);
  const slow = fake(hang);
  const error = await client(slow.fetch, { timeoutMs: 20, maxRetries: 0 }).get("/api/me").catch((e) => e);
  assert.equal(error.name, "TimeoutError");
});

test("maps errors to classes with the server's detail, including problem details", async () => {
  const { fetch } = fake(
    json({ detail: "No such case" }, 404),
    json({ detail: "Busy" }, 409),
    new Response(JSON.stringify({ type: "about:blank", title: "Precondition Failed", status: 412, detail: "Changed" }),
      { status: 412, headers: { "content-type": "application/problem+json" } }),
    json({ detail: [{ loc: ["body", "title"], msg: "required" }] }, 422),
    new Response("boom", { status: 500 }),
  );
  const argus = client(fetch);
  const notFound = await argus.get("/api/cases/x").catch((e) => e);
  assert.ok(notFound instanceof NotFound && notFound instanceof ArgusError);
  assert.equal(notFound.status, 404);
  assert.equal(notFound.detail, "No such case");
  assert.ok((await argus.post("/api/x").catch((e) => e)) instanceof Conflict);
  const changed = await argus.patch("/api/alerts/a", {}, { ifMatch: '"v1"' }).catch((e) => e);
  assert.ok(changed instanceof PreconditionFailed);
  assert.equal(changed.detail, "Changed");
  assert.ok((await argus.post("/api/cases", {}).catch((e) => e)) instanceof ValidationError);
  const server = await argus.get("/api/me").catch((e) => e);
  assert.equal(server.constructor, ArgusError);
  assert.equal(server.detail, "boom");
});

test("refuses to follow redirects", async () => {
  const { fetch } = fake(new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }));
  const error = await client(fetch).get("/api/me").catch((e) => e);
  assert.ok(error instanceof ArgusError);
  assert.equal(error.status, 302);
});

test("sends If-Match, and remembers ETags for If-None-Match", async () => {
  const { fetch, calls } = fake(
    json({ id: "a1", status: "open" }, 200, { etag: '"e1"' }),
    new Response(null, { status: 304 }),
    json({ id: "a1", status: "resolved" }),
  );
  const argus = client(fetch);
  const first = await argus.get("/api/alerts/a1");
  first.status = "mutated by the caller";
  const again = await argus.get("/api/alerts/a1");
  assert.deepEqual(again, { id: "a1", status: "open" }); // a fresh copy of what was remembered
  assert.equal(calls[1].headers.get("if-none-match"), '"e1"');
  assert.equal(argus.notModified, 1);
  await argus.updateAlert("a1", { status: "resolved" }, { ifMatch: '"e1"' });
  assert.equal(calls[2].headers.get("if-match"), '"e1"');
  assert.equal(calls[2].method, "PATCH");
});

test("remembered answers are kept per workspace", async () => {
  const { fetch, calls } = fake(json({ n: 1 }, 200, { etag: '"e"' }), json({ n: 2 }, 200, { etag: '"e"' }));
  const argus = client(fetch, { workspace: "one" });
  await argus.get("/api/cases");
  await argus.inWorkspace("two").get("/api/cases");
  assert.equal(calls[1].headers.get("if-none-match"), null);
  assert.equal(calls[1].headers.get("x-argus-workspace"), "two");
});

test("answers without content are undefined, and raw gives the Response", async () => {
  const { fetch } = fake(new Response(null, { status: 204 }), new Response("%PDF", { status: 200, headers: { "content-type": "application/pdf" } }));
  const argus = client(fetch);
  assert.equal(await argus.delete("/api/cases/c1"), undefined);
  const response = await argus.request("GET", "/api/cases/c1/report.pdf", { raw: true });
  assert.equal(await response.text(), "%PDF");
});

test("refuses plain http to another host, and credentials in the URL", () => {
  assert.throws(() => new ArgusClient({ baseUrl: "http://argus.example.com", apiKey: "k" }), /plain http/);
  assert.throws(() => new ArgusClient({ baseUrl: "https://user:pw@argus.example.com" }), /apiKey/);
  assert.throws(() => new ArgusClient({ baseUrl: "file:///etc/passwd" }), /http/);
  new ArgusClient({ baseUrl: "http://localhost:8000", apiKey: "k" });
  new ArgusClient({ baseUrl: "http://argus.internal", apiKey: "k", allowInsecureHttp: true });
});

test("paginate follows next_cursor", async () => {
  const { fetch, calls } = fake(json({ data: [1, 2], next_cursor: "c2" }), json({ data: [3], next_cursor: null }));
  const seen = [];
  for await (const item of client(fetch).paginate("/api/v2/cases", { limit: 2 })) seen.push(item);
  assert.deepEqual(seen, [1, 2, 3]);
  assert.equal(calls[1].url, "https://argus.example.com/api/v2/cases?limit=2&cursor=c2");
});

test("scan, wait and TAXII objects", async () => {
  const { fetch, calls } = fake(
    json({ investigation_id: "i1" }),
    json({ id: "i1", status: "running" }),
    json({ id: "i1", status: "completed" }),
    json({ objects: [{ id: "a" }], more: true, next: "n2" }),
    json({ objects: [{ id: "b" }], more: false }),
  );
  const argus = client(fetch, { workspace: "acme" });
  const started = await argus.scan("example.com", { purpose: "Assessment" });
  assert.equal(started.investigation_id, "i1");
  const body = JSON.parse(calls[0].body);
  assert.equal(body.authorized, true);
  assert.equal(body.max_depth, 2);
  assert.equal((await argus.wait("i1", { poll: 0 })).status, "completed");
  const objects = [];
  for await (const object of argus.taxiiObjects("tagged", { pageSize: 1 })) objects.push(object.id);
  assert.deepEqual(objects, ["a", "b"]);
  assert.equal(calls[4].url, "https://argus.example.com/taxii2/acme/collections/tagged/objects/?limit=1&next=n2");
  assert.equal(calls[4].headers.get("accept"), "application/taxii+json;version=2.1");
});

// ------------------------------------------------------------------------------------------ webhooks
const secretBytes = Buffer.from("a webhook secret of thirty-two b");
const secret = `whsec_${secretBytes.toString("base64")}`;
function sign(id, ts, body) {
  return `v1,${createHmac("sha256", secretBytes).update(`${id}.${ts}.${body}`).digest("base64")}`;
}

test("verifies a Standard Webhooks signature", async () => {
  const ts = Math.floor(Date.now() / 1000);
  const body = '{"type":"alert.created"}';
  const headers = { "Webhook-Id": "msg_1", "Webhook-Timestamp": String(ts), "Webhook-Signature": `v1,bogus ${sign("msg_1", ts, body)}` };
  await verifyWebhook(secret, headers, body);
  await verifyWebhook(secret, new Headers(headers), new TextEncoder().encode(body));
});

test("rejects tampered, replayed and unsigned deliveries", async () => {
  const ts = Math.floor(Date.now() / 1000);
  const body = '{"type":"alert.created"}';
  const good = { "webhook-id": "msg_1", "webhook-timestamp": String(ts), "webhook-signature": sign("msg_1", ts, body) };
  await assert.rejects(verifyWebhook(secret, good, body + " "), WebhookVerificationError);
  await assert.rejects(verifyWebhook(secret, { ...good, "webhook-id": "msg_2" }, body), WebhookVerificationError);
  await assert.rejects(verifyWebhook(secret, good, body, { now: ts + 301 }), /tolerance/);
  await assert.rejects(verifyWebhook(secret, { "webhook-id": "msg_1" }, body), /missing/);
  await assert.rejects(verifyWebhook(secret, { ...good, "webhook-timestamp": "12abc" }, body), /malformed/);
  await assert.rejects(verifyWebhook("whsec_another", good, body), WebhookVerificationError);
});

test("investigations() and cases() read the v2 lists, page by page", async () => {
  const { fetch, calls } = fake(
    json({ data: [{ id: "inv_2" }, { id: "inv_1" }], next_cursor: "c1" }),
    json({ data: [{ id: "inv_0" }], next_cursor: null }),
    json({ data: [{ id: "inv_9" }, { id: "inv_8" }], next_cursor: "c2" }),
    json({ data: [{ id: "case_1", access: "owner" }], next_cursor: null }),
  );
  const argus = client(fetch);
  assert.deepEqual((await argus.investigations({ target: "acme", limit: null })).map((i) => i.id), ["inv_2", "inv_1", "inv_0"]);
  assert.equal(calls[0].url, "https://argus.example.com/api/v2/investigations?target=acme&limit=200");
  assert.equal(calls[1].url, "https://argus.example.com/api/v2/investigations?target=acme&limit=200&cursor=c1");
  assert.deepEqual((await argus.investigations({ limit: 1 })).map((i) => i.id), ["inv_9"]);  // stops at the limit
  assert.equal(calls[2].url, "https://argus.example.com/api/v2/investigations?limit=1");
  assert.deepEqual(await argus.cases(), [{ id: "case_1", access: "owner" }]);
  assert.equal(calls[3].url, "https://argus.example.com/api/v2/cases?limit=200");
  assert.equal(calls.length, 4);  // nothing read past the limit
});
