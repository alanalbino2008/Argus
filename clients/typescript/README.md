# Argus TypeScript client

The official TypeScript client for the Argus API. It has no dependencies: it uses the platform's own `fetch`,
so it runs on Node 20.3 or later, Deno, Bun and in browsers.

## Install

Each Argus release attaches the package, with its Sigstore signature and build provenance:

```bash
gh attestation verify argus-client-1.250.0.tgz --repo alanalbino2008/Argus
```

```bash
npm install ./argus-client-1.250.0.tgz
```

Or build it from a checkout: `cd clients/typescript && npm ci && npm pack`.

## Use

```ts
import { ArgusClient, NotFound } from "argus-client";

const argus = new ArgusClient({ baseUrl: "https://argus.example.com", apiKey: process.env.ARGUS_API_KEY });

const scan = await argus.scan("example.com", { purpose: "Annual external assessment, ticket SEC-42" });
const investigation = await argus.wait(scan.investigation_id);

// Any operation, typed from Argus' OpenAPI document: a wrong path, a missing parameter or a
// misspelt field fails to compile.
const page = await argus.call("GET /api/v2/cases", { query: { limit: 50 } });
await argus.call("PATCH /api/alerts/{alert_id}", { path: { alert_id: "a1" }, body: { status: "resolved" } });

// Every item of a /api/v2 list, page by page.
for await (const entity of argus.paginate("/api/v2/entities")) console.log(entity);

// STIX objects from a TAXII 2.1 collection, as a SIEM connector reads them.
for await (const object of argus.taxiiObjects("tagged", { addedAfter: "2026-12-01T00:00:00Z" })) console.log(object.id);
```

Options: `baseUrl`, `apiKey`, `workspace` (slug or id; `inWorkspace()` switches), `maxRetries` (3), `maxWait`
(60 seconds), `timeoutMs` (30000 per attempt), `fetch` (your own, for proxies or tests).

## What it does for you

- **Rate limits.** A `429` or `503` is retried after the server's `Retry-After`; after `maxRetries` you get `RateLimited`.
- **Writes are safe to retry.** Every `POST` and `PATCH` carries an `Idempotency-Key`, kept across the client's own
  retries (network errors and timeouts included), so the server does it once. Pass `idempotencyKey` to retry it
  yourself later, for example after a restart.
- **Lost updates are refused.** Pass `ifMatch` with an ETag you read: if the resource changed since, the write fails
  with `PreconditionFailed` instead of overwriting someone else's change.
- **Polling is cheap.** Answers with an `ETag` are remembered (256 of them) and asked for again with `If-None-Match`;
  while nothing changed the server answers `304` and you get a fresh copy of the remembered answer.
- **Errors you can act on.** `AuthenticationError` (401), `PermissionDenied` (403), `NotFound` (404), `Conflict` (409),
  `PreconditionFailed` (412), `ValidationError` (422), `RateLimited` (429), otherwise `ArgusError`. Each has `status`,
  `detail` (a message you can show a person) and the parsed `body`.
- **Safe defaults.** Plain `http://` is refused except to this machine (`allowInsecureHttp` for a trusted network),
  and so are credentials in the URL. Redirects are not followed: the API key goes only to `baseUrl`.

## Webhooks

```ts
import { verifyWebhook, WebhookVerificationError } from "argus-client";

// The raw body, before JSON parsing, and the request's headers.
await verifyWebhook(process.env.ARGUS_WEBHOOK_SECRET!, request.headers, rawBody); // throws WebhookVerificationError
```

It checks the Standard Webhooks signature (HMAC-SHA256, compared in constant time) and refuses deliveries more
than 5 minutes old (`tolerance`). During a secret rotation it accepts either signature.

## In a browser

A separate front end needs its origin in `ARGUS_CORS_ORIGINS`. Keep API keys out of code that ships to browsers:
use a key with the least role it needs, or call Argus from your own server.

## Developing

`src/api.ts` is generated: `python -m argus.api.sdk_typescript --write` after changing the API (a test fails while
it is out of date). `npm run check` type-checks, including the compile-time checks in `test/types.ts`; `npm test`
builds and runs the unit tests; `tests/test_typescript_client.py` runs the built client against a real server.
