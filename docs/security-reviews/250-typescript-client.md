# Security review: the TypeScript client (1.250.0)

Scope: the official TypeScript client and how it is built and shipped, and the CORS change that lets it run from a
browser front end. Code: `clients/typescript/src/index.ts` (`ArgusClient`, `verifyWebhook`), the generated
`clients/typescript/src/api.ts` and its generator `argus/api/sdk_typescript.py`, `CORS_METHODS`, `CORS_HEADERS` and
`CORS_EXPOSED` in `argus/api/http_contract.py` (used by `argus/api/server.py`), the "TypeScript client" CI job and
the release step that packs, attests and signs `argus-client-X.Y.Z.tgz`. Tests: `clients/typescript/test/`
(unit tests and compile-time checks) and `tests/test_typescript_client.py` (the built client against a real server).

## Assets

- **The API key** the client holds, which acts with that key's role in its workspace.
- **Data integrity**: one write per intent, no lost updates.
- **Webhook receivers' trust** that a delivery came from Argus and is fresh.
- **The package itself**: what users install must be what CI built from this repository.

## Actors

- A **developer** using the client in a service, a script or a browser front end.
- A **network attacker** between the client and Argus, or able to redirect it.
- A **malicious web page** in the same browser as a front end that uses the client.
- A **forger** posting fake webhook deliveries to a receiver.
- An **attacker in the supply chain** (a compromised dependency or a swapped download).

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | The API key sent in clear over plain http | `http://` is refused unless the host is this machine; another host needs `allowInsecureHttp: true`, written on purpose | `refuses plain http to another host, and credentials in the URL` |
| Information disclosure | The key sent to another host after a redirect (a compromised or misconfigured proxy, an open redirect) | Requests use `redirect: "manual"`; any `3xx` (or a browser's opaque redirect) is an error naming `baseUrl`, so the key only ever goes to `baseUrl` | `refuses to follow redirects` |
| Information disclosure | Credentials put in `baseUrl` (`https://user:pw@…`) end up in logs and error messages | Refused when the client is made; the key goes in `apiKey`, kept in a private field (`#apiKey`) so it isn't printed with the object | `refuses plain http to another host, and credentials in the URL` |
| Tampering | Path traversal or a different route through a path parameter (`../`, `?`, `#`) | Every path parameter is percent-encoded (`encodeURIComponent`) and a missing one is an error, not an empty segment | `fills and encodes path parameters, and builds the query` |
| Tampering | A write retried after a network error or timeout happens twice | Every `POST` and `PATCH` carries an `Idempotency-Key`, the same on every retry of that call; the server (1.249.0) does it once | `keeps one Idempotency-Key across retries of the same write`, `test_the_client_against_a_real_server` |
| Tampering | Lost updates between two editors | `ifMatch` sends `If-Match`; the server refuses a stale write with `412`, raised as `PreconditionFailed` | `sends If-Match, and remembers ETags for If-None-Match`, `test_the_client_against_a_real_server` |
| Tampering | A caller changes a remembered answer and corrupts later reads | Remembered answers are stored and returned as `structuredClone` copies | `sends If-Match, and remembers ETags for If-None-Match` |
| Information disclosure | A remembered answer from one workspace served for another | The cache key includes the workspace, the full URL and `Accept` | `remembered answers are kept per workspace` |
| Spoofing | A forged webhook delivery | `verifyWebhook` checks the Standard Webhooks HMAC-SHA256 signature with WebCrypto's `verify`, which compares in constant time; unknown signature versions are skipped | `verifies a Standard Webhooks signature`, `rejects tampered, replayed and unsigned deliveries` |
| Spoofing | A real delivery replayed later | The timestamp must be within `tolerance` (5 minutes) and is part of what is signed; a non-numeric timestamp is refused | `rejects tampered, replayed and unsigned deliveries` |
| Spoofing | The client and Argus disagree on the signature format | The real-server test verifies a signature made by Argus' own signer (`argus.notify.signing`) and refuses it once the body changes | `test_the_client_against_a_real_server` |
| Denial of service | Retrying forever, or hammering a struggling server | At most `maxRetries` (3) retries, after `Retry-After` or an exponential wait capped at `maxWait`; a caller's abort stops at once, never retried | `gives up on a rate limit after maxRetries, with retryAfter`, `does not retry when the caller aborted` |
| Denial of service | A hung connection blocks the caller | Each attempt is cut off after `timeoutMs` (30 seconds), then retried like a network error | `gives up on an attempt after timeoutMs, then retries` |
| Elevation of privilege | A malicious page uses a front end's key through CORS | CORS is off unless `ARGUS_CORS_ORIGINS` lists origins (never `*`); `allow_credentials` stays false, so cookies are never sent cross-origin and only an explicit `Authorization` header works; only the client's own headers are allowed and only the headers it reads are exposed | `test_a_browser_front_end_may_use_the_client` |
| Elevation of privilege | Generated types inject code through a schema's description | Descriptions go into comments with `*/` broken up; names are made identifiers or quoted with `json.dumps` | `test_types_from_schemas` |
| Tampering (supply chain) | A compromised dependency in the installed client | No runtime dependencies at all; the one development dependency (TypeScript) is pinned exactly, installed with `npm ci` from the lock file and checked with `npm audit` in CI | `test_its_version_is_argus_version`, CI "TypeScript client" |
| Tampering (supply chain) | A swapped package download | The release's `argus-client-X.Y.Z.tgz` is built by the release workflow, has a build-provenance attestation and a Sigstore bundle like the other release files (`gh attestation verify`); `private: true` stops an accidental publish to the npm registry under a name someone else could own | release workflow |
| Tampering (process) | The client's types drift from the API | `api.ts` is generated from the OpenAPI document; a test fails while it is out of date, and `test/types.ts` fails to compile if typed calls stop catching mistakes | `test_the_generated_types_match_the_api`, `test/types.ts` |

## Residual risk

- **API keys in browsers.** Code that ships to browsers can be read by anyone who uses it. The README says to keep
  keys out of browser code, or use a key with the least role it needs; the client can't enforce that.
- **Untyped answers.** Many v1 routes don't declare their response's shape, so their answers are typed `unknown`
  and callers must check them. New routes declare response models.
- **The npm name.** The package isn't on the npm registry; users install the release's file. Someone could publish
  an unrelated `argus-client` there, so the docs install from the verified file.
- **Retries of uploads.** `FormData` bodies are sent again on a retry; a streamed body could not be, so the client
  only takes `FormData` or JSON.
