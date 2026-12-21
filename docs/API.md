# Argus API guide

Everything the Argus web app does goes through a documented REST API. This guide covers how
to connect, the conventions every endpoint follows, and the integrations that send Argus's
alerts into the tools a security team already uses.

* **Reference**: open `/docs` (interactive) or `/redoc` on your Argus server. The machine-readable
  OpenAPI 3.1 document is at `/openapi.json`. Every operation lists the role it requires.
* **Python**: an official client lives in [`clients/python`](../clients/python).

## Quickstart

1. **Create an API key**: *Settings → API keys* (as a workspace admin). Choose the smallest role
   that works:
   * **viewer** reads;
   * **analyst** can also scan and edit;
   * **admin** can also manage the workspace.

   The key is shown once.
2. **Call the API**:

   ```bash
   export ARGUS_API_KEY="argus_…"
   ```

   ```bash
   curl -H "Authorization: Bearer $ARGUS_API_KEY" https://argus.example.com/api/me
   ```

3. **Run a scan and read its rating**:

   ```bash
   curl -X POST https://argus.example.com/api/scan \
     -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
     -d '{"target": "example.com", "purpose": "Annual external assessment, ticket SEC-42", "authorized": true}'
   ```

   ```bash
   curl -H "Authorization: Bearer $ARGUS_API_KEY" https://argus.example.com/api/investigation/inv_…/rating
   ```

   The same in Python:

   ```python
   from argus_client import ArgusClient

   argus = ArgusClient("https://argus.example.com", api_key="argus_…")
   scan = argus.scan("example.com", purpose="Annual external assessment, ticket SEC-42")
   investigation = argus.wait(scan["investigation_id"])
   print(argus.rating(investigation["id"])["grade"])
   ```

   And in TypeScript ([clients/typescript](../clients/typescript/README.md), attached to every release):

   ```ts
   import { ArgusClient } from "argus-client";

   const argus = new ArgusClient({ baseUrl: "https://argus.example.com", apiKey: process.env.ARGUS_API_KEY });
   const scan = await argus.scan("example.com", { purpose: "Annual external assessment, ticket SEC-42" });
   const investigation = await argus.wait(scan.investigation_id);
   console.log(await argus.rating(investigation.id));
   ```

`purpose` and `authorized: true` are required on every scan and monitor: Argus records why each
target was investigated and who confirmed they were allowed to, in a tamper-evident audit log.

## Conventions

### Authentication

Send the key either as `Authorization: Bearer <key>` or as `X-API-Key: <key>`. A missing,
wrong or revoked key answers `401`. Keys are stored only as SHA-256 hashes, and each key belongs
to one workspace.

### Workspaces

Data is separated into workspaces (teams, clients). A request acts in the key's workspace, or in
the one named by the `X-Argus-Workspace` header (slug or id) for people who belong to several.
Anything in a workspace you cannot see answers **404**, never `403`, so the API does not confirm
that it exists.

### Roles

The reference marks each operation with the minimum role (`x-argus-role`). Too low a role
answers `403` with the role required.

### Rate limits

| Limit | Default | Setting |
|---|---|---|
| API requests per key | 600 a minute | `ARGUS_API_REQUESTS_PER_MINUTE` (0 = unlimited) |
| Scan launches per key | 10 a minute | `ARGUS_SCANS_PER_MINUTE` |
| PDF reports per key | 10 a minute | — |

Every authenticated response carries the IETF draft headers `RateLimit-Limit`,
`RateLimit-Remaining` and `RateLimit-Reset` (seconds). A `429` also carries `Retry-After`. Wait
that long, then retry. The Python client does this for you. Limits are counted per replica. Signed-in
browser sessions are not limited, and health checks are not counted.

Guessing keys is stopped separately: after **30 wrong keys from one address in 5 minutes**, every
key that address presents gets `429` (with `Retry-After`) until the window passes, even a correct
one. A few typos never trigger it.

Request bodies are limited too. JSON and form bodies over **4 MB** (`ARGUS_MAX_REQUEST_KB`), and
uploads over the evidence limit plus 1 MB, get **`413`** before they are read.

### Errors

Every error is JSON with a `detail` that can be shown to a person:

```json
{"detail": "Supplier not found"}
```

Validation errors (`422`) put a list in `detail`, one entry per problem, each with a `loc` (where)
and a `msg` (what). `409` means a conflict, such as a duplicate or a scan still running.

| Status | Meaning |
|---|---|
| `401` | No valid credentials (a key used outside its allowed networks is refused the same way) |
| `403` | Signed in, but the role is too low |
| `404` | Not found, or not in your workspace |
| `409` | Conflict |
| `413` | Request body too large |
| `412` | `If-Match` didn't match: the resource changed since you read it |
| `422` | Validation failed (or an `Idempotency-Key` reused for a different request) |
| `423` | The case vault is locked |
| `429` | Rate limit or key-guessing lockout; see `Retry-After` |

Send `Accept: application/problem+json` to get errors from the conventions below as problem details (RFC 9457);
v2 (`/api/v2`) always answers that way.

### Retrying writes safely (Idempotency-Key)

A `POST` or `PATCH` that lost its answer (a timeout, a dropped connection) can be retried without doing it twice:
send an `Idempotency-Key` header, any 1 to 255 printable characters you choose (a UUID is usual), and send the same
key with the retry. Within 24 hours, the same key with the same credential and the same request gets the first
answer back, marked `Idempotent-Replayed: true`.

* The same key with a different request (another path, query or body) is refused with `422`.
* While the first request is still running, the retry gets `409` with `Retry-After: 1`.
* Answers of `500` and above, `429`, and answers over 1 MiB aren't kept: the retry runs again.
* Keys belong to the credential that sent them; another API key using the same key string starts afresh.
* Routes that hand out secrets (API keys, sign-in, SSO, the case vault, invitations) ignore the header: nothing secret
  is ever kept for replay.

The official Python client sends a fresh key with every `POST` and `PATCH` and keeps it across its own retries.

### Conditional requests (ETag, If-None-Match, If-Match)

Every JSON answer to a `GET` carries an `ETag`. Ask again with `If-None-Match: <that ETag>` and, while nothing changed,
the answer is `304 Not Modified` with no body: cheap polling.

To avoid overwriting someone else's change, send `If-Match: <the ETag you read>` with a `PUT`, `PATCH` or `DELETE`. If
the resource's `GET` no longer has that ETag, the write is refused with `412` and the current `ETag`; read it again,
reapply your change, retry. `If-Match: *` only checks that the resource exists.

### Versions, successors and deprecation

v1 routes that v2 replaces say so with `Link: </api/v2/...>; rel="successor-version"` (and `x-argus-successor` in
the OpenAPI document): today `GET /api/cases`, `GET /api/investigations` and `GET /api/knowledge/entity`. From
Argus 2.0.0 they are deprecated by default: they answer with `Deprecation: @1798761600` (RFC 9745; 1 January 2027)
and `Sunset: Sat, 01 Jan 2028 00:00:00 GMT` (RFC 8594), and are marked deprecated in the OpenAPI document and in
both SDKs. They keep working until the sunset date: move to the successor before it. An operator can set other
dates with `ARGUS_API_V1_DEPRECATED` and `ARGUS_API_V1_SUNSET` (ISO dates), or set them empty for no headers.
Each API key records when it last called one of those routes (`v1_used_at` in the key list, at most hourly), so
administrators can see which integrations still need moving; `argus --check-upgrade` lists them.

Moving to v2 (each v2 list is `{"data": [...], "next_cursor": ...}`; pass `cursor` until it is null):

| v1 | v2 | What differs |
|---|---|---|
| `GET /api/investigations?target=&status=&limit=&offset=` | `GET /api/v2/investigations?target=&status=&limit=&cursor=` | `entities` and `links` for `nodes_count` and `edges_count` |
| `GET /api/cases` | `GET /api/v2/cases?limit=&cursor=` | Newest first by creation (v1: by last update); each case's list fields, `access` and `counts` (open one with `GET /api/cases/{case_id}` for the rest) |
| `GET /api/knowledge/entity?type=&value=&investigation_id=` | `GET /api/v2/entities?type=&value=`, then `GET /api/v2/entities/{id}` and `/matches` | Found across the workspace rather than from one scan; the entity lists the scans and cases it was found in, its merges and review items |

v2 is stable from 2.0.0: within v2, changes only add (new resources, fields, optional parameters); anything removed
is deprecated first, with a sunset date at least a year later.

### The API contract

`docs/api-contract.json` is a compact, checked summary of every operation: parameters, request fields and response
fields (where the route declares its response's shape, as v2 routes do; many v1 routes don't, and for those only the
request side is checked). Every change to the API changes that file, and a change that would break a client (an operation removed, a
parameter or field newly required, a type changed, a response field gone) fails the build unless it is made on
purpose for a new major version. Within a major version, Argus only adds: clients should ignore fields and enum
values they don't know.

### Official clients

* **Python** (`clients/python`, `argus_client`): `pip install ./clients/python`. `call("METHOD /path", path=…,
  query=…, body=…)` checks the operation and its parameters against the API's description before sending, and
  `pages()` walks a v2 list. It installs **`argus-remote`**, a command line for every operation (`argus-remote ops`
  lists them, `argus-remote call` calls one), with JSON output, the key from `ARGUS_API_KEY` or a private file, and
  an exit status per outcome.
* **TypeScript** (`clients/typescript`, `argus-client`): no dependencies, Node 20.3+, Deno, Bun and browsers. Every
  release attaches `argus-client-X.Y.Z.tgz` with its Sigstore bundle; `gh attestation verify` it, then
  `npm install` the file. `call("METHOD /path", {path, query, body})` is typed from the OpenAPI document, so a wrong
  operation, parameter or field fails to compile.

Both retry `429`/`503` after `Retry-After` and retry network errors, send an `Idempotency-Key` with every `POST` and
`PATCH` (the same across retries), take an ETag for `If-Match`, remember ETags for `If-None-Match`, raise a typed
error per status, and verify webhook signatures. A browser front end on another origin needs that origin in
`ARGUS_CORS_ORIGINS`; Argus then allows the clients' headers and exposes `ETag`, `Idempotent-Replayed`,
`Retry-After`, `Link`, `Deprecation` and `Sunset`.

### Health checks

`GET /api/live` (process up) and `GET /api/health` (database reachable, `503` when not) need no key.
Anonymous callers get only `status`, `database.reachable` and `instance`. Signed-in users and the
internal network also get the version, database type and active scan count. `/metrics` (Prometheus)
needs `ARGUS_METRICS_TOKEN` when one is set; without one it answers only loopback, private networks
and signed-in admins.

### Pagination and exports

List endpoints take `limit` (and `offset` where the list can be long). Exports return files:
* `/export/json`, `/export/csv`;
* `/export/stix` (STIX 2.1 for threat-intelligence platforms);
* `/export/navigator` (a MITRE ATT&CK Navigator layer);
* `/api/suppliers/export.csv`.

### Live progress

`GET /api/investigation/{id}` returns live counters while a scan runs. A browser can also stream
events over a WebSocket: get a one-time ticket from `POST /api/ws-ticket`, then connect to
`/ws/stream/{id}?ticket=…`.

## Querying the graph (Argus Query Language)

| Method & path | Purpose |
|---|---|
| `POST /api/investigation/{id}/query` | Run an AQL query: `{"query": "type:domain -[RESOLVES_TO]-> ip \| limit 20"}` |
| `GET /api/investigation/{id}/links` | Link analysis: key entities, brokers, single points of failure, clusters, `community_of` |
| `GET /api/query/help` | Syntax summary and example queries |
| `POST /api/hunt` | Run a query across recent investigations: `{"query": "...", "investigations": 25}` |
| `GET/POST /api/saved-queries` · `PATCH/DELETE /api/saved-queries/{id}` | Saved queries; `alert: true` checks every finished scan |
| `POST /api/saved-queries/{id}/hunt` | Hunt with a saved query |
| `GET /api/annotations` · `GET /api/annotations/tags` · `PUT /api/annotations/{entity_id}` | The team's tags and note on an entity, applied in every investigation; queried as `tag` and `note` |
| `GET /api/alerts?status=open,investigating&assignee=me` · `GET`/`PATCH /api/alerts/{id}` · `POST /api/alerts/{id}/comments` · `GET /api/alerts/stats` · `GET /api/alerts/assignees` | Alert workflow: status (open, investigating, resolved, false_positive), assignee, comments and activity; open work and median hours to acknowledge and resolve |
| `GET/POST /api/fingerprint-watches` · `POST /api/fingerprint-watches/{id}/run` · `DELETE /api/fingerprint-watches/{id}` | Re-run a fingerprint's Shodan or Censys search daily or weekly; alerts when new servers share it |
| `GET/POST /api/brand-watches` · `PATCH`/`DELETE /api/brand-watches/{id}` · `POST /api/brand-watches/{id}/run` | Lookalike domains of a brand in Certificate Transparency (crt.sh, Cert Spotter), daily; alerts on new ones |
| `POST /api/brand-watches/{id}/takedowns` · `POST …/takedowns/{domain}/reported` · `POST …/takedowns/{domain}/close` | Draft an abuse report for a lookalike (registrar and host abuse contacts from RDAP, with the evidence); track it until the domain goes down |
| `POST /api/brand-watches/{id}/lookalikes/{domain}/case` | Open a case for a lookalike (or add it to `case_id`): the domain, what it imitates, its timeline, the triage evidence and a capture of its website through the watch's route |
| `GET /api/campaigns` | Lookalike domains, fingerprint-watch servers and tagged indicators grouped by shared infrastructure (addresses, private name servers, mail hosts, favicons, titles), worst first |
| `POST /api/campaigns/{id}/takedown` | One abuse report per registrar and host for a whole campaign; each domain gets its own takedown record. TAXII adds a `campaigns` collection (STIX campaigns, `indicates` relationships, indicators) |
| `GET /api/brand-protection/summary?days=90` · `POST /api/brand-protection/report` | Brand-protection metrics (open threats, new lookalikes, takedowns and median time to takedown, campaigns, weekly trend) and the PDF report; schedule it with `options.kind: "brand"` |
| `GET /taxii2/` · `GET /taxii2/{workspace}/collections/{id}/objects/` (and `/manifest/`, `/objects/{id}/`) | Read-only TAXII 2.1 server: tagged entities, lookalike domains and fingerprint-watch servers as STIX 2.1 indicators; API key as Bearer or HTTP Basic password |
| `GET /api/internet-search` · `POST /api/investigation/{id}/internet-search` | Shodan or Censys pivots for a fingerprint entity: `{"entity_id": "...", "engine": "shodan", "mode": "count"}`; `engine` is `shodan` or `censys`, `mode` is `count` or `search` |

A query returns `kind` (`nodes`, `paths`, `groups` or `count`), `count`, `rows`, `groups`,
`node_ids` and `edge_ids` (to highlight), `paths` and `elapsed_ms`. A query that cannot be
parsed returns `400` with `{"detail": {"message": "...", "position": 5}}`, where `position` is the
character the problem starts at. See [`explained/59-query-language-and-link-analysis.md`](explained/59-query-language-and-link-analysis.md).

## Investigate a person

One identifier is enough. Argus opens a case, searches out from the identifier in `rounds` (1–3),
and returns leads with scores for you to confirm:

```bash
curl -X POST https://argus.example.com/api/investigate \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"identifier": "jane.roe@example.com", "purpose": "Due diligence for contract ref 2026-114", "confirmed": true}'
```

`authorization` records the legal basis (warrant, order or ticket) where one applies. `confirmed`
states that the purpose is legitimate and that the person is not a child.

## Breach and dark-web exposure

`GET /api/exposure` returns:
* the watched domains, with each source's last status;
* counts;
* the findings (infostealer infections, ransomware leak-site posts, breaches of the organisation,
  staff accounts in breaches).

Staff addresses are masked (`account_masked`). An analyst can add `?reveal=true`, or download
`GET /api/exposure/export.csv`. Both are recorded in the audit log.

```bash
curl -X POST https://argus.example.com/api/exposure/watches \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"domain": "acme.com", "organisation": "Acme Corporation", "basis": "Our corporate domain", "authorized": true}'
```

```bash
curl -X POST https://argus.example.com/api/exposure/findings/status \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"ids": ["exf_…"], "status": "resolved", "note": "Password reset, sessions revoked"}'
```

**Watch any term on dark-web sources:** a brand, project codename, username, email or card BIN.

```bash
curl -X POST https://argus.example.com/api/exposure/selectors \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"selector": "projectfalcon", "label": "Falcon codename", "basis": "Internal codename; leak monitoring", "authorized": true}'
```

`POST /api/exposure/watches/{id}/check` runs a watch now, and `PATCH` changes its interval (6 hours
to 7 days) or pauses it.

Exposure alerts arrive through the same destinations as drift alerts. Their `alert.exposure`
object carries the counts and the scope, and never staff addresses.

## Ransomware intelligence

`GET /api/ransomware` returns:
* recent leak-site posts;
* the active groups, and the groups that appeared recently;
* ecosystem statistics.

Filter with `group`, `country` (ISO code), `sector` and free-text `q`, and cap the posts with `limit`.
With no ransomware feed configured, `capabilities.ransomware` is `false` and the lists are empty.

## Cases and evidence

```bash
curl -X POST https://argus.example.com/api/cases \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"title": "Fake charity", "purpose": "Investigating a fundraising appeal for a news story", "confirmed": true}'
```

```bash
curl -X POST https://argus.example.com/api/cases/case_…/captures \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/appeal", "note": "Before it is taken down"}'
```

The capture endpoint returns:
* the evidence's `digest` (SHA-256 of its manifest);
* its `files`, each with a SHA-256;
* whether it was `timestamped`;
* any `warnings` (e.g. a pop-up dismissed, internal addresses refused).

Other endpoints:
* `POST /api/cases/{id}/uploads` (multipart `file`, `note`) adds evidence you already hold.
* `POST /api/cases/{id}/items` adds a `note`, `entity`, `link`, `scan` or `event`.
* `POST /api/evidence/{id}/verify` recomputes every fingerprint and the custody chain.
* `GET /api/cases/{id}/export` downloads the self-verifying bundle.

Evidence files are served for download only (never rendered by Argus), except raster images.

## People and accounts

* `POST /api/scan` with a username target takes `handle_variants: true` to also search likely
  variations (jane.roe → jane_roe, janeroe…). Accounts found that way carry `variant_of` and are
  graded `possible`.
* `GET /api/investigation/{id}/people` dossiers list, for each account, `same_photo_as` (the
  platforms showing the same profile picture) and its `link` grade.

Watched accounts:

```bash
curl -X POST https://argus.example.com/api/cases/case_…/watches \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"platform": "GitHub", "handle": "jane-roe", "interval_hours": 24, "capture_on_change": true}'
```

* `GET /api/watchable-platforms`: `detailed` (profiles read in full) and `presence` (existence
  only).
* `GET /api/cases/{id}/watches`, `PATCH`/`DELETE /api/cases/{id}/watches/{watch_id}`.
* `POST /api/cases/{id}/watches/{watch_id}/check` checks now; `GET …/history` returns the profile
  when first seen and after each change, with `changes` (`field`, `before`, `after`).
* Changes are added to the case timeline as events, and with `capture_on_change` the profile page
  is captured as evidence (by `account-watcher`).

## Inspecting evidence files

* `GET /api/evidence/{id}/files/{name}/inspect`: `groups` of metadata (File, Image, Camera,
  Settings, Dates, Location, People, Document, Software…), `findings` (`level` `warning`,
  `notice` or `info`, and a plain-English `text`), `gps` (with `map_url`), `taken_at`, `sun`
  and `reverse_search` links.
* `GET …/error-level`: error level analysis of a JPEG, as a PNG.
* `GET …/clean`: the image with every piece of metadata removed (download).
* `GET /api/tools/sun?lat=51.5&lon=-0.12&at=2024-06-21T13:00:00+01:00`: the sun's azimuth and
  elevation, the shadow direction and the shadow-to-height ratio.

Each inspection, analysis and clean copy is written to the evidence's chain of custody; the
evidence itself is never changed.

## Case report

* `GET /api/cases/{id}/report.html` (viewer): the whole case as one self-contained HTML file:
  summary, network chart (inline SVG), timeline with the facts from its scans, evidence (file
  hashes, chain of custody, integrity checked at export), scans and notes. No scripts, nothing
  fetched. The file's SHA-256 is in `X-Argus-Report-SHA256` and in the audit log (`case.report`).

* Reports are **signed** (Ed25519). `GET /api/report-signing-key` (public, no key needed) gives the
  signing key and its id; `POST /api/reports/verify` (multipart `file`) checks a report: `valid`
  (unaltered since signing) and `trusted` (signed by this server). Offline: `argus --verify-report
  FILE --report-key KEY_ID`, or `argus_client.verify_report(path, key_id)`.

## Case timeline and map

* `GET /api/cases/{id}/timeline`: every dated entry, oldest first, each with `at`, `kind`
  (`event`, `account`, `capture`, `upload`, `scan` or `photo`), `title`, `detail`, `ref` (what it
  points to) and `approximate` when a photo's time zone is unknown. `GET …/timeline.csv` exports it.
* `GET /api/cases/{id}/places`: `places` (`lat`, `lon`, `label`, `type`, `how`: given, looked up
  or photo GPS) and `unplaced` (addresses and locations without a position).
  `GET …/places.kml` exports them.
* `POST /api/cases/{id}/items/{item_id}/geocode`: look up an address entity's position, through
  the case's route; the result is stored on the entity.
* `GET /api/map/tiles/{z}/{x}/{y}.png`: map images, fetched and cached by the server.

## Crypto wallets

Start a scan with a wallet address as the target (`target_type` `crypto_wallet`, or detected
automatically). An address whose checksum does not match answers `422`. Wallet entities carry:
* `balance`, `total_received` and `total_sent` (Bitcoin), or `chains` (per EVM chain: balance,
  transactions, token transfers, active dates);
* `sanctions` (OFAC SDN listings), `sanctioned_counterparties`, `label` and `ens`;
* `service` (an exchange, contract or busy service, not followed further) and `coinjoins`.

`SENT_FUNDS` relations go from payer to payee with `amount`, `asset`, `chain`, `transactions`,
`first` and `last`. `SAME_WALLET` links Bitcoin addresses spent together.

## Companies, people, sanctions and leaks

Scan targets `organization` (a company name) and `person` (a full name) are detected
automatically. Results:
* companies carry `company_number`, `company_status`, `incorporated`, `registered_address` and
  `register_url` (Companies House), `lei` with addresses and parents (GLEIF), `sec_cik`, `ticker`
  and `recent_filings` (SEC), or `registry_candidates` when no exact register match was found;
* people carry `role`, `appointed`, `resigned`, `born` (month), `nationality`, `officer_matches`;
* both carry `sanction_matches` (`list`, `name`, `matched_name`, `score`, `programs`, `details`,
  and `conflicts` when known details contradict the listing) and `offshore_leaks`;
* relations: `OFFICER_OF`, `CONTROLS` (with `nature`), `SUBSIDIARY_OF`.

## Billing accounts (a server that charges for Argus)

Each signed-up workspace has a billing account. Platform admins (the Business page):
* `GET /api/accounts` and `GET /api/accounts/{id}` (with its recent payments, refunds and disputes).
* `PATCH /api/accounts/{id}` (`plan`: `trial`, `personal`, `professional` or `business`; `status`;
  `valid_until`; `billing_reference`): by hand. Stripe's webhook does this for payments.
* `GET /api/accounts/{id}/credits` (balance and ledger) and `POST /api/accounts/{id}/credits`
  (`amount`, `kind`: `purchase` or `adjustment`, `detail`).
* `POST /api/billing/webhook`: Stripe's events (signed with `ARGUS_STRIPE_WEBHOOK_SECRET`).

All of these answer `404` unless *Charge for Argus on this server* (`ARGUS_HOSTED_PLANS`) is on. The
desktop app's account service (licences, `/api/accounts/token`, `/signup`, `/refresh`, `/sign-out`,
password resets, teams and `/api/connect/*`) was removed in 1.139.0.

## Plans and prices

* `GET /api/pricing` (public) and `GET /api/plan`: each plan's `price` is `amount` (smallest currency
  unit), `currency`, `interval`, and `tax`: `exclusive` (tax is added at checkout), `inclusive`, or
  `null` (not set in Stripe). With `ARGUS_STRIPE_TAX` on, checkout adds VAT or sales tax.
* Creating or changing monitors and watches (`/api/monitors`, `/api/cases/{id}/watches`,
  `/api/cases/{id}/subjects/{id}/watch`, `/api/exposure/watches`, `/api/fingerprint-watches`,
  `/api/brand-watches`) and report schedules needs a plan with monitoring: otherwise `403` with
  `X-Argus-Plan: upgrade`. Scheduled runs are skipped while the plan doesn't allow them.

## Your data: export, closing a workspace, deleting an account

* `GET /api/workspace-data/export` (workspace admin): everything in the workspace as a zip: a JSON Lines
  file per kind of record under `data/`, evidence files under `evidence/<capture>/`, `members.json`,
  `manifest.json` and a README. API keys, notification and audit-stream settings and sealed secrets
  are left out. One export at a time per workspace (`409` while one is being made).
* `GET /api/workspace-data` (workspace admin): `can_close`, `closing` (`since`, `by`,
  `delete_after`) or `null`, `grace_days`, and `legal_holds` (case titles that block closing).
* `POST /api/workspace-data/close` (`confirm`: the workspace's name): the customer who pays for the
  workspace closes it. Its Stripe subscription is cancelled at once, it becomes read-only (writes answer
  `409` with `X-Argus-Plan: closing`), and after `ARGUS_CLOSURE_GRACE_DAYS` everything in it is
  deleted, with the accounts of people in no other workspace. `409` while a case is on legal hold.
  Only on a server that charges for Argus (`404` otherwise).
* `POST /api/workspace-data/reopen`: keep it after all, before the data is deleted (a plan is needed
  again to work in it).
* `POST /api/account/delete` (`confirm`: your email): delete your own account and leave every
  workspace. `409` for the person who pays for a workspace (they close it instead), the owner, platform
  administrators and single sign-on accounts.

These always work, whatever the workspace's plan. The audit log, AI usage records and billing
records are kept when a workspace is deleted.

## Status page

* `GET /api/status` (public, on a server that charges for Argus or shows its home page; `404` otherwise):
  `status` (`operational`, `maintenance`, `degraded` or `outage`), `summary`, `components` (`id`, `name`,
  `status`), `active` incidents, `recent` ones resolved in the last 30 days, and `checked_at`. Cached for
  15 seconds. `GET /status` is the same as a page.
* Owner console: `GET /api/owner/console/incidents`; `POST /api/owner/console/incidents` (`title`,
  `impact`: `minor`, `major` or `maintenance`, `components`, `message`, `status`; `201`);
  `POST /api/owner/console/incidents/{id}` (`status`: `investigating`, `identified`, `monitoring`,
  `resolved` or `scheduled`, and `message`); `DELETE /api/owner/console/incidents/{id}` (needs a fresh
  authenticator code). Each is in the audit log.

## Investigator safety (routes)

```bash
curl https://argus.example.com/api/opsec/routes -H "Authorization: Bearer $ARGUS_API_KEY"
# {"routes": [{"name": "tor", "kind": "tor", "anonymous": true, "description": "Tor"}], ...}
curl -X POST https://argus.example.com/api/opsec/routes/tor/check -H "Authorization: Bearer $ARGUS_API_KEY"
# {"working": true, "exit_ip": "185.220.101.7", "is_tor": true, "direct_ip": "203.0.113.9",
#  "hides_address": true, "error": null}
```

* Cases take `egress` (a route name, `""` for direct) and `opsec_mode` (`standard` or
  `anonymous`). An anonymous case needs an anonymous route.
* Captures take an optional `egress` (a route name or `direct`); by default the case's route.
  In an anonymous case, a capture that would not hide the server is refused with `409`.
* `POST /api/scan` takes `egress` and `case_id`. With a `case_id` the scan uses the case's route,
  is linked to the case, and in an anonymous case is always passive. The reply says which
  `route` was used and which modules were `skipped_for_route`.

## Compliance

`GET /api/compliance` returns, for each framework (`cyber_essentials`, `iso27001`, `nist_csf`,
`dora`):
* counts by status (`met`, `partial`, `gap`, `not_assessed`);
* every control, with its `coverage`, `status`, `reasons`, `evidence` and `gaps`.

Exports:
* `GET /api/compliance/{framework}/export.csv`, one framework;
* `GET /api/compliance/evidence.json`, every framework.

Both are audited. The mapping is outside-in evidence that supports an audit; it is not a
certification.

## Executive view and board report

`GET /api/executive?days=90` (30, 90 or 180) returns:
* `overall` (red, amber, green or grey) and a `verdict`;
* five `areas`, each with `status`, `reason` and `figures`;
* up to seven `messages`;
* `top_risks`, with owners and deadlines;
* your organisations' ratings.

`POST /api/executive/report` returns the two-page board report PDF. Its ID and SHA-256 are in the
`X-Report-Id` and `X-Report-SHA256` headers.

```bash
curl -X POST https://argus.example.com/api/executive/report -o board-report.pdf \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"days": 90, "tlp": "AMBER", "prepared_for": "Board of Directors"}'
```

To send it every month, create a report schedule with `"options": {"kind": "board", "period_days": 90}`
and no `target`.

## Remediation

Track a finding as a task, then move it through its lifecycle. Attack-path tasks are verified by
scans, not by hand.

```bash
curl -X POST https://argus.example.com/api/remediation \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"source": {"type": "attack_path", "investigation_id": "inv_…", "path_id": "path_…"}, "assignee": "alice@acme.com", "external_ref": "SEC-142"}'
```

```bash
curl -X PATCH https://argus.example.com/api/remediation/rem_… \
  -H "Authorization: Bearer $ARGUS_API_KEY" -H "Content-Type: application/json" \
  -d '{"status": "fixed", "note": "Port closed at the firewall, change CHG-881"}'
```

* `GET /api/remediation` lists tasks, most urgent first. It takes `status`, `assignee` (`me`,
  `unassigned` or a name), `severity`, `source_type` and `overdue`, and also returns metrics (SLA
  compliance, median time to verified fix, overdue counts, trend).
* Tracking a finding that already has a task returns that task with HTTP 200.
* Accepting a risk needs `accepted_until` (within a year) and a `note`.

## Webhooks

A *Webhook* destination (*Monitoring → Notifications*) receives a JSON event for every alert at
or above its severity threshold, every test, and scheduled-report summaries. Requests are
signed with the [Standard Webhooks](https://www.standardwebhooks.com/) scheme:

| Header | Meaning |
|---|---|
| `webhook-id` | The delivery id. Unchanged across retries, so drop duplicates by it. |
| `webhook-timestamp` | Unix seconds. Reject requests more than five minutes old (replays). |
| `webhook-signature` | `v1,<base64 HMAC-SHA256(secret, "<id>.<timestamp>.<body>")>`. Two are space-separated while a secret is being rotated. |

Verify **the raw body**, before parsing it:

```python
from argus_client import verify_webhook, WebhookVerificationError

try:
    verify_webhook(SIGNING_SECRET, request.headers, request.body)  # the whsec_… secret shown once
except WebhookVerificationError:
    return 401
```

Any official `standardwebhooks` library works too. Failed deliveries are retried with
exponential backoff for about seven hours, and every attempt appears in the delivery log.

An alert event looks like this:

```json
{
  "type": "alert.raised",
  "id": "evt_alt_7f3a…",
  "occurred_at": "2026-11-15T10:00:00+00:00",
  "workspace": {"id": "ws_default", "name": "Default"},
  "alert": {
    "id": "alt_7f3a…", "severity": "critical", "target": "acme.com",
    "headline": "acme.com: 2 new attack paths, worst: Redis exposed to the internet",
    "investigation_id": "inv_…", "previous_investigation_id": "inv_…", "monitor_id": "mon_…",
    "counts": {"new_paths": 2, "risk_delta": 41},
    "new_paths": [{"title": "Redis exposed to the internet", "severity": "critical"}],
    "url": "https://argus.example.com/?ws=ws_default&inv=inv_…"
  }
}
```

## Integrations

Integrations are notification destinations, so they get the same encrypted credentials,
severity thresholds, retries, delivery log and audit trail as the other destinations. Add them
under *Monitoring → Notifications → Add destination*, or with
`POST /api/notifications/channels`. Credentials are write-only. They are encrypted with
AES-256-GCM and never returned. When editing, leave a credential out to keep it. That only works
while the host stays the same: pointing a channel at a different server requires typing the
credential again, so nobody can redirect a token they never saw.

Every destination has a **Send test** button. For Jira and ServiceNow it checks the connection
and permissions without creating a ticket. The delivery log shows what each delivery created
(`SEC-12`, `INC0010001`).

### Jira (Cloud or Data Center)

Each alert becomes **one issue**. It carries the labels `argus`, `argus-<alert id>` and
`argus-severity-<severity>`. Before creating, Argus searches for the alert's label. A delivery
retried after a lost response therefore finds the existing issue instead of opening a duplicate.
Untrusted text (names found on the internet) is placed in a `{noformat}` block, so it cannot add
links or mentions.

```json
{"name": "SOC Jira", "type": "jira", "min_severity": "high",
 "destination": {"url": "https://acme.atlassian.net", "project_key": "SEC", "issue_type": "Task",
                 "email": "argus-bot@acme.com", "api_token": "…"}}
```

* **Jira Cloud**: a dedicated account's email plus an API token (id.atlassian.com → Security → API
  tokens).
* **Data Center**: leave `email` empty and use a personal access token.

The account needs *Create issues* in the project.

### ServiceNow

Each alert becomes **one incident**:
* `correlation_id` is set to `argus-<alert id>`, and Argus looks it up before creating;
* impact and urgency follow the severity (critical 1/1, high 1/2, medium 2/2, low 3/3);
* `assignment_group` is optional.

```json
{"name": "ServiceNow", "type": "servicenow",
 "destination": {"url": "https://acme.service-now.com", "username": "argus.integration",
                 "password": "…", "assignment_group": "Security Operations"}}
```

Give the integration user the `itil` role (or REST access to the `incident` table) and nothing
more.

### Ticket status sync (Jira and ServiceNow)

Switch on **Sync status back** (`"sync_status": true` in the destination) to keep tickets and alerts in step:

* **Ticket closed → alert resolved.** Every 10 minutes (`ARGUS_TICKET_SYNC_MINUTES`, 0 turns it off) Argus asks
  for the Argus tickets closed in the last 7 days: Jira issues labelled `argus` in a *Done* status category,
  ServiceNow incidents whose `correlation_id` starts `argus-` in state Resolved (6) or Closed (7). The alert named
  by the ticket's key is resolved if it is open or investigating and belongs to the channel's workspace. Its
  activity says `Ticket SEC-12 closed: Done (Fixed)`, it is audited as `alert.update` by
  `integration:<channel id>`, and a ticket resolves its alert once: if someone reopens the alert, the same ticket
  does not close it again.
* **Alert closed → ticket told.** When someone resolves an alert (or marks it a false positive) in Argus, the
  channels that created its ticket and have sync on get an `alert.resolved` event: Jira adds a comment, ServiceNow
  adds a work note, both saying who closed it and their note. The ticket's own workflow is left to your team.

The account then also needs to read the project's issues and comment (Jira), or read and update incidents
(ServiceNow).

### Splunk (HTTP Event Collector)

Alerts, scheduled reports and tests are sent to `/services/collector/event` as JSON events
(`sourcetype` `argus:event` by default). The event's `type` field distinguishes them.

```json
{"name": "Splunk", "type": "splunk", "min_severity": "low",
 "destination": {"url": "https://http-inputs-acme.splunkcloud.com", "token": "…", "index": "security"}}
```

Example search:

```text
index=security sourcetype="argus:event" type="alert.raised" | stats count by alert.severity, alert.target
```

### Microsoft Sentinel (Logs Ingestion API)

Events are sent as rows of a custom Log Analytics table through a data collection rule (DCR).
Setup:

1. Create a **data collection endpoint** (DCE) and a custom table `ArgusEvents_CL` with these
   columns:

   | Column | Type |
   |---|---|
   | `TimeGenerated` | datetime |
   | `EventType` | string |
   | `EventId` | string |
   | `Severity` | string |
   | `Target` | string |
   | `Headline` | string |
   | `WorkspaceId` | string |
   | `WorkspaceName` | string |
   | `Url` | string |
   | `Details` | dynamic |

2. Create a DCR whose input stream `Custom-ArgusEvents_CL` has the same columns, sending to the
   table.
3. Register an application (Entra ID → App registrations), create a client secret, and give the
   application the **Monitoring Metrics Publisher** role on the DCR.
4. Add the destination:

   ```json
   {"name": "Sentinel", "type": "sentinel",
    "destination": {"dce_url": "https://argus-dce-a1b2.westeurope-1.ingest.monitor.azure.com",
                    "dcr_id": "dcr-0123456789abcdef0123456789abcdef", "stream": "Custom-ArgusEvents_CL",
                    "tenant_id": "…", "client_id": "…", "client_secret": "…"}}
   ```

Argus signs in with the client-credentials flow, caches the token until shortly before it
expires, and signs in again if it is rejected. Azure Government (`.azure.us`) and Azure China
(`.azure.cn`) endpoints are recognised automatically. Example analytics rule query:

```kusto
ArgusEvents_CL
| where EventType == "alert.raised" and Severity in ("critical", "high")
| project TimeGenerated, Severity, Target, Headline, Url
```

### Elastic (Elasticsearch / Elastic Security)

Each event becomes one document in an index or data stream (`logs-argus.events-default` by default), written with
`PUT /<index>/_create/<event id>`. A retried delivery therefore can't make a duplicate: Elasticsearch answers
409 and Argus counts it as delivered. Documents follow the Elastic Common Schema (`@timestamp`, `message`,
`event.kind`/`id`/`action`/`dataset`/`severity`, `observer`, `log.level`, `url.full`, `labels`), with the full
Argus event under `argus`.

```json
{"name": "Elastic", "type": "elastic", "min_severity": "medium",
 "destination": {"url": "https://argus-a1b2.es.europe-west1.gcp.cloud.es.io", "api_key": "…",
                 "index": "logs-argus.events-default"}}
```

Create an API key with only the `create_doc` privilege on that index or data stream (and `auto_configure` if
the data stream doesn't exist yet), and paste its encoded value. Elastic can also be an audit stream target.

### MISP and OpenCTI (threat-intelligence connections)

MISP and OpenCTI connections take **no alerts or reports**. A case uses them instead (case overview →
*Threat intelligence*):

* **Look up** (`POST /api/investigation/{id}/intel/lookup`, analyst): the case's domains, host names, IP addresses,
  URLs, email addresses, AS numbers, CVEs and certificate fingerprints (at most 1,000) are searched for in every
  connection, or only the ones named in `{"channel_ids": [...]}`. A hit counts only when the platform's value equals
  the indicator exactly. Matches are kept with the case (`GET /api/investigation/{id}/intel`), and the entity is
  tagged `misp` or `opencti` across the workspace, so AQL, hunts and the TAXII feed can use it. A failed lookup
  leaves what was known before.
* **Report sightings back** (MISP, `"report_sightings": true`): each matched MISP attribute gets one sighting from
  source `Argus` (`POST /sightings/add/<attribute uuid>`), once per case.
* **Send to MISP** (`POST /api/investigation/{id}/intel/{channel id}/push`, analyst): the case's indicators become
  one **unpublished** MISP event tagged `tlp:amber`, shared as the connection's `distribution` says (0 your
  organisation only, the default, … 3 all communities), with `to_ids` off on every attribute. The event has a fixed
  UUID per case and connection, so sending again adds only indicators the event doesn't have yet. Publishing is
  left to your MISP workflow.

OpenCTI takes cases from Argus through the TAXII 2.1 feed above, which it ingests natively.

```json
{"name": "SOC MISP", "type": "misp",
 "destination": {"url": "https://misp.acme.example", "api_key": "…", "distribution": 0, "report_sightings": true}}
```

```json
{"name": "OpenCTI", "type": "opencti",
 "destination": {"url": "https://opencti.acme.example", "api_token": "…"}}
```

* **MISP**: an automation key (*My profile → Auth keys*) of a user who can search attributes, add events and add
  sightings. *Check connection* asks `/servers/getVersion`.
* **OpenCTI**: an API token (*Profile → API access*) of a user with read access. *Check connection* asks for the
  platform version over GraphQL.

### Self-hosted systems on private networks

Argus will not send requests to private, loopback or link-local addresses, whoever asks. This
stops a destination being used to reach internal services (server-side request forgery). For a
Splunk, Jira Data Center or ServiceNow or webhook receiver inside your network, the **operator**
lists its exact host name:

```bash
ARGUS_INTEGRATION_ALLOWED_HOSTS='["splunk-hec.corp.internal"]'
```

With Helm, set `notifications.integrationAllowedHosts`. Those hosts may resolve to private
addresses. Link-local and cloud-metadata addresses (such as `169.254.169.254`) stay blocked even
for them, at validation time and again after every DNS lookup. HTTPS with a valid certificate is
always required. TLS verification cannot be switched off.

## Everything else

The reference at `/docs` documents every operation. Areas without their own section in this guide:

| Tag | What it covers |
|---|---|
| `monitoring` | Monitors and drift alerts (assign, comment, acknowledge); brand watches, lookalikes, takedowns and campaigns; fingerprint watches |
| `subjects` | People under investigation: dossiers, photos, watches |
| `scim` | SCIM 2.0 user and group provisioning from your identity provider |
| `vault` | The case vault: enable, unlock, lock, change passphrase, recovery code, disable |
| `backups` | Encrypted backups: configure, run, check, restore drill, restore |
| `playbooks` | Step-by-step investigation playbooks run on a case |
| `analyst` | The AI analyst on a case: a preview of what it will see, then a run whose citations Argus checks |
| `threat intelligence` | The TAXII 2.1 feed (`/taxii2/`) for threat-intelligence platforms |

## Security notes for API users

* Treat keys like passwords: one key per automation, the lowest role that works, revoke on
  rotation. *Last used* in Settings shows stale keys.
* Every write is recorded in the workspace's audit log with the key's name. Platform
  administrators can check the log's hash chain with `GET /api/audit/verify`. Since 1.248.0 the chain's head is
  also timestamped by an RFC 3161 authority every day (`ARGUS_AUDIT_TIMESTAMP_URL`), and the check covers those
  anchors (`anchors.broken` lists any that no longer match). `GET /api/audit/anchors` lists them,
  `POST /api/audit/anchors` takes one now, and `GET /api/audit/anchors/{id}/token` downloads the authority's token
  for `openssl ts -verify`. Audit exports carry the anchors over their span, and `argus --verify-audit` checks them.
* `/docs`, `/redoc` and `/openapi.json` describe the API but expose no data. To hide them, set
  `ARGUS_API_DOCS_ENABLED=false` or block them at the ingress.
