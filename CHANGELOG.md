# Changelog

## [2.1.1] — Only what is theirs, and only what you can act on

### Fixed
- **Other people's email addresses** are no longer suggested. A search from a Gmail (Outlook, Yahoo, …) address
  treated the provider's domain as the person's own and listed strangers with a PGP key there. Providers' domains are
  now out of scope, an address search uses only keys that list that address, and an address known only from a key at
  the same company domain is not offered as the person's. Those already suggested, and their breach records, are
  removed unless you had decided on them.
- **"Second review needed" alerts** are raised only when somebody else can review the finding, close when the review
  is given or the attribution withdrawn, and are not in the Review list of whoever marked it. Open ones nobody can
  act on are closed at start-up and hourly. What reports rely on has not changed.
- **A finding marked "Theirs"** is readable again: its buttons sit under the text instead of squeezing it to
  nothing, and never take more than half of any other finding's card.
- **GitHub's generated pictures** (accounts without a photo) are recognised, and no longer matched to other people's
  by reverse image search or picture comparison.
- Security review: `docs/security-reviews/255-person-search-corrections.md`.

### Known issue
- Pillow 13.0.0 has a published flaw (CVE-2026-137940) in a feature Argus doesn't use, with no fixed version yet. The
  dependency audit accepts that one advisory; a release with the fixed Pillow follows.

## [2.1.0] — The clients read API v2

### Changed
- The Python and TypeScript clients' **`investigations()` and `cases()`** read `/api/v2/investigations` and
  `/api/v2/cases`, page by page, instead of the deprecated v1 routes. They still return a list:
  - scans have `entities` and `links` where v1 had `nodes_count` and `edges_count`;
  - cases come newest first by creation (v1: by last update), with `access` and `counts`.

  `investigations()` takes `status`, and `limit=None` (TypeScript: `null`) for every scan. `argus-remote cases`
  follows.
- `docs/API.md` has a table from each replaced v1 route to its v2 successor.

### Added
- `GET /api/v2/investigations`: a `target` filter (contains, any case; `%` and `_` matched as written), and
  `name`, `threat_exposure_score` and live numbers for running scans.
- `GET /api/v2/cases`: `purpose`, `access`, `counts`, and `review_due` when case reviews are on.

### Fixed
- `GET /api/v2/cases` now lists a restricted case to someone holding a break-glass grant on it, as v1 does
  (with `access: "break_glass"` and the grant); v1 and v2 share one visibility check.
- Security review: `docs/security-reviews/254-clients-on-v2.md`.

## [2.0.0] — Argus 2.0

What the 1.2xx releases built as previews is now how Argus works. Nothing is removed and no stored data changes
shape; read [docs/UPGRADING-2.0.md](docs/UPGRADING-2.0.md) and run `argus --check-upgrade` on 1.252.0 first.

### Changed
- **On by default** (each turned off with its variable set to `false`, which stays off across the upgrade):
  - the **knowledge graph** (`ARGUS_KNOWLEDGE_GRAPH`): every finished scan joins its workspace's graph;
  - **scans on workers** (`ARGUS_SCANS_ON_WORKERS`): scans are queued jobs that another worker carries on if
    theirs stops; a single `ARGUS_ROLE=all` server is its own worker, API-only servers need `argus --worker`;
  - **DNS history** (`ARGUS_DNS_HISTORY`);
  - the **Argus Index** (`ARGUS_PAGE_INDEX`).

  The CT follower stays off, and the person search keeps scoring v1.
- **API v2 is stable.** `GET /api/v2` says `"status": "stable"`; from now on v2 changes only by adding, and
  anything removed is deprecated first with a sunset at least a year later. Its OpenAPI tag is `v2`.
- **v1 routes that v2 replaces are deprecated by default**: `GET /api/cases`, `GET /api/investigations` and
  `GET /api/knowledge/entity` answer with `Deprecation: @1798761600` (1 January 2027) and
  `Sunset: Sat, 01 Jan 2028 00:00:00 GMT`, and are marked deprecated in the OpenAPI document and both SDKs. They
  keep working until the sunset. `ARGUS_API_V1_DEPRECATED` / `ARGUS_API_V1_SUNSET` set other dates; empty means
  none.
- **Helm chart 1.0.0**: `knowledgeGraph.enabled`, `dnsHistory.enabled` and `pageIndex.enabled` default to `true`;
  `workers.scans` now applies whether or not worker pods run.
- The concurrent-scan cap (`ARGUS_MAX_CONCURRENT_SCANS`) counts scans waiting for a worker as well as those
  running, so queued scans can't exceed it; the scheduler and playbooks wait for a slot the same way.
- `argus --check-upgrade` also runs on 2.0, where it confirms the same things.
- Security review: `docs/security-reviews/253-argus-2.md`.

## [1.252.0] — Getting ready for Argus 2.0

### Added
- **`argus --check-upgrade`** (`--json` for scripts): what upgrading to Argus 2.0 changes on this installation and
  what to do first, as ACTION, CHANGES and OK items. It covers:
  - the four previews 2.0 turns on (knowledge graph, scans on workers, DNS history, the Argus Index), with this
    installation's numbers and how to keep each off;
  - API-only servers with no worker seen in the last day;
  - migrations not yet applied;
  - API keys that called v1 routes v2 replaces in the last 30 days.

  Exit status 0 when ready. It changes nothing.
- The owner console's Overview shows the same check ("Upgrading to Argus 2.0"); `GET /api/owner/console/upgrade-check`.
- API keys record when they last called a v1 route that v2 replaces (at most once an hour); the key list shows it as
  `v1_used_at`. Migration 0079.
- `docs/UPGRADING-2.0.md`: what 2.0 changes, what it costs, how to keep the 1.x behaviour, the steps, and going back.
- Security review: `docs/security-reviews/252-upgrade-check.md`.

## [1.251.0] — argus-remote and the generated Python client

### Added
- **`argus-remote`**, a command line installed with the Python client (also `python -m argus_client`): `ops` lists
  every operation offline, `call "METHOD /path" -p name=value -q name=value -d JSON|@file|@-` calls any of them
  (`--if-match`, `--idempotency-key`, `--approval`, `-o file` for reports and exports), and `me`, `workspaces`,
  `cases`, `alerts`, `scan` (`--wait`), `wait`, `pages` (v2 lists as JSON Lines), `taxii` and `verify-webhook`.
  - The API key comes from `ARGUS_API_KEY` or `--api-key-file` (refused if other users can read it), never from an
    argument; plain `http` to another machine and credentials in the address are refused.
  - Output is JSON; control characters in server text are escaped or replaced, so answers can't drive the terminal.
  - Exit status: 0 done, 1 refused, 2 a mistake in the command, 3 not reachable, 4 gave up waiting.
- Python client: `call()` checks the operation, path and query parameters and the body against the API's
  description before sending (suggesting the operation meant); `pages()` walks v2 lists; `prepare_call()`.
- `argus_client/api.py`, generated by `python -m argus.api.sdk_python --write`: a `TypedDict` or alias for every
  schema and `OPERATIONS` for all 531 operations; a test fails while it is out of date.
- Security review: `docs/security-reviews/251-remote-cli.md`.

## [1.250.0] — The TypeScript client

### Added
- **Official TypeScript client** (`clients/typescript`, package `argus-client`): no runtime dependencies (the
  platform's `fetch`), for Node 20.3+, Deno, Bun and browsers.
  - `call("METHOD /path", { path, query, body })` is typed from the OpenAPI document: types for every schema and all
    531 operations are generated into `src/api.ts` by `python -m argus.api.sdk_typescript --write`, and a test
    fails while they are out of date.
  - Retries `429`/`503` after `Retry-After`, network errors and timed-out attempts; an `Idempotency-Key` on every
    `POST`/`PATCH`, kept across retries; `ifMatch`; remembered ETags with `If-None-Match`; errors per status
    (`NotFound`, `Conflict`, `PreconditionFailed`, `ValidationError`, `RateLimited`…); `paginate()` for v2 lists;
    TAXII 2.1 objects; `verifyWebhook()` for Standard Webhooks signatures.
  - Refuses plain `http` to another host and credentials in the URL, and never follows redirects.
- Releases attach `argus-client-X.Y.Z.tgz`, signed (Sigstore) and with build provenance like the other files.
- CI job "TypeScript client": type checks (including compile-time checks of the typed calls), unit tests, `npm audit`,
  and the built client against a real Argus.
- Security review: `docs/security-reviews/250-typescript-client.md`.

### Changed
- With `ARGUS_CORS_ORIGINS` set, CORS also allows `PUT` and `PATCH`, the headers `X-Argus-Workspace`,
  `X-Argus-Approval`, `Idempotency-Key`, `If-Match` and `If-None-Match`, and exposes `ETag`, `Idempotent-Replayed`,
  `Retry-After`, `Link`, `Deprecation` and `Sunset`, so a browser front end can use the client. Credentials stay off.

## [1.249.0] — The API contract: safe retries, conditional requests, deprecation

### Added
- **Idempotency-Key** on `POST` and `PATCH`: the same key, credential and request within 24 hours returns the first
  answer (`Idempotent-Replayed: true`); a different request with the key is `422`, one still running `409`. Server
  errors, `429` and answers over 1 MiB aren't kept. Routes that issue secrets ignore the header.
- **ETag** on every JSON `GET` answer and `304 Not Modified` for `If-None-Match`; **If-Match** on `PUT`, `PATCH` and
  `DELETE` (`412` with the current ETag when the resource changed).
- **Successor and deprecation headers**: v1 routes that v2 replaces send `Link: <...>; rel="successor-version"`;
  `Deprecation` and `Sunset` once `ARGUS_API_V1_DEPRECATED` / `ARGUS_API_V1_SUNSET` are set (and they are then
  marked deprecated in the OpenAPI document).
- Problem details (RFC 9457) for these errors when the client accepts `application/problem+json`.
- **The API contract**: `docs/api-contract.json` summarises all 531 operations; a test fails on any change that
  would break a client, and on any change not yet written to it (`python -m argus.api.contract --write`).
- The OpenAPI document lists `Idempotency-Key` and `If-Match` where they apply.
- Python client: every `POST`/`PATCH` carries an `Idempotency-Key` kept across retries, network errors are retried,
  `if_match=` on `request()`, and `Conflict` (409) and `PreconditionFailed` (412) errors.
- Migration 0078 (`idempotency_keys`).
- Security review: `docs/security-reviews/249-api-contract.md`.

## [1.248.0] — Audit chain timestamps and signed release files

### Added
- **Trusted timestamps on the audit log.** Every `ARGUS_AUDIT_TIMESTAMP_HOURS` (default 24), when the log has grown,
  the hash of its newest entry is sent to an RFC 3161 timestamp authority (`ARGUS_AUDIT_TIMESTAMP_URL`, else the
  evidence one; also in the owner console under Security). The signed token is kept with the entry, and the anchor
  is itself an audit entry (`audit.anchor`), so it also reaches exports and SIEM audit streams.
- `GET /api/audit/verify`, the weekly integrity check and `argus --check` now also check every anchor: a log
  rewritten from some point on, with every hash recomputed, no longer matches the hash the authority signed.
- `GET /api/audit/anchors`, `POST /api/audit/anchors` (anchor now) and `GET /api/audit/anchors/{id}/token` (the
  token, for `openssl ts -verify`), for platform administrators.
- Audit exports list the anchors over their span, with their tokens; `argus --verify-audit` checks them.
- Metrics `argus_audit_anchor_last_timestamp_seconds` and `argus_audit_anchor_failures_total`.
- **Signed release files.** The wheel, the source archive, the Helm chart and the SBOM are signed with Sigstore
  (keyless; a `<file>.sigstore.json` bundle on the release next to each) and each has a build-provenance attestation.
  Until now only the image was.
- Migration 0077 (`audit_anchors`).
- Security review: `docs/security-reviews/248-audit-timestamps-and-signed-releases.md`.

### Fixed
- The image verification command in `docs/explained/98-supply-chain-security.md` now also accepts releases started
  from Actions → Release (signed as `refs/heads/main`), not only those made from a tag.

## [1.247.0] — MISP and OpenCTI

### Added
- **MISP** and **OpenCTI** connections (destination types `misp`, `opencti`). They take no alerts or reports;
  *Check connection* asks for the platform's version.
- **Look up** a case's indicators (domains, host names, IP addresses, URLs, email addresses, AS numbers, CVEs,
  certificate fingerprints) in every connection: `POST /api/investigation/{id}/intel/lookup`. Only exact matches
  count; they are kept with the case (`GET /api/investigation/{id}/intel`) and tag their entities `misp` or
  `opencti` across the workspace.
- **Report sightings back** (MISP, per connection): one sighting from source `Argus` per matched attribute and case.
- **Send to MISP**: `POST /api/investigation/{id}/intel/{channel id}/push` makes one unpublished `tlp:amber` event
  with the connection's distribution (default: your organisation only) and `to_ids` off; sending again adds only
  new indicators.
- A *Threat intelligence* card on the case overview.
- Migration 0076 (`intel_matches`, encrypted; deleted with the scan, the connection, or the erased entity).
- Security review: `docs/security-reviews/247-misp-and-opencti.md`.

## [1.246.0] — Elastic and two-way tickets

### Added
- **Elastic** destination (Elasticsearch / Elastic Security): every event becomes one Elastic Common Schema document
  in `logs-argus.events-default` or an index you name, written with `_create` under its event id so retries never
  duplicate it. API key authentication. Also an audit-stream target.
- **Sync status back** on Jira and ServiceNow destinations (`"sync_status": true`):
  - a ticket closed by the team (Jira *Done* status category; ServiceNow Resolved or Closed) resolves its alert, if
    it is open or investigating and in the channel's workspace, once per ticket; audited as `alert.update` by
    `integration:<channel id>`;
  - an alert resolved or marked a false positive in Argus adds a comment (Jira) or work note (ServiceNow) to its
    ticket, on the channels that created it.
- `ARGUS_TICKET_SYNC_MINUTES` (default 10, 0 turns it off).
- Security review: `docs/security-reviews/246-elastic-and-two-way-tickets.md`.

### Changed
- Short texts copied from integrations (ticket status names, names in error messages) drop control and
  direction-changing characters as well as collapsing whitespace.

## [1.245.0] — Plugin SDK

### Added
- **`argus.sdk`**, the stable surface for third-party collectors: `Collector`, `Entity`, `EntityType`, `Relation`,
  `RelationType`, `ScanConfig`, `PluginManifest`, `Probe`, `TARGET`, `SDK_VERSION`.
- **Manifests**: every plugin declares its version, the plugin SDK it was built for, every host it may contact
  (exact, `*.` subdomains, or `"<target>"` for active collectors), its licence, whether it collects personal data,
  and optionally the probe its daily health check asks. Settings → Plugins shows them.
- **Egress guard**: a plugin's requests reach only its manifest's hosts; redirects are followed hop by hop by Argus
  and each hop is checked. Applies to scans, health checks and recordings.
- **Sandbox**: each plugin run happens in a child process with a minimal environment (no keys or settings except
  those it declares in `requires_settings`), resource limits and, where the host allows, an empty network namespace;
  every request goes through Argus. The process is killed when the run ends, fails or is cancelled. While
  sandboxed plugins are loaded, the server process is non-dumpable. The child is told where the `argus` package
  lives, so sandboxed plugins also run when Argus runs from a source checkout rather than an installed package.
- `ARGUS_PLUGINS_IN_PROCESS` (plugins trusted to run in the server) and `ARGUS_PLUGIN_NETWORK_ISOLATION`
  (`prefer` or `require`).
- Plugins with a manifest probe join the daily source health checks.
- **`argus --new-plugin NAME [--plugin-dir FOLDER]`** writes a working plugin package (entry point, collector with
  manifest, recorded offline test). **`argus.sdk.testing`**: `record`, `replay`, `check`, `save`, `load`,
  `found_count`, all with the same host checks as Argus.
- Preflight: a warning for each plugin loaded in process; a warning (an error with `require`) where the host gives
  plugins no network namespace.
- Security review: `docs/security-reviews/245-plugin-sdk.md`.

### Changed
- **Breaking for plugin authors**: a plugin without a manifest is refused at start-up, as are plugins that open
  their own connections (`direct_connections`) and active plugins without `"<target>"` in their hosts. Plugins see
  only the settings they declare.

## [1.244.0] — SAML single sign-on

### Added
- **SAML 2.0 single sign-on**, on its own or alongside OIDC: `GET /auth/saml/login` sends the browser to the
  identity provider, `POST /auth/saml/acs` receives its answer, and `GET /auth/saml/metadata` is Argus's metadata to
  upload there. Configure with `ARGUS_SAML_METADATA_URL` (re-read hourly and when a signature names an unknown
  certificate) or `ARGUS_SAML_METADATA_XML`; `ARGUS_SAML_DISPLAY_NAME` labels the button.
- Who signs in and with which role follows the same rules as OIDC: `ARGUS_OIDC_ALLOWED_DOMAINS`, the
  `ARGUS_OIDC_*_GROUPS` role mapping, admin emails, the default role and workspace, `ARGUS_OIDC_WORKSPACE_GROUPS`,
  and the authenticator step. Email, name and groups are found under the usual attribute names (Entra ID, ADFS,
  Okta, Google, Keycloak, Shibboleth), or the ones `ARGUS_SAML_*_ATTRIBUTE` names; the user id is the persistent
  NameID or `ARGUS_SAML_SUBJECT`.
- Checks: signatures against the metadata's certificates only (signxml; SHA-1 refused), reading only what the
  signature covers (against signature wrapping), exactly one assertion, issuer, audience, recipient, destination,
  validity with a minute's leeway, answers only to this server's own unanswered requests (no replays, no
  IdP-initiated sign-ins), a browser-bound RelayState over HTTPS (against login CSRF), no DTDs or entities, size
  limits, and the provider's `SessionNotOnOrAfter` capping the session.
- Preflight errors for SAML metadata over plain http, both metadata settings at once, unusable metadata XML and a
  missing `ARGUS_PUBLIC_URL`. Helm: a `saml` block; the `sso.*` role rules now apply to SAML too.
- Security review: `docs/security-reviews/244-saml-single-sign-on.md`.

### Changed
- New dependency: signxml 5.4.0 (with lxml), pinned and hash-locked.
- OIDC and SAML share one sign-in completion (account, workspaces, authenticator step, session), so both follow
  exactly the same rules.

## [1.243.0] — Customer-managed keys

### Added
- **Field encryption** (`ARGUS_FIELD_ENCRYPTION=true`): case data in the database (case titles, purposes and notes,
  scan targets and findings, evidence, audit details, alerts, reports...) is encrypted value by value with field keys
  (AES-256-GCM), on SQLite and PostgreSQL. Identifiers, dates, statuses and counts stay readable.
- **Customer-managed keys**: field keys are stored only wrapped by a key in your own key service: AWS KMS, Google
  Cloud KMS, Azure Key Vault or HashiCorp Vault Transit (`ARGUS_KMS_PROVIDER`, `ARGUS_KMS_KEY`), or a local key
  derived from `ARGUS_ENCRYPTION_KEY`. Argus uses each service's own credentials (IAM roles, workload identity,
  managed identities, Vault tokens or Kubernetes login) and talks to its REST API directly.
- Each server **unwraps the keys at start**; if the key service doesn't answer, the API answers 503 with Retry-After
  and `/api/health` reports unready until it does, and nothing encrypted is written meanwhile.
- **Keys change while Argus runs**: rotate in the owner console (Background work → Field encryption); the new key
  becomes active once every server has it, and the earlier key's values are rewritten in the background under row
  locks, then the key is retired (kept for older backups) until you destroy it. **Wrap again** re-wraps the field
  keys after changing `ARGUS_KMS_KEY` or moving between services (done automatically when the setting changes).
- **Per-case keys** seal each case's evidence files; deleting the case deletes its key, so copies left in buckets,
  replicas or bucket backups can't be opened.
- Turning field encryption on encrypts existing data, and turning it off decrypts it, in the same resumable pass.
- Helm: `fieldEncryption.*` values and `secrets.kms*`; production preflight checks for the key service.
- API: `/api/owner/console/encryption` (status), `/rotate`, `/rewrap`, `/keys/{id}` (destroy).
- Security review: `docs/security-reviews/243-customer-managed-keys.md`.

### Changed
- On PostgreSQL the encrypted text columns are now `TEXT` (migration `0075`), and the unused indexes on
  `investigations.target` and on `entities (type, value)` are replaced by one on `entities (type)`.

## [1.242.0] — Personal-data requests

### Added
- **Personal-data requests** (Settings, administrators): record an access or erasure request with the person's
  names, emails, phones, usernames or wallets, and Argus finds them across the workspace: person records, case
  entities and notes, evidence, comments, the scans about them and the scans that found their identifiers, and the
  knowledge graph. Name-only matches are marked. Each request shows when it is due (a month from receipt) and when it
  is overdue.
- Restricted cases the administrator isn't on are counted (id, owner, matches), never shown.
- **Export** downloads everything the administrator may see about the person as one JSON file.
- **Erasure** shows its plan first: what is about the person is deleted (person records, their entities, scans whose
  target is them, their identifiers in other scans' graphs and in the knowledge graph); notes, comments and evidence
  that only mention them are left for a person to deal with; anything under legal hold or in a restricted case is
  kept, with the reason. It can need a second administrator (`privacy.erase`). The request then keeps only how many
  identifiers it had.
- **Records of processing** (GDPR Article 30) as CSV or JSON, generated from the workspace: activities by lawful
  basis, categories of data, sources, recipients, transfers, retention and security measures. Counts only.
- **Impact assessment** in a case's More menu: a draft DPIA in Markdown with the nine EDPB screening criteria
  answered from the case, what it can't know marked as unknown, and the description, necessity questions and
  measures to complete.
- API: `/api/privacy/requests` (and `/export`, `/erasure`, `/erase`), `/api/privacy/ropa`, `/api/cases/{id}/dpia`.
- Security review: `docs/security-reviews/242-personal-data-requests.md`.

### Fixed
- Rating cells of a competing-hypotheses matrix while many others save at the same moment could give up with
  "someone saved since": a save that loses the race now waits a random moment before trying again, and tries more
  times.
- The accessibility check scans about a hundred views and could exceed the default per-test time limit on a slow
  machine; it now has the longer limit its audit already allows.

## [1.241.0] — Need-to-know access

### Added
- **Lawful basis** on every case: consent, contract, legal obligation, vital interests, public task, legitimate
  interests, journalism, law enforcement, legal claims, or other (explained in the case's authorisation). Shown under
  the purpose, set from **More → Lawful basis** or when a case or an Investigate is started, and audited.
- **Case access** in Settings: a workspace can require a lawful basis before a person is researched in a case, or on
  every case. New workspaces start at "before a person is researched"; existing workspaces stay optional until an
  administrator changes it.
- **Break-glass** into restricted cases, off unless an administrator allows it (which raises an alert). An opening
  needs a reason, lasts 4 hours unless changed (24 at most), is read only, is audited (and so is each view through
  it), raises a high alert without the case's title, and tells the owner and members in their inbox at once. The
  owner, a member or the administrator can end it; it ends by itself when the case stops being restricted or the
  administrator joins it. It can need a second administrator's approval (`case.break_glass`).
- API: `lawful_basis` on cases and Investigate; `GET`/`PUT /api/case-access/policy`; `GET /api/case-access/restricted`;
  `POST`/`GET /api/cases/{id}/break-glass` and `DELETE /api/cases/{id}/break-glass/{grant}`.
- **Security reviews** (`docs/security-reviews/`): each Phase 5 part gets one; the first covers this release.

### Changed
- **Legal hold** now covers everything inside a case: notes, evidence, people, comments, board cards, questions,
  report drafts and watches can't be deleted while it holds (`409`). A test enumerates every deletion route under a
  case so a new one can't skip it.
- A restricted case's option now says administrators can open it only by break-glass, if the workspace allows it.

## [1.240.0] — Review on a phone

### Added
- **Review**: everything waiting for you in one list, made for a phone. **Approvals** other people asked for (for
  administrators), with the reason, who asked and when it expires; **alerts** still open that are yours or nobody's,
  most severe first; and **steps the AI analyst planned** in open cases you can open, with what each involves.
- Thumb-sized decisions on each card: approve or reject (always confirmed once more, with an optional note); take,
  acknowledge, resolve or mark an alert a false positive; run or leave out a planned step, confirming first that a
  search on a person is necessary and proportionate to the case's purpose.
- Your own requests waiting for someone else are listed too; the "Approval needed" alert isn't repeated beside the
  request it announces.
- The number waiting shows on **Review** in the navigation; on phones Review is a bottom tab (Exposure moved to
  **More**); **V** opens it.
- API: `GET /api/review`. Each action uses the endpoint it always did, with the same role, case-access, two-person
  and audit rules.
- The accessibility check covers Review, with a request to decide open, on a desktop, in dark mode, on a phone and in
  Arabic (99 views, WCAG 2.2 AA).

### Changed

- On a computer, **People** moves from the side rail to **More** (next to Attack paths), so the rail stays at eight
  pages with Review added. The **U** key still opens it.

### Fixed

- 1.239.0 ships inside this release: its own commit failed a test that read the page titles as plain text,
  and 1.239.0 made them translated. The test now reads both forms and still checks every page has a title.
- A key-expiry test could fail on a slow machine: the server's own hourly expiry loop sometimes ran after the test had made its keys and sent the warning first. The test now runs with that loop switched off.
- CI's test jobs may now run for 45 minutes rather than 30: a slow runner stopped the PostgreSQL job after every test had passed.

## [1.239.0] — Languages and right to left

### Added
- **Language** in Settings → Appearance: English, العربية (Arabic, right to left), Español or Français, per analyst
  and per browser. Argus stays in English until someone chooses, and sets the language before the page first draws.
- Translated: the frame (navigation, top bar, search), the list of cases and each case's header, and the case
  workspace: tab names, linked views, Table, Board, questions to weigh, Report studio, comments and @mentions, the
  inbox, the Activity feed and who has the case open; times ("5 min ago"), counts with each language's plural forms
  (six in Arabic), and lists of names. Other pages, the owner console, emails and exported files' fixed words stay in
  English for now.
- **Right to left**: in Arabic the page is `dir="rtl"` and mirrors; the styles now use logical sides (start/end)
  throughout. User text is laid out by its own direction, and names put into translated sentences are isolated so
  they can't reorder them. The signed HTML report marks its text `dir="auto"`.
- Report templates in the report's language: `GET /api/report-templates?language=`, and `language` when starting a
  report (`POST /api/cases/{id}/reports`).
- Activity entries add `phrase` (the English sentence and its values) beside `text`, so the feed is said in the
  reader's language.
- Translations live in `argus/web/locales/<code>.json`, keyed by the English sentence; `tests/test_translations.py`
  fails on a missing or stale sentence, a changed `{place}` or a missing plural form.
- The accessibility check covers the interface in Arabic on a desktop and a phone (94 views, WCAG 2.2 AA), and checks
  that the page is right to left and never wider than the screen.

## [1.238.0] — The report studio

### Added
- **Report** tab in every case: write a report from the case, starting from a template (Investigation summary, Due
  diligence, Brief, or Blank), in headings, your own text, and findings from the case (entities, links, events,
  notes, evidence, and questions weighed on the board), each shown as the case has it now.
- Findings are dragged in from the case, or added with the keyboard; text cites the case; the preview numbers every
  citation and lists each source once, with evidence's address, preservation date and SHA-256, and what AI-written
  notes and weighed questions rest on in turn.
- **Redaction for sharing**: words to replace with "[redacted]" everywhere, sources included, with email addresses
  and phone numbers in the text suggested; the shared version also leaves out who recorded what. **Preview as
  shared** shows it.
- Export as **signed HTML**, **PDF** or **Word** (.docx), redacted or not; each export's SHA-256 is in the audit log.
  A report citing an AI-written note that cites nothing in the case is not exported.
- Saves happen by themselves and on leaving the tab; a save made to an older version is refused (409), and the
  writer chooses between theirs and the other person's.
- API: `/api/report-templates`, `/api/cases/{id}/reports`.
- The accessibility check covers the report studio (80 views, WCAG 2.2 AA).

### Fixed
- CI's accessibility test froze the Argus it started: its log went to a pipe nobody read, and once 64 KB of log
  lines filled it (sooner since 1.235.0's live updates), every request waited. The log now goes to a file, and a
  server still holding a long poll at the end is stopped. 1.235.0, 1.236.0 and 1.237.0 failed that check for this
  reason alone and were not released separately: they ship in this release.

## [1.237.0] — Competing hypotheses

### Added
- **Questions to weigh** on the case Board: a question, its possible answers (up to 12) and the evidence (up to 200),
  each piece with a credibility and a relevance, in a matrix where each cell rates how the evidence bears on the
  answer (CC, C, N, I, II), following Heuer's analysis of competing hypotheses.
- The matrix ranks the answers by the weighted evidence **against** each, fewest first; shows the evidence for each
  without ranking by it; marks evidence that **doesn't tell the answers apart**; and names the evidence **the leading
  answer rests on** (whose removal would change the leader).
- Evidence can be about something in the case, selected in the linked views; **Conclude** records the conclusion and
  freezes the matrix.
- Two people can rate cells at once and both ratings are kept; changes to the answers, evidence or conclusion are
  made to a version, and a stale one is refused (409) with the current question, so nothing is silently overwritten.
- API: `/api/cases/{id}/questions`; the live poll's `board_version` covers questions too; the activity feed lists
  questions asked, changed, concluded and removed.
- The accessibility check covers the matrix (77 views, WCAG 2.2 AA).

## [1.236.0] — The case board

### Added
- **Board** tab in every case: leads and tasks as cards in **To do**, **In progress** and **Done** (and **Dropped**,
  folded away), each with who has it, a due date (**Overdue** and **Due today** shown in words) and, optionally, what
  in the case it is about, which **About …** selects in the linked views.
- Cards move by dragging, or with **Move to…** from the keyboard; **Take it**; **Only cards given to me**.
- Giving someone a card puts it in their inbox; the board updates for everyone with it open; the activity feed lists
  cards added, edited, moved and removed.
- API: `/api/cases/{id}/board`; `GET /api/cases/{id}/live` answers with a `board_version`.
- The accessibility check covers the board (77 views, WCAG 2.2 AA).

### Fixed
- Loading a case's comments marked all of that case's notifications read, even with the Comments panel closed. Now
  only opening the panel marks its mentions and replies read (`?seen=true`), and looking at the board marks card
  notifications read.
- The presence line named the Board, Data, Playbooks and AI analyst tabs "the case".

## [1.235.0] — Working together on a case

### Added
- **Who else has the case open**: under the case's title, with the view each person is on. A change someone else
  makes offers **Refresh** instead of redrawing the page; new comments appear by themselves.
- **Comments** on whatever is selected (an entity, a link, an event, a note, a scan, evidence) or on the case
  itself, on the Overview, Timeline, Link chart, Map and Table: replies, resolving and reopening threads, editing
  your own, deleting your own (an administrator, any). The text is encrypted at rest.
- **@mentions** of the people who can open the case (for a restricted case, only its owner and members), and an
  **inbox** behind the bell at the top: mentions and replies, with an unread count.
- **Activity** tab: items and evidence added, comments, and the case's audit-logged actions, each in fixed words;
  nothing from the audit entries' details is shown, and a protected person is never named.
- API: `/api/cases/{id}/people`, `/comments`, `/live`, `/activity`; `/api/inbox` and `/api/inbox/read`.
- The accessibility check covers the comments panel, the activity feed and the inbox (74 views, WCAG 2.2 AA).

### Changed
- Removing an item now updates the case's "updated" time, like adding or editing one.

## [1.234.0] — Linked case views

### Added
- **One selection and one filter for the whole case**: the Timeline, Link chart, Map and Table share a bar with the
  filter (words and kind) and what is selected, with **Show in …** for each view that can show it. Selecting in
  any view selects everywhere: the link chart selects and centres the node (or a link and its ends), the map
  centres and opens the place, the timeline marks the entry, the table highlights the row, and the Overview
  outlines the entity or evidence.
- The filter narrows every view: table rows, timeline entries (and the activity chart's counts), map places; on
  the link chart, what doesn't match is faded.
- Choosing a link on the link chart shows it, its ends and its dates beside the chart.
- `selection.js`: `kindOf`, `refPasses`, `filtering` and `showIn` for views that follow the selection.

### Changed
- The Table's filter moved into the shared bar.
- The accessibility check now also audits the Link chart, Map and Timeline (with an entry selected), in light,
  dark and on a phone.

### Fixed
- The timeline's activity chart was announced as a picture although its bars are buttons (now a labelled group).
- In dark mode, names in the link chart's side panel were not distinguishable enough from the text around them.

## [1.233.0] — The typed interface and the case Table

### Added
- **Case → Table**: every entity, link, event, note, scan and piece of evidence in a case in one table. Sort by
  kind, name, date or author; filter by words and kind; download the shown rows as CSV (cells that would run as
  spreadsheet formulas are neutralised). Selecting a row shows its details (an entity's links, a capture's
  fingerprint and warnings).
- **One selection per case** (`argus/web/js/app/selection.js`): the selected item and the filters belong to the
  case, survive switching tabs, and are cleared by opening another case. Typed and existing views share it.
- **TypeScript + Preact** for new interface code: sources in `frontend/` (strict `tsc`), built with esbuild into
  `argus/web/js/app/`, which is committed and packaged, so installing Argus never needs Node. Exact dependency
  versions in `frontend/package-lock.json`; Preact's licence in `argus/web/vendor/preact-LICENSE`.
- CI job **Interface (TypeScript)**: type check, unit tests (`npm test`), rebuild and byte-for-byte comparison
  with the committed files, and `npm audit`. `tests/test_frontend.py` checks the built files' source fingerprint
  without Node.

### Changed
- The accessibility check tests **WCAG 2.2 AA** (was 2.1 AA) and now also audits a case's Table tab, with a row
  selected, in light, dark and on a phone.

## [1.232.0] — Reading every document at once

### Added
- **Read every document** (case → AI analyst; `POST /api/cases/{id}/batches`): names and dates found in each
  document, or each translated, sent to Anthropic as one Message Batch (one request per document) at half the
  price, answered within 24 hours. Up to 200 documents per batch.
- **Answers collected and checked**: the scheduler checks waiting batches every minute (and opening one checks it);
  each answer is checked against its own document as for a single request. Names and dates from every document are
  reviewed as one list, each with its document.
- Credits are taken when a batch is sent (half the usual price per document); those for documents that fail,
  expire or are cancelled are given back. One AI usage entry per batch at half the list price.
- `.../batches/preview`, `GET .../batches`, `GET .../batches/{id}` and `.../batches/{id}/cancel`.
- Migration 0068: the `ai_batches` table (documents and answers encrypted).

### Changed
- The analyst's request building and answer reading are shared by single requests and batches
  (`analyst.build_request`, `analyst.read_answer`).

### Fixed
- Translating a document (1.231.0) now blanks the case's protected people from it before it is sent, like every
  other AI request.

## [1.231.0] — Translating evidence

### Added
- **Translate a document** (case → AI analyst; `POST /api/cases/{id}/evidence/{capture}/translation`): the AI
  translates one document with readable text into one of 18 languages, paragraph by paragraph, shown beside the
  original with notes on uncertain terms. Sending it is recorded in the document's chain of custody.
- **Argus checks the translation** (`argus/intel/translation.py`): every paragraph must come back by number, and
  every number in the original (dates, amounts, phone and reference numbers, whatever the separators) must be in its
  translation; paragraphs missing or with numbers changed are flagged.
- `.../translation/preview` (what would be sent and its price) and `.../translation/note` (save as a note marked as
  the AI's and tied to its document).
- `translate` in `ARGUS_AI_CREDIT_PRICES` (default 10 credits).

### Changed
- Grounded writing: a saved translation counts as grounded in its document while its text is unchanged (SHA-256
  kept) and the document is in the case; edited, every sentence must cite the case like other AI text.

## [1.230.0] — The AI planner

### Added
- **Plan next steps** (case → AI analyst; `POST /api/cases/{id}/plans`): the AI proposes up to eight searches, each
  an Argus playbook on a target from the case, with why (cited), why it is needed when it searches a person, and
  cautions. Nothing runs until an investigator runs a step.
- **Every step is checked by Argus** (`argus/intel/planner.py`): the target must be in the case word for word, suit
  the playbook and not have been run already; steps show the outside sources and paid sources they use, whether
  they visit the site, whether they search a person, and whether the target appears only in collected web pages.
- `POST .../plans/{plan}/steps/{n}/run` (a playbook run in the case; a person search needs `necessity_confirmed`)
  and `.../dismiss`; audited as `plan.step`.
- Two-person approval action `plan.step` for planned steps that search a person or use a paid source.
- `plan` in `ARGUS_AI_CREDIT_PRICES` (default 10 credits).

### Changed
- Starting a playbook is one function (`launch`) shared by the Playbooks tab and the planner; a run started from a
  plan records the plan and step in its options and audit entry.

## [1.229.0] — AI controls per workspace

### Added
- **AI is opt-in per workspace** (Settings → Workspace → AI analyst; `GET`/`PUT /api/ai/policy`, administrators
  change it, audited as `ai.policy`). Off, every AI request is refused with 403 and nothing is sent.
- **A monthly AI budget** in US dollars at list prices: once this month's spend reaches it, requests are refused
  with 429 until the 1st or until it is raised.
- **Two-person approval for AI**: the new `ai.send` action makes every AI request (analyst tasks, verification,
  reading an account, dossiers) need another administrator's approval.
- `ARGUS_AI_DEFAULT` (`off` default, `on`; owner console → AI analyst): what workspaces that never chose get.
- `GET /api/analyst` includes `enabled`, `monthly_budget_usd`, `spent_usd`, `budget_left_usd` and `approval`.

### Changed
- Migration 0066: workspaces that have used the AI analyst keep it on; others start with it off.
- A playbook's AI briefing is skipped, with the reason, when AI is off, over budget or needs approval.
- The analyst tab, person search and playbooks say when AI is off here and where to turn it on.

## [1.228.0] — Verifying AI drafts

### Added
- **Verify against sources** (`POST /api/cases/{id}/analyst/verify`): the AI reads each cited sentence of a draft
  against the material (supported, partly, not supported, contradicted), quoting the passage each verdict rests on,
  and lists the conflicts in the material and the open questions. Argus looks up every quoted passage; verdicts
  whose passages aren't there are shown but don't count.
- **A sentence contradicted by the case stops exports** (download, case report, evidence bundle) until it is
  changed. Verifying a saved AI note keeps the result on the note; a draft verified before saving keeps its
  contradicted sentences.
- **Prompt caching:** the case material is cached at Anthropic between requests (`ARGUS_ANALYST_CACHE`: `5m`
  default, `1h`, `off`; owner console → AI analyst). Recorded costs price cache reads and writes at their own rates.
- `verify` in `ARGUS_AI_CREDIT_PRICES` (default 10 credits); the analyst preview takes `extra_chars`.

### Changed
- Notes drafted by the AI analyst are no longer part of the material it reads, and can't be cited by a draft.
- The analyst tab's citation check says how many sentences are left to fix, including contradicted ones.

## [1.227.0] — Grounded writing

### Added
- **Every sentence of AI-written text is checked for citations** (`argus/intel/grounding.py`): Markdown is split
  into sentences (list items, quotes and table rows on their own; headings, code and table headers left out), and
  each is cited, uncited, citing a reference that wasn't in the material, or citing something deleted from the
  case since.
- AI analyst answers include `sources` (what each reference stood for); reports include `grounding`.
- `POST /api/cases/{id}/analyst/check`, `/analyst/notes` (save a draft as a note marked as the AI's, with its
  sources) and `/analyst/export` (the draft with a Sources list, refused with 409 while any sentence is uncited).
- **AI analyst tab:** problem sentences listed with their lines, **Check citations**, **Save as a note** and
  **Download (.md)**, which is disabled until every sentence is cited. Notes drafted by the AI have an **AI draft**
  label and an **Edit** button that reopens them there.
- In the case report, an AI note says it was drafted by the AI analyst and lists the references it cites.

### Changed
- **The case report and the evidence bundle are refused (409) while an AI note in the case has a sentence that
  cites nothing in the case**, naming the note and its first problem sentences. The refusal is audited.
- `data.ai` on a note is reserved: the items API can't set it and keeps it when a note is edited.
- The report prompt asks for a reference in every sentence, table row and list item; the briefing prompt asks for
  one in every sentence of the summary. A saved briefing is checked like a report.

## [1.226.0] — Calibration per workspace

### Added
- **Scoring v2 calibrated per workspace** (`argus/intel/calibration.py`): a multiplier on each kind of evidence
  (0.5-1.5) and a shift of every candidate's log-odds (-1 to +1), fitted from the workspace's own decisions by
  penalised logistic regression around the defaults. Used only from 30 decisions, only for kinds seen 8 times,
  and only when five-fold cross-validation shows it predicts better than the defaults. Nothing is shared between
  workspaces.
- The scheduler fits every workspace every six hours; every process holds the adjustments in memory and reloads
  them every five minutes. Candidates scored under another adjustment are rescored when next shown.
- **Settings → Workspace → Candidate scoring** (administrators): the adjusted weights against the defaults, the
  cross-validated log loss, precision and calibration error, **Adjust now** and **Turn off**.
- `GET /api/v2/scoring/calibration`, `POST /api/v2/scoring/calibration/fit`, `PUT /api/v2/scoring/calibration`
  (fit and switch are for administrators and audited).
- Each v2 candidate's explanation names the adjustment it was scored with.
- Migration `0065`: `scoring_calibrations`, one row of numbers per workspace.

## [1.225.0] — Scoring quality

### Added
- **Scoring quality measures** (`argus/intel/scoring_quality.py`): precision and recall of "likely", calibration
  error (ten bands) and Brier score, for scoring v1 and v2 on the same labelled examples.
- **Labelled examples from decisions:** every candidate marked theirs or not theirs, with the kinds of evidence it
  had (never values). Details confirmed from what was already known, and restricted cases, are left out.
- `GET /api/v2/scoring/quality` (viewers) and `GET /api/v2/scoring/labelled` (analysts, the examples as a file);
  the owner console's **Scoring quality** card (every workspace, numbers only).
- `argus --scoring-check FILE|simulated` (with `--min-precision`, `--max-calibration-error`): exit 1 when v2 misses
  a target.
- **Release gate:** `tests/test_scoring_quality.py` checks v2 against 95% precision of likely and 5% calibration
  error on a 20,000-candidate simulated set, and that it beats v1's Brier score.

### Changed
- **Scoring v2 calls a candidate likely from 85**, not 70: its scores are calibrated, so a 70 is right about 70%
  of the time, too often wrong for "likely" under the 95% target. The score is still the probability out of 100;
  v1 is unchanged.

### Fixed
- Shutting down with DNS history on and name files off (1.224.0) left the DNS history's last observations
  unwritten: the name frequencies' shutdown step had been placed inside the DNS history's.

## [1.224.0] — Name rarity

### Added
- **Name frequencies as local copies** (`names` in `ARGUS_REGISTERS`): US surnames from the 2010 Census (US Census
  Bureau, downloaded once from `ARGUS_CENSUS_SURNAMES_URL`) and US first names (Social Security Administration,
  only read from a saved `names.zip` in `ARGUS_NAME_FILES`: ssa.gov refuses automated requests). Both public
  domain, listed with their publisher and licence in the owner console.
- **`argus/intel/name_frequency.py`:** every process holds both counts as sorted 8-byte hashes (about 2.6 MB for
  the surnames) and estimates how many people in the US share a full name.
- **Scoring v2** weighs "the same name" by those namesakes (1.3 for 10,000 or more, up to 6 for fewer than 10),
  with the estimate and its source in the explanation. Names the files don't know fall back to the built-in list.
- Helm: `registers.nameFiles`.

## [1.223.0] — Scoring v2

### Added
- **Scoring v2** (`ARGUS_SCORING=v2`, Helm `scoring.version`; v1 stays the default): the person search weighs each
  kind of evidence by its likelihood ratio (a known email address 200, the same town 2.5, a different birth year
  0.1) and combines them as log-odds, starting from v1's base points for the candidate's grade. The 0-100 score is
  the probability out of 100, so 70 still means likely and 40 possible (`argus/intel/scoring.py`).
- "The same name" counts by how common the name is; evidence that says the same thing (a name and its archived
  copy, a town from the profile and from a register) counts once; on records 10 or 20 years old, the town,
  employer, phone and time zone count at a half or a quarter.
- **Explanations:** each v2 candidate has `probability` and `explain` (its drivers with their strength, what
  was counted once, and what would change the verdict, smallest step first). The candidate card shows them.

### Fixed
- The breach check's "reuses a breached password with a known account" reason was dropped by the rescore that
  followed it, so it never counted. Rescoring now keeps it.

### Changed
- A saved person scored under the other scoring version is rescored when it is shown.

## [1.222.0] — Subdomains when crt.sh is down

### Added
- **Cert Spotter fallback:** when crt.sh fails, the subdomain finder asks Cert Spotter. Passive DNS and the
  subdomain finder share one Cert Spotter answer per scan and domain.
- **Names from the DNS history:** names under the domain that the workspace resolved before are added. Scans in
  restricted cases are left out, except the scan's own.
- Subdomains carry `discovery_sources`; cost per search counts `crtsh`, `certspotter` and `dns_history`.

### Changed
- Cert Spotter requests carry the operator's key (`certspotter_api_key`) when it is set, and stop after a
  "rate limited" answer (for its Retry-After, or 15 minutes).
- The subdomain finder no longer sends a browser-like User-Agent.

## [1.221.0] — Cost per search

### Added
- **Cost per search:** each scan keeps a ledger (`argus/core/costs.py`) of lookups answered by Argus's own copies,
  lookups that went to the live source, and lookups a paid source charged for. A finished scan stores it with its
  request, retry and rate-limit counts in the new `search_costs` table (migration 0064), one row per scan, with no
  target data.
- **Owner console → Data sources → Cost per search:** per-search requests (mean, median, 90th percentile), paid
  lookups, the share answered locally and rate limits hit, compared with the period before, plus a by-source table.
  `GET /api/owner/console/costs?days=` (every workspace) and `GET /api/v2/costs?days=` (one workspace).
- **Metrics:** `argus_search_outbound_requests` (histogram) and `argus_search_lookups_total{source, answered_by}`.

### Changed
- **Releases can be resumed:** when the tag already points at the same commit and the release exists, the release
  workflow carries on and re-uploads its files instead of failing. The image scanner is pulled from GHCR rather
  than Docker Hub.

## [1.220.0] — International names

### Added
- **Nicknames** in English, Russian, Spanish, Italian, German and Portuguese (about 150 full names): a nickname
  matches its full name (word score 0.9), so "Bob Smith" finds "SMITH, Robert" on a sanctions list. Two nicknames
  don't match each other. Name variants offer nicknames to tick.
- **Particles** (al, bin, ibn, van, von, de, del, la...) are optional when people's names are compared, as long
  as two words remain, and are left out of the sanctions index's keys.
- **Common names:** `commonness()` flags very common names ("John Smith", "Wang Wei"). Sanctions matches carry
  `common_name`, and the details panel says when the name alone says very little.
- **API:** `GET /api/v2/names?q=&compare=` (variants, commonness, and how alike two names are).

## [1.219.0] — Places, the same in any language

### Added
- **Gazetteer** (`argus/intel/gazetteer.py`): reads "town, region, country" with country names in about 20
  languages, common short forms (UK, USA, England) and the US states built in. Where a part could be a US state or
  a country (Georgia, DE, CA), both readings are kept, the state first.
- **GeoNames copy** (`ARGUS_REGISTERS=geonames`, off by default): the operator saves `cities1000.zip` and
  `admin1CodesASCII.txt` into `ARGUS_GEONAMES_FILES` (default: `ARGUS_REGISTER_FILES`), and the scheduler imports
  them as two registers, `geonames` (towns) and `geonames_names` (up to 40 other names each). Argus never
  downloads them: GeoNames' robots.txt asks robots not to. Data © GeoNames, CC BY 4.0, credited wherever it is
  shown.
- **Person search:** records found with a "town, region or country" location are given the GeoNames place they
  resolve to (`facts.place`). Records from independent sources naming the same place back each other up, whatever
  the language ("München, Bayern" and "Munich, Germany").
- **Case map:** "Find on map" places a town from the GeoNames copy without sending it to the geocoder (audit route
  "none (local gazetteer)"). Street addresses still use the geocoder.
- **API:** `GET /api/v2/places?q=`.
- **Helm:** `registers.geonamesFiles`.

## [1.218.0] — Local copies of open registers

### Added
- **Register copies** (`ARGUS_REGISTERS=gleif,companies_house,psc,sec`, off by default): GLEIF's LEI records and
  parent links, Companies House's companies and people with significant control, and the SEC's company list,
  imported from the publishers' free bulk files by the scheduler, every 7 days by default
  (`ARGUS_REGISTER_REFRESH_DAYS`) and only when a newer file is out. Files are streamed, never held in memory.
- **Compared at each refresh**: records added, changed (each field before and after), removed and restored are
  kept for two years (`ARGUS_REGISTER_CHANGES_KEEP_DAYS`). A file with fewer than half the records of the last
  one is refused, and the last good copy stays in use.
- **Scans read the copies first**: Companies House companies (with former names and dates) and their PSCs, GLEIF
  records and parents, and the SEC company list, with the API used only for the rest. Companies House works
  without a key for companies and owners; officers still need it. The company panel credits the copy and its
  licence.
- `argus_register_lookups_total{register, answered_by}`: lookups answered by the copy or by the API.
- **API:** `GET /api/v2/registers`, `/api/v2/registers/{register}/records?name=|id=`, `/api/v2/registers/changes`.
- **Owner console:** Data sources → Register copies (status, last import, Import again) and a health line.
- **Settings:** `ARGUS_REGISTERS`, `ARGUS_REGISTER_REFRESH_DAYS`, `ARGUS_REGISTER_CHANGES_KEEP_DAYS`,
  `ARGUS_REGISTER_DOWNLOAD_DIR`, `ARGUS_REGISTER_MAX_DOWNLOAD_GB`, `ARGUS_REGISTER_FILES` (saved copies for offline
  installs), `ARGUS_GLEIF_GOLDEN_COPY_URL`, `ARGUS_COMPANIES_HOUSE_DOWNLOAD_URL`, `ARGUS_SEC_TICKERS_URL`. Helm:
  `registers.*`. Migration 0063 adds `register_records`, `register_changes` and `register_imports`.

## [1.217.0] — Four more sanctions lists

### Added
- **EU, Canadian, Swiss and Australian sanctions lists** in sanctions screening, beside the US, UK and UN: the EU
  Consolidated List, Canada's Consolidated Autonomous Sanctions List, SECO's Swiss list (people taken off it are
  left out) and DFAT's Consolidated List (read from its Excel workbook). Each loads on its own, once a day.
- **Credit for each list**: every match shows the publisher and licence and links to the publisher's page; the
  same fields (`publisher`, `licence`, `source_url`) are in screening results, the dossier and the list status.
- **Settings:** `ARGUS_EU_SANCTIONS_URL`, `ARGUS_CANADA_SANCTIONS_URL`, `ARGUS_SWISS_SANCTIONS_URL`,
  `ARGUS_AUSTRALIA_SANCTIONS_URL` ("" turns one off). `ARGUS_SANCTIONS_FILE` folders also read
  `eu-sanctions.xml`, `sema-lmes.xml`, `swiss-sanctions.xml` and `regulation8_consolidated.xlsx`. Helm:
  `config.euSanctionsUrl`, `canadaSanctionsUrl`, `swissSanctionsUrl`, `australiaSanctionsUrl`.

## [1.216.0] — The Argus Index

### Added
- **The Argus Index** (`ARGUS_PAGE_INDEX=true`, off by default): every page captured as evidence, and text files
  added to cases, searchable by word across the workspace's cases. Words, "exact phrases" and -left-out words;
  any case, no accents; ranked by how specific the words are. A **Search captured pages** box on the Cases page,
  and `GET /api/v2/index`.
- **History of an address**: every capture of it, oldest first, with the lines added and removed each time
  (`GET /api/v2/index/history`).
- **WARC export** of an address's captures in one file, for replay tools and archives; logged in each capture's
  chain of custody (`GET /api/v2/index/export`, analysts and admins).
- `GET /api/v2/index/status`: whether the index is on and how much it has read.
- Need-to-know as in the case views; words and addresses stored as keyed hashes and the text encrypted; indexing
  logged as "indexed" in the chain of custody. Captures made before it was turned on are indexed too.
- **Settings:** `ARGUS_PAGE_INDEX`. Helm: `pageIndex.enabled`. Migration 0062 adds `index_pages` and
  `index_terms`.

## [1.215.0] — Our own DNS history

### Added
- **DNS history** (`ARGUS_DNS_HISTORY=true`, off by default): every DNS answer scans and brand-watch triage see
  is kept for the workspace, with when it was first and last seen, how often, the TTL and which module saw it.
  CNAME chains are kept step by step. Modules resolve through one resolver (`ObservedResolver`), which passes
  answers on without changing or slowing the lookup.
- **Per workspace and per scan, with need-to-know**: nothing is pooled across workspaces; answers seen only by
  scans in a restricted case you can't open are left out; deleting a scan deletes what it saw. Names and values
  are looked up by keyed hash (the workspace's knowledge-graph key) and stored encrypted.
- **API:** `GET /api/v2/dns?name=|value=|zone=`: what a name pointed to, which names pointed to an address or
  host, or every name under a registered domain.
- **Graph:** a **DNS history** block in the details of a domain or an address.
- **Settings:** `ARGUS_DNS_HISTORY`, `ARGUS_DNS_HISTORY_KEEP_DAYS` (answers seen outside a scan; 365). Helm:
  `dnsHistory.enabled`, `dnsHistory.keepDays`. Migration 0061 adds `dns_history`.

## [1.214.0] — The Certificate Transparency follower

### Added
- **The CT follower** (`ARGUS_CT_FOLLOWER=true`, off by default): Argus reads the Certificate Transparency logs
  itself, RFC 6962 logs and static CT (tiled) logs alike, using Chrome's log list (shipped, and refreshed daily
  from `ARGUS_CT_LOG_LIST_URL`). It matches every new certificate against every brand watch with brand watch's
  own rules, and saves matches with its position in one transaction: no entry is skipped or recorded twice.
- **Brand watch:** each run adds what the follower found since the last run (source **CT logs**). When crt.sh
  fails but the follower has read every log up to now, the run is complete and crt.sh shows as **covered**. That
  holds when every log operator but one is current, since browsers need two operators' logs. The first run of a
  watch still needs crt.sh for what exists already.
- **Owner console:** a **Certificate Transparency** health line, and `GET /api/owner/console/ct` (each log, how
  far it is read, its errors).
- **Metrics:** `argus_ct_entries_read_total`, `argus_ct_matches_total`, `argus_ct_errors_total`,
  `argus_ct_lag_seconds`.
- **Settings:** `ARGUS_CT_FOLLOWER`, `ARGUS_CT_LOG_LIST_URL`, `ARGUS_CT_LOGS` (read only these logs; the others
  count as not read) and `ARGUS_CT_CONTACT` (a contact for the User-Agent, never sent unless set). Helm:
  `ctFollower.enabled`, `ctFollower.contact`, `ctFollower.logs`.
- Migration 0060: `ct_logs`, `ct_watches` and `ct_hits`.

### Notes
- Logs that answer 429 or 503 are left alone for as long as their `Retry-After` says.
- About 2,400 certificates a second were logged in December 2026: several MB/s to download. Plan for it before
  turning the follower on.

## [1.213.0] — What's new: the change feed

### Added
- **New since you last looked** (investigation graph → details, with the knowledge graph on): what scans have
  found about the entity since this browser last marked it seen. That's a new source or a new link, or a link a
  source says ended. **Mark as seen** clears it.
- **The change feed:** `GET /api/v2/changes` (the workspace, optionally one entity type) and
  `GET /api/v2/entities/{id}/changes` (one entity, with anything merged into it). Each claim is `new` (first
  known), `again` (said again) or `ended` (a link said to have ended), as the reader may see it: need-to-know holds,
  and merged entities are one. Read oldest first with a cursor; `since=now` starts a new reader. By default
  `again` is left out.
- Migration 0059: an index on `kg_claims` for reading in the order learned.

## [1.212.0] — Queries across all scans

### Added
- **Across all scans** (an investigation's query box, with the knowledge graph on): runs an AQL query on every
  scan in the workspace at once. Results show each entity's sources, best grade, how many scans found it and when.
  Patterns and paths show each link the way it points, with its sources and dates. Merged entities are one
  result, and need-to-know holds. Audited as `knowledge.query`.
- **`AT` and `DURING`:** `AT 2012`, `AT 2012-03` or `DURING 2018..2020` (either end open) keep only what held then.
  A claim dated by its source (an officer's appointment and resignation) holds over those dates, at the precision
  given. One without dates holds when it was found.
- **`GRADE`:** `GRADE A-B` or `GRADE B` keeps only what sources of those reliability grades said.
- **Fields across scans:** `scans`, `grade`, `first_seen` and `last_seen`.
- **Bounded:** a query reads only what its first step can match (a `type:` there narrows this in the database)
  and the links within the hops it needs. A query that reaches a limit says so (`complete: false`, with why).
- **API v2:** `POST /api/v2/query` and `GET /api/v2/query` (syntax and examples).

### Changed
- A query with `AT`, `DURING` or `GRADE` in one investigation's box says these work across all scans, instead of
  reading them as words to search for.

## [1.211.0] — Matching in the knowledge graph

### Added
- **Possibly the same person / organisation** (investigation graph → details, with the knowledge graph on):
  people and organisations from other scans that may be the same, each with its evidence, strongest first. The
  evidence is the same email, phone number, username, profile or wallet; the same domain or web address; or a
  link to an organisation of the same name. The same name alone is never suggested.
- **Merges with undo:** **Same — merge** reads the two as one: their scans, sources and claims together, and
  "merged: the same" in **Seen in other scans**. A merge is a pointer, so no claim changes and **Undo** puts back
  exactly what it changed. Each merge is recorded with its evidence and reason, and audited (`knowledge.merge`,
  `knowledge.merge_undo`). **Not the same** is remembered (`knowledge.distinct`). Merging needs the Analyst role.
- **Sources disagree:** different dates for the same link, or different values for a date of birth, a
  nationality, a company number, a date of incorporation or a jurisdiction, become review items. An item can be
  resolved (**Checked**) or dismissed (**Not a problem**), and a dismissed one stays dismissed. An item is shown
  only to someone who can see every claim it rests on. The ingest job's result gives the count as `to_review`. The backfill now looks for contradictions in every scan
  it checks, so running it once after upgrading makes the items for earlier scans.
- **API v2:** `GET /api/v2/entities/{id}/matches`, `POST /api/v2/entities/{id}/merge`,
  `POST /api/v2/entities/{id}/distinct`, `POST /api/v2/merges/{id}/undo`, `GET /api/v2/reviews` and
  `POST /api/v2/reviews/{id}`. An entity now gives `merged`, `merges` and `reviews`, and each scan in `found_in`
  says how it's the `same`.
- Migration 0058: `kg_entities.merged_into`, `kg_merges` and `kg_reviews`.

## [1.210.0] — Across cases in the knowledge graph

### Added
- **Seen in other scans** (investigation graph → details), from the knowledge graph when it's on: the other
  scans that found the value in any spelling, with their sources, dates and the cases they're in (click to open
  the scan or the case). Names are marked "same name". While the graph is off, the panel keeps v1's search.
- **Need-to-know in the knowledge graph:** a scan in a restricted case the reader isn't on is left out of every
  answer. Anything only it found is "not found", and counts and dates come only from what the reader may see.
  One restricted case is enough to hide a scan.
- **API v2:** `GET /api/v2/entities` (in any spelling with `type` and `value`), `/api/v2/entities/{id}` (with
  its scans and cases) and `/api/v2/entities/{id}/claims` (cursor pages, with the scan, its cases and the other
  end of each link).
- **`case_scans`:** which scans are in which cases, as plain ids (migration 0057). It's kept in step with the
  cases' scan items, and filled from earlier cases the first time it's needed. Nothing is answered until then.

## [1.209.0] — Knowledge graph backfill

### Added
- **Knowledge graph backfill** (`knowledge.backfill`): every completed scan is checked against the knowledge graph,
  oldest first, and what's missing is added. The scans from before the graph was turned on are put in, a scan
  whose adding was interrupted is repaired, and a complete scan is only read. Scans still incomplete afterwards
  are named in the result.
  - **Owner console → Background work → Knowledge graph:** entity and claim counts, completed scans not yet in
    the graph, the last check's result, and a button to start the backfill (audited as
    `owner.knowledge_backfill`). The Overview gets a Knowledge graph line while the graph is on.
  - **`argus --knowledge-backfill`** runs it from the command line and exits 1 if any scan is still
    incomplete, for a rehearsal on a copy of production. `--check-only` counts what's missing and adds nothing.
  - One scan at a time with a pause between scans. A worker that stops hands the job on.

### Changed
- The owner console's Background work description lists the work that now runs there.
- A scan with more than 2,000 entities is worked out for the knowledge graph in a separate thread, so it
  doesn't hold up the server.

## [1.208.0] — The workspace knowledge graph

### Added
- **Knowledge graph (preview, `ARGUS_KNOWLEDGE_GRAPH`, off by default):** each finished scan is added to one
  graph per workspace by a background job (`knowledge.ingest`).
  - **Entities** and **claims**: each claim records the source module, the scan, when it was retrieved, when it
    was true (from a range the source gave, such as an officer's appointment and resignation, or a record's
    date), the source's reliability grade (A–F) and the source's details.
  - **One spelling per value:** E.164 phones, lower-case and punycode emails and domains, standard IP addresses
    and URLs.
  - **Identifiers** (emails, domains, phones, wallets...) are shared across a workspace's scans; **names** stay
    per scan, so namesakes are never merged.
  - **Keyed lookups:** values are found by an HMAC under a random per-workspace key, sealed with the encryption
    key and kept out of exports.
  - Adding a scan twice changes nothing. Deleting a scan deletes its claims and anything only it found.
- **Helm:** `knowledgeGraph.enabled`.

## [1.207.0] — Python 3.12, the first of API v2, and benchmarks

### Added
- **API v2 (preview)** under `/api/v2`, the API Argus 2.0 is built on: `GET /api/v2`, `/api/v2/investigations`
  and `/api/v2/cases`.
  - **Cursor pages** (`data`, `next_cursor`) cut on a fixed order, so items added while paging never shift a page.
  - **RFC 9457 problem details** (`application/problem+json`) for every v2 error.
  - An **`Argus-API-Version: 2`** header on every v2 response.
  - v1 is unchanged.
- **Benchmarks** (`benchmarks/run.py`): building and querying a large graph, sealing evidence, listing scans and
  the job queue, in units of the computer's own speed. CI runs them against `benchmarks/baseline.json` and fails
  on anything 2.5 times slower.

### Changed
- **Python 3.12 or newer** is needed to install Argus (tested on 3.12, 3.13 and 3.14). The Docker image and
  Helm chart already run 3.12. The Python client (`clients/python`) still supports 3.10 and newer.

## [1.206.0] — Evidence files in object storage

### Added
- **Evidence in an S3-compatible bucket** (`ARGUS_EVIDENCE_STORE=s3` and the `ARGUS_S3_*` settings): AWS S3,
  MinIO, Cloudflare R2, Backblaze B2, Wasabi, Ceph. The database keeps each file's details, manifest, digest and
  chain of custody; the file goes to the bucket.
  - **Encrypted before upload** with `ARGUS_ENCRYPTION_KEY` (AES-256-GCM), bound to the object's name, under
    names that never include the file name. Files sealed with a rotated-out key still open.
  - **Verification** fetches each file and reports one altered or deleted in the bucket as changed or missing.
    A bucket that isn't answering gives a 503 rather than calling the evidence damaged.
  - **Deletion:** objects go with their case, workspace or account. An hourly clean-up on the elected
    scheduler deletes any left behind, once they are an hour old.
  - **Account closure exports** include files from the bucket.
- **Owner console:** Background work has an **Evidence storage** card with the files in each place and a
  **Move** button. The move runs as a background job in batches, either way, and carries on after a restart.
  The Overview has an **Evidence storage** health line.
- **Helm:** `evidenceStorage.type`, `evidenceStorage.s3.*`, and `secrets.s3AccessKeyId` /
  `secrets.s3SecretAccessKey`.

### Changed
- The case vault can't be set up while evidence is in a bucket, and while a vault is set up new files stay in
  the database.

## [1.205.0] — Following one request through every server

### Added
- **OpenTelemetry tracing** (`ARGUS_TRACING_ENABLED`, off by default), sent over OTLP/HTTP to any collector
  (`ARGUS_TRACING_ENDPOINT`). One trace covers a request, the job it queued (on whichever worker runs it, across
  retries), the scan, each module, each outside call and each database statement. A caller's `traceparent` is
  followed.
- **Sampling** with `ARGUS_TRACING_SAMPLE_RATIO` (default 0.1): a trace is kept whole or not at all.
- **Privacy:** spans hold route templates, ids, module names, entity types, counts, outcomes and error types.
  They never hold targets, entity values, URLs, hosts, query strings, parameters or exception messages, and
  database statements keep their placeholders. FastAPI's own telemetry, which records full paths and query
  strings, is turned off.
- JSON logs carry `trace_id` and `span_id`.
- **Owner console:** a **Tracing** health line on the Overview, with the share sent and a warning when the
  collector refuses traces.
- **Helm:** `tracing.enabled`, `tracing.endpoint`, `tracing.sampleRatio`, `tracing.serviceName`.
- The Docker image includes OpenTelemetry's SDK and OTLP exporter; a source install uses the `otel` extra.

## [1.204.0] — Servers tell each other at once

1.202.0 and 1.203.0 were not released on their own: this release includes them (see their entries below).

### Fixed
- Worker and scheduler pods (Helm) now wait for the database and bring its schema up to date before they
  start, as the web pods do; they could crash and restart while PostgreSQL was still starting. `argus --worker`
  and `argus --scheduler` themselves also wait for the database (up to `ARGUS_MIGRATE_WAIT_SECONDS`).

### Added
- **Pushed signals between servers.** On PostgreSQL, `LISTEN`/`NOTIFY` (on SQLite, within the process). A
  signal is only a nudge to look at the database, so one that is missed costs only time.
  - A job queued on one server wakes the idle workers on every server at once; a job given back by a stopping
    worker is taken straight away.
  - **Stop** on a running job, and cancelling a scan running on another server, take effect at once instead of
    at the next lease renewal or heartbeat.
  - A browser following a scan through another server gets each checkpoint as soon as it is saved, and looks
    at the database far less often (every 10 seconds when signals are working).
  - Settings and plans saved in the owner console apply on every server at once instead of within 30 seconds.
  - The owner console waits for a job it started (`GET /api/owner/console/jobs/{id}?wait=20`) instead of
    asking every 1.5 seconds.
- Each process keeps one connection listening and listens again with a back-off if it drops, then nudges
  everything to look again. Until then everything looks every few seconds, as before.
- **Owner console:** Background work shows whether updates between servers are pushed. On PostgreSQL the
  Overview has an **Updates between servers** health line.

## [1.203.0] — One process runs the scheduled checks

### Added
- **An elected scheduler.** The scheduled background checks (monitors, scheduled reports, alerts, retention, the
  source check and the rest) run on one process at a time, chosen through a lease in the database.
  - The leader renews its lease every 10 seconds. If it stops renewing, a standby takes over within about half
    a minute; if it shuts down cleanly, it gives the lease up and a standby takes over at once.
  - A leader that finds its lease taken (it froze, or lost the database) stops its checks straight away.
  - On SQLite the one server is always the leader: nothing changes for single-server installs.
- **`argus --scheduler`** (`ARGUS_ROLE=scheduler`): a process that runs the scheduled checks only, with no
  website and no jobs. `ARGUS_SCHEDULED_CHECKS=false` keeps web servers out of the election.
- **Helm: scheduler pods.** `scheduler.enabled: true` adds a scheduler Deployment (two replicas: a leader and a
  standby) and leaves the web pods out of the election. The network policy covers them.
- **Owner console → Background work → Scheduled checks** shows which server runs them and since when.

### Changed
- The Overview's health lines for scheduled scans and notifications report the server running them
  ("Running on <server>") when it is another one, and an error when no server holds the lease.
- Adding web servers no longer starts another copy of every scheduled check on each.

## [1.202.0] — Scans on workers, resumed after a crash

### Added
- **Scans can run on workers.** With `ARGUS_SCANS_ON_WORKERS=true`, a scan is queued and run by a worker process.
  - **A crashed worker's scan is carried on by another.** Its lease runs out and another worker takes the scan.
  - **A stopping worker hands its scans over at once.** What they found is saved, they stay running, and they wait
    for the next worker. This does not count as a failed attempt.
  - **Nothing is lost or repeated.** Each checkpoint saves which findings the scan has finished with, after
    everything those findings led to. The next worker loads what was found, skips what was finished, and looks
    into the rest.
  - The live view follows the scan from worker to worker.
  - Cancelling a scan still waiting for a worker ends it at once.
  - Follow-ups (remediation evidence, drift alerts, saved-query alerts, adding people to the case) run on the
    worker when the scan finishes.
  - A scan meant to leave through an egress route is never run without it: a worker without that route fails it
    and says why.
- **Helm: worker pods.** `workers.enabled: true` adds a worker Deployment (`argus --worker`) with its own
  replicas, concurrency and resources. The API pods then run no jobs and, with `workers.scans` (on by default),
  every scan runs on the workers. The network policy covers both.

### Changed
- The janitor that fails scans whose replica stopped answering leaves alone scans held by a job, since another
  worker carries them on.
- A job asked to stop, or whose lease was lost, gets 10 seconds to stop cleanly before it is stopped.

## [1.201.0] — Durable background jobs and worker processes

The first step of Argus 2.0's platform work: background work moves from tasks inside one process to a queue in
the database.

### Added
- **A job queue in the database.** Work asked for in the background is saved as a job before it runs, so a
  restart or a crash never loses it.
  - A worker takes a job with a lease and renews it while it runs. If the worker dies, the job is queued again
    for another worker.
  - A failed job is tried again after 10 s, then 20 s, 40 s and so on (up to an hour), then marked as given up.
  - With several workers, no job is ever taken twice (PostgreSQL `SKIP LOCKED`), and a workspace with many jobs
    running does not hold up the others.
  - A job asked for twice with the same key is queued once.
  - Finished jobs are kept for a week, failed ones for a month.
- **Worker processes.** `ARGUS_ROLE` (`all`, `api` or `worker`) and `argus --worker` split the website from the
  processes that run jobs. `ARGUS_WORKER_CONCURRENCY` (default 4) is how many jobs a worker runs at once. The
  default, `all`, works as before.
- **Owner console → Background work**: jobs waiting, running and failed, the workers and when each was last
  seen, with Retry and Stop. The Overview's health checks include background work.

### Changed
- **Data sources → Check now** runs as a queued job. The button waits for it and reports when every source has
  been checked; `POST /api/owner/console/sources/health/check` answers 202 with the job, to follow at
  `/api/owner/console/jobs/{id}`.

## [1.200.0] — Older records count for less

### Changed
- **A register record's age now counts.** A record 10 to 19 years old scores 10 points less, and one 20 years or
  older scores 20 less, because the town, employer and phone it gives may have changed since.
  - The age comes from the record's own date; undated records are unchanged.
  - Age is never a conflict: an old record is never marked unlikely for being old.
  - Each old record says how old it is under its reasons.
  - Accounts and web pages are not aged.
- When one register backs up another, the reason gives the other record's year.

### Fixed
- A coverage-check test assumed its searches finish in a fixed order. With the 1.198.0 request counting they can
  finish in any order, so the test now checks for the period search among all the requests. 1.198.0 and 1.199.0
  are released as part of 1.200.0.

## [1.199.0] — Failing sources are paused in scans

### Added
- **A source failing its health check twice running is paused.** Scans skip it, and each scan's warnings say
  which source was skipped and why, so a source not searched is never mistaken for one that found nothing.
  - A paused source is checked again every hour, and is back in scans as soon as a check passes.
  - A scan that asks for the source by name still runs it.
  - Quiet sources (answering, finding nothing) are reported as before, but not paused.
  - `ARGUS_SOURCE_HEALTH_PAUSE=false` turns pausing off.
- **Owner console → Data sources → Source health** marks a paused source *Paused in scans*. The health check
  and the alert email say so too.

## [1.198.0] — Monthly limits for every paid source

### Added
- **Every request to a source that charges per request is counted for the workspace that made it.** That covers
  Brave Search, Serper, SerpApi, TinEye, Whoxy and SocialFetch, as well as People Data Labs.
  - Each has a monthly limit per workspace, set under owner console → Data sources or with
    `ARGUS_<SOURCE>_MONTHLY_SEARCHES`/`_LOOKUPS` (see `docs/DEPLOYMENT.md`).
  - The default is 0 (no limit), but requests are counted anyway.
  - A web search counts once against each engine it asks.
  - A workspace that reaches a source's limit is not sent to it again until the next month, and the scan's
    source errors say so. A web search goes on with the engines that have searches left.
  - Requests the source refused, or that failed, are not counted. If the count can't be checked, the source is
    not asked.
- **Owner console → Data sources → Paid sources this month**: for each paid source, the requests since the 1st,
  its limit, and the workspaces that used most.

### Changed
- `GET /api/owner/console/sources/usage` adds `sources`, one entry for each paid source; `people_data` is kept.

## [1.197.0] — Tests that stall fail fast

### Added
- **A time limit for every test**: 120 seconds, set in `pyproject.toml`, using pytest-timeout (now in
  `requirements-dev.txt`).
  - A test that reaches the limit fails, named, with the stack of every thread.
  - The rest of the suite still runs.
  - Before this, a stalled test held a CI job until GitHub cancelled it, with no test named. That is what
    delayed 1.192.0.
  - Give a test longer with `@pytest.mark.timeout(seconds)`; `pytest --timeout=0` turns the limit off for one run.

## [1.196.0] — Recorded answers for sources

### Added
- **`argus --record-source SOURCE`** runs one source against the live site and saves every request it made and
  every answer it got (gzipped JSON). By default it searches for the public figure the daily health check uses;
  `--probe` searches for someone else and `--recording FILE` sets where to save it.
  - Keys are never saved. Query parameters and headers that carry one are left out, and requests are matched
    without them.
  - Only what the source read is kept.
- **`argus --replay-source FILE`** prints what the source finds in a recording, and any request it made that is
  not in the recording.
- **Tests on real answers**: recordings of the App Store, the podcast directory and feed, GitLab and the Electoral
  Commission are replayed in the tests. Each must find what it found live.

### Fixed
- **People Data Labs limit (1.195.0)**: a server that has shut down no longer leaves its lookup count in use, so a
  later scan is never checked against a closed database. If the count can't be checked, People Data Labs is not
  asked, and the search says why. 1.195.0 is released as part of 1.196.0.

### Notes
- The FAA register and PatentsView could not be reached where this release was built. Record them with
  `argus --record-source` where they can be reached (see `docs/explained/191-source-recordings.md`).

## [1.195.0] — A monthly limit on People Data Labs lookups

### Added
- **A monthly limit on People Data Labs lookups, per workspace**: 100 by default. Set it under owner console
  → Data sources, or with `ARGUS_PDL_MONTHLY_LOOKUPS`; 0 is no limit.
  - Each lookup is reserved before the request, so two searches at once can't both take the last one.
  - Only matches are counted, because they are what People Data Labs charges for.
  - A workspace that has used its lookups is not asked about again until the next month. The search's errors
    say why, and every other source still runs.
- **Owner console → Data sources → People Data Labs this month**: the lookups charged since the 1st, the limit,
  and the workspaces that used most.
- Scans now know which workspace they run for, so a source can count against that workspace's limit.

## [1.194.0] — Records that back each other up

### Added
- **Records from independent registers back each other up.** A record counts for more, with the reason shown,
  when a record from another source gives the same:
  - town and state (for example Akron, OH, from the aircraft register and from a donation);
  - employer (ignoring endings such as Inc or LLC);
  - phone number.
- Records from the same source never back each other up. A data broker's record never backs anything up, but
  registers can back up what a broker's record says. Rejected records count for nothing.

### Fixed
- Each record now carries the source that found it, not the source of the person it was found on.

## [1.193.0] — Source health

### Added
- **A daily check of the data sources.** Each source is asked about a public figure whose records it is known
  to hold. Covered: apps, podcasts, donations, patents, Wikidata, code hosts and the aircraft register. Each is
  recorded as working, quiet (answered but found nothing), failing or off.
- **Owner console → Data sources → Source health**: what each source answered, when it last worked, and
  **Check now**.
- **A "Data sources" health check.** It shows a warning after one bad check, and a problem after two in a row,
  so the owner's alert email reports it and reports again when the source is fixed.
- `ARGUS_SOURCE_HEALTH_HOURS` (default 24; 0 turns the checks off). Only public figures' names are sent, and
  paid lookups (People Data Labs) are not checked.

## [1.192.0] — Hardening the new sources

### Fixed
- **One source failing keeps the others.** Donations, patents, apps, podcasts and Wikidata ask each register
  on its own. A broken answer from one is recorded as an error, and the other registers' records are kept.
- **Refused keys are reported.** An expired FEC, PatentsView or Lens key now shows as an error with its HTTP
  status, instead of looking like "no records".
- **Keys are kept out of errors.** The FEC, PatentsView, Lens and People Data Labs keys are blanked in every
  recorded error.
- **Short usernames no longer claim other people's commits.** On GitLab, Codeberg and Bitbucket, a username
  found only inside an address must be at least 5 characters long.
- **Every register keeps a share of a person's records.** Up to 40 are kept, one from each register in turn
  (before: the first 30 in a fixed order).
- **The FAA register is downloaded safely.** It is streamed to disk with a size limit and swapped in whole, so a
  search never reads a half-written register.
- Donation amounts written as text are read; an unreadable People Data Labs score counts as no match; App
  Store websites must be web addresses.

## [1.191.0] — Commercial people data, with a recorded lawful basis

### Added
- **A new source, people_data**: People Data Labs' person enrichment, under your own key
  (`ARGUS_PDL_API_KEY` or the owner console). It gives one record to check: jobs, education, town, emails,
  phone numbers and linked accounts. It is graded D, as a commercial data broker, and only matches of 6/10
  or more are kept.
- **A lawful basis for commercial people data** on each person's known details: fraud, a legal claim, due
  diligence, debt recovery, safeguarding or consent.
  - Without a basis, the broker is never asked.
  - Recording or changing the basis is audited, and the name is searched again with it.

## [1.190.0] — Podcasts and Flickr profiles

### Added
- **A new source, podcasts**, run from every name. It finds the shows the person hosts in Apple's podcast
  directory, with:
  - co-hosts, number of episodes and latest episode;
  - the show's website, from its feed;
  - the feed owner's email, when the owner is the person by name.
- Each show is a record to check.
- **Flickr profiles are read**: the real name, current city and hometown, occupation, year joined, website
  and linked accounts.

## [1.189.0] — Apps a person publishes

### Added
- **A new source, app_publishers**, run from every name. It finds the apps the person publishes under their
  own name on the App Store and Google Play:
  - the apps, when the first came out and the last update;
  - the domains their bundle identifiers name (`com.example.app` → `example.com`);
  - the contact email, postal address, phone and website Google Play lists for the developer.
- Each developer is a record to check, the known town first. A listing that names a company is not taken for
  the person's.

## [1.188.0] — Aircraft registered to a person

### Added
- **A new source, aircraft_owners**, run from every name. It reads the FAA's US civil aircraft register for
  aircraft the person owns or co-owns: the registration mark, make, model and year, the registered address,
  and when the registration was issued and expires. Each is a record to check, the known town first.
- The register is read from a downloaded copy (`ARGUS_FAA_REGISTRY_URL`, refreshed weekly) or a saved one
  (`ARGUS_FAA_REGISTRY_FILE`), so no name is sent anywhere. Off unless one is set.
- Ships are not covered: no public ship register searches by owner name.

## [1.187.0] — Code hosts beyond GitHub

### Added
- **A new source, code_hosts**, run from every username. It reads GitLab, Codeberg and Bitbucket for:
  - the account and what it shows;
  - the email addresses and names its own commits are authored with (forks, contributors, bots and noreply
    addresses excluded);
  - the usual time zone from the commits' UTC offsets (GitLab and Codeberg).
- Addresses found are searched further like any address found.

## [1.186.0] — Official accounts listed on Wikidata

### Added
- **A new source, wikidata_accounts**, run from known usernames and account links. It finds the Wikidata entry
  that lists the account and every other account and website it lists: X, Instagram, Facebook, TikTok,
  YouTube, LinkedIn, GitHub, Mastodon, Bluesky, Google Scholar, ORCID, IMDb.
  - From an account link, the others are graded strong.
  - From a bare username, they are graded probable.
- **The name search (public_records)** keeps the accounts a matching Wikidata entry lists as links on it, so
  they are suggested when the entry is confirmed.
- Accounts Wikidata marks as deprecated are skipped.

## [1.185.0] — Patents and trademarks

### Added
- **A new source, patents_trademarks**, run for the person's name:
  - **US patents** (PatentsView, `ARGUS_PATENTSVIEW_API_KEY`, free): the inventor's town, the assignee, titles,
    dates and co-inventors.
  - **Patents worldwide** (The Lens, `ARGUS_LENS_API_KEY`): the inventor's country and the applicant.
  - **Google Patents and trademark registers** through web search, when it is set up.
- Patents are grouped by town and assignee. Each group is a record on the person, with the assignee compared
  with the known employers.

### Changed
- A person's register record now keeps up to 30 records (was 15), as more registers feed it.

## [1.184.0] — Political donations

### Added
- **A new source, political_donations**, run for the person's name:
  - **US, the FEC** (`ARGUS_FEC_API_KEY`, free from api.data.gov; also in the owner console): contributions
    over $200 with the donor's town, state, ZIP, employer and occupation, the recipients, amounts and dates.
  - **UK, the Electoral Commission** (free, no key): donations from individuals to parties and MPs, with the
    recipients, amounts and dates.
- Donations are grouped by donor as each register describes them, so many donations from one donor are one
  record.
- Each group becomes a register record on the person. Its employer and town are compared with the known
  details; groups in the known town are listed first.

## [1.183.0] — Likely usernames

### Added
- **Likely usernames** (a button on the person, `POST /cases/{id}/subjects/{id}/usernames/guess`): handles
  the person probably uses and that are not searched yet, offered as suggestions:
  - a handle shared by two or more accounts found but not confirmed yet;
  - the name of their website (`janeroe.dev`, `jroe.github.io`);
  - their name with the year of birth.
- Each suggestion says where it came from. None is ticked by default.

### Changed
- Accounts found from an accepted guess are graded possible at most (unless the account proves itself) and
  marked as found from a guess.
- Removing the username from the known details forgets that it was a guess.

## [1.182.0] — More public registers in the person search

### Added
- **A new source, sec_insiders**: from a person's name, the US-listed companies where someone of that name
  filed SEC insider reports (Forms 3, 4 and 5) as an officer, director or 10% owner. It shows each company's
  CIK and ticker, how many filings, the first and last, and the person's SEC filer number. It needs
  `ARGUS_SEC_USER_AGENT`, as the company lookup already did.
- **OpenCorporates and the French register** now run in the person search for the name, not only for
  companies.

### Changed
- The coverage view says which registers a name is searched in.
- If more than one SEC filer has the name, the person and each company say so.

## [1.181.0] — Accounts that prove they belong together

### Added
- **A new source, ownership_proofs**, run from known usernames, account links and websites.
  - **Keybase, looked up backwards:** from a known GitHub, X, Reddit or Hacker News account, or a website,
    Argus finds the Keybase user who proved it. It lists every other account that user proved, with their PGP
    key fingerprint.
  - **How strong:** proofs found from a known account or website are graded verified. Proofs found from a bare
    username are graded like any other account found from a username.
  - **Bluesky:** a known website that is a Bluesky handle (which Bluesky checks) verifies the Bluesky account.

## [1.180.0] — Wallet addresses in the person search

### Added
- **Cryptocurrency addresses are known details of a person.** Type them under Edit known details (checksums
  verified), or tick them among the suggestions. Addresses in client evidence are now suggested, not only
  listed.
  - **Searched with the other details:** each one uses the Bitcoin and Ethereum-style wallet sources.
  - **The Wallets panel** shows the balance, totals, dates, whether it is an exchange or service, the largest
    counterparties (with the source's labels), and sanctions.
  - **Addresses spent together with a known wallet** (most likely the same owner) are suggested as theirs.
  - **A sanctions link** (the wallet, or a counterparty) raises a high-severity case alert, once.
- API: `GET …/subjects/{id}/wallets`; `known.wallets`.

## [1.179.0] — Evidence from the client

### Added
- **Client evidence on a person** (People tab). Upload an email the person sent, a chat with them, or a file
  they sent. The file is kept in the case's evidence, with where it comes from.
  - **Emails (.eml):** From, Reply-To, Return-Path and Sender addresses, and the display name. Also read: the
    sender's IP (X-Originating-IP, and the earliest public Received hop), the signing domain, SPF, DKIM and
    DMARC results (a From address that may be forged is flagged), the mail program, the UTC offset, and
    identifiers in the text.
  - **Chats:** WhatsApp (.txt or .zip), Telegram Desktop (result.json), Instagram and Messenger (message_1.json).
    Argus asks which participant is the person and reads only their messages.
    - **Read:** their number, Telegram's permanent user number, and the email addresses, phones, links,
      handles, wallets and payment details (IBAN, PayPal.me, Cash App, Revolut) they sent.
    - **Also shown:** when they write, by hour.
  - **Files:** a photo's camera, date, time zone, GPS position and artist; a PDF's or Office document's
    author, last editor, company, software and dates.
  - **Suggestions:** details become suggestions marked "Client evidence", with where in the file each was found.
    The rest is listed.

## [1.178.0] — What has been searched, and what is missing

### Added
- **What has been searched, and what is missing** (People tab, on a person).
  - **Each known detail:** searched, search again (a source or a detail it depends on changed), or not
    searched yet. It shows how many of its sources are set up here, and the candidates it turned up (theirs,
    and still to review).
  - **What isn't known yet:** each missing kind of detail, with the number of sources it would add and what
    they look for.
  - **Background:** the town, employer, schools, year of birth and known photo, and how each is used. Sources
    not set up are named.
  - **Details people forget they have:** questions for the person or the client, such as the first email
    address, a school address, gaming and forum names, old handles, earlier names, old phone numbers, an old
    website, past jobs and schools. Answers are checked and added to the known details (audited). Only the
    new ones are searched next time.
- API: `GET …/subjects/{id}/coverage`, `POST …/subjects/{id}/coverage/answers`.

## [1.177.0] — Their own data export

### Added
- **Data export on a person** (People tab). Upload the archive a platform gives its users: Google Takeout, or
  the download of a Facebook, Instagram, LinkedIn, X, TikTok or Snapchat account.
  - **Read:** only what the account says about its owner. That covers names and earlier names, email
    addresses (recovery and earlier ones too), phone numbers, usernames and earlier usernames, the account
    itself, websites, the town, jobs and schools.
  - **Never read:** contacts, friends, followers, connections and messages.
  - **Suggestions:** each detail becomes a suggestion marked "Their data export", with the file it came from.
    Tick what is theirs to add it to the known details and search it.
  - **Also listed:** connected apps, places the account was used from, and dated jobs.
  - **Safeguards:** you must say whose export it is (their own, or given with consent, and how). The import
    is audited. The archive isn't kept, only its name, size, SHA-256 and the files read. Removing it takes
    away its pending suggestions.
- Meta's garbled accents ("JosÃ©") are repaired.

### Changed
- Up to 250 pending suggestions are kept (was 50).

## [1.176.0] — Re-checking kept leads

### Added
- **Re-check findings reads kept leads again.** The weekly watch does too. It reads the records kept leads rest
  on, up to 10 at a time, the longest unchecked first.
  - **What is read:** publications and other records are looked up again where they were published. A title
    found on the web is read again on the same page, with no new search.
  - **Results:** still supports it; still supports it but reworded; no longer supports it; or couldn't be
    checked. The result shows on the lead.
  - **When it no longer supports it:** the finding's second review reopens with the reason (when the lead was
    kept as evidence that the profile is theirs), and the case is alerted. The change is reported once and
    kept in the lead's history.
- **The Re-check findings button** also shows when a lead has been kept, even if nothing else can be
  re-checked.

## [1.175.0] — Lead dates in the challenge

### Added
- **Challenging a finding uses the records found from leads.** Each supported lead with a dated record (a
  publication's institution and year, a grant's organisation and dates) is compared with the finding.
  - **Dated positions:** the dated positions the profile states ("Designer at Northline (2015 to present)") are
    compared with each record. A record placing them at another organisation then conflicts. The challenge
    names the record, its source, and whether the credit was by initials only.
  - **Year of birth:** a publication or grant from this profile's own leads dated before they were 16
    conflicts: a namesake's work, or the wrong year of birth.
  - Each comparison is listed under "Checked", whether it found anything or not.

## [1.174.0] — Leads from research records

### Added
- **OpenAlex for publications.** After Crossref, a DOI is looked up at OpenAlex.
  - It shows the institution on the publication, and the year: a dated place for them. It also says whether
    that is the organisation their profile names.
  - A credit by initials at the organisation the profile names counts as strong evidence.
  - A DOI Crossref doesn't know (a dataset or software DOI, for example) is credited from OpenAlex, graded C.
- **Titles checked among publications first.** A quoted title, or one the analyst gives, is looked for among
  OpenAlex's publications before any web search, so it works without a search key.
- **Funding leads.** The employer a profile names becomes a "Funding at" lead. It checks UKRI Gateway to
  Research and NIH RePORTER for a grant under their exact name at that organisation.
  - A match is independent, graded B, with the project and its dates.
  - Finding none says nothing against them.
- **Dated records.** Records from these leads keep where the person was, and when (used by the challenge in
  1.175.0).
- **The comparison harness** counts the new requests, and follows titles without a search key. The cassette
  records POST requests too.

### Changed
- Funding leads alone don't stop Argus asking for a project, publication or event.
- DBLP isn't used: it asks automated visitors to pass a browser check.

## [1.173.0] — Saved copies of profiles

### Added
- **Upload a saved copy of a profile** (Leads from profiles → the profile). For a profile Argus can't read
  without a sign-in, the analyst uploads the page they saved while signed in, as HTML or printed to PDF.
  - **Evidence:** the file is kept in the case like any upload, hashed and timestamped.
  - **Leads from the whole page:** each lead records where it is on the page (the section and the paragraph).
  - **Redirect links:** outbound links behind the site's redirect (`linkedin.com/redir/redirect?url=…`,
    `l.instagram.com/?u=…`) are followed to the real address.
  - **Own wording:** the page counts as the person's own wording, so a page that repeats it isn't independent
    support.
  - **Kept notes** cite the copy: its evidence number and hash, who saved it and when, and where on the page
    the lead was.
  - **Warnings:** a copy saved from another address, or one that is a sign-in page, is flagged. So is one with
    no text.
  - **Stop using it:** this takes the copy out of the leads. The file stays in the case's evidence.
  - **Audit actions:** `subject.lead_page` and `subject.lead_page_remove`.
- **The comparison harness** (`argus --compare-leads`) uses saved copies too. A template for its test cases
  file is in `docs/examples/compare-cases.example.json`.

## [1.172.0] — Comparing leads with the person search

### Added
- **`argus --compare-leads CASES.json`**: measures leads from profiles against the person search on the same
  consented test cases.
  - **The person search** is read from the case as it was run and decided, with each scan's own request count.
  - **Leads** are run from the same profiles, cheapest clues first, up to a budget (`--budget`, 20 requests
    per case).
  - **Per case and in total:** findings, independently supported, verified, wrong person, ruled out, requests,
    requests per verified finding, and new independently supported findings per case.
  - **Theirs or not:** from the truth file, else the analyst's decision in the case. Anything else is counted
    as unknown, never as verified.
  - **Cassette:** every request and answer is recorded (`--cassette`), and `--replay` measures later changes on
    the same pages. Each case goes through its own route.
  - **Report:** Markdown with the full JSON beside it (`--compare-out`).
  - **Consent:** a case without a consent note is refused.

## [1.171.0] — Searching for the work before the person

### Added
- **Titles as leads.** A title in quotation marks on a profile (a project, a talk, an exhibition), or one the
  analyst gives, is searched for exactly, with the organisation the profile names ("Designer at Northline").
  - The first 3 pages with that exact title are read for the person, stopping at the first that names them.
  - **A page naming them** is a supported finding, with the passage. It is independent unless its wording
    repeats their profile.
  - **A page naming only the organisation** shows the organisation's part, not theirs. It can be kept as a case
    note without evidence about the profile.
  - **A programme or schedule** is flagged: it shows the event was scheduled, not that it happened.
- **Argus's question when a profile gives no clues** now asks for a project, publication or event. The answer
  (a title, a DOI, an ORCID iD or a website) becomes a clue. API: `POST .../leads/answer`; audit action
  `subject.lead_answer`.
- Each title lookup records the exact query searched. A title costs one web search (two if the search with the
  organisation finds nothing) plus up to 3 pages read, and needs a Brave, Serper or SerpApi key.

## [1.170.0] — Leads from a profile

### Added
- **Leads from profiles** (People tab): each profile marked theirs is used as a starting document. Argus looks
  for the work, not the name.
  - **Clues are taken word for word:** a DOI, an ORCID iD (its check digit verified) or a website written on
    the profile, or in an excerpt the analyst pastes.
  - **Each clue is checked where it was published:** a DOI at Crossref (is the person credited as an author?),
    an ORCID iD at ORCID (its works become new clues), a website on the site (the organisations it links to
    become new clues).
  - **Each finding is a chain:** profile → exact clue → original record → what it supports, with the exact
    passage, the time it was read and its SHA-256. It is marked independent or self-reported, with a suggested
    source reliability.
  - **When a profile gives little:** a sign-in wall is recorded, and the analyst can paste an excerpt they're
    allowed to use. With no clues at all, Argus asks one question.
  - **Keep as a finding:** adds a case note with the chain. For a profile that was found, not given, it also
    adds evidence that the profile is theirs: strong if independent, weak if self-reported.
  - **Cost:** nothing is fetched until a clue is chosen. Each lookup is one request through the case's route,
    and the dialog counts requests and supported findings.
- API: `GET .../subjects/{sid}/leads`, `POST .../leads/follow`, `.../leads/excerpt`, `.../leads/{clue}/keep`;
  audit actions `subject.lead`, `subject.lead_excerpt`, `subject.lead_keep`.

### Changed
- **Grade 1 ("confirmed by other sources") needs two independent sources.** What the finding itself shows is
  one source, however many details it gives. Their own pages count as that same source, and so do two profiles
  repeating the same biography. Analyst evidence can be recorded as independent or self-reported.
- **The same profile picture is moderate evidence**, not strong. Pictures are reused, stock or logos, so a
  matching picture alone can't establish who owns an account.

## [1.169.0] — Grading findings

### Added
- **Grades on findings marked theirs**, as in the Admiralty (NATO) system: a letter for how reliable the
  source is (A to F) and a number for how credible it is that the finding is theirs (1 to 6), such as **B2**.
  - **Argus suggests both:** the letter from where the finding came from (register B, account C, breach D,
    searched page D, unknown F); the number from the competing hypotheses (1 confirmed by two strong pieces of
    evidence only they would have, down to 5 pointing to a namesake and 6 no evidence).
  - **The analyst can set their own** with a reason (People tab → Grade). It is audited, kept beside the
    suggestion, and shown in the person panel and the report.
  - **Your own evidence** can carry its source's reliability: from a D or E source it counts for one step
    less.
  - **Ready to rely on?** warns when a finding the case relies on is graded 4, 5 or 6.
- The case report has a **Grade** column for findings marked theirs, with a key to the codes.
- API: `GET`, `PUT` and `DELETE /api/cases/{id}/subjects/{sid}/candidates/{cid}/grading`; `reliability` on
  analyst evidence; audit action `subject.grading`.

## [1.168.0] — Re-checking findings

### Added
- **Re-check findings** (People tab, and every week with a person's watch): each finding marked theirs is read
  again through the case's route and compared with what was confirmed.
  - **Accounts Argus can read:** field by field. A new name, picture, website, public email or linked
    accounts is material; a new bio, town or employer is recorded only.
  - **Other pages:** the text against the preserved copy. Mostly different text, or the person's name gone,
    is material.
  - **Gone:** reported after two misses in a row.
- **A material change:**
  - reopens the finding's second review, with the change as the reason;
  - preserves the page as it is now;
  - alerts the workspace.

  A change is reported once and kept in the finding's history.
- Each finding shows its last re-check (*Still the same*, *Changed since confirmed*, *Gone*).
- API: `POST /api/cases/{id}/subjects/{sid}/recheck`.

### Changed
- **Ready to rely on?** flags findings that are gone. The preserved copy is what remains; without one, it
  suggests Page history.

## [1.167.0] — Ready to rely on?

### Added
- **Ready to rely on?** (case → More): one check of the whole case before a report goes out or it is closed.
  - **Must be cleared:**
    - findings awaiting a second review;
    - findings disputed or overturned but still marked theirs;
    - evidence whose fingerprints no longer match.
  - **A reader should know:**
    - pages never preserved;
    - evidence that changed after a review;
    - findings not shown to be theirs and never reviewed;
    - coverage gaps and sources that didn't answer;
    - likely candidates still to review.

  Each item has a button to fix it: open the review, capture the page (address filled in), or check coverage.
  API: `GET /api/cases/{id}/readiness`.

### Changed
- **Closing a case** that isn't ready shows the check and needs a reason. The reason is kept as a case note,
  recorded in the audit log (`case.close_unready`) and stated in the report. `PATCH /api/cases/{id}` answers
  409 without `close_reason`.
- **Case report**: a *Ready to rely on?* section at the top. The report's audit record says whether the case
  was ready.

## [1.166.0] — A second analyst's review

### Added
- **Second review** for consequential findings. When a finding is marked theirs, Argus says whether it is
  consequential, and why:
  - it is a way to reach the person (an email or phone number);
  - new searches are made from it;
  - something in it contradicts what is known;
  - the challenge found many namesakes;
  - the evidence doesn't show it is theirs.

  A consequential finding waits for a second analyst, and the workspace gets an alert.
  - **Not your own**: whoever marked it can't review it. This is checked by account.
  - **Blind first**: the reviewer gives their verdict (theirs, not theirs, can't tell) and reasons before they
    see the first analyst's.
  - **Disagreement**: a third analyst settles it.
  - **Kept**: each verdict is saved as a case note and recorded on the finding's case item.
  - **Changed since**: a review says when the evidence changed after it.
- **Ask for a review** of any finding marked theirs, and an option to review every finding for a person.
- **Second reviews** (case → More): the case's findings under review, those awaited first.
- API:
  - `GET /api/cases/{id}/reviews`;
  - `GET` and `POST .../candidates/{cid}/review`;
  - `POST .../candidates/{cid}/review/ask`.

### Changed
- **Case report**: findings relied on are listed with their review. Those awaiting review, disputed or
  overturned are listed apart, as not relied on.
- **People tab**: a finding's review state is shown. The first analyst's note is hidden while a review is
  under way.

## [1.165.0] — The next check, ranked by what it could resolve

### Added
- **Next checks** (People tab, on each person): the findings still in question (marked theirs but not shown to be,
  then those to review), each with the checks that could settle it. Each check gives the record to look for, its
  possible outcomes and what each would lead to. The outcome is added to the evidence and the leading
  possibility worked out again, so "settles it", "confirms it" and "overturns it" are calculated. Checks are
  ranked by value (settles it either way, can move it one way, adds little), then by cost (free, one page, one
  web search, a paid lookup, a document). Another article repeating the same details is listed as adding little.
  Each check opens the tool that runs it. API: `GET /api/cases/{id}/subjects/{sid}/next-checks`.
- **It showed this**: records a check's outcome as evidence for the hypotheses in one click.

### Changed
- **Same person?** lists the ranked checks instead of the plain list of what is missing, and its case note
  includes them.

## [1.164.0] — Same person or a namesake?

### Added
- **Same person?** (People tab, on every finding): weighs a finding against three possibilities kept side by
  side:
  - it is the person's;
  - it is a namesake's (someone else with the same name, described if known);
  - it can't be told yet.

  Each piece of evidence is sorted by what it can tell apart:
  - what a namesake could share (the name, town, employer, school, time zone) fits both;
  - what only the person would have (a known email or phone, a link to or from a confirmed account, the same
    photo) supports "theirs" and weakens "a namesake";
  - what differs from them (year of birth, town, time zone, name) supports "a namesake" and weakens "theirs".

  It says which possibility leads and why. It lists what would still tell them apart, most telling first; when
  the employer is shared, that is who held which role there and when, with Check coverage filled in. Analysts
  can add their own evidence with its strength and source. The leading possibility is shown on the finding.
  API: `POST /api/cases/{id}/subjects/{sid}/candidates/{cid}/hypotheses`, plus `.../hypotheses/evidence`.

### Changed
- **Check coverage** can open with the role and organisation filled in.
- **Challenge** keeps its namesake count on the finding, so the weighing can use it.

## [1.163.0] — Checking coverage

### Added
- **Check coverage** (case → More case actions): who held a role at an organisation in a period (a year or a
  day), optionally with the person named so far and the organisation's website. It asks the current web, the
  news, the web dated in the period, and the Internet Archive for the body's site. It shows:
  - each source's coverage (place, kind of records, what it can hold), its answer (answered, no results, did
    not answer, not asked) with why, and the years its dated results span;
  - the results grouped into the accounts they repeat (shared wording, or the same dated event), each dated by
    its earliest copy;
  - the gap: when nothing found is dated in the period, what the evidence starts with;
  - where to look next, the body's own archived records from the period first, then its annual report,
    minutes and the news of the period. Nothing more is fetched until the analyst chooses.

  It is kept as a case note. API: `POST /api/cases/{id}/coverage`.
- **Read a document against a question**: with a coverage question attached, each passage says whether it
  names the person in the role, someone with the same initial and surname, someone else, or nobody, and
  whether it gives a year in the period. `documents/read` takes an optional `question`.

### Fixed
- Results dated with a time (Brave's "2021-03-03T09:00:00") were taken as undated in the time-window search.

## [1.162.0] — A person's name in other scripts and spellings

### Added
- **Name in other languages** (People tab, on each person): works out the other forms of every known name and
  offers them as suggestions. A Cyrillic or Greek name is written in Latin letters by each published system
  (Russian passport, BGN/PCGN, the usual English spelling, official Ukrainian, Greek ELOT 743). A Latin name is
  written in Cyrillic or Arabic only where it can be worked out: a common given name, plus a Slavic surname
  ending for Cyrillic, or every part a common name for Arabic. Other Latin spellings are offered too: spelling
  families (Mohammed and Muhammad), accents and umlauts written out, the old -off ending, and name order. Each
  form is marked standard, likely or possible, and only standard ones are ticked to start with. Accepted forms
  join the known names and are searched; dismissed ones are not offered again.
  API: `POST /api/cases/{id}/subjects/{sid}/name-variants`.

### Changed
- **Names match across scripts and spellings** when findings are scored: `Дмитрий Иванов` is the same name as
  `Dmitry Ivanov`, and `Muhammad Ali` nearly the same as `Mohammed Ali`. Each finding is compared with the
  known name most like the one it shows, not only the first known name.

## [1.161.0] — Challenging a finding

### Added
- **Challenge** (People tab, on every finding not marked "not theirs"): looks for the evidence that would show
  a finding is wrong. It scores the finding again with itself taken out of the known details, so it cannot
  vouch for itself. It looks for conflicts with the known details and with every other confirmed finding
  (town, year of birth, time zone, name, hours of activity), and for impossible dates (an account dated before
  its platform opened, or opened when the person would have been under 13). It flags a thin basis (a name or
  username alone, nothing at all, a guessed address, or reasons already judged not enough for a rejected
  finding). It can count namesakes on the same site with one web search. The answer is Contradicted, Weak
  basis or Holds up, with what was checked and the tests that would settle it. It is kept as a case note and
  shown on the finding. API: `POST /api/cases/{id}/subjects/{sid}/candidates/{cid}/challenge`.

### Fixed
- **Withdraw attribution** is offered for findings confirmed before 1.156.0 too (the server has accepted them
  since 1.157.0, but the button was hidden).

## [1.160.0] — Time-window search, and dates as DD/MM/YYYY

### Added
- **Search a time window** (case → More case actions): what the web or the news said between two dates. Every
  engine that can limit its results to dates is asked, each in its own form: Brave, Google (Serper or SerpApi)
  and DuckDuckGo (SerpApi). Bing and Yandex have no date range and are not asked; the answer says so. Each
  result is dated again from what the engine says of it and marked inside the window, undated or outside it,
  with Read and Capture on each. Give a site to list its pages the Internet Archive copied in the window.
  The results can be kept as a case note. API: `POST /api/cases/{id}/search/window`.

### Changed
- **Dates are DD/MM/YYYY** wherever a person reads or types one: the browser (with MM/YYYY for a month and
  DD/MM/YYYY HH:MM for a moment), case notes written by the director check, citation tracing and document
  reading, case and brand reports, the status page, the evidence inspector and the compliance export header.
  Date fields (director check, remediation due and risk-acceptance dates, the owner console's paid-until)
  take DD/MM/YYYY and refuse dates that don't exist. The API, stored data and file names stay ISO
  (YYYY-MM-DD); endpoints that take a typed date read both forms.
- A citation trace's date facts are shown DD/MM/YYYY, with the ISO date kept in `value`.

## [1.159.0] — Citation tracing

### Added
- **Trace citations** (on each passage in Read a document): follows what a passage cites (footnotes
  resolved to their reference entries in web pages and PDFs, links, web addresses and DOIs) step by step, up
  to three steps back. Each source is preserved as evidence and checked for the passage's names, dates (in
  any common format) and numbers. The trace says whether each source states it, states part (with what is
  missing) or does not. It stops at an original record: a register, court, gazette, legislation or
  government page. Dead links are read from the archived copy the page linked to, or from the Internet
  Archive. The answer and every source checked are kept as a case note. Runs in the background. API:
  `POST /api/cases/{id}/citations/trace`, `GET /api/cases/{id}/citations/{item_id}`.

### Changed
- Read a document records which paragraph each element id is in, so footnotes resolve to their references.

## [1.158.0] — Reading a document

### Added
- **Read a document** (case → More case actions, the **Read** button on evidence, and **Find the passage**
  on pages found by the person search): the passages of a web page or PDF that mention the names or
  identifiers given. Each passage has its place (a PDF's page and outline section, a web page's headings,
  and the paragraph) and a link that opens the document there: `#page=N` for a PDF, the section and a text
  fragment for a web page. It also lists the links the passage cites and the document's own dates. The
  document is preserved as evidence first. **Keep in the case** saves a passage as a note, after checking
  the quote against the preserved copy. Reads and quotes are recorded in the evidence's chain of custody.
  API: `POST /api/cases/{id}/documents/read`, `POST /api/cases/{id}/documents/{capture_id}/passages`.

### Fixed
- Escape in the case research dialogs (Page history, Reverse image search, Director on a date) raised an
  error instead of closing them.

## [1.157.0] — Director on a date

### Added
- **Director on a date** (case → More case actions): was this person a director of this company on a given
  date, for example when a contract was awarded? Give a Find a Tender award notice (it supplies the date
  and the supplier's company number) or a company number and a date. Argus reads every officer, past and
  present, and the officer filings from Companies House, and answers with the dates in post. It shows when
  each appointment or resignation took effect and when it was filed, the sources, and the checks that could
  overturn the answer: a date near the start or end of the appointment, the notice's other dates, a
  different supplier number, late or corrected filings, namesakes, and directors the register does not list.
  The answer is kept as a case note. API: `POST /api/cases/{id}/checks/director`.
- Companies House lookups `officers_all` (up to 100 officers) and `filing_history` (officer filings).

### Fixed
- **Findings confirmed before 1.156.0 can be rejected.** They were refused with a 409 because they had no
  linked case item. Their case items are now found by the finding's value and the person, and turned into
  "Withdrawn attribution" notes. Details learned from them are withdrawn unless another confirmed finding
  supports them. The value itself stays in the known details, since it may have been typed in. Older
  confirmations now also count as support when another finding is withdrawn.

## [1.156.0] — Evidence integrity for person searches

### Changed
- **Confirming a finding records its case evidence in the same transaction.** The case item (and the
  place it states, when that is a new town) is written together with the confirmation, so a confirmation
  never exists without its evidence. Confirming an already confirmed finding does nothing; a rejected one
  must be reopened first.
- **Rejecting a confirmed finding withdraws it properly.** Its case items are kept but turned into notes
  marked "Withdrawn attribution", with who withdrew it and the earlier decision. The details learned from
  it are taken out of the known details, unless another confirmed finding also supports them. Findings
  confirmed before this release have no linked case item, so they cannot be rejected this way: the
  investigator is asked to review their case evidence first.
- **Known emails and phone numbers must match whole.** A finding scores for "shows a known email address"
  or "phone number" only when the full identifier appears in one field, and the field and the exact text
  are shown on the card. Digits scattered across fields or prose no longer count.
- **Source observations.** Each finding keeps a short history of what each source showed (name, company,
  location, year of birth) and when, under "Source observations" on its card. Finding it again adds no score.
- **Dossiers know when they are out of date.** A draft dossier records the evidence it was written from;
  when the evidence changes it is marked stale, and saving a draft written from evidence that changed
  meanwhile is refused. Findings resting only on unconfirmed sources are placed under "likely", and those
  without sources under "review".
- An AI suggestion is refused when its finding changed while being reviewed.

## [1.155.0] — When accounts are active, and the same picture on two sites

### Added
- **Activity hours** (`account_activity`): the hours of the day an account posts at, from its recent public
  activity on Bluesky, Mastodon and GitHub (times only). The person search compares each open account with
  the confirmed accounts' hours (Telegram channels included): the same daily rhythm counts for it, a day
  centred 6 hours or more away counts against it. The activity panel shows the quiet stretch and the time
  zone it roughly suggests; account cards show their busiest and quiet hours.

### Fixed
- **Profile pictures**: a flipped copy of a picture now matches ("the same profile picture, flipped").
- Default pictures that are not a plain colour (Gravatar's silhouette, X/Twitter's default, Mastodon's
  "missing", Reddit's default Snoos, Twitch's) could link strangers who both kept one. They are now
  recognised by address and fingerprint and never matched.
- The person search compared pictures between two accounts on the same site, although the documentation
  said it never did. It now compares them only across sites.

## [1.154.0] — Domains a person registered, their phone number every way it's written, professional registers

### Added
- **Domains a person registered** (`domain_registrations`): WHOIS history searched by the person's email
  addresses and name (Whoxy), finding websites they registered now or years ago, before privacy masking.
  Each is a record candidate with the dates, registrar and registrant details as published. One found by a
  known email address is graded strong; one found by the name is only possible, and the known town comes
  first. Confirming one offers its website, email address and phone number to search. Needs a Whoxy API
  key (owner console, `ARGUS_WHOXY_API_KEY`, or `secrets.whoxyApiKey` in the Helm chart).
- **A deeper phone search**: a known number is searched in each way people write it (`07911 123456`,
  `+44 7911 123456`, `+44 (0)7911 123456`, `(415) 555-2671`...), and on marketplaces, social networks,
  business listings, CVs and in WhatsApp `wa.me` links. At most 11 searches; only pages really showing the
  number are kept. Replaces the single combined search.
- **Professional registers** (`professional_registers`): the US NPI Registry (every US healthcare
  provider, free official API, narrowed to the known town) as record candidates, and the UK registers (FCA,
  Find a Solicitor, SRA, GMC, NMC, HCPC, GDC, GPhC, Architects Register, RICS, ICAEW) through the search
  engines, marked "On a professional register".

## [1.153.0] — Search what confirmed items show, automatically

### Added
- **Search what confirmed items show, automatically**: a person-search option, off by default. When it
  is on, the email addresses, phone numbers, usernames and profiles shown on a candidate you confirm are
  added to the known details and searched straight away, up to five per confirmation. Websites and
  background details (names, town, employer) still wait for a tick. Each is marked "Added
  automatically" in What Argus learned and can be forgotten in one click. The confirmation's audit entry
  records how many were added (`auto_added`).

### Fixed
- The 1.152.0 notes said Have I Been Pwned breaches were "never shown" in a person search. The case's
  Breaches & reused passwords panel (a separate lookup through the breach provider chosen in the owner
  console) already showed them. What 1.152.0 changed is that breaches found by the search itself are now
  candidates. The 1.152.0 notes and the explainer are corrected.

## [1.152.0] — More ways to find a person: Google Lens and Yandex, posts and news, archived pages, breaches

### Added
- **Google Lens and Yandex Images** on a confirmed profile picture, beside TinEye (with a SerpApi or
  Serper key). Pages showing the very same picture are strong candidates. Similar pictures are listed
  after them, marked "Only a similar picture: may be someone else", and score nothing for the picture.
- **News** (`news_mentions`): news articles naming the person, from Brave News and Google News, with the
  known town and employer. Articles naming them come first.
- **Posts**: search dorks for posts naming the person on Instagram, TikTok, X, Threads and YouTube,
  LinkedIn posts and articles, and posts mentioning or tagging a known `@handle`.
- **Archived copies of the pages found** (`page_archive`): every page a person search finds (up to 12)
  is read from the Wayback Machine, so changed and deleted pages still count. The email addresses and
  accounts they named become candidates, and a known address on a page makes it score higher.
- **Breaches in the person search**: each data breach of a known email address is now a record
  candidate (service, date, what was exposed), and each paste that listed the address is a page whose
  archived copy is read, turning up the addresses and accounts beside it.
- Candidate cards show which search engines found them, archived dates with a link to the copy, news
  and paste labels, and a breach's details.

### Fixed
- Have I Been Pwned breaches found by a person search were only in the graph, not candidates. (The
  separate Breaches & reused passwords panel was unaffected.)

## [1.151.0] — Every web search on every search engine: Google, Bing, DuckDuckGo and Yandex beside Brave

### Added
- **More search engines.** Every web search (web mentions, search dorks for a person, profile
  summaries) now asks every search engine with a key set, at once, and merges what they find:
  - **Google**, with a [Serper](https://serper.dev) key (2,500 free searches) or a SerpApi key;
  - **Bing, DuckDuckGo and Yandex**, with a [SerpApi](https://serpapi.com) key (choose which in
    **SerpApi engines**: each costs one SerpApi search).
  Set them in the owner console → Data sources (or `ARGUS_SERPER_API_KEY`, `ARGUS_SERPAPI_API_KEY`,
  `ARGUS_SERPAPI_ENGINES`, or the Helm chart). Each engine is reached through a licensed search API,
  never by loading a search engine's own pages.
- Results are interleaved by rank so no engine crowds out the others; a page several engines found
  appears once, records which engines found it, and person search dorks rank it higher (agreement
  between engines is a sign it's the right page).
- An engine that fails (no credits left, key refused) no longer loses the others' results: its error is
  shown with the scan's other source errors.

## [1.150.0] — Deeper person searches, searching again when something changes, and deleting cases

### Added
- **More search techniques from what is known**: the name together with each known username (pages that
  tie the two together); a long name's short form ("Alan Albino Pathippillil" as "Alan Pathippillil")
  with the town and employer and on LinkedIn; and an email address's own part (`jane.example84@...`)
  looked for as a handle on TikTok, Reddit, GitHub, link-in-bio pages and other sites. Handles in known
  profile links (an Instagram link, say) are searched as usernames too. Up to 18 searches for a name.
- **Delete a case** from the case list (the bin on each case) and from the case header (**Delete**),
  as well as the **More** menu. It still asks first, is recorded in the audit log, and isn't offered for
  a case on legal hold.

### Changed
- **Search from what is known searches again when something changes.** A detail was searched once and
  never again, so adding a key (a new source), a school or an employer, or a new Argus technique, didn't
  search it again: you got "Everything known about this person has already been searched". A detail now
  counts as searched only with the same sources and details; when any change, it is searched again.
- When nothing has changed, the case page asks **Search everything again?** instead of just showing the
  message.

### Fixed
- The open **Last search** panel no longer spills past the right edge of the card (with a horizontal
  scroll bar) while a search runs with long page addresses.

## [1.149.0] — Person searches find more: search dorks, and no searches lost to rate limits

### Added
- **Search dorks for a person** (`person_dorks`). A person search now builds targeted web searches from
  everything known, the way investigators use search operators:
  - the name with **each** known detail on its own: the town, the employer, each past employer and each
    school or college (`"Jane Doe" "Royal Mail"`, `"Jane Doe" "West Herts College"`);
  - pages titled with the name (`intitle:`), LinkedIn profiles and Facebook on their own;
  - link-in-bio pages (Linktree, Beacons, about.me, Carrd...), which list someone's accounts;
  - people and company directories (RocketReach, The Org, ZoomInfo, Crunchbase, 192.com...);
  - school, college and university sites when a school is known;
  - communities (Reddit, Medium, GitHub, SoundCloud, Pinterest...);
  - for each known username: TikTok, Pinterest, Reddit, SoundCloud, Twitch, GitHub, YouTube, Snapchat,
    VSCO, Spotify and Steam, link-in-bio pages, and pages titled with it.
  Every result must really show the name (or handle); those that also name a known detail come first and
  score higher as candidates ("names a known school", "mentions the known town").
- **Brave searches per second** (owner console → Data sources): what your Brave plan allows (1 on the
  free plan).

### Fixed
- **Searches lost to Brave's rate limit.** Brave's free plan allows one search a second, and a person
  search runs several sources at once: Brave refused most of them ("too many requests") and each source
  gave up on its remaining searches, so a search found far less than it should. Searches are now spaced
  out to the plan's rate, and a refused one is waited out and tried again.
- A fresh install (`pip install argus-osint`) answered every request with an error since
  opentelemetry-api 1.46 (released 4 December 2026), which FastAPI's telemetry isn't compatible with
  yet. It is now kept below 1.46. Docker images were not affected (they use the locked versions).
- Schools and past employers were only used to score what was found, never searched; they are now
  searched with the name. The town and employer were searched only together (so only pages naming both
  were found); each is now searched on its own.

## [1.148.0] — A clearer, livelier case workspace

### Changed
- **Case header**: the case's title sits beside a coloured case mark with its status, route, tags and
  restrictions as chips; the purpose, authorisation, who opened it and when are one tidy line with icons;
  the actions and status sit on the right; and a strip counts evidence, entities, notes, scans and
  watched accounts at a glance.
- **Case tabs** are an underlined tab bar with an icon for each (Overview, Timeline, Link chart, Map,
  People, Data, Playbooks, AI analyst), and scroll sideways on a phone.
- **Overview**: each card has an icon and a count; entities show their type with an icon and their
  facts, without internal ids; linked scans show what kind of target they are; empty cards explain
  what goes there.
- **People**: what is known shows as labelled chips with icons, and account links read as
  "LinkedIn · jdoe" (and open the profile) instead of long addresses. The search options are one bar.
  The last search, what Argus learned, the graph, groups, timeline, other people, breaches and the AI
  dossier are sections with an icon and a one-line description that open in place. Each candidate is a
  card with a score dial coloured by how likely it is, what agrees and what conflicts as green and red
  tags, and the Theirs / Not theirs buttons; on a phone the buttons move below.
- **Playbooks**: the playbooks are cards with an icon, and the chosen one is highlighted; its steps are
  numbered, with any key a step needs marked beside it; the form has proper labels.
- **Data**: the file to import is chosen from a drop area showing the formats accepted and, once
  chosen, the file's name; the authorisation shows as a badge; the fields are labelled.
- Icons next to text across the app now sit on the text's centre line instead of riding above it.

## [1.147.0] — Clearer navigation and pages that fit every screen

### Changed
- **Navigation on a wide screen** (1200px and up) is a labelled sidebar grouped as Investigate,
  Monitoring and Risk & compliance, with the Argus name; narrower screens keep the compact rail and
  phones the bottom tabs. The page you're on is announced to screen readers (`aria-current`), and
  "More" lights up only when that page isn't in the rail.
- **The top bar names the page you're on.** An investigation's name and progress show on the
  investigation pages (Overview, Graph, Paths, People) or while a scan runs, not on Cases or Settings.
- **Page headers and actions wrap** instead of being squeezed; dialogs, buttons and segmented controls
  wrap on narrow screens; dialogs fit a phone's screen; form fields use 16px text on phones so the
  browser doesn't zoom in while typing; buttons are at least 40px tall on phones.
- **Every table on every page** (the app and the owner console) scrolls sideways inside its own area
  on a narrow screen instead of widening the page, and that area can be reached and scrolled with the
  keyboard.
- **Cases** lead with "New case"; the home page keeps its section links on phones.

### Added
- A "Skip to page content" button for keyboard users, and the account button names who is signed in.
- The accessibility audit now also fails when a page is wider than the screen at any size, when a
  table isn't in a scrolling region, or when the "More" sheet loses your place.

## [1.146.0] — LinkedIn without SocialFetch, and learning from your own accounts

### Added
- **LinkedIn, X and Facebook profiles without a SocialFetch key** (`profile_snippets`): these networks
  show Argus a sign-in page, so before, a LinkedIn profile given as a known detail gave nothing unless
  SocialFetch was set up. Argus now asks the web search engine (your Brave key, or credits) about that
  exact profile and keeps what its result shows: for LinkedIn the name, headline, current employer,
  education and location. Results for any other profile (a namesake) are never used. At most 5 searches
  per scan; with a SocialFetch key, the whole profile is read instead.
- LinkedIn profiles found by web search get the same details from their result.

### Fixed
- **Learning from the person's own accounts.** A profile given as a known detail was searched, but what
  it showed (town, employer, schools, links to other accounts) was never offered, because it wasn't a
  new candidate. It is now offered as suggestions to tick, marked "your known account", like a
  confirmed account's.

## [1.145.1] — The app loads after an upgrade

### Fixed
- After upgrading, a browser could load the new page with old scripts it had cached, and Argus stopped
  responding (`Cannot read properties of null` in `main.js`). The app's files (`/static/...`) and the
  app page are now sent with `Cache-Control: no-cache`: browsers and CDNs keep them but check every
  time whether they changed, which costs a small `304` when they haven't.
- The case vault's unlock form has a hidden username field, as browsers expect of password forms.

## [1.145.0] — Every data source is set up in the owner console

### Changed
- The owner console's **Data sources** section now also sets what turns some sources on, not only
  their keys: the breach lookup provider (Off, Have I Been Pwned, or a custom provider and its
  address), the dark-web index and paste and leak-forum monitor addresses, the SEC EDGAR contact, and
  the evidence timestamp authority. Each applies from the next scan, with no redeploy. The
  environment variables (`ARGUS_BREACH_PROVIDER`, `ARGUS_BREACH_PROVIDER_URL`,
  `ARGUS_DARKWEB_INDEX_URL`, `ARGUS_PASTE_MONITOR_URL`, `ARGUS_SEC_USER_AGENT`,
  `ARGUS_EVIDENCE_TIMESTAMP_URL`) still work; a value saved in the console wins.
- A hosted server needs only `ARGUS_PUBLIC_URL` and `ARGUS_OWNER_EMAIL` set by hand (plus the database
  password and encryption key Coolify generates).

## [1.144.0] — Scheduled work follows the plan

### Fixed
- On a server that charges for Argus, scheduled work kept running for workspaces whose trial or plan had
  ended, that were closing, or whose plan doesn't include monitoring (Personal). Monitors' scans; account,
  person, breach, fingerprint and brand watches; and scheduled reports now run only while the plan allows
  them. The schedules are kept and start again when it does.
- Creating or changing fingerprint watches, brand watches and person watches now needs a plan with
  monitoring, like the other watches (`403` with `upgrade`). Working on what a watch already found
  (takedowns, opening a case) stays open to every plan.

## [1.143.0] — The status page

### Added
- **A public status page** (`/status`, `/api/status`) on a server that charges for Argus or shows its
  home page: overall status, each component (website and API, scans, sign-in emails, payments) checked
  live, open incidents and those resolved in the last 30 days. Linked from the home page footer.
- **Incidents** posted, updated, resolved and deleted from the owner console's new *Status page* tab
  (`/api/owner/console/incidents`), each audited. Open incidents show as a dismissible banner in Argus.

## [1.142.0] — Welcome and trial emails

### Added
- **Customer emails** on a server that charges for Argus (`ARGUS_CUSTOMER_EMAILS`, on by default, owner
  console Email, Helm `config.customerEmails`): a welcome when someone finishes setting up their account,
  a reminder 3 days before a free trial ends, and a note when it has ended without a plan. Each is sent
  once, checked hourly on one replica.
- Every email Argus sends has `Reply-To: ARGUS_SUPPORT_EMAIL` when that is set.

## [1.141.0] — VAT and sales tax with Stripe Tax

### Added
- **Stripe Tax** (`ARGUS_STRIPE_TAX`, owner console Payments, Helm `config.stripeTax`): checkout adds
  VAT or sales tax from the billing address, requires the address, and takes VAT and tax numbers.
- A business's address and VAT number from *Billing details* are filled in on its Stripe customer before
  its first payment (`gb_vat`, `eu_vat`, `ch_vat`, `no_vat`, `au_abn`).
- Prices show "plus tax" or "tax included" from the Stripe price's tax behaviour (`price.tax`).

## [1.140.0] — Your data: export and closing a workspace

### Added
- **Download everything** (Settings → *Your data*, `GET /api/workspace-data/export`): every record in
  the workspace as readable JSON Lines, its evidence files, its members and a manifest, in one zip.
  Secrets are left out. Works whatever the plan, also while a workspace is closing.
- **Close this workspace** (`POST /api/workspace-data/close`): the paying customer cancels their
  subscription at once; the workspace is read-only, and after `ARGUS_CLOSURE_GRACE_DAYS` (default 14,
  owner console and Helm `config.closureGraceDays`) everything in it is deleted, with the accounts of
  people in no other workspace. It can be reopened until then. Blocked by legal holds.
- **Delete your account** (`POST /api/account/delete`) for people in someone else's workspace.

### Changed
- The legal documents (Terms, Privacy, Data Processing Agreement, Refunds, Subprocessors) describe the
  hosted service instead of the desktop app: cases are stored on the server, how to export them and
  close a workspace, and what is kept (audit log, billing records). Credit packs are gone from them.

### Upgrading
- Migration `0049` adds three columns to `workspaces`.
- The legal documents now promise deleted data leaves backups within 35 days: keep backups no longer.

## [1.139.0] — Billing is hosted billing

### Removed
- **The desktop app's account service**: licences, desktop sign-up and sign-in, Argus Connect lookups
  and AI requests (`/api/connect/*`), desktop team plans and invitations (`/api/teams/*`, `/join-team`),
  desktop account emails and password resets (`/reset-password`), and their privacy endpoints.
- The Bring-your-own-keys plan and credit packs for sale; the Computers column and sign-out on the
  Business page.
- Settings `ARGUS_ACCOUNT_SERVICE_ENABLED`, `ARGUS_ACCOUNT_SIGNUP_ENABLED`, `ARGUS_LICENCE_OFFLINE_DAYS`,
  `ARGUS_STRIPE_PRICE_BYOK`, `ARGUS_STRIPE_CREDIT_PACKS`, `ARGUS_BILLING_RETURN_URL`,
  `ARGUS_ACCOUNT_EMAILS_ENABLED` (ignored if still set).

### Changed
- The Business page, billing account administration, the owner's payment alerts and the legal
  documents' health check follow *Charge for Argus on this server* (`ARGUS_HOSTED_PLANS`).
- Stripe's webhook answers only on a server that charges for Argus.

### Fixed
- The legal pages the public home page links to (Terms, Privacy, Acceptable use) no longer answer
  "not found" on a server that charges for Argus or has sign-up open.

### Upgrading
- A server without `ARGUS_ENCRYPTION_KEY` keeps `ARGUS_LICENCE_SIGNING_KEY` only to read owner console
  secrets saved with it. Setting up a new owner needs an encryption key.

## [1.138.0] — One edition: Argus is a server

### Removed
- **The desktop app (Argus Personal)**: the installers, their build workflow, `argus --personal`, the
  licence check on each computer, signing in to Personal, its saved API keys, and its lookups and AI
  requests through Argus Connect. Argus runs as a server; the hosted service (sign-up, plans, Stripe,
  credits) covers one person paying for their own Argus.
- Setting up backups and restoring them from the browser (desktop only). A server sets backups in its
  configuration and restores with `argus backup restore`; Settings still shows their health, backs up
  now, tests a restore and checks a file.
- The owner console's **Desktop app** tab, and `argus --generate-licence-keys`.

### Changed
- Premium sources and the AI analyst use only the server's own keys (owner console → Data sources and
  AI analyst). A missing key says where to set it.
- The read-only banner links to Plan and billing.

### Upgrading
- Nothing to do. `ARGUS_EDITION`, `ARGUS_ACCOUNT_SERVER_URL`, `ARGUS_LICENCE_PUBLIC_KEY` and the desktop
  version settings are ignored if still set.

## [1.137.0] — A simpler left rail

### Changed
- **The left rail shows six everyday pages** (Overview, Cases, Graph, People, Monitor, Exposure),
  Settings and **More**, instead of fourteen pages in three groups. More opens every page, grouped,
  as on phones. The page you are on joins the rail while you are there. A count on a page behind
  More (such as urgent attack paths) shows on More. Keyboard shortcuts and Ctrl K are unchanged.

### Added
- The accessibility audit also scans the desktop More sheet.

### Fixed
- A JARM test could fail at random when the random key share happened to contain the bytes it
  searched for. It now reads the ClientHello's extensions one by one.

## [1.136.0] — The AI model, and what AI costs

### Changed
- **The AI analyst is pinned to Claude Opus 5.5.** It no longer switches by itself to whichever Opus
  is newest, so results and cost only change when you choose. Owner console → **AI analyst** has:
  the model; a separate model for reading accounts and documents (whose quotes Argus checks); how
  hard it thinks; credits per request; and the Claude key, moved here from Data sources.
- Plan cards say *AI analyst credits a month*, which is what the credits buy on a hosted server.

### Added
- **AI requests use the workspace's credits** on a server that charges for Argus: brief 10, entities
  10, report 20, dossier 10, reading an account 5, plus 2 per 50,000 characters beyond the first
  50,000. The price and the credits left are shown before sending. Failed requests are refunded.
  When credits run out the request is refused (402) and nothing is sent. The owner's own workspaces
  are never charged. Settings → Plan and billing shows the credits left.
- **AI usage** in the owner console: this month's requests, tokens, estimated cost at list prices,
  the credits charged, and the cost per credit charged next to what a credit earns on each plan.
  Every request is recorded (`ai_usage`, migration 0048).

### Fixed
- On a hosted server, customers' AI requests ran on the owner's Claude key without using any credits,
  so their cost had no limit.
- The owner console no longer scrolls sideways on a phone; wide tables scroll inside their card.

## [1.135.0] — Learning from confirmed sources

### Added
- **Jobs and schools.** A confirmed LinkedIn profile suggests the person's past employers and their
  schools and universities. These are new known details, which you can also enter by hand. A
  candidate that names one scores higher. They are never searched on their own.
- **Read with Claude** on a confirmed account: Claude lists what the account states about the person
  (names, town, jobs, schools, websites, accounts, usernames, public contact details). Every fact must
  quote the account word for word, and Argus drops any that don't. What remains is suggested, labelled
  *Read by Claude*, for you to tick. Facts about other people and sensitive subjects are left out.
  Uses your Claude key or 5 Argus Connect credits. Audited.
- **What Argus learned**, on the person's card: every detail added from a confirmed account, how it
  was found (Argus's rules, Claude, or on confirming), why, from which account, by whom and when.
  **Forget** takes one back out of the known details and rescores; it is not suggested again. Audited.

### Fixed
- Editing a person's known details no longer drops the profile pictures learned from confirmed
  accounts.

## [1.134.0] — Simpler Settings and owner console

### Changed
- **Settings shows one group at a time**: Your account, Plan and billing, Workspace, Data and evidence,
  Access and integrations, chosen from the side list (buttons on phones). "Find a setting" still
  searches every group. Links into Settings (the command palette, "Settings → Plan and billing")
  open the right group.
- *Your access* shows the role in this workspace in words; the server version and database are only
  shown to server administrators.
- **The owner console hides what only Argus Personal's account service uses** (desktop app installer,
  bring-your-own-keys price, credit packs, licence offline days, the "Computers" column, the trial and
  bring-your-own-keys rows in Plans) on servers that don't run it. Nothing is removed: turning on
  `ARGUS_ACCOUNT_SERVICE_ENABLED` shows them again.

## [1.133.0] — A public home page; settings in the owner console; adding people

### Added
- **Public home page** at `/` for visitors who aren't signed in, when sign-up is open or plans are
  charged: what Argus does, how it works, prices (live from the plans and Stripe), the free trial,
  questions, Sign in and Get started. Light and dark, phone-friendly, no third-party scripts. Owner
  console → Accounts and trials: turn it off or change its headline. Public data: `GET /api/pricing`.
- **Business: add or remove people any time** (Settings → Plan and billing → *People paid for*).
  Added people are invoiced at once for the rest of the month (nothing changes if the payment fails);
  removed ones are credited. `POST /api/plan/seats`.
- **Owner console → Data sources (API keys)** now also takes Shodan, VirusTotal, Censys (token and
  organisation), Cert Spotter, HackerTarget, OpenCelliD and the breach, dark-web and paste providers'
  keys. Used from the next scan, no restart.

### Changed
- The Coolify compose file keeps only what's needed to start (database, address, encryption key,
  owner email, admin key, metrics token). Everything else is set in the owner console, encrypted.
- Changing plan while subscribed changes the existing Stripe subscription instead of opening a new
  checkout, so nobody is billed twice.

### Fixed
- Several invitations out at once could fill a workspace past its paid seats: seats are now counted
  again when an invitation is accepted.

### Upgrade notes
- **Coolify:** if you set email, sign-up, Google/Microsoft, Stripe or data-source variables in
  Coolify, enter them in the owner console before or right after upgrading (the new compose file no
  longer passes them to Argus), or add them back to its `environment:` list.

## [1.132.0] — Your details, plans and billing

### Added
- **Your details, for every new account** (email, Google or Microsoft): names, and whether the account
  is for the person or a business (business name, address, optional tax number). Asked once, after
  the authenticator. A business's workspace takes its name.
- **Charge for Argus on this server** (`ARGUS_HOSTED_PLANS`, off by default): each signed-up workspace
  chooses a plan after sign-up: a free trial (once per email), or Personal, Professional or Business
  through Stripe. *Decide later* is allowed.
- What a plan allows is enforced on the server: no plan, nothing new starts (402); an ended plan is
  read-only but export and delete always work (402); features a plan lacks answer 403 with the plans
  that include them. Personal and Professional are for one person; Business is per seat.
- **Settings → Plan and billing:** plan, status, dates, seats, change plan, Stripe's customer portal,
  and billing details.
- **Workspace invitations by email**: adding someone without an account emails them an invitation;
  they can sign up even when sign-up is closed, and join that workspace instead of getting their own.
- Owner console: a *Price a month* column in Plans, and the currency of shown prices.
- `docs/explained/132-plans-and-billing.md`; Stripe set-up in `docs/hosting/oracle-coolify.md`.

### Upgrade notes
- Database migration `0047` adds `users.details_at` and the `workspace_billing` table.
- Accounts made before this version are asked for their details once, at their next sign-in.
- Workspaces that already exist, the owner's workspaces and ones created by an administrator are never
  charged.

## [1.131.1] — The sign-in page no longer mentions an owner

### Fixed
- **The sign-in page showed "Create the owner's account" to every visitor** until the owner claimed it,
  telling them this server has an owner and an owner console.
  - The form is now only at `/?setup`, which the sign-in page doesn't link to.
  - `/api/auth/config` no longer says whether the owner's account exists.
  - Signing up with the owner's email (form or Google/Microsoft) gets the same answer as any email that
    already has an account.

## [1.131.0] — Continue with Google and Microsoft

### Added
- **Continue with Google** and **Continue with Microsoft** on the sign-in and sign-up pages, for Argus
  accounts. The authenticator code is still asked for afterwards. Set them up in the owner console
  (Accounts and trials) or with `ARGUS_GOOGLE_CLIENT_ID`/`_SECRET` and
  `ARGUS_MICROSOFT_CLIENT_ID`/`_SECRET`. Microsoft covers personal, work and school accounts.
- With sign-up open, a first Google or Microsoft sign-in creates the account (names from the provider)
  and its workspace. No email server is needed when the provider has verified the address.
- **Settings → Your account → Sign in with:** link or remove Google and Microsoft; set a password on
  an account made with a button.
- Step-by-step set-up for both in `docs/hosting/oracle-coolify.md`.

### Security
- A sign-in opens an existing account only through a stable provider id, or an email the provider
  verified. Microsoft work and school addresses count only with `xms_edov`, which blocks nOAuth-style
  takeovers.
- Microsoft's multi-tenant tokens must carry their own tenant in the issuer.
- Linking from Settings needs a fresh code and must finish in the same signed-in browser, so a link
  can't be forced on someone.
- A login started for one button can't finish at another, or at the organisation's single sign-on.
- The last way to sign in can't be removed.
- The owner's email can't be claimed with a button.

### Upgrade notes
- Database migration `0046` adds `user_identities` and `oidc_logins.provider`.

## [1.130.0] — Argus accounts with an authenticator app

### Added
- **Argus accounts.** Sign in with an email, a password and a 6-digit code from an authenticator app.
  The authenticator is **required for every account**. Sign-up shows the QR code and ten recovery codes
  (copy or download; they must be confirmed as saved).
- **Sign-up** (`ARGUS_PUBLIC_SIGNUP`, off by default; also in the owner console): first and last name,
  email confirmed with an emailed code (needs `ARGUS_SMTP_HOST`), and a workspace of their own.
- **The owner's account.** "Owner? Create your account" on the sign-in page, with an administrator key of
  the server as proof, once. An authenticator and recovery codes set up for the old owner-console
  sign-in carry over.
- **Settings → Your account:** first, last and preferred name; change password; new recovery codes and
  how many are left. The top bar shows the preferred or first name.
- **Forgot your password?**: a link by email, valid one hour; it ends every session and keeps the
  authenticator.
- `argus --reset-authenticator EMAIL` for a lost phone and lost recovery codes.

### Changed
- **The owner console opens from the owner's account with no second sign-in.** Changing a setting still
  asks for a fresh code.
- **Single sign-on also asks for the authenticator code** (`ARGUS_MFA_FOR_SINGLE_SIGN_ON`, default `true`).
- **Browsers no longer sign in with API keys** once accounts are on (owner email set, or public sign-up).
  API keys remain for automation. Without an owner email the sign-in page is unchanged.

### Security
- Five wrong passwords lock an account for 15 minutes and email its holder; per-address rate limits on
  sign-in, sign-up and emails; the same answer and timing for unknown emails.
- Codes are single-use; recovery codes work once and their use is emailed.
- A half-finished sign-in can only take the next step; everything else answers 401.
- Changing the password or making new recovery codes asks for a fresh code.
- Authenticator secrets are encrypted with the server's encryption key; passwords are hashed with scrypt.

### Upgrade notes
- Database migration `0045` adds account columns (run `migrate` as usual).
- Set `ARGUS_OWNER_EMAIL`, then claim the owner's account on the sign-in page with your admin API key.

## [1.129.0] — One New button, a hidden owner console, removable demo

### Added
- **One New button** (top right) for everything that starts work: investigate a domain or IP, investigate
  a person, new case, watch a term on the dark web, watch a domain for exposure.
- **Account menu** (your name, top right): Settings, Owner console (platform admins), keyboard shortcuts,
  Sign out. It used to sign you out on a single click.
- The top bar shows **your first name** when single sign-on provides it. The owner's session shows the
  owner's email instead of "owner".
- **Remove demo data.** A banner marks the fictional demo wherever it shows. Admins can remove it: its
  investigations, ratings and made-up exposure go, and real data is untouched (`GET`/`DELETE /api/demo`).
- **Delete case**, in the case page's new **More** menu.
- The owner console's Data sources take the **GitHub token** and **Have I Been Pwned** key.

### Changed
- **The owner console is hidden.**
  - `/admin` redirects to the home page.
  - `/owner` opens only from the account menu, for a signed-in platform administrator, through a
    15-minute signed cookie. Anyone else is redirected home.
  - Every `/api/owner/...` call answers 404 without that cookie or an owner session.
  - Password and authenticator code are still required.
- **Case pages:** three everyday actions plus **More**, instead of nine buttons. The Cases page's own
  "Investigate a person" and "New case" buttons appear only while there are no cases.
- The accessibility audit (axe, WCAG 2.1 AA) also checks the New and account menus.

### Fixed
- Deleting an investigation left its security rating behind: the scan still showed under Security ratings.
- **The infrastructure scanner accepted profile links**, scanned them as usernames and gave them a
  security rating. It now:
  - scans a website's address as its domain;
  - refuses page and profile links, pointing to Investigate a person;
  - rates domains and IPs only.

## [1.128.1] — Fonts in the installed app

### Fixed
- **The interface's fonts were missing from every installed copy and container image.** The package
  included `web/vendor/*` but not the `web/vendor/fonts/` folder inside it. Browsers logged 404s for
  `fonts.css` and the font files, and the interface fell back to system fonts. Local runs and tests read
  the source tree, so nothing noticed. The fonts are now packaged, and a new test fails if any file the
  app needs at run time is left out of the package.

### Changed
- The Coolify template (`deploy/coolify/docker-compose.yml`) can enable "Continue with Google" (or any
  OpenID Connect provider) from Coolify's Environment Variables. It defaults to refusing everyone not
  listed as an admin. The guide covers Google sign-in, and why shared free domains can't get HTTPS
  certificates (Let's Encrypt's 50-a-week limit per registered domain).

## [1.128.0] — ARM images and free hosting on Oracle Cloud + Coolify

### Added
- **ARM64 images.** Releases publish `ghcr.io/alanalbino2008/argus` for both `linux/amd64` and
  `linux/arm64`: Oracle Cloud's free Ampere VMs, AWS Graviton, Raspberry Pi 4/5. Every dependency
  installs from a ready-made ARM build, with nothing compiled. A new CI job builds the ARM image and
  runs it to a healthy status on every push.
- **`deploy/coolify/docker-compose.yml`:** Argus, a one-off migration step and PostgreSQL for Coolify
  or any single server behind a reverse proxy.
  - It runs in production mode, read-only and without capabilities.
  - It trusts `X-Forwarded-For` only from the server's private Docker network.
  - It publishes no port.
  - Coolify generates and keeps the database password and encryption key.
  - Tested end to end: the migration ran, Argus became healthy on PostgreSQL, and the preflight passed.
- **Guide: `docs/hosting/oracle-coolify.md`.** Host Argus for free on Oracle Cloud's Always Free tier
  with Coolify, from account to first sign-in: the VM, both firewalls, Coolify, a domain, the
  deployment, the admin key, backups and updates.

### Fixed
- **An empty secret setting was treated as a secret.** Templates write `KEY=${KEY:-}`. With
  `ARGUS_METRICS_TOKEN` empty, the token was the empty string rather than unset. Every one of the 29
  optional secret settings (API keys, tokens, passwords) now treats an empty value as unset.

## [1.127.1] — Documentation refresh; uploads through load balancers

### Fixed
- **Evidence uploads failed behind the bundled load balancers.** The Compose cluster's nginx refused
  bodies over 1 MB (`client_max_body_size 1m`), and so does ingress-nginx by default, while Argus
  accepts evidence up to 25 MB. nginx now allows 26 MB, and the Helm ingress sets
  `nginx.ingress.kubernetes.io/proxy-body-size: 26m`. A test keeps both above the upload limit.

### Added
- **Release from the browser:** *Actions → Release → Run workflow* on `main`, with the version. The
  workflow checks the version matches, refuses an existing tag, and creates the tag on the commit it
  tested. Pushing a tag still works.

### Documentation
- **README:**
  - the complete table of all 57 collector modules, generated from the code;
  - current capabilities: one-box person investigation, breach/dark-web/ransomware intelligence,
    cases and evidence, teams in production;
  - the current security model (sign-in, lockouts, trusted proxies, preflight, supply chain) and
    security settings;
  - usage that matches today's interface;
  - the CI pipeline as it is now (1,400+ tests, PostgreSQL, Kubernetes, accessibility, image checks).
- **ARCHITECTURE.md** rewritten to describe the current system:
  - API, middleware and authentication;
  - the engine and the 57 modules;
  - background workers;
  - multi-replica coordination without a broker;
  - tenancy;
  - the security architecture.
- **docs/API.md:**
  - investigate a person;
  - dark-web term watches;
  - the ransomware hub;
  - status codes, including 413, 423 and the key-guessing 429;
  - health and metrics access;
  - a map of the remaining API areas.
- **CONTRIBUTING.md:** re-locking dependencies, the PostgreSQL test run, and the full release
  pipeline (signing, SBOM, Helm chart).
- **SECURITY.md:** the latest audit, running securely (preflight) and verifying releases.
- **DEPLOYMENT.md:** trusted proxies, production mode and request-size limits.
- **docs/explained/README.md:** an index of all 124 design notes.

## [1.127.0] — Production readiness

### Added
- **Production preflight.** With `ARGUS_ENVIRONMENT=production` (now the default in the container image
  and the Helm chart), the server refuses to start while any of these is true, and the log names the
  fix:
  - authentication is off;
  - `FORWARDED_ALLOW_IPS="*"`;
  - replicas share no encryption key;
  - the public URL is plain HTTP;
  - CORS allows `*`.

  Advice (SQLite, text logs, no SMTP or metrics token) is logged as a warning. `argus --preflight` runs
  the checks on demand and exits with 1 on errors. Set it in Helm with `config.environment`.
- **Go-live checklist**: `docs/PRODUCTION.md`.

### Changed
- **Reproducible, verified images.**
  - Dependencies are installed from `requirements.lock`: exact versions, with SHA-256 hashes checked by
    `--require-hashes`.
  - The base image is pinned by digest.
  - pip is removed from the runtime image.
  - The single-node image keeps its encryption key on the data volume (`ARGUS_ENCRYPTION_KEY_FILE`).
- Compose cluster: `ARGUS_ENCRYPTION_KEY` is now required, as `POSTGRES_PASSWORD` already was.
- CI:
  - audits the locked versions;
  - fails on a stale lock;
  - runs the image read-only without capabilities;
  - checks that it holds no package installer;
  - checks that an unsafe configuration is refused.

### Fixed
- The CI check "image contains no secrets, source tree or git history" could never fail: with
  `pipefail`, `! docker run … | grep` took its result from `docker run`. It now tests the captured
  listing.

## [1.126.0] — Security audit and hardening

### Security
- **Forged client IPs:** the container and Helm chart no longer trust `X-Forwarded-For` from every peer
  (`--forwarded-allow-ips "*"`). Before, any client could pass a key's network allow-list and every
  per-address rate limit and lockout, and could write false addresses into the audit log. Trusted proxies
  are now explicit: `FORWARDED_ALLOW_IPS` (container default: loopback), Helm `config.trustedProxies`,
  and the private network in cluster compose.
- **Open redirect:** the post-sign-in return path rejected `//host` but not `/<TAB>/host`. Browsers strip
  the tab, so the user was redirected to another site. Control characters, whitespace and anything with
  a scheme or host are now refused.
- **Request size limit:** bodies over `ARGUS_MAX_REQUEST_KB` (default 4 MB) get 413 before they are
  read. Uploads get the evidence limit plus 1 MB. Streamed bodies are cut off at the limit. Before, one
  anonymous 64 MB request added about 200 MB to server memory.
- **API-key guessing lockout:** after 30 wrong keys in 5 minutes, that address gets 429. During the
  lockout every key it sends is refused, including a correct one.
- **Less disclosure:** anonymous `/api/health` no longer returns the version, database type or scan
  count. With no token, `/metrics` answers only loopback, private networks or a signed-in admin. The
  `server` header is gone. `ARGUS_API_DOCS_ENABLED=false` hides `/docs` and `/openapi.json`.
- **Development mode** (`ARGUS_AUTH_ENABLED=false`) serves only loopback and private networks.

See `docs/explained/128-security-audit.md` for the full audit, including what was tested and held up.

## [1.125.0] — Command palette, WCAG 2.1 AA, navigable Settings

### Added
- **Command palette** (Ctrl K / ⌘K, or **Search…** in the top bar): jump to any page, recent investigation,
  case or setting, or run an action (new investigation, investigate a person, watch a term, watch a domain,
  guided scan, theme, shortcuts). Forgiving matching (abbreviations work); keyboard- and screen-reader-friendly.
- **Settings index**: a sticky, grouped "On this page" index with scroll-spy, and a **Find a setting** filter;
  chips on phones. Every section is reachable from the palette.
- **Accessibility CI job**: axe-core checks every page (light, dark, phone, palette, menus — 47 states) against
  WCAG 2.1 A + AA and fails the build on any violation (`tests/test_accessibility.py`, `tests/a11y/axe_audit.mjs`).

### Fixed (accessibility — all 47 states now pass with zero violations)
- Text contrast: muted text raised to 4.8:1 in both themes; severity colours gain text and solid shades so
  pills, figures, banners and badges all meet AA (were as low as 2.1:1).
- Filter toggles announced as pressed/unpressed buttons instead of broken tabs; named progress bar; the graph
  side panel is keyboard-scrollable.

## [1.124.0] — UI/UX pass: navigation, orientation, accessibility

### Changed
- **Grouped sidebar** — Investigate / Watch / Act — that fits a 900px-tall screen (and scrolls rather than
  clipping on shorter ones).
- **Phones:** four everyday tabs (Overview, Cases, Monitor, Exposure) and **More**, a sheet with every page,
  replacing a sixteen-item strip that scrolled sideways and hid where you were.
- The **top bar names the current page** instead of "No investigation open" everywhere; each browser tab
  gets its own title. Ransomware has a keyboard shortcut (A).
- Graph, Attack paths and People, with no investigation open, offer the **three most recent investigations**
  one click away instead of a dead end.

### Fixed
- Accessible names and labels for every control and field the audit flagged; one heading per page.
- Icons in buttons inside empty states rendered at 36px and half-transparent across the app.
- Security ratings on phones: grade cards no longer crushed, portfolio table scrolls.
- Graph seed nodes now render bold (an invalid font weight was ignored).

### Tests
- `tests/test_web_modules.py`: every browser module parses as an ES module and every imported name is
  exported (either mistake blanks the whole app); sidebar, page sections and titles stay in agreement.

## [1.123.1] — Correctness review (whole-repository bug sweep)

### Fixed
- **Exposure alerts for watched terms** were worded as supplier alerts; they now name the watched term.
- **Privacy:** an email-address selector appeared in clear in alerts (which leave Argus for Slack, Teams,
  email and SIEMs); addresses are now masked everywhere in an alert.
- **Alert spam:** a dark-web listing was re-announced as new on every re-crawl (its identity included the
  index's last-seen date); identity is now the onion / paste link.
- **CSV injection:** six exports (exposure, compliance, remediation, suppliers, graph, evidence-bundle
  timeline) wrote attacker-influenced text raw, so a value like `=HYPERLINK(…)` could run as a formula in a
  spreadsheet. All now use one spreadsheet-safe writer (`argus/core/csvsafe.py`).
- The **exposure export** dropped the link of dark-web and paste findings; a Reference column carries it.
- **One-box investigate** no longer orphans (or, on retry, duplicates) a case when the search cannot start;
  the case is returned with the reason.
- **Ransomware hub:** new-group detection no longer flags every group on the first view, and a new group
  stays visible to every viewer for a week (per-group first-seen dates).
- A failing or odd **Have I Been Pwned** reply no longer fails a person's whole breach look-up.
- The in-memory **rate limiter** no longer grows without bound on public endpoints.
- **Selector watches** are unique regardless of case/spacing (no doubled alerts).
- **Software end-of-life** dates from the external feed are parsed tolerantly (no crash; Python 3.10-safe).
- mypy now reports no issues (three long-standing annotations added).

## [1.123.0] — Ransomware intelligence hub

### Added
- A new **Ransomware** page: the leak-site landscape from the public research feed at a glance — posts in
  the last 7/30 days, a 14-day activity chart, the busiest groups, sectors and countries (click to
  filter), and the recent victims, filterable by group/sector/country or a free-text search.
- **New-group detection**: group names not seen before are called out at the top (a new name usually
  marks a new operation or a rebrand); the seen-set is kept in the state store so each is flagged once.
- `GET /api/ransomware` behind it, and `recent_victims()` / `groups()` on the feed client (cached).

### Unchanged by design
- Argus still never visits a leak site — the hub reads only the research feed, and handles metadata only
  (victim, group, date, sector, country), never stolen files. Off when the feed is not configured.
- The hub is for situational awareness; to be *alerted* about a specific victim, use a domain, supplier
  or selector watch, which raise alerts as before.

## [1.122.0] — Infostealer intelligence

### Added
- **Infostealer infections** on a person: a breach look-up now reads infostealer logs for the subject's
  emails and shows the **sites their captured credentials unlock** — accounts you may not have known
  about — with the stealer family and the latest infection date. Metadata only; no plaintext is stored.
- Stealer-aware provider parsing: a custom-provider record that names a captured site and a stealer/
  malware family (or comes from a stealer dataset) is recognised, and its site, family, computer name and
  infection date are kept (`argus/intel/breaches.py`). Have I Been Pwned's `stealerlogsbyemail` is read
  for an email where the plan includes it.
- **Email selector watches** also check infostealer logs, raising a critical finding that lists the
  unlocked sites, wired into the existing exposure alerting, triage and export.

### Unchanged by design
- Plaintext passwords are still dropped on read (masked + one-way hash only); Argus never buys, opens or
  mirrors stealer logs — it reads them only through the configured provider, server-side.

## [1.121.0] — Dark-web selector watches

### Added
- **Watch a term** on the Exposure page: monitor any selector — a brand, a product codename, an
  executive's address, a username, a card BIN — not just a domain you own. Each check queries the
  ransomware leak feeds plus (when a provider is configured) a dark-web index and paste/leak-forum
  sources, raising findings scored, triaged, alerted and exported through the existing exposure engine.
- Two new finding kinds: **dark-web index mentions** (`darkweb_mention`) and **paste/leak-forum posts**
  (`paste_leak`), scored conservatively (a bare mention is low; leak-looking or recent raises it) and
  flagged "looks like a leak: verify".
- `POST /api/exposure/selectors`; two new provider settings, `ARGUS_DARKWEB_INDEX_URL` and
  `ARGUS_PASTE_MONITOR_URL` (both off by default), and `ARGUS_DARKWEB_LOOKUPS_MAX`.

### Unchanged by design
- Argus still **never opens an onion service**: the dark-web source reads only a clearnet index of onion
  titles and snippets, preserving the reference without downloading criminal content, and needs no Tor
  route. Both new sources go through the existing SSRF guard and are capped.

## [1.120.0] — One-box investigate

### Added
- **Investigate a person** button on the Cases page: paste one detail — a name, username, email, phone,
  website or profile link — and Argus opens a case, adds the person with that detail, and starts a full
  search from it in a single step, landing you on the People tab to confirm candidates.
- `POST /api/investigate` behind it, which reads what kind of identifier you typed and files it under the
  right known-detail field. Rate-limited to 10 a minute.

### Unchanged by design
- The one box keeps the full discipline of a hand-built case: the purpose is still required, the legal
  authorisation too where the instance requires it, every step is audited (`via: investigate`), and the
  search uses the same safety route and rate limits.

## [1.119.2] — Hardening review, part 2 (fetches and limits)

### Security
- Confirmed the new outbound fetchers (documents, archived pages, custom breach provider, OpenCellID) all
  go through Argus's SSRF guard, which blocks private/loopback/link-local hosts including on redirects.
- **Rate limits** on the endpoints that trigger external look-ups or are sensitive: breach look-ups
  (10/min), password reveals (6 per 5 min), data imports (12/min), cell look-ups (4/min).

## [1.119.1] — Hardening the untrusted-file readers

### Security
- **XLSX**: a crafted cell reference can no longer force a huge row (column cap); a non-numeric shared-string
  index is treated as empty instead of raising.
- **ZIP-based formats (XLSX, UFDR, DOCX)**: member reads are bounded on the decompressed stream, so an
  archive that understates a member's size cannot smuggle a decompression bomb past the check.
- **PDFs**: over-long lines are skipped before the statement pattern runs (regex-backtracking DoS guard);
  content-stream decompression is bounded in total.
- **WARC evidence**: captured response headers are stripped of CR/LF, so a hostile site's header cannot
  inject lines or forge a record boundary in the evidence file.

## [1.119.0] — Breach intelligence (no plaintext stored)

### Added
- **Breaches on the People tab**: a person's emails, usernames and phones are looked up in data breaches
  (`POST/GET .../subjects/{id}/breaches`). Argus keeps only the breach, the identifier, a **masked** password
  and a **SHA-256** — never plaintext.
- **Password-reuse correlation**: a candidate that reuses a breached password with a known account gains a
  strong agreement in its score; reuse groups are shown, and breaches join the person's timeline.
- **Providers** (`ARGUS_BREACH_PROVIDER`): `hibp` (breach metadata), or `custom` (DeHashed/LeakCheck shape,
  enabling the hash and reveal). Server-side, through the case route, off by default.
- **Gated plaintext reveal** (`.../breaches/reveal`): only with a custom provider, the case's recorded legal
  authorisation, a logged reason, two-person approval (`breach.reveal`), and an audit entry; re-fetched live,
  never stored, never in bulk or in the dossier/report.

### Security
- Plaintext passwords are never persisted. Argus never tests credentials or signs in anywhere.

## [1.118.0] — Closing the gaps

### Added
- **Imported data on the case timeline** (first and last appearance of every known number, address or
  counterparty) and **in a person's graph** (their known numbers as they appear in imports).
- **Mobile cells on the map**: cells given as MCC-MNC-LAC-CI in imported call records are placed as approximate
  areas from OpenCellID (`ARGUS_OPENCELLID_API_KEY`), through the case's route; audited.
- **PDF bank statements** (with text) are imported; each transaction is marked to check against the original.
- **Analytics IDs** on candidates' websites (`site_trackers`, from archived home pages): accounts whose websites
  share an ID are grouped, and score higher with a confirmed account.
- **Preserve likely candidates' pages** after each search (per person option, up to 10, off by default).
- Opening a person's graph, timeline, connected people, groups and dossier is audited.

## [1.117.0] — One timeline and the map; data imports

### Added
- **One timeline**: people's confirmed online lives join the case timeline (labelled *Person*), its CSV export
  and its report, keeping each entry's precision.
- **Activity patterns**: a person's posting and account-creation hours (UTC) with the busiest highlighted, and
  **gaps** of a year or more between dated findings (`activity` in `GET .../subjects/{id}/timeline`).
- **People on the map**: known towns, towns learned from confirmed accounts and the locations they give become
  places to look up on the case map (town level only).
- **Data imports** (Data tab, `POST /api/cases/{case}/imports`): call detail records, bank or payment
  statements, contact lists (CSV, XLSX; XRY exports) and Cellebrite UFDR extractions. Kept as fingerprinted
  evidence with their records; cross-referenced with the numbers, addresses, accounts and names already in the
  case; most frequent parties, totals and hours. Needs the case's legal authorisation; imports and readings are
  audited.

## [1.115.0] — Capture and audit; a person's graph and groups

### Added
- **Confirmed accounts are captured at once** as case evidence through the case's route; the candidate shows
  whether its page was preserved. `"capture": false` to skip.
- **WARC and PDF** in every web capture: `page.warc` (WARC 1.1: redirects, response, screenshot) and
  `page.pdf` (printed by the headless browser), both in the manifest and the capture digest.
- **Legal authorisation** on cases (encrypted; shown on the case and in its report; in the audit details of
  case creation, person searches, confirmations and captures). `ARGUS_REQUIRE_CASE_AUTHORIZATION` makes it
  mandatory. Migration 0044.
- Opening a person is audited (`subject.view`).
- **Person graph** (`GET .../subjects/{id}/graph`): known details, candidates, links between candidates,
  shared websites and connected people, drawn on the person's card.
- **Groups** (`GET .../subjects/{id}/clusters`): candidates sharing a picture or links (or two weaker signals:
  a website, name, bio wording, public email). Open candidates sharing a picture or link with a confirmed
  account score higher.

## [1.113.0] — A person's timeline, the people around them, and an AI dossier

### Added
- **Timeline of their online life** from confirmed findings: accounts created, first and last archived,
  renamed, channel posts, documents, notices, court cases; with **contradictions** between confirmed
  findings (towns, years of birth, time zones) (`GET .../subjects/{id}/timeline`).
- **Other people connected** through confirmed findings: OpenAlex co-authors (now collected), fellow
  company officers, accounts a Telegram channel mentions. Listed, never searched (`GET .../associates`).
- **AI dossier** (`dossier` analyst task, 10 credits via Argus Connect): summary, established, likely,
  conflicts, gaps and next steps, every line citing known details, confirmed findings, open candidates or
  the timeline; unknown references removed, and open-candidate-only lines never shown as established.
  Ruled-out candidates and other people are only counted. Consent each time; audited.

## [1.112.0] — Deeper sources about a person

### Added
- **Reverse image search of confirmed profile pictures** (`reverse_image`, TinEye): accounts using the
  same picture become strong candidates; confirmed accounts' picture addresses are kept as known details.
- **Deleted and renamed accounts** (`archived_accounts`): Internet Archive copies of a username's profile
  on 18 networks, with the months archived.
- **Websites in depth**: related sites by shared analytics IDs and infrastructure (`infrastructure_pivot`),
  and archived "about", CV and contact pages (`site_history`).
- **Documents** found by web search (`person_documents`): hidden author, company, date, and the emails
  and links inside; read from the Internet Archive first, never fetched from the site in anonymous cases.
- **Records**: UK insolvency notices and US court cases in the person's name, each a record to check.
- Pages and records are candidates too, scored by name, the known town and employer.

### Changed
- Links to twitter.com and x.com are treated as the same account.

## [1.111.0] — Learning from confirmed accounts

### Added
- **Suggested details**: confirming an account lists what it shows that is not known yet (another
  name, town, employer, websites, linked accounts, publicly shown email and phone), with where each
  came from. **Add ticked and search** adds them to the known details and searches from them;
  **Dismiss ticked** removes them for good (`.../suggestions/accept`, `.../suggestions/dismiss`).
- A search that is running also searches details that became known while it ran.
- The profile viewer keeps the contact email and phone a business profile shows publicly.

### Fixed
- Confirming an account now searches the account itself straight away even when its handle had
  already been searched.

## [1.110.0] — Snapchat and Telegram in more depth

### Added
- **Telegram channels**: a public channel's recent posts (`t.me/s/<channel>`): subscribers, post
  dates and posting hours, links and @mentions; links to the person's other accounts become
  candidates. Forwarded posts and links to other channels are not taken as theirs.
- **Web search on Telegram** (`site:t.me`) for names and usernames; Telegram post and `/s/` links
  are understood as the channel, invite and sticker links are ignored.

### Fixed
- **Snapchat** profiles are read from the page's embedded profile (name, bio, website, picture,
  subscribers) instead of its preview tags, whose description is filler ("… is on Snapchat!") and
  whose image is a screenshot of the page (it was being fingerprinted as a profile picture).

## [1.109.0] — Phase 109: Public profiles behind sign-in walls

### Added
- **Profile viewing service (SocialFetch)**, with your own key (`ARGUS_SOCIALFETCH_API_KEY` or Settings →
  Your API keys): LinkedIn, X, Facebook and Instagram profiles that show automated visitors a sign-in
  page are read as a logged-out visitor would see them (`profile_viewer`), for profiles found by other
  means and for a username's X, Instagram and Facebook profiles. Name, headline or bio, location,
  website, picture fingerprint, followers, and LinkedIn positions and education feed the scoring.
- At most `ARGUS_SOCIALFETCH_MAX_LOOKUPS` lookups per scan (default 20). Not brokered by Argus Connect.

### Security
- Profile lookups only: the service's contact finders, followers, following, stories and posts are
  never used.

## [1.108.0] — Phases 105–108: many more sources about a person

### Added
- **Phase 105, guesses from a name** (`name_guesser`): likely usernames checked on GitHub, GitLab and
  Keybase (kept when the account shows the same name), likely addresses at the person's own domains
  and the big providers checked against Gravatar, and PGP keys in the same name. **Public Git
  history** (`git_identity`): the GitHub accounts an address commits as, and the addresses a username
  commits with.
- **Phase 106, records and the web**: ORCID, OpenAlex and Wikidata records in the same name
  (`public_records`); Stack Overflow and npm (with package publishing addresses) for a username
  (`developer_footprint`); web searches for names (social networks, with town or employer, CVs and
  documents) and usernames, turning social-network results into profiles (`web_mentions`).
- **Phase 107, hidden history**: archived copies of profiles (`profile_history`): first and last
  copy, earlier names, and accounts once linked; usual **time zone** from commit times, a new known
  detail (`utc_offset`) that counts for or against candidates; known profile links searched directly.
- **Phase 108, the big social networks** (`social_pages`): the public pages of Instagram, Facebook,
  Threads, TikTok, Snapchat, YouTube, Telegram and Pinterest (name, bio, picture fingerprint), with
  sign-in walls recorded; X and LinkedIn through web search.
- `ScanConfig.hints`: what is known about the subject, for modules that can use it.

### Security
- None of the new sources signs in, uses accounts or cookies, probes sign-up or password-reset pages,
  reads breach contents or contacts the person.

## [1.104.0] — Phase 104: People in the case report

### Added
- The case report has a **People researched** section: what was known about each person, the latest
  search (when, by whom, route, passive-only), and what was confirmed as theirs with the score, the
  reasons for and against, who confirmed it and their note. Candidates ruled out or not yet reviewed
  are counted, not listed: ruled-out accounts belong to other people.

## [1.103.0] — Phase 103: People in the Python client

### Added
- `people`, `add_person`, `person`, `update_person`, `add_known`, `person_photo`, `search_person`,
  `wait_for_person`, `stop_person_search`, `candidates` (by status, verdict, minimum score),
  `confirm_candidate`, `reject_candidate`, `reopen_candidate`, `watch_person`, `remove_person`.
- `put()` for any endpoint, and file uploads with `request(..., files=...)`.

## [1.102.0] — Phase 102: The People tab and the weekly watch

### Added
- **People tab** in each case: enter everything known about a person, add a photo (only its
  fingerprint is kept), search from all of it, follow each search as it runs, and review the
  candidates (best first, with the reasons for and against) with **Theirs** / **Not theirs** / **Undo**.
- **Weekly watch** for a person: searches again every 7 days from everything known and raises one
  alert when new likely or possible candidates appear. The alert names neither the person nor the
  accounts (alerts travel to chat and email). Watches count towards the workspace's watches quota,
  are claimed so each runs once in a cluster, and stop when the case is closed.

## [1.101.0] — Phase 101: Known details about a person

### Added
- **Subjects**: a person in a case with everything already known about them (names, usernames,
  emails, phones, account links, websites, town, employer, year of birth, photo fingerprint),
  encrypted at rest. `GET/POST /api/cases/{case}/subjects` and the routes under it.
- **One search from all of it**: each known detail not searched before is searched with the matching
  playbook's sources, through the case's route (passive-only for anonymous cases), counted against
  quotas and audited. Candidates matching very well (80+) are followed up to the chosen depth
  (at most 40 searches a run).
- **Candidates scored against what is known**: same name, photo, town, employer, links to a known
  account or website, a known email or phone shown; contradictions (different name, town, year of
  birth) count against and are shown. Verdicts: likely, possible, weak, probably not.
- **Confirm / reject**: a confirmed candidate becomes a known detail and a case entity, everything
  is re-scored, and its handle is searched; a rejected one is never suggested again.

### Security
- A legitimate purpose must be confirmed to add a person and to search; a year of birth making the
  person under 18 is refused; the year of birth is only used to rule matches out.

## [1.100.0] — Phase 100: Per-workspace quotas

### Added
- **Quotas per workspace** on scans per day (by hand, monitors and playbooks alike), evidence storage,
  watches and API keys. Server defaults come from `ARGUS_QUOTA_*` (0 = none); platform administrators
  set a workspace's own limits (`PUT /api/quota`, audited).
- Refusals are `403` naming the quota (`429` with `Retry-After` for scans per day). Monitors wait
  quietly. Settings → **Workspace usage** shows usage, red from 80%. `argus_quota_refusals_total`
  counts refusals.

### Fixed
- A refused scan was reported as "Database unavailable" (503) by the scan endpoint's catch-all; it
  now gets its own answer.

## [1.99.0] — Phase 99: No third-party requests from the browser

### Security
- **Fonts are served by Argus** (Inter and JetBrains Mono, vendored with their licences): an
  investigator's browser no longer contacts Google Fonts.
- **The Content-Security-Policy allows Argus's own origin only.** A test fails if a page loads anything
  from elsewhere.
- **CSP violation reports** go to `/api/csp-report` (rate-limited, bounded, never stored), counted as
  `argus_csp_violations_total`, with the `ArgusBlockedScriptsInBrowsers` alert (promtool-tested).

## [1.98.0] — Phase 98: Supply-chain security

### Added
- **Image vulnerability scan in CI** (Trivy): a critical vulnerability with a fix available fails
  the build. Reviewed exceptions go in `.trivyignore`, with a reason.
- **SBOM** (CycloneDX) of the image in every CI run, and attached to every release.
- **Signed release images** (Sigstore keyless) with a **SLSA build-provenance attestation**; the docs
  show how to verify both (`cosign verify`, `gh attestation verify`) before deploying by digest.

## [1.97.0] — Phase 97: Backup restore drills

### Added
- **Restore drills:** every week (and on demand, Settings → Backups → **Test a restore**), the newest
  backup is decrypted with the unattended key into a scratch folder. Each file's fingerprint is
  checked, and the restored database is opened and verified (integrity, foreign keys, schema, record
  counts against the backup's own record). Then the scratch folder is deleted.
- `argus_backup_drill_ok` and the critical `ArgusBackupRestoreDrillFailed` alert (promtool-tested);
  drills are audited.

## [1.96.0] — Phase 96: Integrity check

### Added
- **Integrity check** of storage (SQLite `integrity_check`), every foreign-key reference (orphaned
  rows), the audit hash chain and every piece of evidence (file hashes, manifests, chains of custody).
  It runs weekly, on demand from Settings → Integrity (`POST /api/integrity/check`), and as
  `argus --check` (exit code 1 on problems). Read-only; skips the encrypted parts while the case vault
  is locked.
- `argus_integrity_problems` and the critical `ArgusIntegrityProblems` alert (promtool-tested);
  every run is audited.

## [1.95.0] — Phase 95: Safe upgrades

### Added
- **A checked copy before every SQLite upgrade:** when migrations are pending, the database is copied
  (`VACUUM INTO`) to `pre-upgrade/` and the copy is integrity-checked first (newest three kept,
  owner-only).
- **No upgrade may lose rows:** every table is counted before and after migrating. If any lost rows,
  or the migration failed, the copy is put back and Argus refuses to start, naming the tables. This
  would have stopped the 1.91.0 case-items loss on the first installation that met it.

## [1.94.1] — Fix: shared rate limits could let a burst through at a minute boundary

### Fixed
- The database-shared rate limiter (Phase 86) estimated the sliding window from two fixed windows,
  weighting the previous one by how much of it remained. That undercounts bursts near a boundary: a
  slow series of attempts straddling a minute could get one more than the limit (seen in CI on
  report generation). It now counts exactly, in buckets of a sixtieth of the window; a bucket the
  window's start falls inside counts in full, so it can only err on the strict side. Concurrent
  replicas still cannot both slip under the limit. No migration.

## [1.94.0] — Phase 94: SCIM provisioning

### Added
- **SCIM 2.0** at `/scim/v2` (`ARGUS_SCIM_TOKEN`) for Okta, Microsoft Entra ID and other identity
  providers. They create, update, deactivate and delete users, and manage groups.
- **Deactivation signs out everywhere at once.** Provisioned users link to their first single
  sign-on by email (no duplicates), and existing SSO users are adopted.
- **Groups give workspace roles** (Settings → Provisioning, or `PUT /api/scim/group-roles`). With
  several groups the highest role wins. SCIM only changes memberships it created.
- Migration 0041. Python client: `scim_group_roles()`, `map_scim_group()`.

### Fixed
- Changing a member's role by hand now takes ownership of that membership, so an automated source
  (SCIM, group sync at sign-in) no longer removes it later.

## [1.93.1] — Fix: SQLite upgrades could delete data

### Fixed
- **Upgrading a SQLite database could delete rows through `ON DELETE CASCADE`.** SQLite migrations
  that change a table rebuild it (copy, drop, rename); with foreign keys on, dropping the old table
  deleted its children. Migration 0038 (1.91.0) rebuilt `cases`, deleting every case item and piece
  of evidence. Older migrations that rebuilt `subscriber_accounts` and `investigations` had the same
  effect on their children. Migrations now run with foreign keys off on SQLite (as Alembic's batch
  mode requires), check them afterwards, and switch them back on. Migration 0038 now adds its
  columns without rebuilding the table. PostgreSQL was never affected.
- **If you run Argus on SQLite and upgraded to 1.91.0–1.93.0,** check your cases. If their notes,
  links or evidence are missing, restore the backup taken before the upgrade (Phase 56 backups).
- A regression test fills an old database with parents and children and checks that upgrading keeps
  every row.

## [1.93.0] — Phase 93: Session controls and workspace network policy

### Security
- **Idle timeout** for browser sessions (`ARGUS_SESSION_IDLE_MINUTES`, default 60).
- **Your sessions:** see every browser signed in as you, sign one out, or sign out everywhere else.
  Platform administrators can sign a person out everywhere.
- **Network access per workspace:** limit a workspace to its organisation's networks, for browser
  sessions and API keys alike. Requests from elsewhere get `404` and are audited. A policy that would
  lock out its author is refused; platform administrators are exempt.
- Migration 0040. Python client: `access_policy()`, `set_access_policy()`, `sign_user_out()`.

## [1.92.0] — Phase 92: Audit log export and SIEM streaming

### Added
- **Signed audit exports:** `GET /api/audit/export` (and Settings → Audit log) gives JSON Lines with
  each entry's chain hashes and a manifest signed with the server's Ed25519 key.
  `argus --verify-audit FILE` checks it offline. CSV is offered too, with formula cells neutralised.
- **Audit streams:** every new audit entry is forwarded, in order and from a checkpoint, to a Splunk,
  Sentinel or webhook destination. Nothing is lost while the destination is down. Platform
  administrators can stream every workspace.
- `argus_audit_stream_events_total`, `argus_audit_stream_lag_entries`, and the
  `ArgusAuditStreamFailing` alert (with a promtool test).
- Two-person approval can protect stopping a stream (`audit.stream_stop`).
- Migration 0039. Python client: `audit_export()`, `audit_streams()`, `stream_audit()`.

## [1.91.0] — Phase 91: Retention policies and legal hold

### Added
- **Retention** per workspace: days to keep finished investigations, resolved alerts and closed
  cases (0 = forever, the default). Purged every 6 hours on one replica, or on demand, with a dry
  run first. The latest scan of each target, scans in use, open alerts and open cases are always kept.
- **Legal hold** on cases: a held case cannot be deleted by hand or by retention. The note is
  encrypted.
- With two-person approval protecting `case.delete`, shortening case retention and releasing a hold
  need approval.
- The audit log is never purged; each purge is audited.
- Migration 0038. Settings → **Data retention**; **Legal hold** on the case page; Python client
  `retention()`, `set_retention()`, `legal_hold()`.

## [1.90.0] — Phase 90: Two-person approval

### Security
- A workspace can require a **second administrator's approval** to delete a case, export a case's
  evidence bundle, reveal leaked email addresses or create an admin API key. The call answers `202`
  with a request; another administrator approves it; the requester repeats the call with
  `X-Argus-Approval`. Approvals are single-use, bound to the action, resource and requester, and
  lapse after 24 hours. Self-approval is refused; removing a protected action needs approval too.
- Requests notify the workspace's alert channels; every step is audited.
- Settings → **Two-person approval**: the policy, waiting requests and recent decisions. The web
  interface sends the approval itself when the action is repeated.
- Migration 0037. Python client: `approvals()`, `approve()`, `reject()`, `request(approval=…)`.

## [1.89.0] — Phase 89: API key expiry, allowed networks and rotation

### Security
- **Expiry:** keys can expire (`expires_in_days`; Settings offers 30 days, 90 days, a year or never).
  `ARGUS_API_KEY_MAX_LIFETIME_DAYS` makes expiry mandatory. The workspace is warned
  `ARGUS_API_KEY_EXPIRY_WARNING_DAYS` (14) days before.
- **Allowed networks:** a key can be limited to addresses or CIDRs. Used from elsewhere, it is refused
  like a wrong key, audited with the address, and `ArgusApiKeyUsedOutsideItsNetworks` fires.
- **Rotation without downtime:** `POST /api/keys/{id}/rotate` issues a replacement with the same
  name, role, networks and lifetime; the old key keeps working for an overlap (24 hours by default).
- `GET /api/keys/report`: keys expiring soon, unused for 90 days, never expiring or unrestricted.
- Migration 0036; existing keys keep working unchanged.
- Python client: `create_key()`, `rotate_key()`, `key_report()`.

## [1.88.0] — Phase 88: The Python client polls cheaply

### Added (Python client)
- **Conditional requests:** answers with an `ETag` (campaigns, TAXII) are remembered and asked for
  again with `If-None-Match`; a `304` returns the remembered answer. `not_modified` counts them.
- **TAXII:** `taxii_root()`, `taxii_collections()` and `taxii_objects(collection, added_after=…)`,
  which follows every page.
- **Watches:** `watch_health()` (failing and paused watches), `run_watch(kind, id)` (also resumes a
  paused watch) and `delete_watch(kind, id)`.

## [1.87.0] — Phase 87: Watch health for the team that owns the watch

### Added
- A brand or fingerprint watch that fails **3 runs in a row** raises one alert in its workspace with
  the error and the likely fix (an API key to add or replace, a quota, a removed route, the outbound
  network).
- A watch that has failed every run for **a week is paused**, so it stops spending Shodan, Censys or
  Cert Spotter credits, with a high-severity alert. **Run now** resumes it with a fresh week.
- The first successful run after an alert sends a low-severity "working again" alert.
- Monitoring shows **Paused** and **Failing** on the watch; the API reports `failures`,
  `failing_since` and `paused_reason`.

## [1.86.0] — Phase 86: Rate limits that hold across replicas

### Security
- **Rate limits are shared by every replica.** Sign-in, vault unlock, sign-up, password reset, team
  invitations and joins, scans, Shodan and Censys searches, reports, hunts, captures, TAXII and the
  other named limits are counted in the database (migration 0035) instead of in each process, so a
  deployment with three replicas no longer allows three times the attempts. Callers are stored as a
  hash. If the database is unreachable, a limiter counts in memory for that attempt.
- Every limiter now has a name in `argus_rate_limited_total`.

### Configuration
- `ARGUS_SHARED_RATE_LIMITS` (default `true`).

## [1.85.0] — Phase 85: Caching campaigns and TAXII

### Performance
- **Campaigns and TAXII collections are computed once per change**, not on every request. Each
  workspace has a data version, raised in the same transaction as every write to lookalikes, watches
  and annotations; results are cached in memory under it. It is stored in the database, so every
  replica sees a change at once (migration 0034).
- **Conditional requests:** `GET /api/campaigns` and the TAXII `objects/` and `manifest/` endpoints
  send an `ETag`; `If-None-Match` gets `304 Not Modified` without reading or computing anything while
  nothing changed. TAXII clients polling every few minutes now cost one database lookup per poll.
- `argus_derived_cache_total` counts cache hits, misses and 304s.

## [1.84.0] — Phase 84: Watching the watchers

Brand and fingerprint watches run unattended; when they stop working, the only symptom is silence.
Operators now see it in Prometheus, Grafana and Alertmanager.

### Added
- **Metrics** for watch runs by kind and outcome (`argus_watch_runs_total`), run time, the last
  successful run, source failures (crt.sh, Cert Spotter, Shodan, Censys), new lookalikes by severity
  and takedown steps (drafted, reported, down, closed).
- **Alerts:** `ArgusWatchesFailing` (every run of a kind failed for 6 hours), `ArgusWatchesStalled`
  (no success for 2 days), `ArgusCertificateTransparencyDegraded` and `ArgusTakedownBacklog`, each
  with a `promtool` unit test.
- A **Brand protection & watches** row on the Grafana dashboard.
- The Phase 83 limits and run-now cooldowns are counted in `argus_rate_limited_total` under their own
  names.

## [1.83.0] — Phase 83: Hardening the recent features

A review of everything added in phases 68 to 82 for what one caller could do to the server, a
workspace's third-party credits, or memory. Each refusal is a `429` with `Retry-After`.

### Security
- **Run now** on a brand or fingerprint watch waits 10 minutes after the last run
  (`ARGUS_WATCH_RUN_COOLDOWN_SECONDS`): each run spends Shodan, Censys or Cert Spotter queries, so a
  script, or a stolen analyst key, could otherwise drain an account.
- **Opening a case from a lookalike** now counts against the same capture limit as *Capture a page*
  (20 a minute; each capture runs a browser), checked before anything is created.
- **Rate limits** where one request does a lot of work: takedown drafts (10 a minute; each asks RDAP
  for a registrar and up to three networks), campaign takedowns (3 a minute; up to 30 domains each),
  campaigns and brand-protection metrics (60 a minute; they read every lookalike), the
  brand-protection PDF (10 a minute), report verification (30 a minute) and TAXII (120 a minute per
  key; every page recomputes campaigns).
- **Bounds:** report verification reads at most 16 MB (was 64 MB); a workspace annotates at most
  20,000 entities (every query, hunt and feed reads them all), while changing an existing annotation
  is always allowed.
- Captures' `429` now carries `Retry-After` like the rest.

## [1.82.0] — Phase 82: From lookalike to case

### Added
- **Open case** on any lookalike in Monitoring → Brand watch (or add it to an existing case). The case
  gets the lookalike and your domain, linked ("imitates"), with what it is (technique, verdict,
  severity, addresses, mail servers, registrar, takedown status); a timeline (first certificate, found
  by Argus, each takedown step); a note with the triage reasons; and a **capture of its website** as
  preserved evidence (response, screenshot, text, fingerprints, chain of custody), ready for a takedown
  escalation, a UDRP complaint or the police.
- **The watch's safety carries over.** A watch that visits websites through an anonymising route
  opens an *anonymous* case on that route, so the capture never comes from this server's address.
  A capture that fails (the site is down, or refuses) is reported; the case is still opened.
- The lookalike shows its case, one click away. API:
  `POST /api/brand-watches/{id}/lookalikes/{domain}/case`; Python client: `lookalike_case()`.

### Fixed
- A brand watch whose website route was later removed from the settings failed every run; it now
  records that the route is missing and carries on with DNS triage.
- A case's header squeezed long titles to a word per line beside its many actions; the actions now
  wrap below the title.

## [1.81.0] — Phase 81: Alert workflow

### Added
- **Alerts are work items.** Each alert has a **status** (open → investigating → resolved, or false
  positive), an **assignee** (a member of the workspace, or yourself) and an **activity** history:
  status changes and assignments with the reason given, and the team's comments. Acknowledging an
  alert now means "seen, someone is on it" (open → investigating).
- **Monitoring → Alerts** has filters (Open, Mine, Unassigned, Closed), shows each alert's status,
  owner and comments, and opens an alert to change its status, assign it and discuss it. The header
  shows open and unassigned alerts and the median time to resolve over 30 days.
- **Response times.** `GET /api/alerts/stats`: open alerts by severity, unassigned, raised and
  resolved in the period, false-positive rate, and the median hours to acknowledge and to resolve.
- Analysts change and comment; viewers read; other teams never see them. Every change is audited
  (`alert.update`, `alert.comment`); comments and activity are encrypted at rest. Migration 0033:
  alerts acknowledged before this version count as resolved.
- API: `GET /api/alerts?status=&assignee=me|none|name`, `GET`/`PATCH /api/alerts/{id}`,
  `POST /api/alerts/{id}/comments`, `GET /api/alerts/stats`, `GET /api/alerts/assignees`. Python
  client: `update_alert()`, `comment_alert()`, `alert_stats()`.

### Fixed
- The Python client's `brand_protection(days=…)` sent the period as a parameter the server ignored
  (it always used 90 days).

## [1.80.0] — Phase 80: Lookalikes in their own table

### Changed
- **Brand watches scale.** Each lookalike a brand watch finds is now a row of its own (with its
  finding, triage and takedown) instead of an entry in one encrypted document per watch, which grew to
  about 3.4 MB at 5,000 lookalikes and was decrypted, parsed and rewritten whole on every run, every
  takedown change and every page view. Measured with 3 brands × 5,000 lookalikes:

  | | Before | After |
  | --- | --- | --- |
  | Poll for due watches (every 5 minutes) | 80 ms | 2 ms |
  | Brand-watch page | 104 ms | 34 ms |
  | Campaigns | 566 ms | 459 ms |
  | Brand-protection summary | 629 ms | 494 ms |
  | TAXII lookalikes | 387 ms | 331 ms |
  | Written per run or takedown change | ~3.4 MB | only the rows touched (~0.9 KB each) |

- Each view reads only what it needs: verdict, severity, technique and the infrastructure campaigns
  group on (addresses, name servers, mail hosts, favicon hash, page title: the attacker's servers, not
  people) are plain columns; findings, full triage and takedown records stay encrypted. Runs fetch just
  the lookalikes they re-check (indexed: newest first, longest unchecked, open takedowns).
- Campaign grouping is linear in the number of links (it was quadratic in the number of groups) and
  caches address classification.
- **Automatic conversion.** Watches saved before are converted the first time they are read, in one
  transaction per watch; nothing to do. Migration 0032.

## [1.79.0] — Phase 79: The brand-protection report

### Added
- **Brand protection in five numbers.** Monitoring → Brand watch opens with the last 90 days: open
  threats (active phishing pages, copies of your site and high-severity mail-capable lookalikes not
  yet taken down), new lookalikes, takedowns that succeeded, the **median time to takedown** (from
  report to down), and campaigns.
- **The report for management (PDF).** Headline numbers, the weekly trend of new lookalikes and
  takedowns, the open threats, the takedowns waiting longest, the campaigns and every watched brand,
  with a note on how to read it. Registered and verifiable by its SHA-256 like every Argus report,
  marked with its TLP, and escaped throughout (domain names come from whoever registered them).
- **Scheduled.** A new report kind in scheduled reports, *Brand protection*: every week or month to
  Slack, Teams, email (with the PDF) or webhooks, with the headline numbers in the message.
- API: `GET /api/brand-protection/summary?days=`, `POST /api/brand-protection/report`, schedule
  `options.kind: "brand"`; Python client: `brand_protection()`, `brand_protection_report()`.

## [1.78.0] — Phase 78: Visual clone detection

### Added
- **Lookalikes are compared by how they look.** Phishing kits copy a login page's look and change
  what a machine checks first (favicon, title, markup). With website checks on, Argus renders each live
  lookalike's page in the headless browser (through the watch's route) and compares its first screen
  with the brand's own pages: a 64-bit difference hash and a 16 x 16 light-and-dark layout, both of
  which must agree. A visual copy counts as a copy of your site; with a password field it is an
  **active phishing page** (critical). The reason says which of your pages it resembles and how
  closely ("Looks like your page https://login.acme.com/ (97% visual match)").
- **Your reference pages.** Your home page by default; add your login page (or up to five pages) when
  creating a watch, or with `reference_urls`. They are rendered once a week, not on every run.
- **Careful by design.** Blank and near-uniform pages never match anything; at most 8 lookalikes are
  rendered per run (newest first); without a headless browser, or with website checks off, nothing is
  rendered. A failed render never breaks the rest of the triage.
- API: `reference_urls` on `POST`/`PATCH /api/brand-watches`; `references` (URL and when rendered) in
  `GET`; each triage carries `visual` (`url`, `similarity`).

## [1.77.0] — Phase 77: Campaign takedowns, and campaigns in the TAXII feed

### Added
- **Take down a whole campaign.** On a campaign, **Take down campaign** looks up every domain's
  registrar and hosts in RDAP and drafts **one abuse report per recipient**: the host gets the list of
  all the campaign's domains on its network, each registrar the ones it registered, with the
  infrastructure they share ("IP address 45.77.10.50, 3 of them") and each domain's evidence.
  Each report can be edited, opened in your mail client or copied, and **Mark reported** marks all its
  domains. Every domain also gets its own takedown record and is followed until it goes down, as in
  Phase 75. Running it again re-shows the reports and drafts only domains not yet reported.
- **Campaigns in TAXII.** A fourth collection, **Campaigns**, carries a STIX `campaign` per campaign
  (name, first and last seen, the evidence linking it, severity and brands as labels), an
  `indicates` relationship from each member's indicator, and those indicators, with the **same ids**
  as in the other collections, so OpenCTI or MISP attach the campaign to indicators they already have.
- API: `POST /api/campaigns/{id}/takedown`; Python client: `take_down_campaign()`. Audited
  (`takedown.campaign`).

## [1.76.0] — Phase 76: Campaigns

### Added
- **Campaigns (Monitoring → Campaigns).** Lookalike domains, fingerprint-watch servers and tagged
  IP addresses and domains are grouped when they share infrastructure a stranger would not share by
  chance: the same **IP address**, the same **private name servers**, the same **mail host**, the same
  **favicon**, a distinctive identical **page title**, or the same **fingerprint watch**. Ten alerts
  about one actor become one campaign, with the evidence that links it (strongest first), its
  members with their verdicts, tags and takedown status, the brands it imitates, and when it was
  first and last seen. One report to their host can take several down.
- **No false campaigns from big providers.** Cloudflare and Fastly addresses (their published
  ranges), shared DNS providers (Cloudflare, Route 53, Azure DNS, GoDaddy…), large mail providers
  (Google, Microsoft, Zoho…), private and documentation addresses, and generic page titles ("Welcome
  to nginx", "Just a moment…") never link anything.
- Computed on request from what the watches and tags already recorded: nothing is looked up.
  API: `GET /api/campaigns`; Python client: `campaigns()`.

## [1.75.0] — Phase 75: Takedown requests

### Added
- **Report abuse, from the finding.** On any lookalike in Monitoring → Brand watch, **Report abuse**
  looks up who can take it down in RDAP (the domain's **registrar** and its IANA id, and the
  **hosting network** of each address, with their abuse emails; RDAP goes to the registries, never to
  the lookalike) and drafts the abuse report: what it imitates, when it got its first certificate,
  the triage evidence (your favicon, your page title, a password field, mail servers), its addresses
  and host names, the registrar and the host.
- **You send it.** Argus does not email third parties on your behalf: **Open in email** fills your
  mail client (recipients, subject, text), **Copy text** copies it, and the text can be edited first.
  Then **Mark as reported**.
- **Followed until it is down.** Domains with an open takedown are re-checked on every run. When the
  name stops resolving (the registrar suspended it), or its website has gone on two runs in a row
  (with website checks on), the takedown is marked **Taken down** and a low-severity alert says so.
  Each takedown keeps its history (drafted, reported, checks, down or closed, and by whom), and can
  be closed (refused, handled elsewhere).
- API: `POST /api/brand-watches/{id}/takedowns`, `…/takedowns/{domain}/reported`,
  `…/takedowns/{domain}/close`; takedowns appear in `GET /api/brand-watches`. Python client:
  `draft_takedown()`, `takedown_reported()`. All audited.

## [1.74.0] — Phase 74: Lookalike triage

### Added
- **Every lookalike is triaged.** Brand watch no longer stops at "a certificate exists". For each new
  lookalike, and for the 25 known ones checked longest ago on every run, Argus asks:
  - **DNS (passive, always):** does it resolve, does it have **mail servers** (it can send phishing
    email), is it **parked** (parking or resale name servers), or is it **yours** (a defensive
    registration on your own name servers)?
  - **Web (opt-in):** does the site answer, does it show a **password field**, and does it use **your
    favicon** or **your page title**? A copy of your site with a password field is an **active
    phishing page**.
- **Severity follows the verdict:** active phishing is critical; a copy of your site, or a
  mail-capable lookalike with a word like `login` or `pay`, is high; parked and dormant names are low;
  your own defensive registrations are not reported. Each finding shows its verdict and reasons.
- **Escalation alerts.** A known lookalike that gets worse (parked → live copy of your login page)
  raises an alert, though it is not new. On the first run, an active phishing page always alerts,
  however old its certificate.
- **Visiting websites is your choice, per watch:** *Don't visit* (default), *Visit directly*, or
  *Through* one of the egress routes (Tor, a VPN), because a visit tells the site's operator that
  someone looked, and from where.

### Changed
- Sharing a **shared DNS provider** (Cloudflare, Route 53, Azure DNS, GoDaddy and others) or a CDN
  address with the brand no longer marks a lookalike as the brand's own: a phishing site on Cloudflare
  shares the brand's Cloudflare name servers. Only the brand's own name servers (or its addresses
  behind its own name servers) count. This also applies to the lookalike check in scans.

## [1.73.0] — Phase 73: A TAXII 2.1 threat-intelligence feed

### Added
- **TAXII 2.1 server (read-only).** OpenCTI, MISP, Microsoft Sentinel, Splunk and any other TAXII
  client can pull a workspace's indicators on their own schedule. Discovery at `/taxii2/`; each
  workspace is its own API root, `/taxii2/{workspace}/` (id or slug), so clients need no custom
  header. Three collections of STIX 2.1 indicators, marked TLP:AMBER:
  - **Tagged entities**: every domain, IP address, email address and URL the team has tagged
    (Phase 68); tags become `labels` and the note the description. "Tag it `c2` in Argus" now means
    "it reaches the SIEM".
  - **Lookalike domains** from brand watches (Phase 71), with technique and brand.
  - **Fingerprint-watch servers** (Phase 69): addresses and ports sharing a watched fingerprint.
- **Incremental and stable.** Indicator ids are deterministic (platforms update rather than
  duplicate them) and `date_added` is when Argus first knew each one, so `added_after` pulls fetch
  only what is new. Paging (`limit`, `next`), `match[id]`, `match[type]`, manifests, single objects
  and the `X-TAXII-Date-Added-*` headers follow the specification. Tested with the OASIS
  `taxii2-client`.
- **Authentication for TAXII clients.** API keys are accepted as the password of HTTP Basic (the
  user name is ignored), which most TAXII clients can send, as well as Bearer tokens. A viewer key
  is enough; other teams' roots are invisible. Every pull is audited (`taxii.read`).
- Settings → API & integrations shows the discovery URL and this workspace's API root.

### Changed
- Fingerprint watches write IPv6 servers as `[2001:db8::5]:22` (the address and port were ambiguous
  before). An IPv6 server already known under the old form is reported once more as new.
- Fingerprint and brand watches record when each server or lookalike was first seen.

## [1.72.0] — Phase 72: Signed case reports

### Added
- **Every case report is signed.** Each installation has an Ed25519 report-signing key, created on
  first use and kept in the database sealed with the server's encryption key, or set with
  `ARGUS_REPORT_SIGNING_KEY` (base64) so replicas and rebuilt servers sign with the same key. The
  report stays one HTML file: the signature and public key are two `<meta>` tags, and its footer
  names the key id and how to check it.
- **Anyone can check a report, without an account.** Any change, down to one character, breaks the
  signature. Ways to check:
  - in Argus: **Cases → Verify a report** (genuine and signed by this server; altered; or intact but
    signed by another key);
  - on the command line: `argus --verify-report report.html --report-key 7a5b-2880-b2fa-813b`;
  - in Python, offline with only `cryptography`: `argus_client.verify_report(path, key_id)`;
  - by comparing the key id in the report with `GET /api/report-signing-key` (public).
- Downloads carry `X-Argus-Report-Key`; the audit log records each report's key id and SHA-256, and
  each verification (`report.verify`).

## [1.71.0] — Phase 71: Brand watch on Certificate Transparency

### Added
- **Brand watch.** On **Monitoring → Brand watch**, enter your domain (and other domains you own).
  Every day Argus looks in the Certificate Transparency logs for certificates on names that imitate
  it and alerts on new ones. Phishing sites need HTTPS, and every public certificate is logged, so
  this often shows a campaign before its first email is sent.
- **Two sources.** crt.sh is searched by keyword (every certificate whose names contain the brand:
  `acme-login.net`, `acme.evil.example`). Cert Spotter is asked by name for the lookalikes a keyword
  cannot find (typos, look-alike letters, Cyrillic homographs), a few per run from the lookalike
  generator's list, most dangerous first, so every candidate is covered over the days.
  `ARGUS_CERTSPOTTER_API_KEY` checks more per run.
- **Classified, grouped, ranked.** Each name is matched to a technique (homoglyph, combosquat,
  typo, other TLD, the brand used as a subdomain of someone else's domain). Names under one
  registration are one finding (`secure-acme.com`, +60 hosts). Sensitive words (`login`, `secure`,
  `pay`…) and look-alike letters make it high severity. Your own domains are never reported.
- **Quiet start.** The first run records what already exists and alerts only on domains whose first
  certificate is from the last 14 days; after that, every new lookalike domain is announced, in one
  alert per run, through Slack, Teams, email and webhooks (with a `brand_watch` block).
- **Resilient.** crt.sh is often overloaded: when a source fails the run is partial, the other source
  still counts, and the watch is retried within the hour. Runs are claimed atomically across replicas.
- Analysts create, change, run and remove watches; viewers see them; other teams never do. Audited;
  the own-domain list and findings are encrypted at rest. Up to 20 brands per workspace.
- API: `GET/POST /api/brand-watches`, `PATCH`/`DELETE /api/brand-watches/{id}`,
  `POST /api/brand-watches/{id}/run`. Python client: `watch_brand()`, `brand_watches()`.
  Migration 0031. Helm chart 0.61.0.

## [1.70.0] — Phase 70: The case report, in one file

### Added
- **Case report.** On a case, the **Case report** button downloads the whole case as a single
  HTML file for an editor, a lawyer, a client, a court or the file. It contains:
  - the case's purpose, status, handling, tags and summary, with key figures;
  - the **network** as a chart (people, organisations and their links, coloured by type, with
    dashed lines for likely and possible links), the most connected entities and every link with
    its confidence and dates;
  - the **timeline**, oldest first: events, evidence, scans, and the dated facts inside the scans;
  - the **evidence**: each capture's files with their SHA-256, the RFC 3161 timestamp, the chain
    of custody, and an **integrity check made at export** (tampered evidence shows as a problem);
  - the scans and the notes.
- **Safe to open anywhere, for years.** The report is one file. Styles are inline, the chart is
  inline SVG, and its Content-Security-Policy forbids scripts and every outside request, so opening
  it never contacts anyone, a subject's server included. Captured addresses are text, not links.
  It prints cleanly and reads on a phone.
- **Provable.** The report's SHA-256 is returned in `X-Argus-Report-SHA256` and recorded in the audit
  log; each piece of evidence listed gets a `reported` entry in its chain of custody. Protected
  people stay unnamed, and the files themselves stay in the evidence bundle, whose hashes match.
- API: `GET /api/cases/{id}/report.html` (viewers and up; restricted cases stay restricted).
  Python client: `case_report()`. Helm chart 0.60.0.

## [1.69.0] — Phase 69: Fingerprint watches

### Added
- **Watch a fingerprint.** On a favicon, JARM, HASSH or certificate, **Watch for new servers**
  re-runs that entity's Shodan or Censys search every day (or week). The first run records the
  servers sharing it today; after that, every server that starts sharing it raises one alert per
  run, with the new addresses, organisations and countries. A known host on a new port counts as new.
- Alerts flow through the usual outbox: the Monitoring page, Slack, Teams, email and webhooks
  (with a `fingerprint_watch` block naming the fingerprint, its query and the new servers).
- **Monitoring → Watched fingerprints** lists each watch with the servers it knows, when it last
  ran and any error (for example a refused key or an exhausted plan), with **Run now** and remove.
- **Careful with credits.** Each run is one search (one Shodan query credit). Watches are capped at
  50 per workspace, the search is always the entity's own (never free text), and with several
  replicas a due watch is claimed atomically, so it runs once. A failed run is recorded and tried
  again on schedule; it never counts as the baseline.
- Analysts create, run and remove watches; viewers see them; other teams never do. All audited.
  Watched queries and known servers are encrypted at rest. `ARGUS_FINGERPRINT_WATCH_ENABLED`
  (default on, needs monitoring) runs the loop.
- API: `GET/POST /api/fingerprint-watches`, `POST /api/fingerprint-watches/{id}/run`,
  `DELETE /api/fingerprint-watches/{id}`. Python client: `watch_fingerprint()`,
  `fingerprint_watches()`. Migration 0030. Helm chart 0.59.0.

## [1.68.0] — Phase 68: The team's tags and notes on entities

### Added
- **Tag and annotate any entity** from the graph's details panel: tags such as `client-owned`,
  `c2` or `suspect`, and a note. Analysts edit; everyone in the team reads. Every change is audited.
- **Once, everywhere.** Entity ids come from type and value, so tagging `vpn.acme.example` tags it
  in every investigation of the workspace, past and future scans included. Tagged entities wear a
  gold ring on the graph.
- **Queryable.** AQL gains `tag` and `note`. For example `tag:c2`, `tag:*`,
  `type:subdomain -tag:client-owned` and `note~"invoice"`, and they work in patterns
  (`tag:vpn -[RESOLVES_TO]-> ip`). Query results list each entity's tags.
- **In hunts and alerts.** Hunts across investigations and saved-query alerts use the team's tags,
  so "alert me when anything tagged `c2` turns up in a new scan" is one saved query.
- **Private to the team.** Annotations belong to the workspace, other teams never see them, and the
  value, tags and note are encrypted at rest. Tags are trimmed, de-duplicated and limited to 20 of
  40 characters, and notes to 4,000 characters.
- If an entity has no annotation, `tag` and `note` still match a module's metadata key of the
  same name, so existing queries keep their meaning.
- API: `GET /api/annotations`, `GET /api/annotations/tags`, `PUT /api/annotations/{entity_id}`.
  Python client: `annotate()`, `annotations()`. Migration 0029. Helm chart 0.58.0.

## [1.67.0] — Phase 67: Censys searches from Argus, on the Censys Platform

### Added
- **Search Censys from a fingerprint.** With `ARGUS_CENSYS_API_TOKEN` (a Censys Platform personal
  access token) and optionally `ARGUS_CENSYS_ORGANIZATION_ID` (whose credits are used), favicon,
  JARM, HASSH and certificate panels gain Censys buttons next to Shodan's:
  - **How common?**: the number of matching hosts, the top organisations and countries, and the
    rarity verdict, from two aggregates (`POST /v3/global/search/aggregate`);
  - **List hosts**: up to 100 hosts (`POST /v3/global/search/query`), only the fields Argus shows,
    each with **Investigate**.
  - Censys does not document whether searches cost credits, so the buttons say they use the
    plan's credits where it charges. Shodan's count stays labelled free.
- `POST /api/investigation/{id}/internet-search` takes `"engine": "shodan" | "censys"`.
  `GET /api/internet-search` reports both.

### Fixed
- **Censys searches use the Platform's query language.** The copyable searches still used the
  retired Search 2.0 syntax. They now use CenQL exact matches, built in one place
  (`argus/intel/cenql.py`):
  - certificates: `host.services.cert.fingerprint_sha256`;
  - favicons: `host.services.endpoints.http.favicons.hash_sha256` (both listed in Censys's CenQL
    documentation; favicons now match on SHA-256 rather than MD5);
  - JARM: `host.services.jarm.fingerprint`;
  - SSH: `host.services.ssh.hassh_fingerprint`, which is new (the last two from the Platform API's
    data schema).
- Helm chart 0.57.0.

## [1.66.0] — Phase 66: The facts inside a case's scans, on its timeline

### Added
- **Dated facts from every scan** of a case now appear on its timeline, each tied to its entity,
  scan and source:
  - domains registered, last changed and expiring (RDAP);
  - certificates' validity;
  - data breaches;
  - accounts created (platforms' public profiles);
  - companies incorporated and dissolved, and directors appointed and resigned (registers);
  - wallets' first and latest transactions;
  - pages archived by the Internet Archive;
  - documents written and edited (their own metadata);
  - PGP keys created;
  - software end-of-life dates;
  - CVEs added to CISA's exploited list.
- **What changed between scans**: for consecutive scans of the same target, "9 new on
  acme-corp.example" and "1 gone", with the kinds and names of what appeared or disappeared.
- **Honest dates**: a fact keeps the precision its source gave (year, month, day or exact time).
  A date-only fact shows "date" rather than a midnight time, and implausible years (0001, 9999)
  are ignored.
- **One fact, once**: a fact seen by several scans appears once ("seen in 2 scans") and links to the
  latest.
- **In the case's Timeline tab**:
  - two new kinds, *Found in a scan* and *Change between scans*, each with a filter pill;
  - every fact names its source ("Source: the breach notification service · found by hibp");
  - **Show on graph** opens the scan and selects the entity, and **Open the scan** opens a change's scan.
- **API**: `GET /api/cases/{id}/timeline` includes facts (`?facts=false` leaves them out). The CSV
  export includes them too. Uses the 20 most recent finished scans, read from the graph cache and
  processed in a worker thread.
- Helm chart 0.56.0.

## [1.65.0] — Phase 65: Very large graphs stay fast

### Changed
- **Large investigations are drawn with bundles.** Above 1,500 entities, a node with 40 or more
  neighbours of one type shows them as one bundle ("25,000 subdomains"). The pass repeats on the
  bundled graph (the sub-domains' IPs bundle, then their ports), and same-type islands across the
  graph are bundled too. Edges between bundles are merged into one edge with a count.
  - **Click a bundle** to show 300 more of its members, most connected first, placed around it.
    **Regroup** folds them back. A bar says how much is shown ("37 of 50,000 shown · 6 bundles").
  - Nothing is hidden from the analyst. Search finds entities inside bundles and reveals them.
    Query results, attack paths and the selection are never bundled (beyond 300 results, their
    bundles light up instead). The legend, details, neighbours and counts cover every entity.
  - Live scans keep working: new discoveries re-bundle at most every 1.5 s.
- **Measured** in Chromium on synthetic investigations shaped like real scans (`tools/bench/`):

  | Entities | Before | Now: cold open | Now: warm open | Longest freeze | Zoom/pan |
  |---|---|---|---|---|---|
  | 5,000 | browser frozen > 3 min | 1.1 s | 0.6 s | 0.3 s | 30 fps |
  | 20,000 | frozen | 2.0 s | 0.5 s | 0.25 s | 59 fps |
  | 50,000 | frozen | 6.4 s | 0.95 s | 0.45 s | 60 fps |

- **The server keeps up**:
  - A stored investigation's live view is served from the graph cache.
  - The serialised snapshot (28 MB at 50,000 entities) is built in a worker thread and cached for
    finished investigations: a warm 50k snapshot takes 0.35 s instead of 4.7 s.
- **Link analysis scales**:
  - Betweenness is sampled to a fixed work budget (12 samples at 50,000 entities), so the whole
    analysis takes 10 s there instead of about 93 s.
  - The browser only asks for it when the Intelligence tab is opened, and once per investigation.
  - The result reports the sample count (`betweenness_samples`).
- **Smoother interaction on big views**: labels update when zooming pauses rather than on every
  frame, and the force layout uses fewer iterations as views grow.
- **JavaScript tests**: the bundling logic is tested with Node's built-in runner
  (`tests/js/bundles.test.mjs`, run from pytest when Node is installed), including a 50,000-entity
  case.
- Helm chart 0.55.0.

## [1.64.0] — Phase 64: A graph cache, and graph loading off the event loop

### Changed
- **Finished investigations' graphs are cached** for read-only views: the graph, attack paths,
  ATT&CK mapping, people, exports, reports, ratings, queries, link analysis and hunts. On a
  5,000-entity investigation, a repeat load drops from 200–360 ms to 1–3 ms. Opening an
  investigation fires several such requests, so the UI feels instant after the first.
  - Every read checks the investigation's row (status, counts, completion time) first, so a
    changed, re-run or deleted investigation is never served stale. That holds across replicas too.
  - Running scans are never cached.
  - Least recently used graphs are dropped beyond `ARGUS_GRAPH_CACHE_SIZE` (default 16; 0 turns
    it off).
  - Only read-only callers use the cache. Everything that may change a graph still gets its own
    copy, and a test sweeps every investigation endpoint to prove none modifies the shared graph.
- **Large graphs are rebuilt in a worker thread** (above 1,500 rows). A cold load of 5,000
  entities used to block the server for its whole duration; the longest stall is now about 26 ms.
- Link analysis, which is cached per graph object, now also persists across requests.
- New metric: `argus_graph_cache_total{result="hit|miss"}`.
- Helm chart 0.54.0.

## [1.63.0] — Phase 63: Shodan pivots on demand

### Added
- **Search Shodan from a fingerprint**: with `ARGUS_SHODAN_API_KEY` set, the panel of every favicon,
  JARM, HASSH and certificate offers two buttons.
  - **How common? (free)** uses Shodan's count endpoint, which spends no query credits. It
    returns how many servers share the fingerprint, the top organisations and countries, and a
    plain verdict: *unique*, *rare* (≤ 50, a strong lead), *uncommon* (≤ 5,000) or *common* (a
    default configuration that says little).
  - **List hosts (1 credit)**: up to 100 of those servers, with IP, port, host names,
    organisation, country, product and when Shodan saw them. Each has an **Investigate** button,
    which starts a new investigation that still has to be authorised.
- Analyst-initiated only, never automatic. The search is the entity's own (not free text), the
  key never leaves the server, appears in no error or log line and is never sent to the
  browser. Every lookup is audited (mode, entity type, total) and rate-limited (10 a minute per
  key). Results are not written into the scan's record.
- **API**: `GET /api/internet-search`, `POST /api/investigation/{id}/internet-search`. **Python
  client**: `internet_search()`.
- Helm chart 0.53.0.

## [1.62.0] — Phase 62: Server fingerprints (JARM, HASSH) and certificate pivots

### Added
- **JARM** (`jarm`, active): the Salesforce TLS fingerprint. Ten unusual ClientHellos go to port
  443 of each domain and sub-domain, and to known TLS ports (443, 4443, 8443, 9443, 10443). The
  server's choices are hashed into 62 characters. Servers with the same JARM are configured the
  same way, which clusters C2 servers, phishing kits and an organisation's estate.
  - A shared node links every host with the same JARM. It carries Shodan (`ssl.jarm:`) and Censys
    (`services.jarm.fingerprint:`) searches.
  - The implementation follows the original reference byte for byte. It was checked against
    pyjarm on five live OpenSSL configurations (identical hashes), and the tests pin a hash
    computed by pyjarm's hasher.
  - pyjarm itself has two quirks Argus avoids: it fails the whole fingerprint when one probe's
    connection is reset, and it merges two ALPN entries.
- **HASSH-server** (`ssh_fingerprint`, active), on SSH ports found by other modules (22, 2222,
  22222, or anything identified as SSH): the banner, and the MD5 of the server's key-exchange,
  cipher, MAC and compression lists, read from its first clear-text packet.
  - No key exchange and no login attempt.
  - A shared node links identically built SSH servers, with a Shodan search (`ssh.hassh:`).
  - The SSH software and version (e.g. *OpenSSH 7.4*) become a technology.
  - Checked against a live paramiko server.
- **Certificate pivots**: certificates now carry their SHA-1 fingerprint and searches for every
  other host serving them (Shodan `ssl.cert.fingerprint:`, Censys
  `services.tls.certificates.leaf_data.fingerprint:`).
- **One fingerprint panel** in the graph for favicons, JARMs, HASSHes and certificates: what the
  hash means, how many hosts here share it, its facts, and copyable searches.
- Both modules are active and use raw sockets. Passive-only and routed scans skip them, and they
  connect only to vetted public addresses. Shared fingerprints link with confidence 0.5.
- The demo gains a JARM shared by two hosts, an SSH server with its HASSH, and certificate searches.
- Helm chart 0.52.0.

## [1.61.0] — Phase 61: Saved queries, hunts and query alerts

### Added
- **Saved queries**: name an Argus Query Language query and share it with the team (up to 200 per
  workspace; name, query and description are encrypted at rest when the vault is on). Run it,
  hunt with it, mute it or delete it from the graph's Query tab.
- **Hunts**: run any query across the workspace's most recent investigations (25 by default, up to
  200), newest first. See which investigations match, how many times and with what, and open one
  with a click. Hunts are bounded by a 25-second budget (`partial` when it runs out) and a
  per-user rate limit, every graph is queried in a worker thread, and each hunt is audited.
- **Query alerts**: a saved query marked *alert* runs after every completed scan in its workspace.
  It raises an alert, with its own severity, when the scan matches something the previous scan of
  the same target did not. Entity IDs are deterministic, so "new" is exact. The first scan of a
  target alerts on any match, and `| limit` or `| count` never hide matches from the comparison.
  Alerts go through the existing outbox: email, webhooks, Slack, Teams, Jira, ServiceNow, Splunk
  and Sentinel. Webhook events carry `alert.saved_query` (name, query, counts, sample of new
  matches).
- **API**: `GET/POST /api/saved-queries`, `PATCH/DELETE /api/saved-queries/{id}`,
  `POST /api/saved-queries/{id}/hunt`, `POST /api/hunt`. Queries that don't parse are refused with
  the position of the problem.
- **Python client**: `query()`, `links()`, `hunt()`, `saved_queries()`, `save_query()`.
- Database migration 0028 (`saved_queries`). Helm chart 0.51.0.

## [1.60.0] — Phase 60: Favicon pivoting

### Added
- **Favicon fingerprints** (`favicon_pivot`, active): for each domain and sub-domain, Argus fetches
  `/favicon.ico`, or the icon the homepage declares (`<link rel="icon">`). It checks the bytes really
  are an image (not an HTML "soft 404") and records a favicon node keyed by its hash.
  - **Shared icons become hubs**: every host serving the same icon links to the same node, which
    exposes an operator's estate, every instance of one product, or one phishing kit.
  - **Find it elsewhere**: ready-to-paste searches for Shodan (`http.favicon.hash:`), FOFA
    (`icon_hash=`), ZoomEye (`iconhash:`) and Censys (MD5). Argus never runs them: the analyst
    pastes them in, so the search engine sees the query, not the target.
  - The Shodan-compatible MurmurHash3 is pure Python, checked against the reference vectors.
  - Icon links to private addresses are refused by the egress guard without failing the module.
    Third parties' assets (`out_of_scope`) are never contacted.
  - A shared icon is a lead, not proof (default icons are common), so the relation's confidence
    is 0.6.
- **Graph panel** for favicon nodes: hosts serving it, hashes, and the four searches with Copy.
- **AQL example**: `category:favicon degree>=2 <-[USES_TECH]- *` lists hosts that share an icon.
- The demo includes an icon shared by three of Acme's hosts.
- Helm chart 0.50.0.

## [1.59.0] — Phase 59: The Argus Query Language and link analysis

### Added
- **Argus Query Language (AQL)**: ask the graph questions from the graph's search box, the
  API or the command line.
  - Filters: `type:ip_address geo.country:RU`, `value~"^vpn"`, `label:*acme*`,
    `confidence<0.8`, `intel.kev:*` (present), `AND` / `OR` / `NOT` / `-term` / brackets,
    dotted metadata paths, and type aliases (`ip`, `sub`, `org`, `cve`…).
  - Relation patterns: `type:domain -[RESOLVES_TO]-> ip <-[RESOLVES_TO]- sub`, `A -- B`, several
    relation types with `|`. Only complete chains match.
  - Shortest routes: `path from type:email to type:ip_address max 6`.
  - Shaping: `| sort pagerank desc | limit 20`, `| group type`, `| count`.
  - Read-only and bounded: query length, filters, regex size (no nested repetition), rows, paths
    and hops are all capped. Errors say what's wrong and point at the character.
- **Link analysis** (pure Python, cached per graph version): PageRank, betweenness (sampled on
  large graphs), Louvain clusters with modularity, articulation points (single points of failure)
  and one combined *key entity* score. Queryable as `pagerank`, `betweenness`, `community`,
  `key_score` and `articulation`.
- **In the graph view**:
  - the search box runs queries (plain names still jump to the entity), and Esc clears;
  - a new **Query** tab lists results, routes and groups, with examples and syntax;
  - matches light up on the graph, and clicking a route shows only that route;
  - the Intelligence tab gains **Link analysis**: key entities, brokers, single points of
    failure and clusters, with **Colour by cluster**.
- **API**: `POST /api/investigation/{id}/query`, `GET /api/investigation/{id}/links`,
  `GET /api/query/help`. Stored graphs are analysed off the event loop.
- **CLI**: `argus --query "<AQL>" --on <investigation id | exported JSON>` (`--query-json` for raw
  output). `IntelligenceGraph.from_dict` rebuilds a graph from a JSON export.
- Helm chart 0.49.0.

## [1.58.0] — Phase 58: Speed and a smoother live graph

### Changed
- **Compressed API responses**: responses over 1 KB are gzipped. Graphs, exports and reports are
  5–10× smaller on the wire (the demo graph: 36.8 KB → 6.9 KB). Security headers and metrics still
  apply to the final response. `ARGUS_COMPRESS_RESPONSES=false` turns it off, for example behind a
  proxy that already compresses.
- **A smoother live graph**: the browser now applies live discoveries once per animation frame in
  a single graph batch, with one redraw, one panel refresh and one feed line ("Found 37 entities:
  21 subdomain, 9 ip address…") however busy the scan is. Only the newest progress report in a
  frame is used. Background tabs catch up four times a second.
- **A quieter stream**: per-module start and finish events stay on the event bus (metrics and
  plugins) but are no longer sent to browsers. No view used them, and they were most of the
  messages on a busy scan.
- Helm chart 0.48.0.

## [1.57.0] — Phase 57: Legal documents and privacy

### Added
- **Legal documents** served by the account service at `/legal/...`:
  - Terms of Service, Privacy Policy, Acceptable Use Policy, Refunds and Cancellation, Data
    Processing Agreement and Subprocessors.
  - Written for how Argus works, and filled in with the owner's business details (owner
    console → **Legal**).
  - Marked as a draft until published. Health warns until they're complete, published and
    reviewed by a lawyer.
  - `GET /api/legal` lists them.
- **Accepting them**:
  - Once published, new accounts must agree (version and time recorded).
  - Publishing a new version asks every customer to accept again: Argus Personal shows the
    updated terms, and new work waits until they're accepted. Reading, exporting and
    backups keep working.
  - `POST /api/accounts/accept-terms`.
- **Customers' data rights**, in Argus Personal (Settings → Your data):
  - Download my account data: everything the account service holds about the account.
  - Delete my account: the customer is deleted at Stripe (ending billing), and their
    personal details, computers, emails, links and invitations are erased. Payment records
    stay anonymously for tax law. Cases stay on the computer.
  - `POST /api/accounts/export`, `POST /api/accounts/delete`, `GET /api/personal/account-data`,
    `POST /api/personal/delete-account`.
- **Retention**: records of sent emails, expired links and invitations go after 6 months;
  computers signed out over a year ago are forgotten (daily).
- **Case reviews**: cases untouched for 12 months are marked for review in the Cases list
  (`ARGUS_CASE_REVIEW_MONTHS`).
- Database migration 0027 (terms acceptance and account deletion). Helm chart 0.47.0.

## [1.56.0] — Phase 56: Backups and alerts

### Added
- **Backups in Argus Personal** (Settings → Backups): automatic, encrypted backups of
  everything (cases, evidence, settings, audit log and the encryption key) to a folder of the
  investigator's choice, ideally a synced cloud folder or an external drive.
  - Encrypted with a backup password (scrypt + AES-256-GCM in authenticated 4 MB pieces). The
    password is never stored, and nothing readable is ever written to the backup folder.
  - Every 6 or 12 hours, daily or weekly; keeps the latest N; *Back up now*.
  - *Check it*: opens a backup and verifies every file's fingerprint, changing nothing.
  - *Restore it*: checked first, then swapped in at a restart (the desktop app restarts itself).
    The previous data is kept in a `before-restore-<date>` folder.
  - Failing backups are retried within the hour and reported at sign-in; a weekly reminder
    when they're off. Backups keep working when a subscription has lapsed.
- **Backups for SQLite servers**: `ARGUS_BACKUP_DIR`, `ARGUS_BACKUP_PASSWORD`,
  `ARGUS_BACKUP_EVERY_HOURS`, `ARGUS_BACKUP_KEEP`; and `argus --backup-to`, `--backup-check`,
  `--backup-restore`.
- **Owner alerts** by email:
  - Health problems as they start (one email for several), a daily reminder while they last,
    and "Fixed" when they're resolved.
  - Disputes opened or lost, failed payments (once per customer every few days), new paying
    customers.
  - An optional daily summary.
  - Owner console → **Alerts**: choose what to get and where, send a test alert, see recent
    alerts (`ARGUS_OWNER_ALERTS_ENABLED`, `ARGUS_OWNER_ALERT_EMAIL`, `ARGUS_OWNER_ALERT_PAYMENTS`,
    `ARGUS_OWNER_ALERT_NEW_CUSTOMERS`, `ARGUS_OWNER_DAILY_SUMMARY`, `ARGUS_OWNER_SUMMARY_HOUR`).
- Health checks: **Backups** and **Disk space**.
- API: `GET/PUT /api/backups`, `POST /api/backups/run`, `/check`, `/restore`,
  `/restore/cancel`; `GET /api/owner/console/alerts`, `POST /api/owner/console/alerts/test`.
- Helm chart 0.46.0.

## [1.55.0] — Phase 55: The desktop app

### Added
- **Installers for Argus Personal**: a Windows installer (no administrator rights needed), a
  Mac disk image (Apple silicon) and a Linux archive, with Python, Argus and a private
  screenshot browser bundled. Built, tested and attached to each release by the new
  *Desktop app* workflow; run it by hand for test builds.
- **The app**: the icon opens Argus in the browser on 127.0.0.1, on the first free port from
  8765. A second click opens the running copy. No terminal window; a rotating log file in the
  data folder. Cases live in the data folder, so updates and uninstalls never touch them.
- **Quit Argus** in Settings → *Argus on this computer*, which also shows the version
  (`POST /api/personal/quit`, same-origin only).
- **Update notice**: set the newest version and download page in the owner console's new
  *Desktop app* tab (`ARGUS_DESKTOP_LATEST_VERSION`, `ARGUS_DESKTOP_DOWNLOAD_URL`). Installed
  copies ask once a day (`POST /api/accounts/app-version`, sending only the installed version)
  and offer a one-click download.
- Evidence captures also find Chrome or Edge in their usual Windows and macOS locations.
- Optional code signing and notarisation from GitHub secrets; installers carry your account
  service address and licence key from repository variables (public values only).
- Helm chart 0.45.0.

## [1.54.0] — Phase 54: Page history and reverse image search

### Added
- **Page history** (free, Internet Archive). In a case: every *different* version of a web page
  the archive holds (identical copies folded together), oldest to newest. Open any version,
  or **capture it as evidence** with the usual fingerprint and chain of custody, noted as an
  archived copy and its date.
- **Reverse image search**. In a case: where else a picture appears on the web.
  - TinEye results inside Argus (own key, or Argus credits): each site and page the picture is
    on, when TinEye first saw it, and its size.
  - One-click searches on Google Lens, Bing, Yandex and TinEye. These also appear under any
    profile picture in the entity panel, with a note that those sites see the picture's
    address and your connection.
- Both go out through the case's network route (an anonymous case never asks directly) and
  are recorded in the audit log.
- Settings: `ARGUS_WAYBACK_URL` (empty turns page history off), `ARGUS_TINEYE_API_KEY` (also in
  the owner console and in Argus Personal's own keys). Helm chart 0.44.0:
  `secrets.tineyeApiKey`.
- API: `GET /api/cases/{id}/page-history?url=`, `GET /api/image-search`,
  `POST /api/cases/{id}/image-search`.

## [1.53.0] — Phase 53: More company registers, insolvency notices and court records

### Added
- **France** (free): company details from SIRENE and the national register, and directors and
  partners with their roles in English (the French kept alongside). A person's directorships
  across every French company: by name only it's a possible match; with the same month of
  birth, a strong one.
- **Norway** (free, Brønnøysund): details, bankruptcy and winding-up flags, and the managing
  director, chair, board and auditor.
- **Finland** (free, PRH): details, former names, line of business, address, and bankruptcy or
  liquidation.
- **OpenCorporates** (own key, or Argus credits): company registers of about 140 countries
  and US states, with current officers. For a person: companies where someone of that name is
  an officer, as possible matches. Runs on the scan's own target only, so costs stay
  predictable. When the same name is registered in several places, the investigator is told.
- **The Gazette** (free): UK insolvency notices (winding-up, administration, receivership,
  bankruptcy) by exact name, newest first. Notices about people are possible matches.
  Deceased estates are never searched.
- **US court cases** (CourtListener; own key from a free account, or Argus credits): federal
  dockets where the company or person is a party.
- The findings show in the entity panel, person profiles and their PDFs. Notice and filing
  dates go on the profile's timeline.
- Directors' dates of birth are kept as month and year only. People a register marks as
  deceased are left out.
- Names written properly: hyphenated and apostrophe names, and company endings such as AS,
  ASA, Oy, Oyj, GmbH and SARL.
- Settings: `ARGUS_OPENCORPORATES_API_KEY`, `ARGUS_COURTLISTENER_API_KEY` (also in the owner
  console and in Argus Personal's own keys), `ARGUS_FRANCE_REGISTRY_URL`,
  `ARGUS_NORWAY_REGISTRY_URL`, `ARGUS_FINLAND_REGISTRY_URL` and `ARGUS_GAZETTE_URL` (empty
  turns a source off). Helm chart 0.43.0.

## [1.52.0] — Phase 52: The owner console

### Added
- **Owner console** at `/admin`: the server owner's own control panel.
- **Only the owner can open it**:
  - one owner, ever: the email in `ARGUS_OWNER_EMAIL`; set-up also needs the server's
    administrator key and closes for good once done;
  - sign-in is a password plus a 6-digit authenticator code (RFC 6238), with ten one-time
    recovery codes; no code is accepted twice;
  - five wrong attempts lock the console for 15 minutes; sign-ins, lock-outs and security
    changes are emailed to the owner;
  - sessions last 8 hours, end after 30 minutes idle, are stored only as hashes, and are
    same-site only; sensitive changes need a code from the last 10 minutes;
  - API keys, workspace users and single sign-on can never open the console. Once the owner
    exists, no administrator key is ever recreated automatically;
  - an optional "owner only" switch stops API keys and other administrators from
    administering the server.
- **Overview**: health checks with plain fixes (database, public address, account service,
  encryption, Stripe and its webhook, email and its queue, background jobs), the business at
  a glance, and recent activity.
- **Settings changed from the browser, applied live** (no restart, other servers within 30
  seconds):
  - Stripe keys, prices and credit packs, with a "Test connection" button;
  - the mail server, senders and support address, with "Send test email";
  - sign-ups, trial length and offline days;
  - the paid data sources' keys;
  - each plan's monthly credits and computers.
  - Each value is checked before saving. Secrets are encrypted, never shown back and never
    logged. Clearing a value returns to the deployment's own.
- **Security**: sessions (sign out one or all others), change password, new recovery codes,
  move the authenticator to a new phone, every API key (revoke), and the activity log with
  filters.
- The owner's session also opens the main app as its administrator.
- Helm chart 0.42.0: `config.ownerEmail`. Migration 0026 (`owner`, `owner_sessions`).

## [1.51.0] — Phase 51: Four plans, each with what it needs

### Changed
- **Plans** are now Bring your own keys, Personal, Professional and Business. The Team plan is
  renamed **Business** (migration 0025); `ARGUS_STRIPE_PRICE_TEAM` becomes
  `ARGUS_STRIPE_PRICE_BUSINESS`, and Helm's `config.stripePriceTeam` becomes
  `config.stripePriceBusiness`.

### Added
- **What each plan includes**:
  - every plan: all investigation tools;
  - Professional and Business add monitoring and watches (scheduled scans, account and breach
    watches, scheduled reports), branded reports and playbooks;
  - Business adds team tools;
  - the free trial includes the Professional features.
- **Enforced from the licence**:
  - the plan's features are inside the signed licence, so Argus Personal enforces them even
    offline;
  - a locked action answers with which plans include it;
  - what already exists stays readable, and background runs pause.
- **Bring your own keys plan** (`ARGUS_STRIPE_PRICE_BYOK`): the cheapest, with no included
  credits and one computer.
- **Your own API keys** in Argus Personal (Settings), for Companies House, web search and Claude:
  - stored encrypted on the computer with its own key (created on first start), never sent to
    the account service;
  - lookups with them go direct and cost no credits;
  - available on every plan.
- **Business**:
  - an optional one-off set-up fee (`ARGUS_STRIPE_PRICE_BUSINESS_SETUP`), charged with the
    first payment;
  - the owner can **create accounts** for their people, who are emailed a link to choose their
    password; existing Argus accounts get an invitation instead, so no account is taken over;
  - the owner can **sign a member out of every computer** (a lost laptop).
- Settings: plan cards showing what each plan includes, with a seat count for Business, and
  "Not in your plan" for locked features.
- API: `GET/PUT/DELETE /api/personal/keys/{provider}`, `POST /api/teams/add`,
  `POST /api/teams/sign-out-member`, and the Argus Personal equivalents. Helm chart 0.41.0.

## [1.50.0] — Phase 50: Team plans

### Added
- **Team plan**, priced per seat (`ARGUS_STRIPE_PRICE_TEAM`):
  - the owner chooses the seats at checkout and changes them in Manage billing;
  - 1,000 shared credits a month per seat, plus any credit packs the owner buys;
  - each member has 2 computers.
- **Invitations by email**:
  - the owner invites from Settings; an invitation works once, for a week, and is stored only
    as a hash; inviting again replaces it, and the owner can cancel it;
  - invitations can't exceed the free seats.
- **Joining** at `/join-team` on the account service, with an existing Argus account (its
  password) or a new one:
  - someone with their own paid subscription is asked to cancel it first, so nobody pays
    twice;
  - nobody can join a full team or two teams.
- **Members follow the team**:
  - their licence carries the team's plan, status and paid-until date;
  - if the team's subscription lapses, ends or is on hold, every member goes read-only (cases
    kept);
  - someone removed, or who leaves, goes back to their own account as it was.
- **Shared credits, private work**:
  - lookups are charged to the team's pool, and each records which member used it;
  - the owner sees members, invitations, last sign-in and credits used this month, never
    what was looked up or anything about anyone's cases.
- Emails: team invitation, member joined, member left, removed from the team. Members get no
  trial reminders.
- Business page: team seats and members; revenue counts every seat; members aren't counted
  as trials.
- API: `POST /api/teams/status|invite|cancel-invite|remove|leave|join/info|join`; Argus
  Personal: `GET /api/personal/team`, `POST /api/personal/team/invite|cancel-invite|remove|leave`.
  Migration 0024.
- Helm chart 0.40.0: `config.stripePriceTeam`.

## [1.49.0] — Phase 49: Refunds and disputes

### Added
- **Refunds** (`charge.refunded`):
  - for a credit pack, the credits bought with the refunded part are taken back (a partial
    refund takes back its share). Credits already spent can't be taken back: the balance never
    goes below zero, and the shortfall is recorded;
  - for a subscription payment, the refund is recorded and the customer emailed. Access is
    unchanged: cancelling the subscription in Stripe ends it as usual.
- **Disputes / chargebacks** (`charge.dispute.created`, `charge.dispute.closed`):
  - the account is put **on hold**: read-only, cases kept, sign-in refused with "contact
    support";
  - the payment's credits are held back, and the customer is emailed kindly in case it was a
    mistake;
  - subscription changes arriving during the hold don't lift it;
  - **won** (or withdrawn): the hold is lifted, the account returns to its earlier status and the
    credits are returned, with an email;
  - **lost**: the hold stays, and the Business page asks the operator to decide.
- Business page: open and lost disputes under "Needs attention"; refunds and disputes for the
  period; each account's payments with refund and dispute state.
- Emails: refund issued, account on hold, account active again.
- New table `billing_payments` (migration 0023). Credit ledger entries of kind `reversal`.
- Stripe webhook: also send `charge.refunded`, `charge.dispute.created`, `charge.dispute.closed`.

## [1.48.0] — Phase 48: Account emails and password resets

### Added
- **Emails to account holders** from the account service (through the SMTP server already used
  for notifications):
  - account emails, always sent: welcome; payment received (plan active); payment failed (with
    the grace period and how to fix it); payment went through after all; plan changed;
    cancellation confirmed (with the last day); subscription ended; credits added; password
    reset; password changed;
  - reminders: trial ending in three days, trial ended. Each has a one-click unsubscribe link and
    a `List-Unsubscribe` header (RFC 8058 one-click supported); the choice is remembered.
- **Reliable sending**: an outbox (migration 0022) so each email is sent exactly once however
  often Stripe repeats an event or however many servers run; retried for about half a day when
  the mail server is down; the text is deleted once sent; history per account on the Business
  page.
- **Forgot your password?** on Argus Personal's sign-in screen opens the account service's reset
  page. The emailed link works once, for an hour, carries its secret in the URL fragment (never in
  server logs) and is stored only as a hash. A new password signs every computer out and is
  confirmed by email. The answer never reveals whether an email has an account; at most three
  links an hour per account.
- Settings: `ARGUS_ACCOUNT_EMAILS_ENABLED`, `ARGUS_ACCOUNT_EMAIL_FROM`, `ARGUS_SUPPORT_EMAIL`.
  Helm chart 0.38.0: `config.accountEmails`, `config.accountEmailFrom`, `config.supportEmail`.
- API: `POST /api/accounts/password-reset`, `POST /api/accounts/password-reset/confirm`,
  `GET|POST /api/accounts/emails/unsubscribe`; `GET /api/accounts/{id}` lists the account's emails.

## [1.47.0] — Phase 47: Business dashboard

### Added
- **Business** page for the operator of the account service (platform admins only; shown only
  on an account service):
  - paying customers by plan, monthly recurring revenue at Stripe's prices (yearly prices count
    a twelfth), customers on trial and the share of finished trials that became paying, and
    payments due;
  - new accounts per week for twelve weeks (with how many now pay), with a table view;
  - credits used by source over 30 days, 90 days or 12 months (refunded lookups don't count),
    the accounts using the most, credits bought and credit packs sold;
  - **Needs attention**: payments failing, trials ending within three days, trials that ended
    without paying, accounts locked after wrong passwords, paying customers out of credits.
- **Accounts**: search by email, name, account or Stripe id, filter by status and plan, and
  download as CSV (cells that could run as spreadsheet formulas are neutralised; the export is
  audited). Open an account to change its plan, status or paid-until date, add or remove credits
  with a reason, sign a computer out, and see its credit history.
- API: `GET /api/business/summary?days=`, `GET /api/business/accounts`,
  `GET /api/business/accounts.csv`; `/api/auth/config` says whether this is an account service.

## [1.46.0] — Phase 46: Payments

### Added
- **Stripe payments** on the account service:
  - subscribe to the Personal or Professional plan, or buy a credit pack, on Stripe's own
    payment page (Argus never sees card details);
  - **Manage billing** opens Stripe's customer portal: card, invoices, change plan, cancel;
  - prices are set in Stripe and shown as Stripe has them.
- **Webhook** `POST /api/billing/webhook` keeps accounts in step:
  - paid or renewed: plan, *active*, paid until the period's end;
  - failed payment: *past_due*, still usable for at least 7 days while Stripe retries;
  - cancelled: usable to the end of the paid period, then read-only;
  - credit pack paid: credits added;
  - upgrade mid-month: the bigger allowance at once.
- Safeguards: signature checked (secret, exact message, five-minute window), each event applied
  once (new `billing_events` table, migration 0021), subscriptions re-read from Stripe so
  out-of-order events can't undo a payment, an old subscription ending can't cancel a new one,
  test-mode services refuse live events, return addresses restricted, audit entries.
- Argus Personal: Subscribe, Buy credits and Manage billing in Settings; returning from Stripe
  checks the subscription straight away.
- API: `GET /api/billing/catalogue`, `POST /api/billing/checkout`, `POST /api/billing/portal`;
  Argus Personal: `GET /api/personal/billing`, `POST /api/personal/billing/checkout`,
  `POST /api/personal/billing/portal`.
- Settings: `ARGUS_STRIPE_SECRET_KEY`, `ARGUS_STRIPE_WEBHOOK_SECRET`,
  `ARGUS_STRIPE_PRICE_PERSONAL`, `ARGUS_STRIPE_PRICE_PROFESSIONAL`, `ARGUS_STRIPE_CREDIT_PACKS`,
  `ARGUS_BILLING_RETURN_URL`. Helm chart 0.36.0: `secrets.stripeSecretKey`,
  `secrets.stripeWebhookSecret` and the `config.stripe*` values.

## [1.45.0] — Phase 45: Relationships over time, and exports

### Added
- **Time slider on the link chart**: drag through the years to see the network as it stood:
  - relationships appear in the year they began and disappear after they ended;
  - people with no relationship that year fade;
  - **Play** steps through the years;
  - relationships with no dates can be shown or hidden.
- **Picture**: download the link chart as a PNG.
- **PDF report of the network**:
  - the chart as on screen, the most connected people, go-betweens and groups, every
    relationship (kind, how sure, when, how it was found), and who is not connected yet;
  - with the slider set, the network as it stood that year.
- **Profile PDF**: a person's or organisation's full profile, with a Download PDF button in the
  profile window.
- Both PDFs:
  - are marked *CONFIDENTIAL: contains personal data* on every page, with the case, the time
    generated and page numbers;
  - say that likely and possible relationships and name matches are leads, not facts;
  - never name protected people;
  - are recorded in the audit log.
  - The chart picture sent by the browser is checked and re-drawn as a clean PNG before it goes
    into the PDF.
- API: `POST /api/cases/{id}/network.pdf` (`as_of`, `chart_png`) and
  `POST /api/cases/{id}/entities/{item}/profile.pdf`. Python client: `network_pdf()`,
  `profile_pdf()`.

## [1.44.0] — Phase 44: People from scans, and person profiles

### Added
- **People join the case from scans automatically.** When a scan linked to a case finishes (from
  the case, or from a playbook), the people and organisations it is fairly sure of (80% or more)
  are added to the case, with the relationships between them:
  - officers become *director of*, people with significant control *owner of*, an account's owner
    *uses*, wallets spent together *shares a wallet with*;
  - start and end dates are kept;
  - each entry notes the scan it came from and what the scan learned (role, date of birth,
    nationality, a possible sanctions match…);
  - nothing is added twice (the same kind and value, ignoring case and spacing). Things found
    only about third parties, and very weak finds, are left out.
- **"From scans"** in a case's People & entities card: everything a linked scan found that could
  join the case (accounts, usernames, emails, phones, wallets, places, and less certain people),
  ticked to add, with the relationships between them.
- **Person profiles**: click a person or organisation (in the case, or "Open full profile" on the
  link chart) for everything the case knows about them:
  - details and notes;
  - relationships, with kinds, dates and evidence;
  - accounts and contacts, and places;
  - their place in the network (key person, go-between, group);
  - what linked scans found: date of birth, nationality, directorships with dates, possible
    sanctions matches (with contradicting details), Offshore Leaks, public profile details;
  - a timeline from events, relationships and company registers;
  - every note, event and evidence document that names them or their usernames and contacts,
    with the passage around each mention.
- Protected people have no profile, and are blanked out of the passages shown in others'
  profiles. Viewing a profile is recorded in the audit log.
- API: `GET`/`POST /api/cases/{id}/scan-people`, `GET /api/cases/{id}/entities/{item}/profile`.
  Python client: `profile()`, `scan_people()`, `add_scan_people()`.

## [1.43.0] — Phase 43: Relationship mapping and the link chart

### Added
- **Kinds of relationship** for links between people and organisations, in six groups:
  - **family**: spouse or partner, parent, sibling, relative;
  - **work**: works for, colleague, director or officer, co-director;
  - **business and money**: owns or controls, business partner, client, pays or funds;
  - **social**: friend, associate, communicates with, follows online;
  - **shared details**: shares a phone, email, address, wallet or website; uses;
  - **other**.
  - Each kind knows whether it reads the same both ways.
  - Links can also record when the relationship began and ended, the evidence that shows it,
    and how it was found.
- **Suggested relationships**, found in the case's own material and never added automatically:
  - **company registers** from linked scans: officers and owners of the case's companies, and
    co-directors (marked when their appointments didn't overlap);
  - **shared details**: people linked to the same phone, email, address, wallet or website, or
    with the same detail recorded about them (labels such as "Mobile" or "Home address" are
    understood);
  - **same employer** recorded;
  - **named together** in the same note or evidence document.
  - Each suggestion says why and how sure it is.
- **Network analysis** (`GET /api/cases/{id}/network`):
  - the most connected people;
  - go-betweens who link otherwise separate groups;
  - the groups themselves;
  - people not connected to anyone yet.
- **How two people are connected** (`GET /api/cases/{id}/network/path`): the best-supported chain
  of relationships, as strong as its weakest link, plus the connections they share.
- **Link chart** tab in every case:
  - an interactive map coloured by kind of relationship, with line style showing how sure each
    link is;
  - filters, and colouring by type or by group;
  - details and relationships for each person;
  - tracing the chain between two people;
  - suggestions to add with one click.
- **Protected people** (for example, children):
  - shown on the link chart only as "Protected person";
  - left out of suggestions and of the analysis lists;
  - for the AI analyst, their entry is removed and their name blanked out of every note and
    document it reads.
- Python client: `case_network()`, `connection()`, `suggested_relationships()`.

## [1.42.0] — Phase 42: Bigger username search, and same-person checks

### Added
- **A second community username catalog**: Maigret's (MIT licence), read at run time like
  WhatsMyName:
  - about 8,000 usable sites;
  - the most visited 3,000 are checked by default (`ARGUS_USERNAME_CATALOG_EXTRA_LIMIT`);
  - site engines (shared forum software) are applied;
  - entries Argus can't check safely are skipped (no HTTPS, redirect-only checks, disabled,
    unreadable rules).
  - Each site is checked once across all lists, by name and by address, and the hand-checked
    list wins over WhatsMyName, which wins over Maigret.
  - As before, every hit is checked against a random, certainly-unregistered name.
  - Settings: `ARGUS_USERNAME_CATALOG_EXTRA_URL` and `ARGUS_USERNAME_CATALOG_EXTRA_FILE` (for
    offline use).
- **Profile details from any site**: for accounts on sites without an official API, Argus reads
  the public page's link-preview information:
  - the name, bio, photo and location (OpenGraph, Twitter cards, JSON-LD `Person`);
  - links to the owner's other accounts (`sameAs`, `rel="me"`).
  - Titles that are only the handle or the site's name, sales-pitch descriptions and sign-in
    pages are ignored.
- **Same person or not**: each account's public profile is compared with the person's other
  accounts:
  - **agreements**: a link between them, both linking to the same website, the same photo, the
    same name (compared word by word), similar bios, the same place;
  - **conflicts**: different real names, different places.
  - Accounts found only because the username exists are upgraded to *strong* when another
    account clearly matches.
  - Accounts are marked **Doubtful** when everything points to a different person.
  - The People page shows the reasons for each.
- Profiles keep their outbound links, for these comparisons.

## [1.41.0] — Phase 41: The case vault

### Added
- **Case vault** (Argus Personal and other single-computer installations): cases, evidence and
  scan results encrypted on disk with the investigator's passphrase.
  - **Keys:**
    - a random 256-bit data key encrypts the data with AES-256-GCM: a fresh nonce for every
      value, and each value bound to its column;
    - the data key is stored only wrapped, by a key derived from the passphrase with scrypt (128
      MiB of memory per attempt), and separately by a one-time **recovery code** shown once at
      set-up;
    - changing the passphrase re-wraps the key without re-encrypting the data;
    - a new recovery code can be issued, and the old one stops working.
  - **Encrypted:**
    - case titles, purposes and summaries;
    - notes, entities, links and events;
    - evidence addresses, titles, notes, manifests and files, and custody details;
    - watched accounts' profiles and history;
    - playbook runs;
    - scan targets, and everything scans found;
    - audit event details, alerts, monitors, reports and their files, and queued notifications.
    Identifiers, dates, statuses and counts stay readable.
  - **No leftovers on disk.** Deleted and overwritten data is zeroed (`secure_delete`), and after
    encrypting or decrypting the database file is rebuilt and its write-ahead log emptied. A test
    reads the raw files to prove the case's words are no longer there.
  - **Locked:**
    - every API request except unlocking, sign-in and health checks answers `423 Locked`, and the
      web interface shows an unlock screen;
    - background jobs (monitors, account watches, scheduled reports, the scan janitor) wait;
    - start-up recovery of interrupted scans and playbooks runs once it is unlocked.
  - **Auto-lock** after `ARGUS_VAULT_IDLE_MINUTES` (15) without activity, never during a scan or
    playbook. A lock button sits in the top bar.
  - **Unlocking:**
    - attempts are rate-limited per caller and overall;
    - failed attempts are written to the audit log at the next successful unlock (the audit log
      is itself encrypted).
  - **Turning it on or off** encrypts or decrypts everything, resumably: an interrupted pass
    finishes at the next unlock.
  - Search, history filters and comparisons with earlier scans keep working: with the vault on,
    they match after decryption.
- API: `/api/vault/status`, `/enable`, `/unlock`, `/lock`, `/passphrase`, `/recovery-code`,
  `/disable`. Python client: `vault_status()`, `unlock_vault()`, `lock_vault()`.

## [1.40.0] — Phase 40: Network ranges

### Added
- **Network ranges** (`network_ranges`), from the official internet registries (RIPEstat and
  RDAP, free and public; the target is never contacted):
  - **for an IP address**: the address block it belongs to, who it is registered to, the
    country, the registry, the abuse contact, and the network (ASN) announcing it;
  - **for a network (ASN)**: its holder and every address range it announces, IPv4 and IPv6,
    with the number of IPv4 addresses;
  - **for a company**: networks registered in its name, matched name against name. A match is
    marked as likely, to be confirmed.
  - Addresses and networks of **cloud and hosting providers** (Amazon, Cloudflare, Google,
    Microsoft, OVH, Hetzner…) are marked *shared*, and their ranges aren't listed: they belong
    to thousands of unrelated customers.
  - Ranges are listed, **never scanned**.
- **Playbooks**: company due diligence finds the company's own networks and their ranges; website
  background shows who owns each address the site uses.
- **Graph**: "Address block" and "Network" panels, with every range listed.

### Fixed
- Timeouts in Argus Connect lookups and the AI analyst's Connect route are now caught on
  Python 3.10 too, where a timeout is a different kind of error from later versions.

## [1.39.0] — Phase 39: Phone footprint

### Added
- **Phone numbers, properly**: `phone_recon` now uses Google's libphonenumber, covering every
  country, offline:
  - whether the number is **valid** (a real, allocated range), including ranges reserved for TV
    and film;
  - the country, and for landlines the **area**;
  - the **line type**: mobile, landline, **VoIP**, toll-free, premium-rate, personal number…
    VoIP and personal numbers are flagged as often used to hide who is behind a number;
  - the original carrier, the time zones, and every way the number is written.
  - It contacts nobody, so it runs in passive scans and anonymous cases, and as enrichment on
    every number found.
- **Web mentions** (`web_mentions`): where a phone number or email address appears on the web:
  - searches for the number in all its written forms, or the exact email address;
  - **keeps only results that really contain it** (near misses dropped);
  - sorts pages into nuisance-call report sites, paste sites, social media, classifieds and other
    pages. They are recorded as third-party pages, never scanned;
  - invented or mistyped numbers are never searched, so they cost nothing.
- **Web search in Argus Connect** (the Brave Search API): 1 credit per search, refunded when
  nothing is found, or free with your own key (`ARGUS_WEB_SEARCH_API_KEY`).
- **Phone number playbook**: number facts and web mentions, preserving the pages that mention it
  (reports first), with findings for:
  - VoIP and personal lines, and numbers that aren't real;
  - mentions on nuisance-call report sites and paste sites.
  The email footprint playbook searches for mentions too.
- **Graph**: a "Phone number" panel (validity, line type, carrier, area, time zone) and an "On the
  web" panel listing confirmed mentions.
- Helm: `secrets.webSearchApiKey`.

### Changed
- The phone module no longer adds a "Telecom Region" organisation to the graph. It was not a real
  organisation, and was screened against sanctions lists as if it were.

### Not added, deliberately
- **Checking which messaging apps a number is registered with.** This only works by misusing the
  apps' contact matching. It breaks their terms, is unlawful in many places, and can alert the
  person.

## [1.38.0] — Phase 38: Website crawling

### Added
- **Website crawler** (`site_crawler`): reads a whole website, not just its home page:
  - starts from the home page and the site's sitemap, follows links within the site only, up to
    `ARGUS_CRAWL_MAX_PAGES` (40) pages, pausing `ARGUS_CRAWL_DELAY_SECONDS` (0.5) between them;
  - **obeys robots.txt** (rules for Argus, else for every crawler; the longest rule wins) and
    counts the pages it skipped;
  - follows redirects only within the site; never fetches images, scripts, login, cart or admin
    pages; reads at most 600 KB per page;
  - lists **email addresses** (including "name [at] site [dot] org"), marking addresses outside
    the site's own domain, such as a personal Gmail;
  - lists **phone numbers** (with a country code), **crypto wallets** (checksums verified) and
    **social media accounts** linked (X, Facebook, Instagram, LinkedIn, YouTube, TikTok,
    Telegram, GitHub, WhatsApp, Bluesky, Patreon, GoFundMe, PayPal…; share buttons ignored);
  - lists **documents offered** (PDF, Word, Excel…); up to ten on the site itself are opened to
    read their hidden author, company and software, and real author names become people in the
    graph;
  - records **analytics and advertising IDs** (Google Analytics, Tag Manager, AdSense, Meta
    pixel) across every page;
  - records the **other websites it links to** by name only: they are never visited or scanned;
  - notes the page each item was found on.
  - Active (it visits the site), so passive-only scans and anonymous cases skip it.
- **Website background playbook** now reads the whole site, preserves the home page plus the
  contact, about, team and legal pages, and reports:
  - published contacts, with outside email addresses and wallets marked *worth checking*;
  - document authors;
  - analytics IDs.
- **Graph**: a "Website read" panel (pages read, skipped by robots.txt, IDs, linked sites, the
  page list) and "Where it was found" on everything the crawler found.

## [1.37.0] — Phase 37: Playbooks

### Added
- **Playbooks** (new **Playbooks** tab in every case): the standard steps of an investigation, run
  in order from one starting point, inside a case:
  - **Company due diligence**: registers, directors and owners, parent companies, sanctions and
    offshore leaks; the register entries preserved as evidence;
  - **Person background**: directorships, sanctions and leaks (name matches marked as
    possibilities); never for children;
  - **Online identity**: accounts for a username and its variants on hundreds of sites; each
    profile found preserved;
  - **Email footprint**: domain, breaches, published keys and the accounts behind the username;
  - **Crypto trail**: payments, services, same-owner wallets and sanctioned counterparties;
  - **Website background**: registration, history, related and look-alike domains; the home page
    preserved through the case's route;
  - **Phone number**: country, carrier and line type.
- **Steps**:
  - **scan**: linked to the case, through its route; anonymous cases use passive sources only;
  - **capture**: preserves the pages that matter, with fingerprints and custody;
  - **findings**: what stands out, most serious first, written to the case as a note;
  - **brief**: an optional AI analyst briefing, only when asked for and confirmed.
- **What stands out**: possible sanctions matches (downgraded when birth year or nationality
  contradict), sanctioned wallets and counterparties, same-owner wallets, Offshore Leaks, breaches,
  directors and owners, accounts found, and names with no exact register match. Ticked items are
  added to the case as entities.
- **Reliable runs**:
  - progress is saved after every step and shown live;
  - a step that can't run (a source needs a key, no capture browser) is skipped or fails without
    stopping the others;
  - one run per case at a time, and a run can be stopped;
  - runs left unfinished by a restart are marked *interrupted*; in a cluster, only the restarted
    server's own runs;
  - playbook scans wait for a free slot under the cluster-wide scan limit.
- **Accountability**: starting a run (with its purpose), every scan, capture and briefing it
  makes are written to the audit log.
- API: `GET /api/playbooks`; `GET`/`POST /api/cases/{id}/playbooks`;
  `GET /api/cases/{id}/playbooks/{run}`; `POST .../{run}/cancel`. Migration `0020`.
- Python client: `playbooks()`, `run_playbook()`, `playbook_run()`.

### Changed
- The AI analyst's work is shared by the button and the playbook step, so both record custody and
  audit entries the same way.

## [1.36.0] — Phase 36: The AI analyst

### Added
- **AI analyst** in every case (new **AI analyst** tab), powered by Claude:
  - **Brief me**: a summary of what the case shows, key findings with their sources and
    confidence, gaps and open questions, next steps (what, why and how), and cautions;
  - **Find names & dates**: people, organisations, accounts, emails, phones, domains, addresses,
    places, vehicles, documents, wallets and dated events named in the evidence, each with the
    exact words it came from; the investigator ticks what to add;
  - **Draft a report**: an editable Markdown draft with cited sources, saved as a note or
    downloaded.
- **Grounded answers**: every part of the case material carries a reference (`[N1]`, `[D2]`...).
  Citations to references that don't exist are dropped or flagged; each extracted name and date is
  checked against its quoted words and marked *checked* or *unverified*.
- **Evidence it reads**: notes, entities, links, events, linked scans, the text of captured pages,
  and text, CSV, JSON, e-mail and PDF files added as evidence. Photos and other files are listed as
  not readable. Up to 60,000 characters per document and `ARGUS_ANALYST_MAX_CHARS` (400,000) per
  request; anything shortened or left out is listed, never cut silently.
- **Safety**:
  - nothing is sent without confirmation (`acknowledged: true`), every time; the dialog shows the
    size, the documents, the cost, and a stronger warning for anonymous cases;
  - the analyst is told to treat evidence as data and never follow instructions inside it, to keep
    fact and inference apart, never to profile children (possible children it marks are removed),
    and to suggest only lawful steps;
  - each document sent is written to its **chain of custody** ("sent for AI analysis"); the audit
    log records task, size and route, never the content;
  - suggestions are never added automatically.
- **Two ways to reach it**:
  - your own Claude API key (`ARGUS_ANTHROPIC_API_KEY`): material goes straight to Anthropic;
  - **Argus Connect** (Argus Personal, signed in): `POST /api/connect/ai/{task}` on the account
    service runs it with the operator's key for **Argus credits** (brief and extract 10, report
    20, plus 2 per 50,000 characters beyond the first 50,000), refunded on failure or refusal.
    The material passes through and is never stored; the ledger records only `ai/<task>`.
- **Model**: the newest Claude Opus model the key can use (or `ARGUS_ANALYST_MODEL`), adaptive
  thinking, effort `ARGUS_ANALYST_EFFORT` (default `high`), structured output for briefs and
  extraction, streaming, and server-side fallback if the model declines on safety grounds.
- API: `GET /api/analyst`, `GET /api/cases/{id}/analyst/preview`, `POST /api/cases/{id}/analyst`.
- Python client: `analyst_preview()`, `analyse_case()`.
- Helm: `secrets.anthropicApiKey`.

### Changed
- The subscription card lists the AI analyst's prices and explains what passes through the
  account service.
- New dependency: the official Anthropic Python SDK.

## [1.35.0] — Phase 35: Companies, sanctions & leaks, and Argus credits

### Added
- **Company and person targets**: a company name ("Acme Holdings Ltd") or a full name ("Jane
  Roe") is detected automatically.
- **Name matching**:
  - accents, punctuation, "SURNAME, Given" order, initials, middle names and legal forms
    (Ltd, LLC, PJSC, GmbH…) are handled;
  - for people, every word must match: "John Smith" never matches "Johnson Smithers", and one word
    never identifies a person;
  - each match carries a 0–1 score.
- **Sanctions screening by name**:
  - the US OFAC SDN list with aliases, the UK Sanctions List (current FCDO and previous OFSI
    layouts) and the UN Consolidated List, each loaded independently and cached daily;
  - matches show the list, programmes, date of birth and nationality;
  - **contradicting details are flagged** ("Born 1980, but the listed person was born 1975").
- **UK Companies House** (`companies_house`):
  - company details, officers with roles and dates;
  - persons with significant control, with the nature of control;
  - each director's other companies (capped per company);
  - a typed-in name gives possible director matches, with month and year of birth;
  - near misses become `registry_candidates` instead of a guess.
- **GLEIF**: LEI, legal and head-office addresses, jurisdiction, direct and ultimate parents.
- **SEC EDGAR**: CIK, ticker, state of incorporation, industry, former names, recent filings
  (`ARGUS_SEC_USER_AGENT`).
- **ICIJ Offshore Leaks**: people and companies named, with links, credited under the ODbL.
- **Argus Connect and Argus credits** (migration `0019`):
  - the account service holds premium-source keys and runs a **fixed menu of lookups**
    (validated parameters, fixed URLs: never an open proxy);
  - it charges credits atomically: a monthly allowance per plan first, then purchased credits;
  - failures, invalid requests and "not found" cost nothing;
  - a ledger records each change without the query text;
  - admin top-up endpoint for payment webhooks.
  - Argus Personal uses it automatically when no own key is set, and shows credits on the
    subscription card.
- Graph panels for companies (register, LEI, SEC), people (role, dates, birth month, other
  companies), sanctions matches and Offshore Leaks hits. Helm 0.25.0 values, Python client
  `add_credits()`.
- `docs/explained/35-companies-sanctions-and-credits.md`.

## [1.34.0] — Phase 34: Crypto investigations

### Added
- **Wallet targets.** Scans accept Bitcoin and Ethereum-style addresses (detected
  automatically). Every address's checksum is verified, so mistyped or invented addresses are
  refused with an explanation:
  - Base58Check for legacy and script addresses;
  - Bech32 and Bech32m for SegWit and Taproot (BIP 173 and BIP 350);
  - EIP-55 for Ethereum, using a Keccak-256 implementation checked against SHA-3 at every padding
    length.
- **Bitcoin wallets** (`bitcoin_wallet`, Esplora API, e.g. mempool.space):
  - balance, totals, transaction count and active dates;
  - who paid the wallet and whom it paid (amounts, counts, dates);
  - **same-owner addresses** by the common-input heuristic, with **CoinJoins detected and
    excluded** from both same-owner links and payments.
- **Ethereum-compatible wallets** (`evm_wallet`, Blockscout, any number of chains):
  - balance, transaction and token-transfer counts per chain;
  - native and token flows (failed transactions excluded);
  - public labels (exchanges, contracts) and ENS names.
- **Sanctions screening** against the US Treasury OFAC SDN list (official CSV files, cached daily,
  or offline copies). Every wallet and every counterparty is checked, with the designated party's
  name and programmes.
- **Services are not followed**: exchanges, contracts and very busy wallets are flagged, and the
  trail stops there, so strangers are never linked through an exchange.
- **Wallets on websites**: scans pick up checksum-valid addresses on a site's pages (including
  `/donate`).
- Graph: wallet type and panel (badges, sanctions warnings, balances, money in and out, explorer
  link). Cases: "wallet" entities, from the graph too. Helm 0.24.0 settings.
- `docs/explained/34-crypto-investigations.md`.

### Fixed
- The graph's details panel now refreshes when a scan finishes, so details that modules add late
  in a scan (for any entity type) appear without reopening the investigation.

## [1.33.0] — Phase 33: Argus accounts & Argus Personal

### Added
- **Argus Personal** (`argus --personal`, `ARGUS_EDITION=personal`): one investigator's Argus on
  their own computer, listening on 127.0.0.1 only, with its data in the user's application-data
  folder.
- **Unlocked by an Argus account.** Sign-in and sign-up happen in the app; the API, including
  admin API keys, answers only after sign-in.
- **The account service** (`ARGUS_ACCOUNT_SERVICE_ENABLED`, migration `0018`):
  - subscription accounts with plans (trial, personal, professional), statuses (trialing,
    active, past_due, cancelled, suspended) and a paid-until date;
  - per-plan computer limits (sign out on one to use another);
  - scrypt password hashing; lock-out after five failed sign-ins; no account enumeration (same
    answer and timing for unknown emails); open or closed sign-up; rate limits;
  - administration endpoints, ready for a payment provider's webhook.
- **Signed licences** (Ed25519):
  - issued per computer, checked offline with the public key, impossible to forge or edit;
  - bound to the issuing service and the computer, so a licence copied to another computer is
    refused;
  - renewed daily in the background; works offline for 14 days by default.
- **Never held hostage**: when a subscription is not current (ended, cancelled, offline too long,
  or the computer was signed out elsewhere), Argus Personal turns **read-only**. Cases stay
  readable, verifiable and exportable, and new work answers `402` with the reason. A banner shows
  it, with "Check again".
- Settings → **Your Argus subscription**: plan, status, paid-until, last renewal, offline limit.
- `argus --generate-licence-keys`; Helm 0.23.0 values for the account service; Python client
  `subscription_accounts()`, `set_subscription()`.
- `docs/explained/33-accounts-and-argus-personal.md`.

## [1.32.0] — Phase 32: Timeline & map

### Added
- **Case timeline** (`/api/cases/{id}/timeline`): investigator events, watched-account changes,
  captures and uploads, linked scans, and the moment each photo in the evidence was taken (read
  from its own metadata, flagged approximate when its time zone is unknown; not duplicated when
  already added by hand). The **Timeline** tab has an activity chart on a true time scale (day,
  month or year), filters by kind, and a CSV export (formula-safe).
- **Case map** (`/api/cases/{id}/places`): location and address entities with coordinates, photos
  with GPS, and addresses looked up on request. The **Map** tab is drawn by Argus itself: no
  mapping library, no third-party scripts. It supports dragging, zooming and the keyboard,
  shows details on click, has "show all", and exports KML for Google Earth.
- Coordinates are read as decimal, degrees-minutes-seconds (`51°30'02.5"N 0°07'28.6"W`,
  `40.7128° N`), or OpenStreetMap and Google Maps links; 0, 0 is ignored.
- **Address look-up** (`POST /api/cases/{id}/items/{item}/geocode`), Nominatim-compatible
  (`ARGUS_GEOCODER_URL`): only on request, through the case's route (anonymous cases never go
  direct), at most once a second, stored on the entity and audited.
- Python client: `case_timeline()`, `case_places()`, `geocode()`.
- `docs/explained/32-timeline-and-map.md`.

### Security
- **Map images are fetched by the server** (`/api/map/tiles`, `ARGUS_MAP_TILE_URL`), validated
  (images only, size-capped) and cached, so the investigator's browser never tells a map provider
  which area they are studying.
- Reading photos' dates and positions for the map and timeline is Argus's own background work,
  so it is not written to the custody log as a person viewing the evidence.

## [1.31.0] — Phase 31: Images & documents

### Added
- **Inspect** evidence files (photos, PDFs, Word, Excel, PowerPoint): what they reveal, and
  signs of editing, all read on the server.
  - **Photos**:
    - EXIF camera, lens and serial numbers; dates with time zones; GPS position, altitude and
      direction (with an OpenStreetMap link);
    - PNG text and XMP (creator tool, edit history);
    - SHA-256, MD5 and a perceptual hash.
  - **Documents**:
    - PDF author, creator, producer and dates; XMP and version IDs; pages;
    - Office authors and last editor, company, template, editing time, comment authors, tracked
      changes;
    - computer user names leaked in file paths.
  - **Findings** in plain words:
    - a file whose real type differs from its name;
    - editing software; changed after being taken;
    - camera clock and GPS disagreeing (or the camera's time zone inferred from GPS);
    - an embedded camera **preview that shows a different picture**;
    - **AI-generator settings** (Stable Diffusion, ComfyUI) and IPTC "AI-generated" labels;
    - Content Credentials (C2PA);
    - PDFs saved more than once, or containing JavaScript, attachments or tracking links;
    - stripped metadata explained as normal for social media.
- **Check the shadows**: the NOAA solar position algorithm gives the sun's direction and height,
  the shadow direction and the shadow length, for the photo's GPS place and time, or any place
  and time (`/api/tools/sun`).
- **Error level analysis** for JPEGs, with its limits stated.
- **Copy without metadata**: an image re-saved with nothing but its pixels, for publishing or
  sharing material from a source safely.
- **Reverse image search** links (Google Lens, Bing, Yandex, TinEye): by address for public
  images, else their upload pages with a warning to upload the clean copy.
- From the inspector: add the photo's place to the case, and the time it was taken to the
  timeline.
- Every inspection is recorded in the evidence's chain of custody.
- Python client: `inspect_evidence()`, `clean_copy()`, `sun()`.
- `docs/explained/31-images-and-documents.md`.

### Security
- Hostile files are parsed defensively: Pillow's decompression-bomb limit (60 megapixels),
  bounded reads of ZIP members (declared size checked first), `defusedxml` for Office XML (no
  entity expansion), PDFs read without running anything, and bounds-checked EXIF thumbnail
  parsing. Each inspection runs off the event loop with a time limit.
- `pypdf` is now a declared dependency.

## [1.30.0] — Phase 30: People & account investigation

### Added
- **Hundreds more sites**: username searches also use the community **WhatsMyName** catalog,
  downloaded and cached (`ARGUS_USERNAME_CATALOG_URL`, `_FILE`, `_TTL_HOURS`). Each entry's
  "profile" and "missing" signatures are both checked; unsafe entries (POST probes, plain HTTP,
  retired sites) are skipped; hand-checked signatures win name clashes. Every hit is still
  double-checked against a random handle, and community hits get lower confidence.
- **Username variants** (`handle_variants`): jane.roe also searches janeroe, jane_roe, jroe…; the
  number is dropped from janeroe1987. Variant finds are graded `possible` ("lead").
- **Profile-picture matching**: pictures are fetched on the server (through the route) and
  fingerprinted (perceptual hash). The same photo on two platforms links the accounts into one
  person and upgrades a possible match to strong. Blank and default pictures are ignored.
- **Watched accounts** (migration `0017`): a case re-reads an account on a schedule (6 hours, a
  day or a week), through the case's route.
  - Nine platforms are read in full through their official APIs (GitHub, GitLab, Reddit, Hacker
    News, Keybase, Dev.to, Mastodon, Docker Hub, Bluesky): name, bio, location, website,
    employer, public email, linked accounts and picture. Every other catalog site is checked for
    existence.
  - Each change goes on the case timeline with before and after, and the profile page can be
    captured as evidence automatically.
  - Deletion is reported only after two misses in a row, and only if the site still finds a known
    account, so a site blocking checks is not mistaken for a deletion.
  - Anonymous cases never check directly.
- Cases page: **Watched accounts** card, watch dialog and account history; scan dialog: "Also try
  variations"; People dossiers show picture matches and variant leads.
- Python client: `watch_account()`, `watches()`, `check_account()`, `account_history()`.
- `docs/explained/30-people-and-accounts.md`.

### Changed
- Modules can declare a longer time limit (`timeout_factor`); the username search, now covering
  hundreds of sites, gets four times the per-module limit and more parallel requests.

## [1.29.0] — Phase 29: Investigator safety

### Added
- **Egress routes** (`ARGUS_EGRESS_ROUTES`): Tor, a VPN or any HTTP CONNECT proxy that captures
  and scans leave through, so the people being investigated never see this server's address.
  Investigators see only a route's name, kind and description, never its address or
  credentials; a route is never stored with a scan.
- **Per-case safety** (migration `0016`): each case has a route, and can be made **anonymous**:
  - captures in an anonymous case must use an anonymous route (Tor, or one the operator marks
    anonymous); a direct capture is refused with `409` before anything is sent;
  - scans started for the case are routed, passive, and linked to the case automatically.
- A route can be chosen per capture and per scan (`egress`), and is recorded in each capture's
  manifest.
- **Route test** (`POST /api/opsec/routes/{name}/check`): asks an IP-echo service who is calling,
  through the route and directly, and warns if the route leaks this server's address or a Tor
  route does not exit through Tor.
- Settings → **Investigator safety**; route and anonymous badges on cases; a warning before any
  direct capture; a route choice when starting a scan.
- Python client: `routes()`, `check_route()`, and `egress` / `anonymous` on `create_case()` and
  `capture()`.
- Helm chart 0.19.0: `secrets.egressRoutes` (kept in the Secret) and `config.egressCheckUrl`.
- `docs/explained/29-investigator-safety.md`.

### Security
- Captures no longer identify themselves: the page fetch and the browser present an ordinary
  Chrome on Windows, US English, UTC timezone and locale (previously "Argus-Capture"). Routed
  scans replace every User-Agent, including modules' own.
- Tor routes never resolve names locally, so the local DNS resolver learns nothing about what
  is visited. Private and internal destinations are still refused before reaching the route.
- WebRTC is restricted to proxied connections and DNS prefetching is off in the capture browser,
  so a page cannot discover the server's real address around the route.
- Modules that open their own connections (TLS analysis) are skipped on routed scans, with a
  warning, because they cannot go through the route.
- A route that is down fails the capture or request; nothing falls back to a direct connection.

## [1.28.0] — Phase 28: Cases & evidence capture

### Added
- **Cases** (migration `0015`), each with a required purpose. A case holds:
  - people and other entities (person, organisation, username, account, email, phone, domain, IP,
    address, location, vehicle, document), with free-form details shown in full;
  - links between them, marked confirmed, likely or possible;
  - a timeline of events;
  - notes and linked scans.
- **Restricted cases** visible only to the owner and named members, with no administrator
  exception (source protection).
- **+ Case** on any graph entity sends it into a case with its details.
- **Evidence capture**: Argus's server fetches the page, so the investigator stays hidden. It keeps
  the raw response, a **full-page screenshot**, the rendered page, the text, and the headers and
  redirects. Evidence files (chat screenshots, documents, photos) can also be uploaded.
- **Proof that holds up**:
  - SHA-256 for every file and a manifest **digest**;
  - optional **RFC 3161 trusted timestamps** (`ARGUS_EVIDENCE_TIMESTAMP_URL`, sending only the
    digest);
  - a hash-chained **chain of custody** (captured, viewed, downloaded, exported, verified);
  - one-click **verify** of files, digest and custody.
- **Evidence bundle** export (ZIP): the case, the captures with their manifests, custody and
  timestamps, `SHA256SUMS`, and a README on how to check everything without Argus.
- **Cases page** (shortcut **K**), API `/api/cases` and `/api/evidence`, Python client
  `create_case()`, `capture()`, `add_to_case()`, `verify_evidence()` and `export_case()`.
- `docs/explained/28-cases-and-evidence.md`.

### Security
- The capture browser's only route out is a **guard proxy**. It resolves each host itself, allows
  public addresses only, connects to the checked address (no DNS rebinding), and lists what it
  refused.
- The browser is driven through the DevTools Protocol: pop-ups that would stall a headless
  browser are dismissed, and downloads are denied.
- Captured HTML and non-image files are never rendered by Argus: they download only, with a
  `sandbox` security policy. SVG is never shown inline.
- Chrome's headless shell, which has no Google services, is preferred to protect the
  investigator's privacy (`ARGUS_CAPTURE_BROWSER`).

## [1.27.0] — Phase 27: Compliance mapping

### Added
- **Compliance mapping** for four frameworks: **Cyber Essentials** (v3.2), **ISO/IEC 27001:2022
  Annex A** (13 controls), **NIST CSF 2.0** (10 outcomes) and **DORA** (6 articles).
- Each control is judged from three kinds of evidence:
  - the open attack paths and exposure findings that would breach it;
  - supplier status;
  - process checks: recent scans, continuous monitoring, alerting, remediation deadlines and SLA
    compliance, the Cyber Essentials 14-day patch window, critical weaknesses with owners, the
    supplier register and monitoring, and threat intelligence.
- **Statuses**: met, partially met (including gaps already owned and on a deadline), gap, and not
  assessed. Each status shows its reasons and evidence, and its findings can be tracked as fixes
  in one click.
- **Honest coverage**: each control is labelled direct, partial or process. Without evidence a
  control is never "met": problems are reported, but a pass needs a recent scan of your own
  organisation.
- Exports: a **CSV per framework** (for audit preparation or a statement of applicability) and a
  **JSON evidence pack** of every framework (for GRC tools), both audited.
- **Compliance page** (shortcut **C**), API `/api/compliance`, Python client `compliance()`, and
  `docs/explained/27-compliance-mapping.md`.

### Quality
- A catalogue integrity test checks that every mapped attack-path rule, exposure kind and process
  check exists, so a typo can never make a control look met.

## [1.26.0] — Phase 26: Executive dashboard & board report

### Added
- **Executive overview** (shortcut **X**, visible to every role), over 30, 90 or 180 days:
  - an overall status with a one-line verdict;
  - five areas, each red, amber, green or not measured, with the reason it was given: attack
    surface, remediation, breach and dark-web exposure, supplier risk, threat activity;
  - up to seven key messages, worst first, good news included;
  - ratings with trends;
  - risks to act on with owners and deadlines, including critical attack paths that nobody owns
    (one click to track them).
- **Board report (PDF)**: two branded A4 pages (overall status, key messages, areas, ratings,
  risks, performance figures, how to read it). It is TLP-marked, fingerprinted and registered for
  verification, and audited.
- **Scheduled board reports**: a report schedule can cover the whole workspace (30, 90 or 180
  days). Email gets the PDF; Slack, Teams and webhooks get the status and key messages.
- API `/api/executive` and `/api/executive/report`, Python client `executive()` and
  `board_report()`, and `docs/explained/26-executive-dashboard.md`.

### Privacy
- Board material names the owners of work but never the people findings are about. Exposure
  appears as counts, and addresses in finding titles are masked.

### Changed
- The supplier view can be built without an HTTP request (shared with the board report).
- Unique OpenAPI operation IDs: `exposure_overview` and `executive_overview`.

## [1.25.0] — Phase 25: Remediation workflow

### Added
- **Remediation tasks** (migration `0014`) from attack paths, exposure findings, suppliers below
  their minimum grade, or manual entry. *Track fix* buttons appear on attack paths, exposure
  findings and supplier rows. There is one task per finding, with a snapshot of its narrative,
  evidence and fix steps.
- **Lifecycle**: open, in progress, fixed, verified, or accepted. Allowed transitions are
  enforced.
- **Deadlines** by severity from a workspace policy (defaults 7/30/90/180 days), with per-task
  dates, owners and ticket references.
- **Risk acceptance** requires a reason and an end date within a year, and reopens automatically
  when it expires.
- **Verification by evidence**: every completed scan verifies the attack-path tasks it no longer
  finds, and reopens fixed or verified tasks whose path is still there or came back (regressions
  are counted). Absence only counts when the scan is comparable: as deep, no more passive, every
  module, not truncated. *Rescan to verify* reruns the original scan's configuration.
- Supplier tasks close when the supplier meets its minimum grade. Exposure tasks and findings
  stay in sync both ways.
- **Automation**: the policy can open tasks for new critical, or critical and high, findings
  (attack paths on watched targets, exposure, suppliers).
- **Overdue alerts**, one per workspace per check, each task announced once across replicas,
  linking to the Remediation page.
- **Timeline** of every change, comment and scan conclusion.
- **Metrics**: overdue, due this week, awaiting verification, SLA compliance (90 days), median
  time to verified fix by severity, regressions, by owner, and a 12-week trend. CSV export.
- **Remediation page** (shortcut **W**), task dialog and policy editor.
- API `/api/remediation`, Python client `tasks()`, `track()` and `update_task()`, and
  `docs/explained/25-remediation-workflow.md`.

### Fixed
- Two API operations shared the OpenAPI operation ID `export`. They are now `export_tasks` and
  `export_exposure`.

## [1.24.0] — Phase 24: Breach & dark-web exposure

### Added
- **Exposure monitoring** (migration `0013`): watched domains are checked daily for:
  - staff credentials in **infostealer logs**;
  - staff accounts in **data breaches**;
  - **breaches of the organisation** itself;
  - **ransomware leak-site posts** naming it.

  Sources: Have I Been Pwned (breach catalogue; domain search and stealer logs for verified
  domains with `ARGUS_HIBP_API_KEY`) and the ransomware.live research feed
  (`ARGUS_RANSOMWARE_FEED_URL`).
- **Supplier sweep**: every supplier in the register is checked for breaches and ransomware posts.
  The register flags affected suppliers.
- Severity rules weigh infostealers and recent domain-matched leak-site posts as critical, and
  breaches by passwords exposed and recency. Name-only leak-site matches are marked for
  verification.
- **Alerts**: the first check is a baseline (high and critical only). After that, every new
  finding goes into one alert per check, through notifications and integrations, linking to the
  Exposure page.
- **Triage**: resolve, accept risk or reopen findings, with a note. **CSV export** for password
  resets.
- **Exposure page** (shortcut **E**) with KPIs, watched domains and per-source status, findings by
  urgency with remediation advice, and breached accounts grouped per person. The demo includes
  fictional exposure.
- API `/api/exposure` (overview, watches, check now, triage, `export.csv`), plus Python client
  methods. Metrics: `argus_exposure_checks_total`, `argus_exposure_findings_total`,
  `argus_exposure_source_errors_total`. Helm: `config.exposureMonitoring`,
  `config.ransomwareFeedUrl`.
- `docs/explained/24-breach-and-dark-web-exposure.md`.

### Security and privacy
- Only metadata is collected: no passwords, cookies or leaked files, and no visits to criminal
  sites.
- Staff addresses are masked by default. Revealing or exporting them requires the analyst role
  and is audited with the number of addresses disclosed. Alerts never contain addresses.
- Closed findings are deleted after `ARGUS_EXPOSURE_RETENTION_DAYS` (default 365).

### Fixed
- On phones, the bottom navigation stretched every page wider than the screen. It now scrolls on
  its own and keeps the active page in view.

## [1.23.0] — Phase 23: API & integrations

### Added
- **Jira integration** (Cloud and Data Center): each alert opens one issue, labelled
  `argus-<alert id>`. A search runs before every create, so a retried delivery finds the issue
  instead of duplicating it. *Send test* checks the project and issue type without creating
  anything.
- **ServiceNow integration**: each alert opens one incident, with `correlation_id` used for the
  same deduplication, impact and urgency set from severity, and an optional assignment group.
- **Splunk integration** (HTTP Event Collector): alerts, scheduled reports and tests as JSON
  events, with optional index and sourcetype.
- **Microsoft Sentinel integration** (Logs Ingestion API): OAuth client credentials with token
  caching and re-sign-in, flat rows plus a `Details` column, and support for Azure commercial,
  Government and China clouds.
- The delivery log shows what each delivery created (`reference`, migration `0012`), e.g.
  `SEC-12` or `INC0010001`.
- **OpenAPI document**:
  - API key security schemes on exactly the authenticated operations;
  - the `X-Argus-Workspace` header, and the minimum role (`x-argus-role`) derived from each
    operation's dependencies;
  - stable operation IDs, tags for every operation, and documented `401`/`403`/`404`/`429`
    responses.
- **Per-key API rate limit** (`ARGUS_API_REQUESTS_PER_MINUTE`, default 600, Helm
  `config.apiRequestsPerMinute`) with `RateLimit-*` headers on every response and `Retry-After` on
  `429`.
- **Official Python client** (`clients/python`): typed errors, automatic waiting on rate limits,
  `wait()` for scans, workspaces, PDF reports and webhook verification.
- **Settings → API & integrations** card with copyable curl and Python examples.
- `docs/API.md` and `docs/explained/23-api-and-integrations.md`.

### Security
- Integration credentials are write-only and sealed together with the destination URL. Editing
  can keep a saved credential only while the host is unchanged.
- `ARGUS_INTEGRATION_ALLOWED_HOSTS` (Helm `notifications.integrationAllowedHosts`): operator-listed
  exact host names may be private. Link-local and cloud-metadata addresses (including
  `fd00:ec2::254` and `100.100.100.200`) stay blocked, at validation and after every DNS lookup.
- Jira descriptions wrap untrusted text in `{noformat}`. Error messages quote only specific error
  fields, never response bodies.

## [1.22.0] — Phase 22: Supplier risk

### Added
- **Supplier register** (migration `0011`): name, domain, criticality tier, data handled, owner,
  notes, an optional minimum grade, and the recorded basis for assessment. Unique per workspace
  domain.
- **CSV import** (`POST /api/suppliers/import`, up to 500 rows): forgiving column names, comma,
  semicolon or tab separators, URLs normalised to domains, duplicates and bad rows reported by
  line, existing suppliers skipped.
- **Passive, continuous assessment**: each supplier gets a passive-only monitor re-assessing it
  by tier (critical weekly, high fortnightly, medium monthly, low quarterly). Changing the tier
  reschedules it; *Assess now* makes it due immediately.
- **Policy and risk**: minimum grade by tier (B, C, D, none) or per supplier. Risk = grade
  likelihood × impact (tier + data sensitivity), on a 5×5 matrix with low, medium, high and
  critical levels.
- **Supplier alerts** when a grade drops or a first assessment is below the minimum, sent
  through notifications (critical-tier breaches are critical). Drift alerts are skipped for
  supplier monitors.
- API `/api/suppliers` (list with summary, matrix and policy; create, import, update, assess,
  delete, `export.csv`), audited. **Suppliers** page (shortcut **S**): register, KPIs, risk
  matrix, policy, add and import dialogs, export.
- `docs/explained/22-supplier-risk.md`.

### Security
- Supplier assessments are always passive (third parties have not consented to testing), with a
  required legitimate-interest confirmation and a recorded basis. Internal names and private
  addresses are refused.

## [1.21.0] — Phase 21: Security rating

### Added
- **Rating engine** (`argus/intel/rating.py`, methodology `2026.11-1`):
  - eight weighted factors fed by attack paths and direct measurements (DMARC/SPF policy, header
    grade, security.txt, certificate expiry, exposed-surface size), with strengths credited;
  - severity points with diminishing returns per factor;
  - critical caps (1 critical → at most 69 (D), 3 or more → at most 59 (F));
  - A–F bands;
  - coverage-based confidence: unassessed factors are excluded, and a rating under 60% confidence
    is provisional;
  - per-issue impact (uncapped) and gain (capped), and the fastest route to the next grade.
- Ratings stored per completed investigation (migration `0010`), recomputed when the methodology
  version changes.
- `GET /api/investigation/{id}/rating` (with trend and benchmark) and `GET /api/ratings`
  (portfolio: grade distribution, median, trend, change, weakest factor, percentile).
  Benchmarks are workspace-relative and need at least 3 organisations.
- Web app: a **Security rating** card on each investigation (grade, factor bars, fastest route,
  trend sparkline, benchmark), and a **Ratings** portfolio page (shortcut **R**).
- PDF reports: rating badge on the cover and a *Security rating* section (factor table,
  fastest route), pseudonymised like the rest of the report.
- `docs/explained/21-security-rating.md`, the published methodology.

## [1.20.0] — Phase 20: Infrastructure pivoting

### Added
- **`infrastructure_pivot` module**, passive and seed domain only. It finds related domains
  through:
  - analytics, ad and tag IDs (GA, GA4, GTM, AdSense, Meta pixel) read from the Internet
    Archive's copy of the homepage and reverse-looked-up;
  - the OV/EV certificate organisation (crt.sh certificate, then all certificates for that
    organisation);
  - dedicated name servers;
  - IPs shared with at most 15 domains.

  Optional `ARGUS_HACKERTARGET_API_KEY`.
- **Attribution model** (`argus/intel/pivots.py`): weighted evidence combined by noisy-OR (each
  kind counted once). Generic DNS providers, hosting companies' certificate organisations and
  crowded IPs are excluded. A shared IP alone never attributes a domain. Labels are "likely the
  same organisation" (≥ 80%) or "possibly related" (≥ 50%).
- Shared things (tracking IDs, the certificate organisation, name servers, IPs) become graph
  nodes, so the graph shows why domains are linked.
- **Impostor campaign mapping**: for suspicious lookalikes, the module finds other brand
  look-alikes on the same server (comparison undoes rn/m, 0/o, 1/l… substitutions), and the new
  `impostor_campaign` attack path (T1583.001/T1583.003 → T1566) recommends reporting the cluster
  together.
- *Related infrastructure* panel (confidence, evidence, **Investigate**, which opens the guided,
  authorised scan) and a report section. Demo: related careers and labs domains, and a second
  impostor on the phishing server.
- `docs/explained/20-infrastructure-pivoting.md`.

### Security
- Related domains are recorded **out of scope**: discovery is not authorisation.
- The engine's out-of-scope rule gains a narrow exception: only modules declared
  `third_party_safe` (never contacting the asset, only querying public databases about it) may
  examine third-party assets. Tests check both directions.

## [1.19.0] — Phase 19: Brand impersonation (lookalike domains)

### Added
- **Lookalike candidate generation** (`argus/intel/lookalikes.py`), deterministic, bounded and
  most dangerous first:
  - combosquatting (brand + 30 credibility words);
  - homoglyphs (`rn`/`m`, `vv`/`w`, `cl`/`d`, `0`/`o`, `1`/`l`) and IDN homographs (Cyrillic
    look-alikes, punycode);
  - TLD swaps, typos (omission, repetition, transposition, adjacent keys, vowels, hyphens),
    doppelgangers and bitsquats;
  - multi-part suffixes (`co.uk`…).
- **`lookalike_domains` module**, passive DNS only, seed domain only:
  - finds registered lookalikes, with per-TLD wildcard calibration;
  - judges each as impostor, parked or yours (shared name servers or IPs), with MX capability
    and a 0–100 risk score;
  - `ARGUS_LOOKALIKE_MAX_CANDIDATES` (default 1500).
- **Attack paths**: `lookalike_domain` for email-capable or high-risk impostors (T1583.001 →
  T1566, with abuse/UDRP/DRS, blocking and defensive-registration guidance) and a
  `lookalike_domain_watchlist` summary for the rest. Monitoring alerts on newly registered
  impostors through the existing drift detection.
- **Brand impersonation** panel on the investigation overview, and a section in the PDF
  report.
- Demo: four lookalikes (an impostor with mail that appeared since the previous scan, a parked
  homoglyph, a combosquat, Acme's own registration).
- `docs/explained/19-brand-impersonation.md`.

### Security
- **Out-of-scope entities**: the engine never runs modules against entities marked
  `out_of_scope` (third parties' assets such as lookalike domains). A test proves it with a full
  scan and a spy module. Out-of-scope entities are also excluded from asset counts and the
  report inventory.

## [1.18.0] — Phase 18: Guided first scan

### Added
- **Guided first scan**, a four-step wizard:
  1. Target: good first targets, and targets that need permission.
  2. Check: server-side pre-flight, purpose, authorisation, and an extra written-authorisation
     confirmation for sensitive targets.
  3. How: passive vs standard, and depth, with the exact source counts.
  4. Run: live counts and the sources consulted in plain English, then the top attack path,
     its first fix, and next steps (attack paths, watch, report).
- `POST /api/scan/preflight`: target type, whether it is allowed, which sources would run and
  which would contact the target, scope warnings, and a recent scan of the same target. Nothing
  is scanned.
- Scope guidance (`argus/security/scope.py`), with warnings rather than blocks:
  - danger: public-sector domains (incl. `.gov.uk`, `.police.uk`, `.nhs.uk`, the zones
    themselves), and large organisations outside bug bounty scope;
  - warning: academic domains, and people (personal data);
  - info: shared IPs, placeholder domains, and active checks.
- Every `scan.start` audit entry records the `scope_warnings` the server computed, so the log
  shows what the person was told.
- `GET /api/onboarding` and a **Getting started** checklist on the home page (demo, first
  scan, attack paths, monitoring, destinations, reports, schedules), role-aware and computed
  from real activity. The guided scan is the home page's main call to action, and the tour
  ends with it.
- `docs/explained/18-guided-first-scan.md`.

### Fixed
- Domains that do not exist are no longer reported as "can be spoofed in phishing emails". The
  DNS collector distinguishes NXDOMAIN (no such domain) from NoAnswer (no such record) and
  records `dns_exists`; the spoofing rule skips nonexistent domains.

## [1.17.0] — Phase 17: Scheduled reports

### Added
- **Report schedules per workspace** (migration `0009`): weekly or monthly, at a local time in
  any IANA time zone (`tzdata`). Arithmetic is done in wall-clock time, so 08:00 stays 08:00
  across daylight saving (gap: one hour later; fold: first occurrence, once).
- Each run takes the latest completed scan of the target, issues the report through the
  on-demand code path (branding, registry, fingerprint) and queues deliveries **in the same
  transaction**. Email gets the PDF attached, a summary and a verification link; Slack, Teams
  and webhooks get the summary, the fingerprint and a link (`report.scheduled` events).
- Every replica runs the scheduler and each due schedule is claimed atomically, so a report is
  sent once. Outcomes (`sent`, `skipped_unchanged`, `no_scan`, `failed`) are recorded on the
  schedule, in the audit log and in `argus_scheduled_report_runs_total`.
- Scheduled PDFs are stored 30 days for delivery retries (`GET /api/reports/{id}/file`), then
  purged.
- API `/api/reports/schedules` (create, update, delete, run now; workspace admins).
  Destinations must belong to the workspace.
- Web app: *Scheduled reports* on the Monitoring page (time zone preselected from the browser,
  target suggestions, destinations, Run now, pause), and PDF download in the report history.
- `argus_reports_generated_total` gains a `trigger` label (manual, scheduled). Helm
  `notifications.scheduledReports`. `docs/explained/17-scheduled-reports.md`.

### Changed
- Until branding is set, reports from the Default workspace say they are issued by "Argus";
  other workspaces use their own name.

### Security and privacy
- Unattended reports are always pseudonymised: the schedule API does not accept the
  personal-details option.

## [1.16.0] — Phase 16: Client reports

### Added
- **Server-side PDF reports** (`argus/reports/`, ReportLab):
  - cover with overall exposure rating;
  - contents with PDF bookmarks and "Page X of Y";
  - executive summary with risk gauge, severity chart and change since the previous scan;
  - prioritised, deduplicated recommendations;
  - attack paths with chain, MITRE ATT&CK, evidence and remediation;
  - exposure indicators, aggregated people exposure, asset inventory, ATT&CK coverage;
  - scope, methodology and limitations, definitions, and verification instructions.

  DejaVu fonts render non-Latin names. The Docker image installs them; reports still render
  with the base fonts if they are missing.
- `POST /api/investigation/{id}/report`: options for the recipient, TLP 2.0 label, inventory,
  comparison with the previous scan, and personal details (off by default). Analysts and up,
  10 a minute per user, rendered off the event loop. The response returns the report id and
  SHA-256 in headers.
- **Report registry and verification** (migration `0008`): every issued file's SHA-256 is
  recorded. `GET /api/reports` lists them. `GET /api/reports/verify/{sha256}` is public and
  rate-limited, so recipients without an account can confirm a copy is genuine and unmodified.
- **Per-workspace branding**: organisation, accent colour, footer note and logo
  (`GET/PUT /api/reports/branding`, admin only, audited).
- Web app: a report dialog (recipient, TLP, options, history with fingerprints), *Report
  branding* and *Verify a report* in Settings. Verification hashes the file in the browser
  and never uploads it.
- Metric `argus_reports_generated_total`; audit events `report.generate` (with the
  fingerprint) and `report.branding_update`.
- `docs/explained/16-client-reports.md`.

### Changed
- The printable HTML "executive report" is replaced by the PDF report.

### Security and privacy
- Every untrusted value is escaped before reaching ReportLab's paragraph markup, which can read
  local files (`<img src>`) and create links. Tests plant these payloads.
- Personal data is pseudonymised in attack paths ("Person A", `d•••@acme.com`) and only
  aggregated elsewhere. Full names require an explicit, audited opt-in.
- Logos are size- and dimension-checked before decoding (decompression bombs), accepted only as
  PNG or JPEG by content, and re-encoded so EXIF/GPS metadata and embedded payloads are removed.

## [1.15.0] — Phase 15: Outbound alerts

### Added
- **Notification destinations per workspace** (migration `0007`): Slack (incoming webhooks),
  Microsoft Teams (Workflows webhooks, Adaptive Cards), email (SMTP) and generic **signed
  webhooks**. Each has a severity threshold, a test button and a health status.
- **Transactional outbox**: an alert's deliveries are written in the alert's own transaction.
  Dispatchers on every replica claim due deliveries with a lease and fencing, retry transient
  failures with exponential backoff and jitter (30 s up to 4 h, 8 attempts, about 7 h, honouring
  `Retry-After`) and give up on permanent errors. Delivery is at-least-once with a stable
  `webhook-id`. Records are purged after 30 days.
- **Standard Webhooks signatures** (`webhook-id`, `webhook-timestamp`, `webhook-signature`),
  pinned to the specification's test vector. Rotating the secret signs with both secrets for 24 h.
- **Encryption at rest** for destination URLs and signing secrets (`argus/security/crypto.py`):
  AES-256-GCM, HKDF-derived key, associated data binding each value to its row and workspace,
  and versioned keys with `ARGUS_ENCRYPTION_PREVIOUS_KEYS` for rotation. The key comes from
  `ARGUS_ENCRYPTION_KEY`, or `ARGUS_ENCRYPTION_KEY_FILE` (created on first start) for single-node
  installs.
- API under `/api/notifications` (capabilities, channels, test, rotate-secret, deliveries, retry),
  all audit-logged and workspace-admin only. Alert audit entries record how many notifications
  were queued.
- Web app: a *Notifications* section in Monitoring, with the destination picker and setup hints,
  a shown-once signing secret, the delivery log and Retry. Links in messages open the right
  workspace (`/?ws=…&inv=…`).
- Metrics `argus_notifications_total`, `argus_notification_delivery_seconds`,
  `argus_notifications_pending`; alerts **ArgusNotificationsFailing** and
  **ArgusNotificationBacklog** (promtool-tested); a *Notifications* dashboard row.
- Helm: `notifications.*` (SMTP), `secrets.encryptionKey` (generated once and kept across
  upgrades), `secrets.smtpPassword`. Compose: encryption key and SMTP variables.
- `docs/explained/15-outbound-alerts.md`, including a receiver example that is tested.

### Security
- Destinations are SSRF-guarded. Slack and Teams types are restricted to their own hosts, and
  webhooks must be public HTTPS without credentials in the URL. The resolved address is checked
  again at connect time, redirects are not followed, and response bodies are never stored.
- Untrusted alert text is escaped for Slack (no `<!channel>` or disguised links), Teams Markdown
  and email HTML, and line breaks are stripped from email subjects (header injection).

## [1.14.0] — Phase 14: Team workspaces

### Added
- **Workspaces** (migration `0006`): investigations, monitors, alerts, API keys, audit entries and
  WebSocket tickets belong to a workspace. Upgrades move existing data, non-admin keys and users
  into a *Default* workspace.
- Per-workspace roles (viewer, analyst, admin) through memberships. Platform administration is
  separate: admin users, and admin keys not bound to a workspace.
- `X-Argus-Workspace` request header. `GET/POST /api/workspaces`, `PATCH/DELETE /api/workspaces/{ref}`
  (only empty, non-default workspaces can be deleted). Members can be listed, added by email,
  given a new role and removed. Admins cannot demote or remove themselves.
- `/api/me` lists the caller's workspaces and whether they are a platform admin. API keys are bound
  to the workspace they are created in; platform admins can opt into a platform-wide key.
- SSO: `oidc_default_workspace` and `oidc_workspace_groups`, which mirror identity-provider groups
  into memberships at each sign-in. Helm values `sso.defaultWorkspace` and `sso.workspaceGroups`.
- Web app: a workspace switcher in the top bar, plus workspace members and platform workspace
  administration in Settings.
- `docs/explained/14-team-workspaces.md`.

### Security
- Objects from another workspace return 404 (not 403) everywhere, including cancel/delete,
  graphs, reports, monitors, alerts and the live WebSocket stream. A route-sweep test enforces it.
- Audit entries hash their workspace ID. Older entries still verify.

## [1.13.0] — Phase 13: Single sign-on

### Added
- **OpenID Connect sign-in** (`argus/security/oidc.py`, `argus/api/auth_routes.py`): authorization
  code flow with PKCE (S256); single-use `state` and `nonce` stored hashed in the database for 10
  minutes (any replica can finish a login); ID tokens verified against the provider's JWKS
  (asymmetric algorithms only), exact issuer, audience/`azp`, expiry and nonce; key-rotation refresh
  rate-limited; HTTPS-only provider endpoints (HTTP only for loopback development).
- Identity policy: verified email (configurable), email-domain allow-list (incl. Google `hd`), roles
  from a groups/roles claim, a default role or refusal, bootstrap admin emails.
- **Users and sessions** (migration `0005`): users keyed by issuer + subject; server-side sessions in
  an HttpOnly, SameSite=Lax, Secure-over-HTTPS cookie storing only a hash server-side; cookie-
  authenticated writes require a same-origin `Origin`/`Referer` (CSRF); sign-out with the provider's
  single logout; `GET /api/users`, `PATCH /api/users/{id}` (role, disable = sign out everywhere;
  admins cannot lock themselves out); `GET /api/auth/config`.
- Web app: "Continue with <provider>" sign-in, plain-English refusal messages, sign-out through the
  provider, *People with access* administration in Settings.
- Audit events `auth.login`, `auth.sso_failed` (with reason), `user.update`; metric
  `argus_sso_logins_total`.
- Helm: `sso.*` values, `publicUrl` (defaults to the ingress host), `secrets.oidcClientSecret`,
  `networkPolicy.internalEgress` for self-hosted identity providers; schema refuses plain-HTTP issuers.
- `docs/explained/13-single-sign-on.md`; provider recipes in `docs/DEPLOYMENT.md`.

### Security
- Query strings are stripped from uvicorn's access log however Argus is launched (they can carry
  OAuth codes/state or WebSocket tickets), and `argus --serve` no longer writes uvicorn's access log.

## [1.12.0] — Phase 12: Observability

### Added
- **Prometheus metrics** at `/metrics` (`argus/observability/metrics.py`): API requests/latency by
  route template, scans (started, finished, running, cluster-wide, capacity, duration, interrupted),
  findings by type, module runs/duration/circuit-breaker trips, outbound requests by outcome
  (incl. SSRF blocks), WebSockets, checkpoints, monitors, drift alerts, auth failures, rate limits,
  audit events, database reachability, process CPU/memory. Optional bearer token
  (`ARGUS_METRICS_TOKEN`); `ARGUS_METRICS_ENABLED`.
- **Structured logging** (`ARGUS_LOG_FORMAT=json`, `ARGUS_LOG_LEVEL`): one JSON object per line with
  `request_id` (from/echoed as `X-Request-ID`), `investigation_id` and `instance`; a single access log
  with route templates and no query strings. Argus's own INFO logs were previously not emitted.
- **12 alert rules** with severities and runbooks, unit-tested with `promtool test rules`.
- **Grafana dashboard** (33 panels) generated from code; tests check every query and alert uses a real
  metric.
- Helm: optional ServiceMonitor, PrometheusRule and dashboard ConfigMap, Prometheus pod annotations,
  JSON logs by default, metrics token; `helm test` checks `/metrics`. Compose: Prometheus + Grafana
  overlay with provisioning.
- CI: CRD schema validation, `promtool check rules` + `promtool test rules`, dashboard-up-to-date check.
- `docs/explained/12-observability.md`.

### Changed
- uvicorn's access log is disabled in the image and chart (Argus logs each request once, structured).
- nginx (Compose) keeps upstream connections alive and forwards an `X-Request-ID`.

### Fixed
- Health-probe 503s during a database outage no longer also trigger the API error-rate alert.

## [1.11.0] — Phase 11: Kubernetes & PostgreSQL

### Added
- **Helm chart** (`deploy/helm/argus`): multi-replica API with rolling updates (`maxUnavailable: 0`),
  zone/node spreading, PodDisruptionBudget, optional HPA, Ingress with WebSocket timeouts,
  startup/readiness/liveness probes, preStop drain, checksum-triggered rollouts, migrations in an
  init container, non-root read-only pods with all capabilities dropped and no service-account token,
  NetworkPolicies (egress to the internet but not to private, link-local or CGNAT ranges), optional
  bundled PostgreSQL for evaluation, external database via an existing Secret, generated secrets kept
  across upgrades, `values.schema.json`, NOTES and a `helm test`.
- **Cluster coordination through PostgreSQL** (migration `0004`): scans record their owner replica
  and a heartbeat; a janitor fails scans whose replica stopped responding (and fences it if it
  recovers); cancel works from any replica; WebSockets opened on a non-owner replica stream the scan
  from database checkpoints; WebSocket tickets are stored (hashed) in the database; the scheduler
  claims due monitors atomically; the audit chain takes an advisory lock; migrations take an
  advisory lock; the concurrent-scan cap is cluster-wide.
- `argus --migrate`, `GET /api/live` (liveness without the database), `instance` in `/api/health`,
  settings `ARGUS_INSTANCE_ID`, `ARGUS_AUTO_MIGRATE`, `ARGUS_SCAN_STALE_SECONDS`.
- `deploy/compose/cluster.yml`: PostgreSQL + migration job + two replicas behind nginx.
- CI: the whole test suite also runs on PostgreSQL 16; the chart is linted, schema-validated in
  several configurations, installed on a kind cluster, checked with `helm test` and rolled while
  under traffic. Releases publish the chart to `oci://ghcr.io/alanalbino2008/charts`.
- `docs/DEPLOYMENT.md`, `docs/explained/11-kubernetes-and-postgresql.md`.

### Changed
- The image includes the PostgreSQL driver, runs as fixed UID 10001, starts uvicorn directly with
  proxy headers and graceful shutdown, and its health check ignores `HTTP(S)_PROXY`.

### Fixed
- A restarting replica marked *every* running scan as failed, including scans on other replicas.
- Checkpoints overwrote columns they did not set (an upsert updated every column), which would
  have erased a scan's owner and heartbeat on every flush.
- Replicas that were not running a scan saw it as "initializing" until it found something: status
  changes are now persisted even without new findings.
- Concurrent audit-log writes from several processes could fork the hash chain.
- Container health checks failed behind a corporate proxy (`urllib` sent localhost to the proxy).
- Replicas starting together raced to install the bootstrap admin key (one crashed on the unique
  constraint; with a generated key two admin keys would have been created): now serialised with a
  cluster-wide lock. `argus --migrate` waits for the database instead of crash-looping.

## [1.10.0] — Phase 10: Deep recon

### Added
- **Username hunting across 127 platforms** (from 35), with signatures moved to data
  (`argus/data/platforms.json`, Sherlock-style) and operator extensions via `ARGUS_EXTRA_PLATFORMS_FILE`.
  **Self-calibration**: every hit is re-checked with a random unregistered handle; sites that claim
  it exists are discarded for the scan and listed as unreliable. Invalid handles for a site are skipped.
- `argus --check-platforms [--platforms-report FILE]` verifies every signature (known account found,
  random one not), and a weekly GitHub Actions workflow publishes the results.
- New collectors: `wayback` (Internet Archive), `document_metadata` (FOCA-style author/software/company
  extraction from archived PDFs and Office files), `passive_dns` (five passive datasets with
  provenance), `github_org` (organisation verified against the domain, public members), `code_leaks`
  (GitHub code search with secret detection; needs `ARGUS_GITHUB_TOKEN`), `pgp_keyserver` (names and
  linked addresses), `web_recon` (active: security.txt, robots.txt, content-verified exposed files,
  published emails/phones) and `cloud_storage` (active: S3/GCS bucket discovery and public listing).
- New `URL` entity type (STIX `url`, ATT&CK T1594) and technique T1595.003 *Wordlist Scanning*.
- **Corroboration**: an entity confirmed by several modules records its `sources` and its confidence
  rises (noisy-OR, capped at 0.99).
- **Passive-only scans** (`passive_only`, UI checkbox, `--passive-only`): modules that contact the
  target's own systems are skipped. Monitors remember the setting (migration `0003`).
- Attack paths: `leaked_secret_in_code`, `exposed_sensitive_file` (live vs. archived),
  `public_cloud_storage`, `staff_enumeration` (14 rules). Risk flags for each.
- Identity resolution learns the organisation's **email format** and predicts likely work addresses
  for staff found without one (marked *inferred*); switchboard numbers and team inboxes are listed as
  public contact points, not people.
- UI: detail panels for leaked secrets, exposed files, archived copies, document metadata, cloud
  storage and a "Deep recon" summary; source provenance on every node; email-format card on People.
- `docs/explained/10-deep-recon.md`.

### Security
- Untrusted XML in documents is parsed with `defusedxml` (no DTDs/entities); downloads and zip
  members are size-capped. Secrets are never stored, only a 4-character preview and length;
  credential values in archived URLs and `.env` files are redacted.

### Fixed
- An organisation's GitHub account no longer merges all its members into one person.
- NPM and PyPI signatures: NPM now uses the registry API (the website is behind a bot challenge);
  PyPI requires profile-only page text (its challenge page answered 200 for any username).

## [1.9.0] — Phase 9: People & software intelligence

### Added
- `profile_enricher` module: when an account is found, reads the platform's official public API
  (GitLab, Reddit, Hacker News, Keybase, Dev.to, Mastodon, Docker Hub, Bluesky) for the owner's
  display name, bio, location, employer, website, join date and linked accounts; Keybase proofs and
  Mastodon `rel="me"` links are recorded as **verified** and their handles are hunted in turn.
  `github_hunter` now records the GitHub profile itself with the same facts.
- New `LOCATION` entity type (ATT&CK T1591.001 *Determine Physical Locations*; STIX `location`).
- `software_intel` module: software end-of-life status (endoflife.date) for banners such as
  `PHP/7.4.3`, and CVE threat intelligence — CISA KEV (exploited in the wild, ransomware use),
  FIRST EPSS exploit probability, NVD CVSS score and description.
- Enrichment modules: the engine runs them on entities at the depth limit, so leaf CVEs and profiles
  are still enriched, without expanding the scan further.
- Identity resolution (`argus/intel/identity.py`) and `GET /api/investigation/{id}/people`: linked
  identifiers grouped into personas with a dossier — accounts and profile facts, emails, handles,
  locations, employer, websites, breaches, a timeline, exposures and related attack paths. Links are
  graded verified / strong / possible. Access is recorded in the audit log.
- Attack paths: new `end_of_life_software` rule (10 rules); `exploitable_public_service` uses KEV,
  ransomware and EPSS to raise likelihood and explain *why* a CVE is urgent.
- Risk analyser flags actively exploited CVEs first, and end-of-life software.
- Web: **People** page (persona cards → dossier with accounts, timeline, exposure and *Show on graph*,
  shortcut `U`); graph panel shows profile facts, support status and CVE intelligence.
- Demo: verified persona with Keybase/GitHub/Mastodon profiles, real KEV/EPSS/CVSS data for its
  FortiOS CVEs and an end-of-life PHP release.
- `docs/explained/09-people-and-software-intelligence.md`.

### Changed
- Shared inboxes (`info@`, `security@`, …) are no longer turned into usernames and hunted across
  social networks: they are not people, and the results were strangers' accounts.
- Remote avatars are never loaded in the UI (initials instead), so viewing a dossier doesn't reveal
  the analyst's IP address to the subject's platforms.

### Fixed
- README claimed 60+ username platforms; the hunter checks 35.
- Duplicate links on profiles (the same URL in a link's address and its text) are de-duplicated.

## [1.8.0] — Phase 8: Interface redesign

### Added
- Redesigned web interface: left navigation with dedicated Overview, Graph, Attack Paths, Monitoring,
  History and Settings pages; welcome page with "Try the demo"; single New-investigation dialog with
  live type detection, depth slider, rules of engagement and "Keep watching".
- Overview dashboard: risk gauge, attack paths by severity, asset breakdown, exposure flags, exports.
- Graph: icons per entity type, size by importance, constant-size labels with importance-based
  visibility, hover focus, label-aware layouts, filterable legend, search; side panel linking each
  entity to its neighbours, attack paths and other investigations.
- Settings page: API-key management, audit log with one-click integrity verification, plugin status.
- Light and dark themes (system-aware, no flash), toasts, progress bar and Stop button, first-run
  tour, tooltips, keyboard shortcuts, phone layout.
- `docs/explained/08-interface-design.md`.

### Changed
- Front end rewritten as ES modules; all HTML built with an auto-escaping template (XSS-safe by
  construction). Still no inline scripts under the strict CSP.
- The three novelty themes are replaced by Light / Dark / System.

## [1.7.0] — Phase 7: Continuous monitoring & drift detection

### Added
- Drift detection (`argus/intel/diff.py`): compare two scans of a target — assets added/removed,
  security-relevant fact changes, attack paths new/escalated/reduced/resolved, risk trend and a
  one-line headline. `GET /api/investigation/{id}/diff[?against=]`.
- Monitors: scheduled re-scans (`/api/monitors`) under the same rules of engagement and scope checks
  as manual scans; the scheduler re-validates scope before each run, respects the concurrent-scan
  cap and is fully audited.
- Alerts on material drift (`/api/alerts`, acknowledge); unread badge on the History tab.
- UI: Alerts and Monitors panels, Compare and Watch on every investigation, "What changed" view, new
  assets highlighted on the graph.
- Demo now includes an earlier snapshot so drift can be explored offline.
- Alembic migration 0002 (`monitors`, `alerts`); `docs/explained/07-continuous-monitoring.md`;
  tests 196 → 204.

### Changed
- Attack-path identity is now rule + subject, so a worsening scenario is reported as escalated rather
  than as one path resolved and another opened.
- Manual and scheduled scans share a single launch function.

## [1.6.0] — Phase 6: Attack Path Engine

### Added
- **Attack Path Engine** (`argus/intel/paths.py`): nine explainable rules chain findings into ranked
  attack scenarios (credential exposure, spoofable email domain, exploitable public service, exposed
  sensitive service, identity correlation, TLS interception, subdomain takeover candidate, malicious
  reputation, web information leak), each with a risk score, the ATT&CK route from Reconnaissance to
  Initial/Credential Access, narrative, evidence and remediation. `GET /api/investigation/{id}/paths`.
- **Attack Paths tab**: severity-coloured cards, entity chain, ATT&CK route; "Show on graph"
  highlights the whole path and fades everything else. Paths also appear in the executive report.
- **Built-in demo investigation** (`argus --load-demo`, `POST /api/demo`): a fictional company using
  only reserved `.example` domains and TEST-NET IPs that exercises every rule.
- DNS module records explicit three-valued facts on domains (`dns_checked`, `dmarc_policy`,
  `spf`: present / missing / unknown) so reasoning never treats a failed lookup as a missing control.
- `docs/explained/06-attack-path-engine.md`; tests 178 → 196.

### Fixed
- Executive report claimed all collection was passive; it now states that the TLS and HTTP modules
  contact the target and that attack paths are assessments, not confirmed exploitation.

## [1.5.0] — Phase 5: Intelligence features

### Added
- MITRE ATT&CK mapping (Reconnaissance, TA0043): findings classified by technique with defensive
  guidance; every module declares the techniques it emulates and whether it is active or passive;
  ATT&CK Navigator layer export; ATT&CK panel in the web UI.
- STIX 2.1 export: observables with deterministic IDs, identities, CVE vulnerabilities, attack
  patterns and relationships in a TLP:AMBER report; strictly validated with the `stix2` library.
- Optional API-key modules: VirusTotal reputation, Have I Been Pwned breaches (new `breach` entity,
  T1589.001) and the Shodan host API (products and versions per port). They load only when their
  key is configured and respect each service's quota via per-host rate limits.
- Secret redaction: API keys are scrubbed from every recorded error and log message Argus stores.
- Plugin system via the `argus.modules` entry-point group: allowlist-only (`ARGUS_PLUGINS`),
  validated (no shadowing built-ins, real ATT&CK IDs only), failure-isolated, audited at startup;
  `GET /api/plugins`.
- `docs/explained/05-intelligence-features.md`; tests 147 → 178.

### Changed
- `/api/modules` reports ATT&CK techniques, active/passive, required settings, configuration
  status and origin (built-in or plugin).

## [1.4.0] — Phase 4: Engineering quality & delivery

### Added
- CI pipeline: ruff (incl. bandit security rules) + format check, mypy, pytest on Python 3.10–3.13
  with an 85 % coverage gate, clean-virtualenv package install test, pip-audit, Docker build with
  health and image-content checks.
- CodeQL security scanning (Python and JavaScript), Dependabot (pip, Actions, Docker).
- Tag-driven release workflow: version check, tests, GitHub Release with changelog notes, image
  published to `ghcr.io`.
- Alembic migrations, applied automatically at startup; pre-migration databases are adopted; a test
  fails if models and migrations drift.
- Offline parsing tests for every collector (fake HTTP session + real dnspython records) and CLI tests;
  coverage 68 % → 87 %.
- `.pre-commit-config.yaml`, `CONTRIBUTING.md`, `docs/explained/04-engineering-quality.md`.
- `requirements-dev.txt` pins ruff, mypy and other tooling so local, pre-commit and CI results match.

### Changed
- Version is single-sourced from `argus/__init__.py` (package metadata, API, User-Agent).
- Docker image rebuilt as a wheel-only multi-stage image on Python 3.12 with OCI labels and a data volume.
- Certificates are keyed by SHA-256 fingerprint; the analyzer flags expired, self-signed and
  soon-to-expire certificates.

### Fixed
- TLS analyzer extracted nothing (no SANs, issuer or dates) because `getpeercert()` returns `{}` for
  unverified certificates; certificates are now parsed from DER with `cryptography`.
- `alembic` was used but not declared as a dependency (installed packages crashed on start).
- No `.dockerignore`: `.env`, local databases and `.git` could be copied into images.
- Shodan module could send private IPs to its API (relied on a flag set by a concurrent module).
- GitHub blog URLs with paths produced invalid domain entities.
- Runtime `assert` (removed under `python -O`) replaced with an exception.

## [1.3.0] — Phase 3: Platform security

### Added
- API-key authentication (SHA-256-hashed, revocable, shown once) with viewer / analyst / admin RBAC.
- Secure-by-default bootstrap: an admin key is generated and logged once (or supplied via
  `ARGUS_BOOTSTRAP_ADMIN_KEY`, minimum 32 characters, otherwise startup fails closed).
- CLI: `--create-api-key NAME --role ROLE` for out-of-band key creation and recovery.
- SSRF egress guard: private/reserved/internal destinations blocked at seed validation, at
  connection time after DNS resolution (defeats DNS rebinding), and for raw-socket modules.
  Opt-in `ARGUS_ALLOW_PRIVATE_TARGETS` / `--allow-private` for authorised internal tests.
- Rules of engagement: scans require a purpose and explicit authorisation, stored with the
  investigation; UI confirmation dialog.
- Tamper-evident, SHA-256 hash-chained audit log (`GET /api/audit`, `GET /api/audit/verify`).
- Per-key scan rate limiting and a server-wide concurrent scan cap (HTTP 429).
- Security headers: strict CSP (`script-src 'self'`), frame denial, nosniff, no-referrer,
  `no-store` on API data, HSTS over HTTPS.
- Single-use, short-lived WebSocket tickets; authenticated exports in the UI.
- Web UI sign-in / sign-out and current-user indicator.
- `SECURITY.md` disclosure policy; `docs/explained/03-platform-security.md`.
- Tests: SSRF, authentication, RBAC, audit tampering, limits, headers, CORS (55 → 120).

### Changed
- CORS is same-origin by default (was `*` with credentials); extra origins via `ARGUS_CORS_ORIGINS`.
- WebSocket handler supervised by an anyio task group (fixes a cancellation race found by stress testing).
- Invalid API keys are audited (rate-limited per IP); anonymous page loads are not.

## [1.2.0] — Phase 2: Persistence, history & live replay

### Added
- `argus/storage/`: SQLAlchemy 2.0 async persistence (SQLite default, PostgreSQL-ready) with a
  repository layer, portable upserts, and SQLite WAL mode.
- Write-behind `InvestigationRecorder`: batched checkpoints every second plus a final snapshot.
- Crash recovery: investigations left running by a restart are marked failed on startup.
- `argus/core/settings.py`: `ARGUS_*` environment configuration via pydantic-settings.
- API: `GET /api/health`, `DELETE /api/investigation/{id}`, `GET /api/entities/search`
  (cross-investigation pivot), filtering and pagination on `GET /api/investigations`.
- WebSocket snapshot replay: late joiners and historical investigations receive all findings so far.
- Web UI: History tab (open, filter, delete), "Seen in other investigations" pivot, `?inv=` deep links.
- Docker: named data volume, `HEALTHCHECK` on `/api/health`.
- Tests: persistence, recorder checkpointing, crash recovery, replay and search (45 → 55).
- Docs: `docs/explained/02-persistence-and-history.md`.

### Changed
- Per-client bounded WebSocket send queues: slow browsers no longer stall the engine (backpressure).
- Running scans are dropped from memory once persisted; the database is the source of truth.
- Cytoscape.js is vendored (`argus/web/vendor/`) instead of loaded from a CDN — works offline and
  enables a strict Content-Security-Policy.

### Security
- Fixed stored XSS: the live activity feed rendered attacker-controlled entity labels (e.g. DNS TXT
  records) via `innerHTML` without escaping. Verified with a Playwright regression test.

## [1.1.1] — Module failure reporting

### Fixed
- Modules swallowed per-source errors, so total failures looked like empty results and never
  tripped the circuit breaker. Runs are now classified success / degraded / failed.
- DNS timeouts were recorded as "no valid MX records", inflating risk scores; now "unknown".

## [1.1.0] — Phase 1: Engine hardening

### Added
- `argus/core/http.py`: shared resilient HTTP client — retries with exponential backoff and
  full jitter, `Retry-After` support, per-host rate limiting and concurrency caps, telemetry.
- Engine worker pool for parallel recursive enrichment.
- Per-module timeouts, circuit breaker, `max_entities` cap, cooperative cancellation.
- `CANCELLED` status, `scan_cancelled` event, per-module and HTTP statistics on investigations.
- `POST /api/investigation/{id}/cancel` endpoint; richer investigation status payload.
- Proxy support (`HTTP(S)_PROXY`) via `trust_env`.
- Test suites for engine, HTTP client and API (14 → 40 tests); CI on all branches.
- Plain-English explainer: `docs/explained/01-engine-and-reliability.md`.

### Changed
- API uses the FastAPI lifespan handler (replaces deprecated `on_event`), keeps strong references
  to background scan tasks, logs failures, and cancels scans cleanly on shutdown.
- API validates input (depth/concurrency bounds, blank targets, unknown modules → HTTP 422).
- Web UI reacts to failed/cancelled scans and surfaces module errors in the live feed.

### Fixed
- Engine processed entities strictly one at a time; `concurrency_limit` and `rate_limit_delay`
  were largely unused.
- Crashed background scans stayed `running` forever and their exceptions were lost.
