# 👁️ Argus: Autonomous OSINT Reconnaissance & Graph Link Analysis

[![CI](https://github.com/alanalbino2008/Argus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alanalbino2008/Argus/actions/workflows/ci.yml)
[![CodeQL](https://github.com/alanalbino2008/Argus/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/alanalbino2008/Argus/actions/workflows/codeql.yml)
[![Coverage](https://img.shields.io/badge/coverage-87%25%20(gate%2085%25)-brightgreen)](#-testing--verification)
[![Python](https://img.shields.io/badge/Python-3.12%20%7C%203.13%20%7C%203.14-blue?logo=python)](https://www.python.org/)
[![Ruff](https://img.shields.io/badge/lint-ruff%20%2B%20bandit-261230)](https://docs.astral.sh/ruff/)
[![mypy](https://img.shields.io/badge/types-mypy-2a6db2)](https://mypy-lang.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi)](https://fastapi.tiangolo.com/)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary%20%C2%B7%20All%20rights%20reserved-red.svg)](LICENSE)

> *"Named after Argus Panoptes, the hundred-eyed all-seeing giant of Greek mythology, Argus is a next-generation Open Source Intelligence (OSINT) platform that unites rapid credential hunting, multi-hop infrastructure enrichment, and interactive topological relationship graphing into a single, lightning-fast platform."*

---

## 🌟 Vision & Key Capabilities

Argus bridges the gap between fragmented CLI tools and expensive enterprise intelligence suites by fusing the best features of industry standards with modern web-scale engineering:

* ⚡ **Sherlock-Class Identity Hunting:** Asynchronous, concurrent account hunting across 120+ hand-checked platforms plus the community-maintained WhatsMyName catalog (hundreds more sites), with optional handle variants (jane.roe → jane_roe, janeroe…), with **self-calibration**: every hit is re-checked against a random, unregistered handle, so sites that answer "yes" to everything are discarded instead of producing false positives — then follows each account to learn more about the person behind it.
* 🕸️ **Spiderfoot-Style Recursive Infrastructure Mapping:** Automated multi-hop enrichment: Domain ➔ DNS ➔ IP ➔ GeoIP/ASN ➔ RDAP Registrant ➔ Subdomains via Certificate Transparency ➔ TLS SANs ➔ Web Tech Stack.
* 🔮 **Maltego-Grade Visual Link Analysis:** Interactive physics-driven graph visualization built on **Cytoscape.js** with real-time WebSocket telemetry streaming. Nodes and relationships animate live onto the canvas as intelligence is discovered.
* 🛡️ **Novel Innovation — Attack Surface Scoring & Pivot Analysis:** Topological analysis utilizing graph degree centrality to identify single-point-of-failure infrastructure hubs, detect missing defensive headers (HSTS, CSP), and calculate a quantitative exposure score.
* 🔄 **Enterprise Interoperability:** Export complete knowledge graphs to standardized JSON or **Maltego-compatible CSV format** with one click.
* 👤 **One-box person investigation:** type one thing you know (a name, username, email, phone or profile link) and Argus opens a case, searches out from it across its sources, and scores every lead for you to confirm, without drawing conclusions for you.
* 🕵️ **Breach, dark-web & ransomware intelligence:** daily checks for staff credentials in infostealer logs and breaches, watches for any term (brand, codename, email, card BIN) on dark-web sources, and a ransomware hub of recent leak-site posts, active and newly appeared groups.
* 🗂️ **Cases & evidence:** hash-verified evidence with chain of custody, signed case reports anyone can verify, timelines, maps and an AI analyst that cites its sources.
* 🏢 **Built for teams in production:** SSO and SCIM, isolated workspaces, a tamper-evident audit log, Kubernetes with high availability, a startup check that refuses unsafe settings in production, and an interface that meets WCAG 2.2 AA with a command palette (Ctrl K) to every page.

---

## 🏗️ System Architecture

```mermaid
graph TD
    User([OSINT Analyst]) -->|Target Seed| Engine[Argus Recursive Engine]
    Engine --> Bus[Async EventBus]
    
    subgraph Reconnaissance Modules
        Engine --> Mod1[Username Hunter]
        Engine --> Mod2[DNS & DMARC Interrogator]
        Engine --> Mod3[Subdomain CT Finder]
        Engine --> Mod4[IP Intelligence & ASN]
        Engine --> Mod5[RDAP / WHOIS Profiler]
        Engine --> Mod6[TLS Certificate Inspector]
        Engine --> Mod7[HTTP Tech Fingerprinter]
    end

    Mod1 & Mod2 & Mod3 & Mod4 & Mod5 & Mod6 & Mod7 -->|Entities & Relations| Graph[(Intelligence Graph - NetworkX)]
    Graph --> Analytics[Graph Analyzer & Risk Scorer]
    
    Bus -->|Real-time Stream| WS[WebSocket Telemetry]
    WS --> WebUI[Cytoscape.js Interactive Dashboard]
    Bus --> CLI[Rich Terminal Output]
```

### Reliability & Resilience Engineering

| Concern | How Argus handles it |
|---|---|
| **Throughput** | A pool of async workers (`concurrency_limit`) expands entities in parallel; every eligible module runs concurrently per entity. |
| **Slow / hung data sources** | Hard per-module wall-clock timeout (`module_timeout_seconds`). |
| **Transient failures** | Shared `HttpClient` retries 429/5xx and connection errors with exponential backoff + full jitter, honouring `Retry-After`. |
| **Being a good network citizen** | Per-host rate limiting and per-host concurrency caps; a 429 slows *all* callers for that host. |
| **Repeatedly broken modules** | Circuit breaker disables a module after N consecutive failures. |
| **Graph explosions** | `max_entities` safety cap with explicit `truncated` flag. |
| **Control** | Cooperative cancellation (`POST /api/investigation/{id}/cancel`) and explicit `completed` / `cancelled` / `failed` states. |
| **Observability** | Per-module stats (runs, failures, timeouts, latency) and HTTP stats (requests, retries, throttles, status codes) on every investigation. |
| **Corporate networks** | Honours `HTTP(S)_PROXY` / `NO_PROXY`. |

Plain-English walkthroughs: [engine & reliability](docs/explained/01-engine-and-reliability.md) · [persistence & history](docs/explained/02-persistence-and-history.md).

### Persistence & History

Every investigation is stored in a database (SQLite by default, PostgreSQL via `ARGUS_DATABASE_URL`), checkpointed every second while it runs, and survives restarts. The web UI's **History** tab reopens any past investigation, and the inspector shows every *other* investigation in which the same IP, email or domain appeared.

| Method & path | Purpose |
|---|---|
| `POST /api/scan` | Launch an investigation |
| `GET /api/investigations?status=&target=&limit=&offset=` | Investigation history |
| `GET /api/investigation/{id}` | Status, stats, errors and warnings |
| `POST /api/investigation/{id}/cancel` | Cancel a running scan |
| `DELETE /api/investigation/{id}` | Delete an investigation and its findings |
| `GET /api/investigation/{id}/graph` · `/export/json` · `/export/csv` | Graph and exports |
| `GET /api/entities/search?q=&type=` | Cross-investigation entity pivot |
| `GET /api/health` | Liveness/readiness probe (public) |
| `GET /api/me` · `POST /api/ws-ticket` | Current identity · one-time WebSocket ticket |
| `GET/POST /api/keys` · `DELETE /api/keys/{id}` | API-key management (admin) |
| `GET /api/audit` · `GET /api/audit/verify` | Audit trail and tamper check (admin) |
| `WS /ws/stream/{id}?ticket=` | Snapshot of findings so far, then live events |

| Setting (env var) | Default |
|---|---|
| `ARGUS_DATABASE_URL` | `sqlite+aiosqlite:///./argus.db` |
| `ARGUS_PERSIST_FLUSH_INTERVAL` | `1.0` seconds |
| `ARGUS_WS_QUEUE_SIZE` | `2000` messages per client |

---

![Argus overview dashboard](docs/img/overview.jpg)

### ⭐ Attack Path Engine — Argus's Signature Capability

Most OSINT tools return a list of findings. Argus **chains them into the attack scenarios an adversary would actually use** — *leaked password → corporate mailbox → credential stuffing*, *no DMARC + known staff → convincing phishing*, *public hostname → VPN appliance → known CVE* — ranks them by risk, maps each to its MITRE ATT&CK route (Reconnaissance → Initial Access) and gives prioritised fixes. Select a path and it lights up on the graph.

![Attack paths highlighted on the intelligence graph](docs/img/attack-paths.jpg)

Try it without scanning anything: `python -m argus.cli.console --load-demo` loads a fictional company (reserved `.example` domains and TEST-NET IPs) that triggers every rule. How it works: [`docs/explained/06-attack-path-engine.md`](docs/explained/06-attack-path-engine.md).

### Argus Query Language & Link Analysis

Ask the graph questions instead of scrolling it. Type a query in the graph's search box (or call
the API, or `argus --query`):

```text
type:subdomain value~"^(vpn|sso|admin)" -[RESOLVES_TO]-> ip geo.country:*
path from type:email to type:ip_address max 6
type:vulnerability intel.kev:* | sort pagerank desc | limit 10
* | group type
```

Matches light up on the graph. Link analysis ranks every entity by **PageRank** (influence),
**betweenness** (the brokers tying clusters together) and **articulation** (single points of
failure), and splits the graph into **clusters** you can colour the graph by. **Save** a query to
share it with your team, **hunt** with it across every investigation, or let it **alert** you
whenever a new scan matches something the last one didn't. See
[`docs/explained/59-query-language-and-link-analysis.md`](docs/explained/59-query-language-and-link-analysis.md).

### Deep Recon — finding what is hidden

Beyond live DNS and websites, Argus digs where organisations forget to look:

| Source | What it uncovers |
|---|---|
| **Internet Archive** | Forgotten sub-domains, once-public `.env`/`.git`/backup files, admin panels, API specs, documents, credentials in URLs (redacted) |
| **Document metadata** (FOCA technique) | Authors and *internal account names* (`jsmith`), software versions and company from public PDFs and Office files — read from the archive's copy, never the target |
| **Five passive-DNS datasets** | Sub-domains certificates never revealed (HackerTarget, AlienVault OTX, Anubis, CertSpotter, urlscan), each host tagged with which sources saw it |
| **GitHub** | The organisation (verified against the domain) and its public members' handles; public code mentioning the domain, scanned for leaked keys and passwords (stored only as a 4-character preview) |
| **PGP keyservers** | Real names and the other email addresses bound to the same key |
| **The website itself** *(active)* | `security.txt`, `robots.txt`, exposed `.git`/`.env`/`server-status` confirmed by content, published emails and phone numbers |
| **Server fingerprints** *(active)* | JARM for TLS servers and HASSH for SSH servers: hosts configured the same way (C2 frameworks, phishing kits, one estate) linked through a shared node, with Shodan / Censys searches to find the rest |
| **Favicons** *(active)* | Hosts serving the same icon (same operator, product or phishing kit), and Shodan / FOFA / ZoomEye / Censys searches to find the rest of the internet serving it |
| **Cloud storage** *(active)* | Amazon S3 / Google Cloud buckets named after the organisation, and whether anyone can list them |

Findings seen by several independent sources gain confidence automatically (and show *who* saw them). Argus learns the organisation's **email format** (`first.last@`) and predicts — clearly marked as *inferred* — the work address of staff found without one. Four new attack paths turn this into risk: **leaked secrets in code**, **exposed sensitive files**, **public cloud storage** and **staff enumeration for password spraying**. Tick **Passive only** (or `--passive-only`) and nothing touches the target's own systems. See [`docs/explained/10-deep-recon.md`](docs/explained/10-deep-recon.md).

### People & Software Intelligence

A username or email is a starting point, not an answer. When Argus finds an account it reads the platform's **official public API** for what the owner chose to publish — display name, bio, location, employer, website, join date and *linked accounts* — and follows those links. **Identity resolution** then groups the fragments into **people**, each with a dossier: accounts, emails, handles, locations, employer, a timeline (joined GitHub 2014 → password exposed in a 2023 breach) and the exposures and attack paths they are part of. Every link is graded **verified** (proven by Keybase or Mastodon), **strong** or **possible** (same handle — may be someone else), shared inboxes like `info@` are never treated as people, viewing a dossier is audited, and the analyst's browser never loads remote avatars (Argus fetches and fingerprints them on its server), so the analyst's IP doesn't leak to the subject's platforms. The **same profile picture** on two sites links the accounts as a strong match.

Software gets the same treatment: `PHP/7.4.3` is checked against **endoflife.date** (*end-of-life since Nov 2022*), and every CVE against **CISA's Known Exploited Vulnerabilities** catalog, **FIRST EPSS** (probability of exploitation in the next 30 days) and **NIST NVD** (CVSS). A CVE that is being exploited in the wild raises its attack path to critical. See [`docs/explained/09-people-and-software-intelligence.md`](docs/explained/09-people-and-software-intelligence.md).

### Continuous Monitoring

Watch a target and Argus re-scans it on a schedule, compares each scan with the last and raises an **alert** when the attack surface changes materially — *"3 new attack paths, worst: Redis exposed to the internet; 1 path escalated; risk up +132"*. Compare any two scans to see exactly what appeared, what disappeared and which attack paths opened, escalated or were fixed. See [`docs/explained/07-continuous-monitoring.md`](docs/explained/07-continuous-monitoring.md).

### Intelligence Outputs

| Output | What it gives you |
|---|---|
| **MITRE ATT&CK mapping** | Findings classified by Reconnaissance (TA0043) technique, with defensive guidance; every module labelled active or passive |
| **ATT&CK Navigator layer** | Heat-map for MITRE's official [Navigator](https://mitre-attack.github.io/attack-navigator/) |
| **STIX 2.1 bundle** | Import into OpenCTI, MISP or any STIX platform (TLP:AMBER) |
| **Maltego CSV / JSON graph** | Link analysis in Maltego or your own tooling |

Optional modules unlock with an API key — `ARGUS_VIRUSTOTAL_API_KEY`, `ARGUS_HIBP_API_KEY`, `ARGUS_SHODAN_API_KEY`, `ARGUS_CENSYS_API_TOKEN` (fingerprint pivots on the Censys Platform), `ARGUS_GITHUB_TOKEN` (public code-leak search) — and third-party plugins load only when allowlisted in `ARGUS_PLUGINS`. See [`docs/explained/05-intelligence-features.md`](docs/explained/05-intelligence-features.md).

### Security Model

Argus ingests attacker-controlled data and makes outbound connections on a user's behalf, so the platform itself is treated as attack surface.

| Control | Implementation |
|---|---|
| **Authentication** | People: Argus accounts (email + scrypt-hashed password) or single sign-on, **always with an authenticator app code** (TOTP, single-use, recovery codes), lock-out after 5 wrong passwords. Automation: API keys (`Authorization: Bearer`), 256-bit random, stored only as SHA-256 hashes; revocable |
| **Authorisation (RBAC)** | `viewer` (read) · `analyst` (+ scan/cancel) · `admin` (+ delete, keys, audit) |
| **Rules of engagement** | Every scan requires a stated purpose and explicit confirmation of authorisation |
| **SSRF / egress guard** | Private, loopback, link-local (cloud metadata), CGNAT and internal hostnames blocked at seed validation *and* at connection time after DNS resolution (defeats DNS rebinding); opt-in `ARGUS_ALLOW_PRIVATE_TARGETS` for authorised internal tests |
| **Audit trail** | Append-only, SHA-256 hash-chained log of scans, exports, deletions, key changes and denied requests; `GET /api/audit/verify` detects tampering |
| **Abuse limits** | Per-key scan rate limit and a server-wide concurrent scan cap (HTTP 429) |
| **Browser hardening** | Strict CSP (`script-src 'self'`), `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `Cache-Control: no-store` on API data; HSTS over HTTPS; output escaping of all OSINT data |
| **CORS** | Same-origin by default; extra origins must be listed explicitly (`ARGUS_CORS_ORIGINS`) |
| **WebSockets** | Single-use, 30-second tickets instead of long-lived keys in URLs |
| **Sign-in** | SSO (OpenID Connect + PKCE; enforce MFA at your identity provider) or accounts with scrypt passwords and per-account lockout; TOTP 2FA on the owner console; `HttpOnly`/`SameSite` session cookies; open-redirect-safe return paths |
| **Brute-force & abuse** | 30 wrong API keys from one address in 5 minutes lock that address out (429) — even a correct key; per-key request budgets; request bodies over 4 MB refused (413) before they are read |
| **Client IPs** | `X-Forwarded-For` believed only from configured proxies (`FORWARDED_ALLOW_IPS`), so allow-lists, rate limits and lockouts cannot be bypassed by a forged header |
| **Information disclosure** | Anonymous health checks say only up/down; `/metrics` answers internal networks, admins or its token only; no server banner |
| **Production preflight** | With `ARGUS_ENVIRONMENT=production` (the image and Helm default) the server refuses to start with authentication off, trust-all proxies, plain-HTTP public URL, no shared encryption key or CORS `*`; `argus --preflight` checks on demand |
| **Supply chain** | Hash-locked dependencies (`requirements.lock`), digest-pinned base image, no package installer in the image, signed images with SLSA provenance and an SBOM |

See [`docs/explained/03-platform-security.md`](docs/explained/03-platform-security.md) and [`SECURITY.md`](SECURITY.md).

| Security setting (env var) | Default |
|---|---|
| `ARGUS_AUTH_ENABLED` | `true` |
| `ARGUS_BOOTSTRAP_ADMIN_KEY` | *(unset → generated and logged once)* |
| `ARGUS_ALLOW_PRIVATE_TARGETS` | `false` |
| `ARGUS_CORS_ORIGINS` | `[]` |
| `ARGUS_MAX_CONCURRENT_SCANS` / `ARGUS_SCANS_PER_MINUTE` | `5` / `10` |
| `ARGUS_ENVIRONMENT` | `development` locally; `production` in the container image and Helm chart |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` (image); private ranges (Helm `config.trustedProxies`) |
| `ARGUS_MAX_REQUEST_KB` | `4096` (uploads: the evidence limit, `ARGUS_EVIDENCE_MAX_UPLOAD_MB`) |
| `ARGUS_API_DOCS_ENABLED` | `true` |

---

## 🚀 Quickstart & Installation

### Option 1: Local Python Environment (Recommended)

```bash
# 1. Clone repository
git clone https://github.com/alanalbino2008/Argus.git
cd Argus

# 2. Create and activate virtual environment
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
```

### Option 2: Docker (single node)

```bash
docker compose up -d        # SQLite on a volume; open http://localhost:8000
```

### Option 3: Clustered on PostgreSQL

```bash
cp deploy/compose/.env.example deploy/compose/.env    # set real secrets
docker compose -f deploy/compose/cluster.yml up -d --build
```

PostgreSQL, a one-off migration job, two Argus replicas and an nginx load balancer.

### Option 5: Free hosting (Oracle Cloud + Coolify)

An always-free ARM server with automatic HTTPS, step by step: [`docs/hosting/oracle-coolify.md`](docs/hosting/oracle-coolify.md).

### Going to production

Read the [go-live checklist](docs/PRODUCTION.md) and run `argus --preflight` before real users arrive.

### Option 4: Kubernetes (Helm)

```bash
helm install argus deploy/helm/argus --namespace argus --create-namespace \
  --set externalDatabase.existingSecret=argus-db     # omit to try it with a bundled PostgreSQL
```

Highly available out of the box: several replicas spread across nodes and zones, rolling
updates with no downtime, a disruption budget, optional autoscaling, non-root read-only pods,
and network policies that let Argus reach the internet but never private ranges or the cloud
metadata endpoint. Replicas coordinate through PostgreSQL — scan ownership with heartbeats,
cancellation from any replica, live streaming of scans running elsewhere, shared WebSocket
tickets, exactly-once scheduling and a concurrency-safe audit chain — so no sticky sessions or
message broker are needed. Every push installs the chart on a real Kubernetes cluster in CI.
**Argus accounts**: people sign up and sign in with an email, a password and an authenticator app (required for every account), set their name and preferred name, and get their own workspace ([`docs/explained/131-accounts-and-sign-in.md`](docs/explained/131-accounts-and-sign-in.md)).

**Single sign-on**: people sign in with the organisation's identity provider — Google Workspace,
Microsoft Entra ID, Okta, Keycloak or any OpenID Connect provider — with roles mapped from its groups,
an email-domain allow-list, secure server-side sessions and user management; API keys remain for
automation ([`docs/explained/13-single-sign-on.md`](docs/explained/13-single-sign-on.md)).

**Team workspaces**: one deployment serves many teams with hard isolation. Each workspace has its
own investigations, monitors, alerts, API keys and audit trail. Roles are per workspace, membership
can be mapped from identity-provider groups, and every endpoint is tested to return 404 for another
workspace's data ([`docs/explained/14-team-workspaces.md`](docs/explained/14-team-workspaces.md)).

**Outbound alerts**: drift alerts reach people where they work: Slack, Microsoft Teams, email,
or signed webhooks (Standard Webhooks, HMAC-SHA256 with replay protection and zero-downtime secret
rotation) for a SIEM or SOAR. A transactional outbox means no alert is lost, deliveries are retried
with backoff for about 7 hours, and replicas share the work without duplicates. Destination URLs
are SSRF-guarded and encrypted at rest with AES-256-GCM
([`docs/explained/15-outbound-alerts.md`](docs/explained/15-outbound-alerts.md)).

**Client reports**: a branded PDF for any investigation, with an executive summary and risk
gauge, prioritised recommendations, attack paths with MITRE ATT&CK and remediation, inventory
and methodology. It's classified with FIRST TLP 2.0 on every page, and personal data is
pseudonymised by default. Every report's SHA-256 fingerprint is registered, so recipients can
verify a copy is genuine and unmodified, even without an account
([`docs/explained/16-client-reports.md`](docs/explained/16-client-reports.md)).

**Scheduled reports**: "every Monday at 08:00 Europe/London" sends the latest scan's PDF by
email (attached) and a summary to Slack, Teams or a SIEM. Schedules are DST-correct, sent once
across replicas, skip unchanged targets, and are always pseudonymised
([`docs/explained/17-scheduled-reports.md`](docs/explained/17-scheduled-reports.md)).

**Guided first scan**: a four-step wizard teaches responsible reconnaissance before anything is
scanned:
- authorisation and good first targets;
- a server-side pre-flight check with legal and ethical warnings (government and NHS domains,
  large companies outside bug bounty scope, personal data under UK GDPR), recorded in the audit
  log;
- passive vs active reconnaissance;
- live, plain-English progress ending in "what an attacker could learn".

A getting-started checklist tracks the whole workflow
([`docs/explained/18-guided-first-scan.md`](docs/explained/18-guided-first-scan.md)).

**Brand impersonation (digital risk protection)**: Argus generates the domains an attacker
would register to impersonate the target (combosquats like `acme-login.com`, homoglyphs, IDN
homographs such as a Cyrillic `аcme.com`, other endings, typos, bitsquats) and finds which
exist using passive DNS only. It calibrates against wildcard TLDs, recognises your own defensive
registrations, and flags email-capable impostors as attack paths (T1583.001 → T1566). A newly
registered impostor triggers a monitoring alert. Lookalikes are out of scope by construction:
the engine never investigates a third party's domain
([`docs/explained/19-brand-impersonation.md`](docs/explained/19-brand-impersonation.md)).

**Infrastructure pivoting**: from one domain to the rest of the organisation's estate.

- Pivots, all passive: shared analytics, ad and tag IDs (from the archived homepage), the
  certificate organisation on OV/EV certificates, dedicated name servers, and co-hosting.
- Each related domain gets a probabilistic confidence (weighted noisy-OR, with generic
  infrastructure excluded), and the shared things appear as graph nodes.
- Related domains are recorded out of scope until someone authorises them.
- Impostors on the same server are mapped into one attacker-campaign finding.

([`docs/explained/20-infrastructure-pivoting.md`](docs/explained/20-infrastructure-pivoting.md)).

**Security rating**: a transparent A–F grade from eight weighted factors (patching, leaks,
network, web and TLS, email, brand, DNS, social engineering).

- Every point lost is a finding with its fix.
- Critical issues cap the grade.
- Unassessed factors lower the rating's confidence rather than counting as perfect.
- A "fastest route to the next grade" shows what to fix first.
- Ratings are tracked over time, and a **Ratings** portfolio page benchmarks each organisation
  against the others assessed in the workspace, never against invented industry averages.
- The rating is included in PDF reports.

([`docs/explained/21-security-rating.md`](docs/explained/21-security-rating.md), which is also the published
methodology).

**Supplier risk**: a supplier register (add suppliers or import your spreadsheet) where every
third party is assessed **passively** and continuously, on a schedule set by its criticality
tier.

- Each supplier is rated, checked against a policy (critical suppliers must hold a B, for
  example) and placed on a criticality × grade **risk matrix**.
- An alert fires when a supplier's grade drops or breaches its policy.
- The register exports for compliance records such as DORA's register of information.

([`docs/explained/22-supplier-risk.md`](docs/explained/22-supplier-risk.md)).

**Breach & dark-web exposure**: daily checks of your domains for staff credentials in
**infostealer logs**, staff accounts in **breaches**, breaches of the organisation, and
**ransomware leak-site posts**, and the same checks for every supplier in the register.

- Alerts start with a baseline, then announce every new finding.
- Findings carry remediation advice and can be triaged and exported for password resets.
- Only metadata is collected, through legitimate sources (Have I Been Pwned for verified domains,
  the ransomware.live research feed).
- Staff addresses are masked unless an analyst reveals them, which is audited
  ([`docs/explained/24-breach-and-dark-web-exposure.md`](docs/explained/24-breach-and-dark-web-exposure.md)).

**Remediation workflow**: every finding (attack path, exposure, supplier) can become a task with
an owner, a deadline from the workspace's severity policy, and a timeline.

- Fixes are **verified by evidence**: the next comparable scan (as deep, no more passive,
  complete) confirms a path is gone, and reopens the task if it comes back.
- Risk acceptances expire, and overdue tasks alert once.
- The page reports SLA compliance and median time to verified fix
  ([`docs/explained/25-remediation-workflow.md`](docs/explained/25-remediation-workflow.md)).

**Executive dashboard & board report**: everything Argus knows, summarised as a board asks.

- Five areas (attack surface, remediation, exposure, suppliers, threats) as red, amber or green,
  each with the reason.
- Key messages, worst first and including good news.
- The risks to act on, with owners and deadlines.
- A two-page, fingerprinted **board report** PDF, which can be emailed monthly
  ([`docs/explained/26-executive-dashboard.md`](docs/explained/26-executive-dashboard.md)).

**Cases & evidence capture** (for journalists, investigators and researchers): a case holds the
people, accounts and addresses involved, how they connect (with how sure you are), a timeline,
notes and scans. Restricted cases are invisible even to administrators.

- Web pages are preserved by Argus's server, which keeps the investigator hidden: the response, a
  full-page screenshot, the rendered page and the text.
- Each capture is fingerprinted, optionally given a trusted RFC 3161 timestamp, and tracked with a
  hash-chained chain of custody.
- Cases export as an evidence bundle anyone can verify
  ([`docs/explained/28-cases-and-evidence.md`](docs/explained/28-cases-and-evidence.md)).

**People and account investigation**:

- Usernames are searched across 120+ hand-checked sites and the community **WhatsMyName** catalog
  (hundreds more), every hit double-checked against a made-up name; optionally also likely
  **variations** of the handle, marked as leads only.
- Accounts on different sites with the **same profile picture** are linked to one person.
- **Watched accounts**: a case re-reads a subject's accounts on a schedule and records every change
  (name, bio, location, links, picture, or the account disappearing) on its timeline, capturing
  the profile as evidence each time
  ([`docs/explained/30-people-and-accounts.md`](docs/explained/30-people-and-accounts.md)).

**Images and documents**: **Inspect** any photo, PDF or Word, Excel or PowerPoint file in a case.

- Hidden details: camera and serial number, when and where a photo was taken (with a map link),
  authors and editors, company, software, comments, tracked changes, user names in file paths.
- Signs of editing and disguise: editing software, re-saves, a camera preview that shows a
  different picture, a file whose real type differs from its name, AI-generator settings and
  labels, Content Credentials, PDF JavaScript and attachments.
- **Check the shadows**: where the sun was at that place and time; **error level analysis**;
  reverse image search links; a **copy without metadata** for publishing safely
  ([`docs/explained/31-images-and-documents.md`](docs/explained/31-images-and-documents.md)).

**Timeline and map**: each case has **Timeline** and **Map** views.

- **Timeline**: everything dated in the case (events, account changes, captures, uploads, linked
  scans and the dates inside photos), with an activity chart and filters. Exports to CSV.
- **Map**: places given coordinates (decimal, degrees-minutes-seconds or a map link), photos' GPS,
  and addresses looked up on request. Exports to KML for Google Earth.
- Map images are fetched by Argus's server, never by your browser, so the map provider never sees
  which streets you are looking at
  ([`docs/explained/32-timeline-and-map.md`](docs/explained/32-timeline-and-map.md)).

**Crypto investigations**: give Argus a Bitcoin or Ethereum-style wallet address (or let it find
the addresses published on a website) and it follows the money.

- Balance, totals and active dates; who paid the wallet and whom it paid, with amounts.
- Addresses that share an owner (spent together), with CoinJoins detected and excluded.
- Exchange and service labels.
- A check of every wallet and counterparty against the **US Treasury's sanctions list**.
- Every address's checksum is verified, so mistyped or invented addresses are refused. Free public
  data, no API keys
  ([`docs/explained/34-crypto-investigations.md`](docs/explained/34-crypto-investigations.md)).

**Companies, sanctions and leaks**: investigate a company or a person by name.

- **UK Companies House**: directors, the people who really control a company, and every other
  company each director runs.
- **The global LEI register**: legal identity and parent companies up to the ultimate owner.
- **SEC filings** for US-listed companies.
- **US, UK, UN, EU, Canadian, Swiss and Australian sanctions lists**, matched by name with a score. Argus points out when the date
  of birth or nationality shows it is probably a different person.
- **ICIJ Offshore Leaks** (Panama, Paradise and Pandora Papers).
- Premium sources come through **Argus Connect**: no keys needed, paid for in **Argus credits**
  ([`docs/explained/35-companies-sanctions-and-credits.md`](docs/explained/35-companies-sanctions-and-credits.md)).

**The AI analyst**: Claude reads a case and helps the investigator think.

- **Brief me**: what the case shows, what is missing, and the next steps worth taking.
- **Find names & dates** in the evidence (pages, PDFs, text files), each checked against the exact
  words it came from. You choose what to add.
- **Draft a report**, citing its sources, to edit.
- Nothing is sent without your confirmation, children are never profiled, and each document sent
  is recorded in its chain of custody. Use your own Claude key, or Argus credits
  ([`docs/explained/36-the-ai-analyst.md`](docs/explained/36-the-ai-analyst.md)).

**Playbooks**: the standard steps of an investigation, run for you in order, inside a case.

- Seven playbooks: company due diligence, person background, online identity, email footprint,
  crypto trail, website background and phone number.
- Each one scans, preserves the pages that matter as evidence, writes down what stands out (most
  serious first), and can end with an AI briefing.
- Runs follow the case's safety settings, are recorded in the audit log, and can be followed live
  or stopped
  ([`docs/explained/37-playbooks.md`](docs/explained/37-playbooks.md)).

**Website crawling**: Argus reads a whole website, not just its home page.

- It lists the email addresses, phone numbers, crypto wallets, social media accounts, documents
  and analytics IDs the site publishes, and the page each was found on.
- Documents are opened to read their hidden author.
- It obeys robots.txt, stays on the site, paces itself, and never visits the other sites it
  links to
  ([`docs/explained/38-website-crawling.md`](docs/explained/38-website-crawling.md)).

**Phone footprint**: what a phone number says about itself, and where it has been published.

- Every country, offline: whether the number is real, the country and area, and the line type
  (mobile, landline, VoIP, premium-rate…). VoIP lines, often used to hide who is behind a number,
  are flagged.
- Web mentions of a number or email address, each checked to really contain it. Reports on
  nuisance-call sites and paste sites come first. Use your own search key, or Argus credits
  ([`docs/explained/39-phone-footprint.md`](docs/explained/39-phone-footprint.md)).

**Network ranges**: who owns the addresses behind a target, and every other range they run.

- For an address: its block, who it is registered to, and the network announcing it. Cloud and
  hosting addresses are marked as shared.
- For a company: the networks registered in its name and every address range they announce.
- From the public registries only: listed, never scanned
  ([`docs/explained/40-network-ranges.md`](docs/explained/40-network-ranges.md)).

**The case vault**: a lost or seized laptop doesn't expose sources.

- Cases, evidence and scan results are encrypted on the investigator's computer with their own
  passphrase (AES-256-GCM, with a key derived using scrypt), plus a one-time recovery code.
- It locks itself when idle, and unlocks in the browser.
- No readable copies are left on disk: a test reads the raw database files to prove it
  ([`docs/explained/41-case-vault.md`](docs/explained/41-case-vault.md)).

**Bigger username search, with same-person checks**

- A username is checked on thousands of sites from two community lists, each checked once and
  calibrated against a made-up name.
- Accounts' public profiles (name, photo, bio, place, links) are compared. Argus says which
  accounts are the same person, which are doubtful, and why
  ([`docs/explained/42-username-search.md`](docs/explained/42-username-search.md)).

**Relationship mapping and the link chart**: who is connected to whom, how, and how surely.

- Relationships have kinds (family, work, business and money, social, shared details), dates and
  evidence.
- Argus suggests relationships it finds in the case: company boards, shared phones and addresses,
  common employers, people named together.
- The link chart shows the network, its key people and go-betweens, its groups, and the chain
  between any two people. Children can be protected from all of it
  ([`docs/explained/43-relationship-mapping.md`](docs/explained/43-relationship-mapping.md)).

**Person profiles, filled from scans**

- The people and organisations a scan finds join the case automatically, with their
  relationships.
- Each person has a profile with everything the case knows about them: relationships, accounts,
  places, register records, sanctions checks, a timeline, and every note and document that names
  them
  ([`docs/explained/44-person-profiles.md`](docs/explained/44-person-profiles.md)).

**Relationships over time, and exports**

- A time slider shows how a network changed: who joined, who left, and when the money started
  flowing.
- The link chart can be downloaded as a picture or a confidential PDF report.
- Profiles can be downloaded as PDFs for editors, lawyers and courts
  ([`docs/explained/45-time-and-exports.md`](docs/explained/45-time-and-exports.md)).

**Payments**

- Customers subscribe and buy credit packs on Stripe's own payment pages: Argus never sees a card.
- Payments, renewals, failed payments and cancellations update the account automatically; a
  failed payment keeps working while Stripe retries, and a cancellation runs to the end of the
  paid period.
- "Manage billing" opens Stripe's page for cards, invoices, plan changes and cancelling
  ([`docs/explained/46-payments.md`](docs/explained/46-payments.md)).
- A **Business** page shows paying customers, monthly revenue, sign-ups, credits used by source
  and who needs attention, and lets the operator look after each account
  ([`docs/explained/47-business-dashboard.md`](docs/explained/47-business-dashboard.md)).
- **Account emails**: welcome, payment received or failed, cancellation, credits added, trial
  reminders (with one-click unsubscribe), and "Forgot your password?"
  ([`docs/explained/48-account-emails.md`](docs/explained/48-account-emails.md)).
- **Refunds and disputes**: refunding a credit pack takes back its credits; a chargeback puts the
  account on hold until the dispute is settled
  ([`docs/explained/49-refunds-and-disputes.md`](docs/explained/49-refunds-and-disputes.md)).
- **More registers and court records**: France, Norway and Finland's company registers (free,
  with directors), OpenCorporates for about 140 more countries, UK Gazette insolvency notices
  (free) and US federal court cases from CourtListener
  ([`docs/explained/53-registers-and-courts.md`](docs/explained/53-registers-and-courts.md)).
- **Page history and reverse image search** in every case: every version of a web page in the
  Internet Archive (capture any as evidence), and where else a picture appears (TinEye in
  Argus; Google Lens, Bing and Yandex one click away)
  ([`docs/explained/54-page-history-and-images.md`](docs/explained/54-page-history-and-images.md)).
- **Director on a date** in every case: was this person a director of this company when, say, a contract
  was awarded? From the Companies House register and, optionally, a Find a Tender award notice, with when
  each appointment took effect and when it was filed, the sources, and the checks that could overturn the
  answer ([`docs/explained/153-director-on-a-date.md`](docs/explained/153-director-on-a-date.md)).
- **Read a document** in every case: the passages of a web page or PDF that mention someone, each with
  its page, section and paragraph and a link straight to it. The document is preserved as evidence first, and
  a passage is kept in the case only after its quote is checked against that copy
  ([`docs/explained/154-reading-documents.md`](docs/explained/154-reading-documents.md)).
- **Citation tracing**: from a passage, follow what it cites (footnotes, links, DOIs) step by step, preserving
  each source, and see which state the same names, dates and numbers, until an original record (a register,
  court, gazette or government page) is reached. Dead links are read from the Internet Archive
  ([`docs/explained/155-citation-tracing.md`](docs/explained/155-citation-tracing.md)).
- **Search a time window** in every case: what the web or the news said between two dates, from every
  search engine that can keep to dates, with each result dated again and marked inside, outside or undated;
  and a site's pages the Internet Archive copied in the window. Dates are shown and typed DD/MM/YYYY
  everywhere; the API stays ISO
  ([`docs/explained/156-time-window-search.md`](docs/explained/156-time-window-search.md)).
- **Challenge a finding**: for any account or detail found about a person, look for what would prove it wrong:
  what it rests on with itself taken out, what contradicts it among the known details and the other confirmed
  findings, impossible dates, how thin the basis is, and optionally how many namesakes share the site, with
  the tests that would settle it ([`docs/explained/157-challenging-a-finding.md`](docs/explained/157-challenging-a-finding.md)).
- **Name in other languages**: a person's name in other scripts and spellings (Cyrillic and Greek by each
  transliteration system, Russian, Ukrainian and Arabic forms of common names, spelling families, accents and
  name order), offered as suggestions with how sure each one is, and names matched across scripts when
  findings are scored ([`docs/explained/158-name-variants.md`](docs/explained/158-name-variants.md)).
- **Check coverage**: for who held a role in a period, what each source covers (place, records, years), whether it
  answered, failed or was not asked, the accounts its results repeat (six articles copying one announcement
  count once), the gap the sources leave, and where to look next, the body's own archived records first;
  passages read against the question say who they name in the role
  ([`docs/explained/159-coverage.md`](docs/explained/159-coverage.md)).
- **Same person or a namesake?**: each finding weighed against three possibilities kept side by side (theirs, a
  namesake's, can't tell yet). Details a namesake could share fit both; only what the person alone would have,
  or what differs from them, tells them apart. It names the distinction still missing, such as who held which
  role at the employer on a date, and takes the analyst's own evidence
  ([`docs/explained/160-competing-hypotheses.md`](docs/explained/160-competing-hypotheses.md)).
- **Next checks**: for every finding still in question, the checks that could settle it, each with its outcomes
  and what each would lead to (worked out, not guessed), ranked by what they could resolve and then by cost.
  A signed filing naming the role-holder settles it either way; another biography repeating the same
  announcement adds little. Nothing is fetched until the analyst chooses, and what a check showed is recorded as
  evidence in one click ([`docs/explained/161-next-checks.md`](docs/explained/161-next-checks.md)).
- **Second review**: a consequential finding (a way to reach the person, one new searches are made from, or one
  the evidence doesn't yet show to be theirs) waits for a second analyst before the case relies on it. The
  reviewer can't be whoever marked it, and gives their own verdict and reasons before seeing the first
  analyst's. A disagreement goes to a third analyst. Each verdict is kept as a case note, and the case report
  lists what is relied on apart from what is awaiting review or disputed
  ([`docs/explained/162-second-review.md`](docs/explained/162-second-review.md)).
- **Ready to rely on?**: one check before a report goes out or a case is closed. It lists what must be cleared
  (findings awaiting or failing a second review, evidence whose fingerprints no longer match) and what a reader
  should know (pages never preserved, coverage gaps, findings not shown to be theirs), each with a button to fix
  it. A case that isn't ready closes only with a recorded reason, and the report states the result
  ([`docs/explained/163-readiness.md`](docs/explained/163-readiness.md)).
- **Re-check findings**: every finding marked theirs is read again (on demand and with the weekly watch) and
  compared with what was confirmed: an account's name, picture, website, email and links, or a page's text
  against its preserved copy. A material change reopens the finding's second review and preserves the page as
  it is now. A finding gone twice in a row is reported gone
  ([`docs/explained/164-recheck.md`](docs/explained/164-recheck.md)).
- **Grading** (Admiralty/NATO): every finding marked theirs carries a grade, such as **B2**: a letter for how
  reliable the source is (A to F) and a number for how credible it is that the finding is theirs (1 to 6).
  Argus suggests both from the source and the competing hypotheses; an analyst can set their own with a reason,
  and the report shows it. Evidence from a D or E source counts for less
  ([`docs/explained/165-grading.md`](docs/explained/165-grading.md)).
- **Leads from profiles**: each profile marked theirs is a starting document. The DOIs, ORCID iDs, websites and
  quoted titles written on it (or a project, publication or event the analyst names) are looked up where they
  were published: Crossref, ORCID, the site and the organisations it links to, or a web search for the exact
  title with their organisation. Then the person is looked for in the record. Each finding is shown as a chain with the exact
  passage, marked independent or self-reported. Grade 1 now needs two independent sources
  ([`docs/explained/166-leads.md`](docs/explained/166-leads.md)).
- **Comparing search methods** (`argus --compare-leads`): leads from profiles against the person search on the
  same consented test cases. It counts independently supported findings, wrong-person findings and requests
  per verified finding. The pages read are recorded in a cassette and can be replayed, so later runs measure the
  same web ([`docs/explained/167-compare-leads.md`](docs/explained/167-compare-leads.md)).
- **Saved copies of profiles**: for a profile that needs a sign-in, upload the copy you saved yourself (HTML or
  PDF). It is kept as hashed evidence, and leads are taken from the whole page, each with where it is on it. Links
  behind the site's redirects are followed to the real address. A copy saved from another address, or of a
  sign-in page, is flagged ([`docs/explained/168-saved-profile.md`](docs/explained/168-saved-profile.md)).
- **Research records as leads**: a publication's OpenAlex record says where they were when it was published.
  Titles are checked among publications before any web search, so they work without a search key. The employer
  on a profile is checked against public grant registers (UKRI Gateway to Research, NIH RePORTER). None of these
  needs a key ([`docs/explained/169-research-records.md`](docs/explained/169-research-records.md)).
- **Lead dates in the challenge**: challenging a finding compares the dated records found from leads with the
  profile's own dated positions. A publication or grant placing them elsewhere at the time conflicts, and so
  does work from before they were 16
  ([`docs/explained/170-challenge-lead-dates.md`](docs/explained/170-challenge-lead-dates.md)).
- **Re-checking kept leads**: Re-check findings, and the weekly watch, read again the records kept leads rest
  on: a publisher's author list, a funder's register, the page a title was found on. One that no longer credits
  them reopens the finding's second review and alerts the case
  ([`docs/explained/171-recheck-leads.md`](docs/explained/171-recheck-leads.md)).
- **Their own data export**: upload a person's Google Takeout or the download of their Facebook, Instagram,
  LinkedIn, X, TikTok or Snapchat account (theirs, or given with consent). The names, addresses, phone numbers,
  usernames, jobs and schools it holds about its owner become suggestions to tick; connected apps and login
  places are listed. Contacts and messages are never read
  ([`docs/explained/172-data-exports.md`](docs/explained/172-data-exports.md)).
- **What has been searched, and what is missing**: for each known detail, whether it has been searched with
  the sources set up here and what it turned up; for each kind not known, what it would add. Questions help the
  person or client remember forgotten details (first email, gaming handles, earlier names, old numbers), and
  the answers go straight into the known details
  ([`docs/explained/173-search-coverage.md`](docs/explained/173-search-coverage.md)).
- **Evidence from the client**: an email the person sent (.eml), a WhatsApp, Telegram, Instagram or Messenger
  chat with them, or a photo or document they sent. The file is kept as case evidence. Their addresses, numbers,
  handles and links become suggestions; IP addresses, signing domain, mail program, time zone, wallets, payment
  details, GPS and when they write are listed. Only their side of a chat is read
  ([`docs/explained/174-client-evidence.md`](docs/explained/174-client-evidence.md)).
- **Wallet addresses in the person search**: a known wallet (typed, or found in client evidence) is searched
  with the wallet sources. Balance, history, largest counterparties with exchange labels, and sanctions are
  shown; addresses spent together with it are suggested as theirs; a sanctions link raises an alert
  ([`docs/explained/175-person-wallets.md`](docs/explained/175-person-wallets.md)).
- **Accounts that prove they belong together**: from a known account or website, Argus asks Keybase which
  user proved it, and lists every other account that user proved (verified, with their PGP key fingerprint).
  A known website used as a Bluesky handle verifies that Bluesky account
  ([`docs/explained/176-ownership-proofs.md`](docs/explained/176-ownership-proofs.md)).
- **More registers for a name**: the person search also asks OpenCorporates (about 140 company registers),
  the French register and the SEC's insider filings (Forms 3, 4 and 5: US-listed companies where someone of the
  name is an officer, director or 10% owner, with when they filed)
  ([`docs/explained/177-more-registers.md`](docs/explained/177-more-registers.md)).
- **Likely usernames**: handles the person probably uses and that are not searched yet (one handle on several
  accounts found, the name of their website, their name with the year of birth), offered as unticked
  suggestions. Accounts found from an accepted guess are graded possible
  ([`docs/explained/178-likely-usernames.md`](docs/explained/178-likely-usernames.md)).
- **Political donations**: a person's name is looked up in the US FEC (with the donor's town, employer and
  occupation; free key) and the UK Electoral Commission. Donations are grouped by donor and shown as records to
  check, compared with the known town and employer
  ([`docs/explained/179-political-donations.md`](docs/explained/179-political-donations.md)).
- **Patents and trademarks**: a person's name is looked up as an inventor in US patents (PatentsView key) and
  patents worldwide (The Lens key), grouped by town and assignee, and on Google Patents and trademark registers
  through web search ([`docs/explained/180-patents-trademarks.md`](docs/explained/180-patents-trademarks.md)).
- **Official accounts on Wikidata**: from a known account, Argus finds the public figure's Wikidata entry that
  lists it and every other account the entry lists (graded strong); from a username or a name, the same as
  leads to review ([`docs/explained/181-wikidata-accounts.md`](docs/explained/181-wikidata-accounts.md)).
- **Code hosts beyond GitHub**: from a username, the GitLab, Codeberg and Bitbucket accounts, the addresses and
  names their own commits are authored with, and the usual time zone
  ([`docs/explained/182-code-hosts.md`](docs/explained/182-code-hosts.md)).
- **Aircraft registers**: from a name, the aircraft registered to the person in the FAA's US register, with
  the registered address, read from a downloaded copy so no name is sent anywhere
  ([`docs/explained/183-aircraft-registers.md`](docs/explained/183-aircraft-registers.md)).
- **App publishers**: from a name, the apps the person publishes on the App Store and Google Play, the
  domains their bundle identifiers name, and the contact details Google Play lists for the developer
  ([`docs/explained/184-app-publishers.md`](docs/explained/184-app-publishers.md)).
- **Podcasts and Flickr**: from a name, the podcasts the person hosts, with each show's website and the
  feed owner's email; Flickr profiles are now read for the real name, places, occupation and linked accounts
  ([`docs/explained/185-podcasts-flickr.md`](docs/explained/185-podcasts-flickr.md)).
- **Commercial people data**: People Data Labs, under your own key, asked about a person only when the
  investigator has recorded a lawful basis (audited); one record to check, graded as a data broker
  ([`docs/explained/186-people-data.md`](docs/explained/186-people-data.md)).
- **Hardened new sources**: one register failing keeps the others' records, refused keys are reported, keys are
  kept out of errors, every register keeps a share of a person's records, and the FAA register is downloaded
  safely ([`docs/explained/187-source-hardening.md`](docs/explained/187-source-hardening.md)).
- **Source health**: each day the sources are asked about a public figure's known records; one that turns quiet
  or failing two days running is a problem in the owner console and in the owner's alert email
  ([`docs/explained/188-source-health.md`](docs/explained/188-source-health.md)).
- **Records that back each other up**: a record whose town (with its state), employer or phone number another
  independent register also gives counts for more; data brokers never count as the second source
  ([`docs/explained/189-record-corroboration.md`](docs/explained/189-record-corroboration.md)).
- **People Data Labs limit**: each workspace may make a set number of People Data Labs lookups a month (100 by
  default); only matches count, and the owner console shows the month's usage by workspace
  ([`docs/explained/190-people-data-limit.md`](docs/explained/190-people-data-limit.md)).
- **Recorded answers for sources**: `argus --record-source` saves a source's real requests and answers (never
  its keys); the tests replay them to check each source against what the real sites return
  ([`docs/explained/191-source-recordings.md`](docs/explained/191-source-recordings.md)).
- **Tests that stall fail fast**: every test has a 120-second limit, so a stalled test fails, named and with
  its stack, instead of holding CI until the job is cancelled
  ([`docs/explained/192-test-time-limits.md`](docs/explained/192-test-time-limits.md)).
- **Limits for every paid source**: Brave, Serper, SerpApi, TinEye, Whoxy and SocialFetch requests are counted for
  each workspace, each with an optional monthly limit; the owner console shows the month's usage of every paid source
  ([`docs/explained/193-paid-source-limits.md`](docs/explained/193-paid-source-limits.md)).
- **Failing sources paused**: a source failing its health check twice running is skipped in scans (each scan says
  so) and checked again every hour, back as soon as a check passes
  ([`docs/explained/194-source-pausing.md`](docs/explained/194-source-pausing.md)).
- **Older records count for less**: a register record 10 or more years old scores 10 points less, 20 or more
  years old 20 less, and says how old it is; age is never a conflict
  ([`docs/explained/195-record-age.md`](docs/explained/195-record-age.md)).
- **Durable background jobs**: work asked for in the background waits in a queue in the database, so a restart
  never loses it; failed jobs are retried with a growing wait, and the owner console shows workers, waiting,
  running and failed jobs. `ARGUS_ROLE` splits the website from separate `argus --worker` processes
  ([`docs/explained/196-job-queue.md`](docs/explained/196-job-queue.md)).
- **Scans on workers**: with `ARGUS_SCANS_ON_WORKERS` (Helm: `workers.enabled`), scans are queued jobs; a worker
  that stops or crashes hands the scan to another, which carries on from where it got to without losing or
  repeating work ([`docs/explained/197-scans-on-workers.md`](docs/explained/197-scans-on-workers.md)).
- **One process runs the scheduled checks**: monitors, scheduled reports, alerts and the other regular checks run
  on a leader elected through a lease in the database, so adding web servers never repeats them; a standby takes
  over within about half a minute, and `argus --scheduler` (Helm: `scheduler.enabled`) runs them on their own
  pods ([`docs/explained/198-elected-scheduler.md`](docs/explained/198-elected-scheduler.md)).
- **Pushed signals between servers**: on PostgreSQL, `LISTEN`/`NOTIFY` tells every server at once when a job is
  queued or stopped, a scan saves a checkpoint or is cancelled, or the owner changes settings, instead of each
  looking every few seconds ([`docs/explained/199-pushed-signals.md`](docs/explained/199-pushed-signals.md)).
- **OpenTelemetry tracing**: one trace follows a request through the job it queues, whichever worker runs it,
  the scan, each module, outside call and database statement, sent over OTLP to Jaeger, Tempo or any collector;
  spans never name what is investigated (no targets, URLs, hosts or parameters), and JSON logs carry the trace
  id ([`docs/explained/200-tracing.md`](docs/explained/200-tracing.md)).
- **Evidence in object storage**: captured pages and uploads can live in an S3-compatible bucket (AWS S3, MinIO,
  R2, B2), encrypted before upload under names that say nothing, still verified against their manifests; moved
  either way from the owner console, and swept when their case is deleted
  ([`docs/explained/201-evidence-object-storage.md`](docs/explained/201-evidence-object-storage.md)).
- **API v2 (preview) and benchmarks**: `/api/v2` lists come in stable cursor pages, errors are RFC 9457 problem
  details, and every response names its version; v1 is unchanged. Benchmarks of graphs, queries, evidence sealing
  and the job queue run in CI against a baseline. Python 3.12 or newer
  ([`docs/explained/202-python-312-api-v2-benchmarks.md`](docs/explained/202-python-312-api-v2-benchmarks.md)).
- **Knowledge graph (preview)**: every finished scan adds to one graph per workspace, as claims that say which
  source found what, when, when it was true ("an officer from 2004 to 2012") and how reliable the source is.
  Values are normalised (E.164 phones, punycode domains) and found by a per-workspace keyed hash
  ([`docs/explained/203-knowledge-graph.md`](docs/explained/203-knowledge-graph.md)).
- **Knowledge graph backfill**: one job adds the scans from before the graph was turned on, repairs any whose
  adding was interrupted, and checks every scan is complete in it (Owner console → Background work). Rehearse it
  on a copy of production with `argus --knowledge-backfill`; `--check-only` adds nothing
  ([`docs/explained/204-knowledge-graph-backfill.md`](docs/explained/204-knowledge-graph-backfill.md)).
- **Seen in other scans, across cases**: with the knowledge graph on, an entity's details list the other scans
  that found it in any spelling, with their sources, dates and cases. Restricted cases stay need-to-know: what only
  their scans found is "not found" for anyone not on them. API v2 gains `entities` and `claims`
  ([`docs/explained/205-knowledge-graph-across-cases.md`](docs/explained/205-knowledge-graph-across-cases.md)).
- **The same person, decided by an analyst**: the knowledge graph suggests which people and organisations may
  be the same, with the evidence (never the name alone). A merge is recorded, audited and can be undone. Where
  sources disagree on a date or a fact, a review item says so
  ([`docs/explained/206-knowledge-graph-matching.md`](docs/explained/206-knowledge-graph-matching.md)).
- **Queries across all scans**: one AQL query asks every scan in the workspace at once (**Across all scans** in
  the query box, or `POST /api/v2/query`). `AT 2012` and `DURING 2018..2020` ask what held then, and `GRADE A-B`
  what reliable sources said. Results respect need-to-know
  ([`docs/explained/207-knowledge-graph-queries.md`](docs/explained/207-knowledge-graph-queries.md)).
- **What's new**: an entity's details say what scans have found about it since you last looked, such as a new link
  or one a source says has ended. The change feed (`GET /api/v2/changes`) gives the same for the whole workspace,
  read forward with a cursor ([`docs/explained/208-knowledge-graph-changes.md`](docs/explained/208-knowledge-graph-changes.md)).
- **Certificate Transparency follower**: Argus reads the CT logs itself (both RFC 6962 and tiled logs) and
  matches every new certificate against brand watches as it appears, so a crt.sh outage no longer leaves a gap.
  Off by default: it reads every new certificate (`ARGUS_CT_FOLLOWER=true`)
  ([`docs/explained/209-ct-follower.md`](docs/explained/209-ct-follower.md)).
- **DNS history**: every DNS answer your scans and brand watches see is kept for the workspace, with when it
  was first and last seen. Select a domain or an address to see what it pointed to, or what pointed to it, or ask
  `GET /api/v2/dns`. Need-to-know applies; on by default from 2.0.0 (`ARGUS_DNS_HISTORY=false` turns it off)
  ([`docs/explained/210-dns-history.md`](docs/explained/210-dns-history.md)).
- **Argus Index**: search every page captured as evidence across your cases, by words, "exact phrases" and
  -left-out words; see one address's history (what changed between captures) and export its captures as one WARC
  file. Restricted cases stay private; on by default from 2.0.0 (`ARGUS_PAGE_INDEX=false` turns it off)
  ([`docs/explained/211-argus-index.md`](docs/explained/211-argus-index.md)).
- **Seven sanctions lists**: the EU, Canadian, Swiss and Australian lists join the US, UK and UN, straight from
  each government's file, with the publisher and licence shown under every match
  ([`docs/explained/212-more-sanctions-lists.md`](docs/explained/212-more-sanctions-lists.md)).
- **Local copies of open registers**: GLEIF, Companies House (companies and people with significant control) and
  the SEC's company list, imported from their free bulk files on a schedule and compared at each refresh (what
  was added, changed or removed, field by field). Scans read the copy first and the API only for the rest, so
  Companies House works without a key for companies and owners. Off by default (`ARGUS_REGISTERS`)
  ([`docs/explained/213-register-copies.md`](docs/explained/213-register-copies.md)).
- **Places, the same in any language**: "München, Bayern" and "Munich, Germany" are one town. Country names in
  about 20 languages and the US states are built in. A GeoNames copy you save yourself (Argus never downloads it)
  resolves towns by their names in other languages. Records naming the same town back each other up, and "Find on
  map" places towns without the outside geocoder. GeoNames is off by default (`ARGUS_REGISTERS=geonames`)
  ([`docs/explained/214-gazetteer.md`](docs/explained/214-gazetteer.md)).
- **International names**: nicknames in several languages (Bob is Robert, Pepe is José, Sasha is Aleksandr),
  optional particles (al, bin, van, de la), and a note when a sanctions match is on a very common name such as
  "John Smith" ([`docs/explained/215-international-names.md`](docs/explained/215-international-names.md)).
- **Cost per search**: every scan records the requests it made to outside sources, the paid lookups it used and
  the lookups Argus's own copies answered. The owner console compares the last 30 days with the 30 before, and
  Prometheus and API v2 have the same numbers
  ([`docs/explained/216-cost-per-search.md`](docs/explained/216-cost-per-search.md)).
- **Subdomains when crt.sh is down**: Cert Spotter answers instead (asked once per scan, with your key), and names
  the workspace resolved before are added from its DNS history. Each subdomain lists its sources
  ([`docs/explained/217-subdomains-without-crtsh.md`](docs/explained/217-subdomains-without-crtsh.md)).
- **Scoring v2** (`ARGUS_SCORING=v2`): each kind of evidence counts by how strongly it points to one person (a
  known email address far more than a shared town), common names count for less, and evidence that says the same
  thing counts once. Every score shows each reason's strength and the smallest step that would change the verdict
  ([`docs/explained/218-scoring-v2.md`](docs/explained/218-scoring-v2.md)).
- **Name rarity**: with `names` in `ARGUS_REGISTERS`, scoring v2 estimates how many people in the US share a full
  name from the Census surname and Social Security first-name counts (both public domain), so the same rare name
  counts more than the same "John Smith"
  ([`docs/explained/219-name-rarity.md`](docs/explained/219-name-rarity.md)).
- **Scoring quality**: how often "likely" candidates were the person and how close scores are to how often they
  turn out right, for scoring v1 and v2, from each workspace's own decisions (`/api/v2/scoring/quality`, the owner
  console, `argus --scoring-check`). A simulated set is a release gate: v2 must keep 95% precision and 5%
  calibration error. v2 calls a candidate likely from 85
  ([`docs/explained/220-scoring-quality.md`](docs/explained/220-scoring-quality.md)).
- **Calibration per workspace**: scoring v2's weights adjusted to each workspace's own decisions, within limits
  (each kind between half and one and a half times its default), only when that predicts better on decisions it
  wasn't fitted on, and never shared between workspaces. Administrators see and switch it in Settings
  ([`docs/explained/221-scoring-calibration.md`](docs/explained/221-scoring-calibration.md)).
- **Grounded writing**: every sentence the AI analyst writes is checked for a citation to the case. A report can be
  downloaded, and a case with AI drafts in it exported, only when every sentence cites something that is still in
  the case. Drafts saved as notes are marked as the AI's and keep what each reference stood for
  ([`docs/explained/222-grounded-writing.md`](docs/explained/222-grounded-writing.md)).
- **Verifying AI drafts**: a second reading of each cited sentence against its sources (supported, partly, not
  supported or contradicted), with the passage Argus found it rests on, the conflicts in the material and the
  open questions. A sentence contradicted by the case stops exports until it is changed. The case material is
  cached between requests, so a second request on the same case costs less
  ([`docs/explained/223-verifying-drafts.md`](docs/explained/223-verifying-drafts.md)).
- **AI controls per workspace**: AI is opt-in for each workspace (Settings → Workspace → AI analyst), with an
  optional monthly budget in US dollars and, if wanted, a second administrator's approval before anything is sent
  to Anthropic. Off, nothing leaves Argus ([`docs/explained/224-ai-controls.md`](docs/explained/224-ai-controls.md)).
- **AI planner**: the AI analyst proposes the next searches (Argus playbooks on targets from the case), each with
  why it helps, what it sends and to whom, and whether it searches a person or uses a paid source. Argus checks that
  every target is really in the case and marks those found only in collected web pages; nothing runs until an
  investigator runs it, confirming a search on a person is necessary
  ([`docs/explained/225-ai-planner.md`](docs/explained/225-ai-planner.md)).
- **Translating evidence**: the AI analyst translates a document from the case into one of 18 languages, paragraph
  by paragraph, shown beside the original. Argus checks that every paragraph came back and that every date, amount
  and phone or reference number is unchanged; a saved translation stays tied to its document and counts as
  grounded only while unedited ([`docs/explained/226-translation.md`](docs/explained/226-translation.md)).
- **Read every document**: names and dates found in each document of a case, or each translated, sent to the AI as
  one Message Batch at half the price and answered within 24 hours. Argus collects the answers, checks each against
  its own document, and gives back the credits of documents that fail
  ([`docs/explained/227-message-batches.md`](docs/explained/227-message-batches.md)).
- **Case Table**: everything in a case (entities, links, events, notes, scans and evidence) in one table to sort,
  filter and download as CSV. A selected row stays selected across the case's views. New interface code is written
  in TypeScript with Preact, and the built files ship with Argus, so installing it never needs Node. The interface
  is checked against WCAG 2.2 AA
  ([`docs/explained/228-typed-interface-and-case-table.md`](docs/explained/228-typed-interface-and-case-table.md)).
- **Linked case views**: the Timeline, Link chart, Map, Table and Overview share one selection and one filter.
  Select someone on the link chart and **Show in Map** centres them; filter by a word and every view narrows to it
  ([`docs/explained/229-linked-case-views.md`](docs/explained/229-linked-case-views.md)).
- **Working together on a case**: see who else has a case open, comment on anything in it, @mention the people who can open it (they get a notification), and follow the case's activity feed.
- **Case board**: leads and tasks as cards in To do, In progress and Done, each with who has it, a due date and what in the case it is about; drag or move them, and the board updates for everyone.
- **Competing hypotheses**: weigh the possible answers to a question in a matrix of answers against evidence; Argus ranks them by the evidence against each, flags evidence that tells nothing apart, and names the evidence the leading answer rests on.
- **Report studio**: write the report from the case with templates; drag findings in and every statement carries numbered citations to its evidence; redact names for sharing; export signed HTML, PDF or Word.
- **Languages**: English, Arabic (right to left), Spanish and French for the case workspace and the frame, chosen per analyst in Settings; plural forms, dates and lists in each language's own way; a test fails on any untranslated or stale sentence.
- **Review on a phone**: approvals to decide, alerts that are yours or nobody's, and AI-planned steps waiting in your cases, in one list with thumb-sized decisions; approving and searching a person always ask once more.
- **Need-to-know access**: each case can record its lawful basis, and a workspace can require one before a person is researched or on every case; restricted cases stay closed even to administrators unless the workspace allows break-glass, which is read only, time-limited, audited, alerted and told to the case's people, who can end it; a legal hold stops every deletion inside the case. Reviewed in [`docs/security-reviews/`](docs/security-reviews/README.md).
- **Personal-data requests**: find everything the workspace holds about one person by name, email, phone, username or wallet, export it to answer an access request, or erase what is about them while legal holds and restricted cases are respected; download the records of processing (GDPR Article 30) and a draft impact assessment for any case.
- **Customer-managed keys**: encrypt case data in the database (titles, notes, targets, findings, evidence) with field keys wrapped by your own AWS KMS, Google Cloud KMS, Azure Key Vault or HashiCorp Vault key; each server unwraps them at start and waits, unready, if the key service is down; rotate keys from the owner console while people keep working; each case's evidence files have their own key, deleted with the case.
- **SAML single sign-on**: sign in through any SAML 2.0 identity provider (Entra ID, Okta, ADFS, Google, PingFederate, Shibboleth, Keycloak), on its own or alongside OIDC, with the same group-to-role and workspace rules; signatures checked against the provider's metadata (re-read hourly, so certificate rollovers just work), replays, unsolicited answers, signature wrapping and login CSRF refused.
- **Plugin SDK**: write your own collectors with `argus --new-plugin NAME` (a working package with a recorded, offline test); each plugin declares the hosts it may contact, its licence and whether it collects personal data, and runs in a sandbox with no keys and, where the host allows, no network of its own: every request goes through Argus and keeps to its manifest, redirects included; plugins with a probe join the daily source health checks ([`docs/explained/240-plugin-sdk.md`](docs/explained/240-plugin-sdk.md)).
- **Elastic and two-way tickets**: send alerts, reports and the audit log to Elasticsearch as Elastic Common Schema documents (never duplicated on retry); with **Sync status back** on a Jira or ServiceNow destination, closing the ticket resolves its alert (once, only in its own workspace, audited) and closing the alert in Argus comments on its ticket.
- **MISP and OpenCTI**: connect your threat-intelligence platforms and, from a case, look its indicators up (exact matches only, kept with the case and tagged `misp` / `opencti`), report MISP sightings back once per case, and send the case to MISP as one unpublished TLP:AMBER event that later sends add to.
- **Audit timestamps and signed release files**: the audit log's newest entry is timestamped by an RFC 3161 authority every day, so a log rewritten from some point on (every hash recomputed) no longer matches what the authority signed; the check, the weekly integrity check and audit exports cover it. Release files (wheel, source archive, Helm chart, SBOM) are now signed with Sigstore and attested, like the image.
- **The API contract**: writes retried with the same `Idempotency-Key` happen once; every JSON read has an ETag (`304` while unchanged) and writes can require one (`If-Match`, `412` when someone else changed it first); v1 routes name their v2 successors and can announce deprecation and sunset dates; a checked snapshot of every operation fails the build on any change that would break a client.
- **The TypeScript client**: an official, dependency-free client typed from the OpenAPI document (a wrong operation, parameter or field fails to compile), with safe retries, `If-Match`, ETag polling, v2 paging, TAXII feeds and webhook verification; signed and attached to every release, and tested against a real server.
- **argus-remote**: every API operation from a terminal or script, checked before it is sent (a typo gets "did you mean"), with JSON output, safe retries, the key kept out of the command line and server text unable to drive the terminal; the Python client gains the same checked `call()`, v2 paging and generated types.
- **Ready for 2.0**: `argus --check-upgrade` (and the owner console) says what Argus 2.0 changes on this installation, with its own numbers, and what to do first, including which API keys still call v1 routes; [docs/UPGRADING-2.0.md](docs/UPGRADING-2.0.md) walks through the upgrade.
- **Argus 2.0**: the knowledge graph, scans on workers, DNS history and the Argus Index are on by default; API v2 is stable, and the three v1 routes it replaces announce their deprecation (1 January 2027) and sunset (1 January 2028); Helm chart 1.0.0 ([`docs/explained/248-argus-2.md`](docs/explained/248-argus-2.md)).
- **Clients on v2**: the Python and TypeScript clients' `investigations()` and `cases()` read API v2; v2's scan list filters by target and shows live numbers, and its case list includes break-glass grants as v1 does ([`docs/explained/249-clients-on-v2.md`](docs/explained/249-clients-on-v2.md)).
- **Owner console** (account menu → Owner console, at `/owner`): hidden from everyone else, and only
  you (your email, password and authenticator code) can open it. Health checks, payments, email, plans, data-source keys, security and the activity
  log, all from the browser, applied live
  ([`docs/explained/52-owner-console.md`](docs/explained/52-owner-console.md)).
- **Four plans**: Bring your own keys, Personal, Professional and Business (per seat, with an
  optional set-up fee). Each plan only unlocks what it includes, enforced from the signed
  licence even offline; Business owners create accounts for their people
  ([`docs/explained/51-plans.md`](docs/explained/51-plans.md),
  [`docs/explained/50-team-plans.md`](docs/explained/50-team-plans.md)).

**One way to run it: a server.** Argus runs on a server that people reach in their browser, for one
team or, with *Charge for Argus on this server*, as a paid service with sign-up, plans and Stripe. The
desktop edition (Argus Personal) and its installers were removed in 1.138.0
([`docs/explained/138-one-edition.md`](docs/explained/138-one-edition.md)).

**Investigator safety**: the people you investigate can see every visit in their logs.

- Captures and scans can go out through **Tor, a VPN or a proxy**, chosen per case, per capture
  or per scan; a one-click test shows the address sites see and catches leaks.
- **Anonymous cases** never touch their subjects directly: direct captures are refused and scans
  are passive and routed.
- Argus presents an ordinary browser, never its own name
  ([`docs/explained/29-investigator-safety.md`](docs/explained/29-investigator-safety.md)).

**Compliance mapping**: Argus's evidence mapped to **Cyber Essentials, ISO/IEC 27001:2022, NIST
CSF 2.0 and DORA**.

- Each control is met, partially met, a gap, or not assessed. Each status shows its reasons, its
  evidence and the findings behind it, which can be tracked as fixes.
- Coverage is labelled honestly (outside-in evidence can't prove everything), and no evidence is
  never treated as a pass.
- Exports: a CSV per framework and a JSON evidence pack for auditors and GRC tools
  ([`docs/explained/27-compliance-mapping.md`](docs/explained/27-compliance-mapping.md)).

**API & integrations**: a documented REST API (OpenAPI 3.1 at `/docs`, with authentication,
workspace header and required role on every operation), per-key rate limits with `RateLimit-*`
headers, and an official Python client (`clients/python`).

- Alerts open **Jira** issues or **ServiceNow** incidents, exactly one per alert even when a
  delivery is retried.
- Alerts and reports stream into **Splunk** or **Microsoft Sentinel**.
- Credentials are write-only and encrypted.
- Self-hosted systems on private networks are reachable only when the operator allowlists them.

([`docs/API.md`](docs/API.md) · [`docs/explained/23-api-and-integrations.md`](docs/explained/23-api-and-integrations.md)).

**Observability**: every replica exports Prometheus metrics (API, scans, collectors, OSINT sources,
SSRF blocks, auth failures) with bounded labels, writes JSON logs correlated by `request_id` and
`investigation_id`, and ships 14 unit-tested alert rules with runbooks and a Grafana dashboard —
as a ServiceMonitor, PrometheusRule and dashboard ConfigMap on Kubernetes, or a Prometheus + Grafana
overlay for Docker Compose ([`docs/explained/12-observability.md`](docs/explained/12-observability.md)).
Operator guide: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) · Go-live checklist: [`docs/PRODUCTION.md`](docs/PRODUCTION.md) · API guide: [`docs/API.md`](docs/API.md) · Every design note: [`docs/explained/`](docs/explained/README.md) · How it works:
[`docs/explained/11-kubernetes-and-postgresql.md`](docs/explained/11-kubernetes-and-postgresql.md).

---

## 💻 Usage

### 1. Interactive Web Dashboard (Maltego in the Browser)

Launch the web platform and API server:

```bash
python -m argus.cli.console --serve
```

Then visit **`http://127.0.0.1:8000`** in your browser.

> **First start:** Argus is secure by default. If no admin key exists, one is generated and printed **once** in the server log — paste it into the sign-in screen, then create personal keys (`POST /api/keys`) and revoke the bootstrap key. Lost every admin key? `python -m argus.cli.console --create-api-key recovery --role admin`.

* Everything new starts from the **New** button (top right). **Investigate a domain or IP** (`N`): enter a domain, IP, username, email or phone, choose the hop depth (1–3) and whether to stay **passive only**, state the purpose and confirm you are authorised (recorded in the audit log). The graph builds live as findings stream in.
* **New → Investigate a person**: type one thing you know about someone, including a profile link. Argus opens a case and scores every lead for you to confirm. **New** also opens an empty case and sets up dark-web and exposure watches.
* **Try the demo** loads a fictional company; a banner marks it, and **Remove demo data** takes it out again.
* Click any node to inspect its confidence, its sources and where it was found. Switch to **Attack paths**, **People**, **Exposure**, **Ransomware** or **Ratings** for the analysis, or export to JSON, Maltego CSV, STIX 2.1 or a signed PDF.
* **Ctrl K** (⌘K) opens the command palette: any page, recent investigation, case, setting or action. `?` lists every shortcut.

---

### 2. High-Speed Terminal CLI

Argus includes a **Rich** command-line interface with automatic entity type detection, progress bars, and formatted tables:

```bash
# Scan a domain (Recursion Depth: 1)
python -m argus.cli.console example.com -d 1

# Sherlock-style username hunting across hundreds of platforms (self-calibrating)
python -m argus.cli.console torvalds -t username

# Scan an IP address with JSON export
python -m argus.cli.console 1.1.1.1 --export-json ip_report.json

# Investigate an email address and export Maltego CSV
python -m argus.cli.console security@example.com --export-csv maltego_export.csv
```

---

## 🔍 Module Breakdown

Argus ships **57 collector modules**. *Active* modules connect to the target's own systems and are skipped by **Passive only**; *key* modules need the API key named. `GET /api/modules` lists them live, with their MITRE ATT&CK techniques.

**Infrastructure discovery**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`passive_dns`** | `DOMAIN` | Sub-domains from passive DNS and crawl datasets (HackerTarget, OTX, Anubis, CertSpotter, urlscan) |
| **`wayback`** | `DOMAIN` | Internet Archive: forgotten sub-domains, exposed files, admin panels, APIs and documents |
| **`document_metadata`** | `URL` | Hidden metadata in public documents: authors, internal usernames, software versions |
| **`web_recon`** *(active)* | `DOMAIN, SUBDOMAIN` | Website exposure: security.txt, robots.txt, exposed files (.git, .env…), published contacts |
| **`site_crawler`** *(active)* | `DOMAIN, SUBDOMAIN` | Reads a whole website (obeying robots.txt): emails, phones, wallets, social accounts, documents, IDs |
| **`cloud_storage`** *(active)* | `DOMAIN` | Amazon S3 / Google Cloud Storage buckets named after the target, and whether they are public |
| **`code_leaks`** *(key: ARGUS_GITHUB_TOKEN)* | `DOMAIN` | Public GitHub code mentioning the domain: leaked secrets, internal hostnames, emails |

**Infrastructure & fingerprinting**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`dns_recon`** | `DOMAIN, SUBDOMAIN` | Comprehensive DNS interrogation, mail exchange mapping, and email security verification |
| **`subdomain_finder`** | `DOMAIN` | Passive subdomain enumeration via Certificate Transparency and public telemetry |
| **`ip_intelligence`** | `IP_ADDRESS` | IP Geolocation, Autonomous System (ASN), ISP, and Reverse DNS mapping |
| **`shodan_internetdb`** | `IP_ADDRESS` | Passive open port discovery, service tags, and known CVE vulnerability mapping via Shodan |
| **`whois_lookup`** | `DOMAIN` | RDAP domain registration metadata, registrar identification, and ownership tracking |
| **`tls_analyzer`** *(active)* | `DOMAIN, SUBDOMAIN` | TLS/SSL Certificate inspection, Subject Alternative Name (SAN) discovery, and cipher analysis |
| **`http_fingerprint`** *(active)* | `DOMAIN, SUBDOMAIN, IP_ADDRESS` | Web technology fingerprinting, CDN detection, and HTTP security header compliance auditing |
| **`favicon_pivot`** *(active)* | `DOMAIN, SUBDOMAIN` | Favicon fingerprinting (Shodan/FOFA/ZoomEye/Censys hashes) linking hosts that share an icon |
| **`jarm`** *(active)* | `DOMAIN, SUBDOMAIN, PORT` | JARM active TLS fingerprinting: links servers configured the same way (Shodan/Censys searchable) |
| **`ssh_fingerprint`** *(active)* | `PORT` | SSH banner and HASSH-server fingerprint (no login attempt): links identically built SSH servers |
| **`software_intel`** | `TECHNOLOGY, PORT, VULNERABILITY` | Software end-of-life status and CVE intelligence (CISA KEV, EPSS, NVD CVSS) |
| **`network_ranges`** | `IP_ADDRESS, ASN, ORGANIZATION` | Who owns an IP's address block, every range its network announces, and a company's networks |

**Threat intelligence**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`lookalike_domains`** | `DOMAIN` | Registered lookalike domains (typos, homographs, brand + keyword) that could impersonate the target |
| **`infrastructure_pivot`** | `DOMAIN` | Related domains via shared analytics IDs, certificate organisation, name servers and IPs; impostor clusters |
| **`virustotal`** *(key: ARGUS_VIRUSTOTAL_API_KEY)* | `DOMAIN, SUBDOMAIN, IP_ADDRESS` | VirusTotal reputation: how many security vendors flag a domain or IP as malicious |
| **`hibp`** *(key: ARGUS_HIBP_API_KEY)* | `EMAIL` | Have I Been Pwned: public data breaches and pastes that included an email address; in a person search each breach is a record, and each paste a page whose archived copy is read |
| **`shodan_host`** *(key: ARGUS_SHODAN_API_KEY)* | `IP_ADDRESS` | Shodan host API: services, product versions, vulnerabilities and hostnames for an IP |

**People & identity**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`username_hunter`** | `USERNAME` | Sherlock-style cross-platform account discovery (hundreds of sites, self-calibrating) |
| **`profile_enricher`** | `SOCIAL_PROFILE` | Extracts public profile details (name, bio, location, website, linked accounts) via official platform APIs |
| **`email_recon`** | `EMAIL` | Email syntax validation, domain extraction, MX verification, and Gravatar profiling |
| **`github_hunter`** | `USERNAME` | GitHub intelligence: extracts commit author emails, real names, SSH keys, and organizations |
| **`git_identity`** | `EMAIL, USERNAME` | Public Git history: the GitHub accounts an email address commits as, the addresses a developer commits with, and their usual time zone |
| **`name_guesser`** | `PERSON` | Likely usernames and email addresses built from a person's name, kept only when a public profile with the same name, a Gravatar profile or a published key confirms them |
| **`public_records`** | `PERSON` | Research and encyclopaedic records of a person: ORCID, OpenAlex and Wikidata |
| **`developer_footprint`** | `USERNAME` | A username on Stack Exchange and npm: profile, packages, and the address packages are published with |
| **`ownership_proofs`** | `USERNAME`, `SOCIAL_PROFILE`, `DOMAIN` | Accounts proven to belong together: Keybase proofs looked up from a known account, and websites used as Bluesky handles |
| **`wikidata_accounts`** | `USERNAME`, `SOCIAL_PROFILE` | The Wikidata entry that lists a known account, and every other official account it lists |
| **`code_hosts`** | `USERNAME` | GitLab, Codeberg and Bitbucket: the account, the addresses and names its commits use, its usual time zone |
| **`aircraft_owners`** | `PERSON` | The FAA's US aircraft register: aircraft the person owns or co-owns, with the registered address |
| **`app_publishers`** | `PERSON` | Apps published under the name on the App Store and Google Play, with the developer contact details Google Play lists |
| **`podcasts`** | `PERSON` | Podcasts the person hosts (Apple's directory), with each show's website and the feed owner's email |
| **`people_data`** | `PERSON` | People Data Labs (your own key), only for people with a recorded lawful basis: contact details, jobs and linked accounts to check |
| **`profile_history`** | `SOCIAL_PROFILE` | Archived copies of a profile: how long it has existed, earlier names and bios, and accounts it once linked to |
| **`social_pages`** | `USERNAME, SOCIAL_PROFILE` | Public profile pages on Instagram, Facebook, Threads, TikTok, Snapchat, YouTube, Telegram and Pinterest: the name, bio and picture they show without signing in |
| **`profile_viewer`** | `SOCIAL_PROFILE, USERNAME` | Public LinkedIn, X, Facebook and Instagram profiles that show automated visitors a sign-in page, read by SocialFetch as a logged-out visitor (your own key; costs its credits) |
| **`profile_snippets`** | `SOCIAL_PROFILE` | Public LinkedIn, X and Facebook profiles behind a sign-in page, as the web search engine summarises them: name, headline, employer, education, location (search engine; own key or credits) |
| **`person_dorks`** | `PERSON`, `USERNAME`, `EMAIL`, `PHONE` | Targeted web searches ("dorks") from what is known: the name with each known town, employer, past employer and school, pages titled with the name, LinkedIn, Facebook, link-in-bio pages, people directories, school sites and communities; the name with each known username and in its short form; a username, or an email address's own part, on the sites handles are reused on; a phone number every way it is written, on marketplaces, social networks, business listings, CVs and WhatsApp links (search engine; own key) |
| **`reverse_image`** | `URL` | Where a confirmed profile picture appears on the web (TinEye, Google Lens, Yandex Images): other accounts and pages using the same picture, and similar pictures marked as possibly someone else |
| **`account_activity`** | `SOCIAL_PROFILE` | The hours of the day an account posts at, from its recent public activity (Bluesky, Mastodon, GitHub): busiest hours, quiet stretch, and whether it keeps the confirmed accounts' hours |
| **`domain_registrations`** | `EMAIL`, `PERSON` | The websites a person registered, now or in the past: WHOIS history searched by their email address and name, with registration dates and the registrant's details as published (Whoxy; own key) |
| **`professional_registers`** | `PERSON` | Official registers of licensed professionals: the US NPI Registry (healthcare; free API) and, through the search engines, the UK registers of financial advisers, solicitors, doctors, nurses, dentists, pharmacists, architects and accountants |
| **`news_mentions`** | `PERSON` | News articles that name a person (Brave News and Google News), with the known town and employer, checked for the name |
| **`page_archive`** | `URL` | Archived copies (Internet Archive) of the pages a person search finds: what they said even after being changed or deleted, and the email addresses and accounts they named |
| **`archived_accounts`** | `USERNAME` | Accounts with a username that the Internet Archive kept copies of, including deleted and renamed ones |
| **`site_history`** | `DOMAIN` | Archived 'about', CV and contact pages of a personal website: addresses, accounts and jobs once listed |
| **`person_documents`** | `URL` | CVs and documents found by web search: hidden author, company and dates, and the addresses and links in them |
| **`site_trackers`** | `SOCIAL_PROFILE` | Analytics, advertising and tag-manager IDs on the websites a profile links to (from the archived home page): accounts whose sites share an ID are probably run by the same person |
| **`github_org`** | `DOMAIN` | Finds the target's GitHub organisation (verified against the domain) and its public members |
| **`pgp_keyserver`** | `EMAIL, DOMAIN` | Public PGP keys: real names and linked email addresses (one key = one owner) |
| **`phone_recon`** | `PHONE` | Phone numbers: valid or not, country and area, line type (mobile, VoIP...), carrier, time zone |
| **`web_mentions`** | `PHONE, EMAIL, USERNAME, PERSON` | Where a phone number, email address, username or person appears on the web, including public profiles on the big social networks (search engines: Brave, and Google, Bing, DuckDuckGo and Yandex with a Serper or SerpApi key, asked at once and merged; own keys) |

**Companies & sanctions**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`companies_house`** | `ORGANIZATION, PERSON` | UK Companies House: company details, directors, owners (PSC) and directors' other companies |
| **`gleif`** | `ORGANIZATION` | Global LEI register: legal name, addresses, jurisdiction and parent companies (free) |
| **`france_registry`** | `ORGANIZATION, PERSON` | France's company register: company details, directors and partners; a person's French directorships (free) |
| **`norway_registry`** | `ORGANIZATION` | Norway's company register: details, bankruptcy flags, managing director, board and auditor (free) |
| **`finland_registry`** | `ORGANIZATION` | Finland's company register: details, former names, line of business, bankruptcy or liquidation (free) |
| **`opencorporates`** | `ORGANIZATION, PERSON` | OpenCorporates: company registers of ~140 countries and their officers (own key, or Argus credits) |
| **`sec_edgar`** *(key: ARGUS_SEC_USER_AGENT)* | `ORGANIZATION` | SEC EDGAR: US-listed companies' filing ID, incorporation, addresses, former names, filings (free) |
| **`sec_insiders`** *(key: ARGUS_SEC_USER_AGENT)* | `PERSON` | SEC insider filings (Forms 3, 4, 5): US-listed companies where someone of this name is an officer, director or 10% owner (free) |
| **`political_donations`** *(FEC key optional: ARGUS_FEC_API_KEY)* | `PERSON` | Political donations by name: US FEC (town, employer, occupation) and UK Electoral Commission (free) |
| **`patents_trademarks`** *(keys optional: ARGUS_PATENTSVIEW_API_KEY, ARGUS_LENS_API_KEY)* | `PERSON` | Patents by inventor name (town, assignee, co-inventors), and patents and trademarks through web search |
| **`offshore_leaks`** | `PERSON, ORGANIZATION` | ICIJ Offshore Leaks Database (Panama, Paradise, Pandora Papers...): people and companies named |
| **`sanctions_screen`** | `PERSON, ORGANIZATION` | Screens people and companies against the US (OFAC), UK, UN, EU, Canadian, Swiss and Australian sanctions lists by name |

**Legal records**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`gazette_insolvency`** | `ORGANIZATION, PERSON` | The UK Gazette: insolvency notices (winding-up, administration, bankruptcy) for a company or person (free) |
| **`court_records`** | `ORGANIZATION, PERSON` | US federal court cases naming a company or person, from CourtListener (own key, or Argus credits) |

**Crypto wallets**

| Module | Input | What it finds |
| :--- | :--- | :--- |
| **`bitcoin_wallet`** | `CRYPTO_WALLET` | Bitcoin wallet balance, payments, counterparties, same-owner addresses and sanctions (free API) |
| **`evm_wallet`** | `CRYPTO_WALLET` | Ethereum-style wallet balance, payments, token transfers, labels and sanctions (Blockscout, free) |

--- | :--- | :--- | :--- |
| **`username_hunter`** | `USERNAME` | `SOCIAL_PROFILE`, `HAS_ACCOUNT` | Concurrent async HTTP probes with false-positive heuristics |
| **`github_hunter`** | `USERNAME` | `PERSON`, `EMAIL` (commits), `ORGANIZATION`, `DOMAIN` | Mines public events, unmasks commit emails, queries keys |
| **`phone_recon`** | `PHONE` | `ORGANIZATION` (Carrier/Region), `LOCATED_IN` | International E.164 parsing, dial codes, telecom carrier mapping |
| **`shodan_internetdb`** | `IP_ADDRESS` | `PORT`, `VULNERABILITY` (CVEs), `DOMAIN` (Hostnames) | Passive Shodan exposure API querying open ports and known CVEs |
| **`dns_recon`** | `DOMAIN`, `SUBDOMAIN` | `IP_ADDRESS`, `DOMAIN` (MX/NS), `DNS_RECORD` (SPF/DMARC) | Asynchronous DNS resolution via `dnspython` |
| **`subdomain_finder`** | `DOMAIN` | `SUBDOMAIN`, `SUBDOMAIN_OF` | Passive Certificate Transparency log indexing (`crt.sh`) |
| **`passive_dns`** | `DOMAIN` | `SUBDOMAIN` (with per-source provenance) | HackerTarget, AlienVault OTX, Anubis, CertSpotter, urlscan.io |
| **`wayback`** | `DOMAIN` | `SUBDOMAIN`, `URL` (sensitive files, admin panels, APIs, documents) | Internet Archive CDX API |
| **`document_metadata`** | `URL` (documents) | `PERSON`, `USERNAME`, `TECHNOLOGY`, `ORGANIZATION` | OOXML/ODF/PDF metadata from the archived copy (defusedxml, zip-bomb guards) |
| **`github_org`** | `DOMAIN` | GitHub organisation, member `USERNAME`s | GitHub REST API; org must point back to the domain |
| **`code_leaks`** *(key)* | `DOMAIN` | `URL` (with redacted secrets), `SUBDOMAIN`, `EMAIL` | GitHub code search + secret patterns |
| **`pgp_keyserver`** | `EMAIL`, `DOMAIN` | `PERSON`, linked `EMAIL`s | HKP machine-readable index (keyserver.ubuntu.com) |
| **`web_recon`** *(active)* | `DOMAIN`, `SUBDOMAIN` | `URL` (exposed files), `EMAIL`, `PHONE` | security.txt, robots.txt, content-verified exposure checks |
| **`cloud_storage`** *(active)* | `DOMAIN` | `URL` (buckets) | S3 / GCS name probing and public-listing check |
| **`ip_intelligence`** | `IP_ADDRESS` | `ASN`, `ORGANIZATION`, `DOMAIN` (PTR) | Reverse DNS + BGP autonomous system & GeoIP resolution |
| **`whois_lookup`** | `DOMAIN` | `ORGANIZATION` (Registrar/Registrant), `EMAIL` (Abuse) | RFC 7480 RDAP protocol queries |
| **`tls_analyzer`** | `DOMAIN`, `SUBDOMAIN` | `CERTIFICATE`, `SUBDOMAIN` (via SANs) | TLS handshake on 443, certificate chain extraction |
| **`http_fingerprint`** | `DOMAIN`, `IP_ADDRESS` | `TECHNOLOGY` (Web Server, CDN, Framework) | Header analysis, HSTS/CSP defense audit & letter grade (A+ to F) |
| **`email_recon`** | `EMAIL` | `USERNAME`, `DOMAIN`, `SOCIAL_PROFILE` | RFC email parsing, disposable domain check, Gravatar profiling; role inboxes (`info@`) are not hunted |
| **`profile_enricher`** | `SOCIAL_PROFILE` | `PERSON`, `LOCATION`, `ORGANIZATION`, `DOMAIN`, `EMAIL`, linked `SOCIAL_PROFILE`/`USERNAME` | Official public APIs of GitLab, Reddit, Hacker News, Keybase (verified proofs), Dev.to, Mastodon (`rel="me"` verified links), Docker Hub, Bluesky |
| **`software_intel`** | `TECHNOLOGY`, `PORT`, `VULNERABILITY` | Enriches with lifecycle and CVE intel | endoflife.date, CISA KEV, FIRST EPSS, NIST NVD (rate-limited) |

---

## 🧪 Testing & Verification

Every push runs the full pipeline in GitHub Actions:

| Stage | What it proves |
|---|---|
| **Lint** — ruff (incl. bandit security rules) + format check | Style, likely bugs, security smells (`S` rules), asyncio pitfalls |
| **Types** — mypy (pydantic plugin) | Interfaces between engine, modules, storage and API agree |
| **Tests** — pytest on Python 3.12–3.14, coverage gate 85 % | 1,400+ tests: engine concurrency, retries, SSRF guard, auth/RBAC and workspace isolation, audit tampering, persistence, migrations, security regressions (forged IPs, open redirects, oversized bodies, key guessing), and every collector's parsing against recorded API responses — all offline |
| **PostgreSQL** — the full suite on PostgreSQL 16 | Multi-replica coordination: scan ownership, locks, exactly-once scheduling |
| **Kubernetes** — the Helm chart on a real cluster (kind) | Installs with 2 replicas in production mode, passes `helm test`, survives a rolling restart under traffic |
| **Accessibility** — axe-core on every page (47 states) | WCAG 2.1 A + AA, light and dark, desktop and phone |
| **Package** — build wheel, install into an *empty* virtualenv, boot server | No undeclared dependencies or missing package data |
| **Dependency audit** — pip-audit, lock check | No known CVEs in the tooling or in the exact versions shipped (`requirements.lock`); a stale lock fails |
| **Docker** — build, run read-only with no capabilities, scan with Trivy | Image is healthy, holds no source tree, `.git`, `.env` or package installer, refuses an unsafe configuration, has no fixable critical CVE; SBOM produced |
| **CodeQL** (weekly + every PR) | Static security analysis of Python and JavaScript |

Run the same checks locally:

```bash
pip install -r requirements-dev.txt
ruff check argus tests clients packaging && ruff format --check argus tests clients packaging && mypy argus
pytest --cov=argus
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the development workflow and [`docs/explained/04-engineering-quality.md`](docs/explained/04-engineering-quality.md) for the reasoning.

---

## 🎯 Academic & Professional Portfolio Context

This project was built from the ground up as a practical portfolio project to demonstrate readiness for:
* **BSc (Hons) Ethical Hacking at Abertay University** (Demonstrating network protocol comprehension, passive reconnaissance principles, and defensive engineering).
* **Cyber Security Degree Apprenticeship at Amazon** (Demonstrating Amazon Leadership Principles: *Dive Deep*, *Customer Obsession*, *Ownership*, and scalable asynchronous system design).

For interview presentation notes and STAR-method responses, refer to [`PORTFOLIO_GUIDE.md`](./PORTFOLIO_GUIDE.md) and [`ARCHITECTURE.md`](./ARCHITECTURE.md).

---

## ⚖️ Licence, Legal & Ethical Notice

**Copyright © 2025-2026 Alan Albino. All rights reserved.** Argus is proprietary software: no part of it may be copied, modified, distributed, used commercially or presented as anyone else's work without the copyright holder's prior written permission. Access to the source code (for example for academic or job applications) is for evaluation only and grants no licence. See [`LICENSE`](LICENSE).


Argus is developed strictly for authorized security research, educational exploration, threat intelligence, and defensive posture evaluation. All data collection mechanisms leverage publicly available endpoints, standard protocols (DNS, RDAP, HTTP), and public Certificate Transparency logs. Users are responsible for complying with all applicable local, national, and international laws.
