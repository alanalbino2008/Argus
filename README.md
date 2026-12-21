# 👁️ Argus

**An OSINT and attack-surface intelligence platform: investigate organisations and people, see how the findings connect, and keep the evidence fit for a report.**

[![CI](https://github.com/alanalbino2008/Argus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alanalbino2008/Argus/actions/workflows/ci.yml)
[![CodeQL](https://github.com/alanalbino2008/Argus/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/alanalbino2008/Argus/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/alanalbino2008/Argus?label=release)](https://github.com/alanalbino2008/Argus/releases)
[![Python](https://img.shields.io/badge/Python-3.12%20%7C%203.13%20%7C%203.14-blue?logo=python)](https://www.python.org/)
[![Coverage gate](https://img.shields.io/badge/coverage%20gate-85%25-brightgreen)](#testing-and-verification)
[![API](https://img.shields.io/badge/API-v2%20stable-0a7ea4)](docs/API.md)
[![Accessibility](https://img.shields.io/badge/WCAG-2.2%20AA-6f42c1)](#testing-and-verification)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary%20%C2%B7%20All%20rights%20reserved-red.svg)](LICENSE)

Argus is named after Argus Panoptes, the hundred-eyed giant of Greek mythology. Give it a domain, an IP address, a
username, an email address, a phone number, a company or a person's name. It searches out from there across
**74 collector modules**, builds a graph of everything it finds and how it connects, and turns that graph into
answers: the routes an attacker would take, the accounts that most likely belong to a person, what changed since last
week. Every finding records where it came from and how confident Argus is.

It runs on a laptop with SQLite, or as a highly available cluster on PostgreSQL and Kubernetes with SSO, workspaces,
an audit trail and signed releases.

![Argus overview dashboard](docs/img/overview.jpg)

---

## Contents

- [What's new in Argus 2](#whats-new-in-argus-2)
- [What Argus does](#what-argus-does)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Using Argus](#using-argus)
- [The API and clients](#the-api-and-clients)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Collector modules](#collector-modules)
- [Testing and verification](#testing-and-verification)
- [Documentation](#documentation)
- [Portfolio context](#academic--professional-portfolio-context)
- [Licence](#licence-legal--ethical-notice)

---

## What's new in Argus 2

Argus 2.0 turned on, by default, the platform work of the 1.x series. Coming from 1.x? Read
[`docs/UPGRADING-2.0.md`](docs/UPGRADING-2.0.md) and run `argus --check-upgrade` first.

| | |
|---|---|
| **API v2 is stable** | `/api/v2` has one page shape (a cursor, never an offset), one error shape and a published [contract](docs/api-contract.json). Changes to it are additive. |
| **v1 has a timetable** | Every `/api/...` v1 route still works and names its v2 successor. Deprecated from **1 January 2027**, removed no earlier than **1 January 2028**. Both dates are settings. |
| **The knowledge graph is on** | Findings from every case and scan merge into one graph of the people, companies and infrastructure Argus has seen, with matching, merge review, history and queries. |
| **Scans run on workers** | A scan is a queued job any worker can run, so a busy web server never slows a scan, and a restart never loses one. |
| **DNS history and the Argus Index** | Argus remembers what each name resolved to over time, and keeps its own record of pages it has read. |
| **Clients on v2** (2.1) | The Python and TypeScript clients read investigations and cases from v2, follow every page and stop where you ask. |
| **Helm chart 1.x** | The Kubernetes chart follows the 2.x line. |

Each new default can be turned off with its setting. The full history is in [`CHANGELOG.md`](CHANGELOG.md).

---

## What Argus does

### Attack surface: what an attacker would see

- **Attack paths.** Argus chains findings into the scenarios an adversary would use (*leaked password → corporate
  mailbox → credential stuffing*, *no DMARC + known staff → convincing phishing*, *public host → VPN appliance →
  exploited CVE*), ranks them by risk, maps them to MITRE ATT&CK and lists the fixes. Select a path and it lights up
  on the graph. [How it works](docs/explained/06-attack-path-engine.md)
- **Deep recon.** Forgotten sub-domains and exposed files in the Internet Archive, metadata in public documents,
  five passive-DNS datasets, GitHub organisations and leaked secrets in public code, PGP keyservers, JARM, HASSH and
  favicon fingerprints, open cloud storage. Tick **Passive only** and nothing touches the target's own systems.
  [Deep recon](docs/explained/10-deep-recon.md)
- **Software and vulnerabilities.** Versions checked against endoflife.date, and CVEs against CISA KEV, FIRST EPSS and
  NIST NVD. A CVE exploited in the wild raises its attack path to critical.
  [People and software intelligence](docs/explained/09-people-and-software-intelligence.md)
- **Monitoring.** Watch a target and Argus re-scans it on a schedule, compares each scan with the last and alerts when
  the attack surface changes. [Monitoring](docs/explained/07-continuous-monitoring.md)
- **Security ratings, supplier risk, brand protection.** Letter-grade ratings, supplier portfolios, lookalike domains
  with triage and takedown requests, and breach, infostealer, dark-web and ransomware-leak-site watches.
  [Ratings](docs/explained/21-security-rating.md) · [Suppliers](docs/explained/22-supplier-risk.md) ·
  [Brand](docs/explained/19-brand-impersonation.md) · [Exposure](docs/explained/24-breach-and-dark-web-exposure.md)

![Attack paths highlighted on the intelligence graph](docs/img/attack-paths.jpg)

### People: who is behind an account

- **One-box investigation.** Type one thing you know about someone (a name, username, email, phone or profile link).
  Argus opens a case, searches out from it and scores every lead for you to confirm. It never decides for you.
  [One-box investigate](docs/explained/121-one-box-investigate.md)
- **Username search.** 120+ hand-checked sites plus the WhatsMyName catalog, with likely variants of a handle. Every
  hit is re-checked against a random handle nobody owns, so sites that answer "yes" to everything are discarded.
  [Username search](docs/explained/42-username-search.md)
- **Scoring you can check.** Each lead shows the evidence for and against it, how rare the name is, how old the
  records are and which independent sources agree. Leads can be graded, challenged, re-checked and compared.
  [Scoring v2](docs/explained/218-scoring-v2.md) · [Leads](docs/explained/166-leads.md)
- **Records.** Company registers, directors and officers, sanctions lists, insolvency notices, US court cases,
  political donations, patents and trademarks, aircraft registers, app publishers and crypto wallets.
  [Companies and sanctions](docs/explained/35-companies-sanctions-and-credits.md) ·
  [Crypto](docs/explained/34-crypto-investigations.md)
- **Investigator safety.** The analyst's browser never loads the subject's images or pages directly. Argus fetches
  them on the server, so the analyst's address doesn't reach the subject. [Safety](docs/explained/29-investigator-safety.md)

### Cases and evidence

- **Cases** hold the evidence, notes, a timeline, a map, a link chart and a board for competing hypotheses.
  [Cases and evidence](docs/explained/28-cases-and-evidence.md) · [The case board](docs/explained/231-the-case-board.md)
- **Evidence** is hashed when captured and keeps its chain of custody, in the database or an S3-compatible bucket.
  [Case vault](docs/explained/41-case-vault.md) · [Object storage](docs/explained/201-evidence-object-storage.md)
- **Reports** come out of the report studio as signed PDFs that anyone can verify with `argus --verify-report`.
  [Report studio](docs/explained/233-the-report-studio.md) · [Signed reports](docs/explained/72-signed-case-reports.md)
- **Working together.** Several analysts on one case, need-to-know access with audited break-glass, a review flow
  that works on a phone, and an interface in English, Spanish, French and Arabic (right to left).
  [Working together](docs/explained/230-working-together-on-a-case.md) ·
  [Need-to-know](docs/explained/236-need-to-know-access.md) · [Languages](docs/explained/234-languages-and-right-to-left.md)

### Knowledge and intelligence

- **The knowledge graph** merges what every case and scan found into one set of people, companies and infrastructure,
  with match review, undoable merges, a change history and a query language.
  [Knowledge graph](docs/explained/203-knowledge-graph.md) · [Queries](docs/explained/207-knowledge-graph-queries.md)
- **Argus Query Language (AQL)** asks the graph questions:

  ```text
  type:subdomain value~"^(vpn|sso|admin)" -[RESOLVES_TO]-> ip geo.country:*
  path from type:email to type:ip_address max 6
  type:vulnerability intel.kev:* | sort pagerank desc | limit 10
  ```

  Link analysis ranks every entity by PageRank, betweenness and articulation. Save a query, hunt with it across
  every investigation, or alert when a new scan matches. [AQL](docs/explained/59-query-language-and-link-analysis.md)
- **DNS history, the Argus Index and a certificate-transparency follower** keep Argus's own record of names,
  addresses, certificates and pages over time. [DNS history](docs/explained/210-dns-history.md) ·
  [Argus Index](docs/explained/211-argus-index.md) · [CT follower](docs/explained/209-ct-follower.md)
- **Outputs.** MITRE ATT&CK mapping and Navigator layers, STIX 2.1 bundles, a TAXII 2.1 feed, Maltego CSV and JSON.
  [Intelligence features](docs/explained/05-intelligence-features.md) · [TAXII](docs/explained/73-taxii-feed.md)

### The AI analyst (optional)

With an Anthropic API key, the analyst drafts summaries and report sections that cite the findings they rest on, and
checks drafts against the evidence. It can propose a plan of seven playbooks (company due diligence, person
background, online identity, email footprint, crypto trail, website background, phone lookup) for you to approve,
translate foreign-language material and run large jobs as message batches. Administrators decide what it may see and
do. [AI analyst](docs/explained/36-the-ai-analyst.md) · [Grounded writing](docs/explained/222-grounded-writing.md) ·
[Planner](docs/explained/225-ai-planner.md) · [AI controls](docs/explained/224-ai-controls.md)

### Teams and enterprise

| | |
|---|---|
| **Sign-in** | Argus accounts with an authenticator app, OpenID Connect or SAML single sign-on, SCIM provisioning, session controls. [SSO](docs/explained/13-single-sign-on.md) · [SAML](docs/explained/239-saml-single-sign-on.md) · [SCIM](docs/explained/94-scim-provisioning.md) |
| **Workspaces** | Isolated team workspaces with roles (viewer, analyst, admin) and quotas. [Workspaces](docs/explained/14-team-workspaces.md) |
| **Audit** | A hash-chained audit log with trusted timestamps, exported or streamed to a SIEM. [Audit](docs/explained/92-audit-export-and-siem-streaming.md) · [Timestamps](docs/explained/243-audit-timestamps-and-signed-releases.md) |
| **Data protection** | Retention and legal hold, personal-data requests, two-person approval, and customer-managed keys (AWS KMS, Google Cloud KMS, Azure Key Vault). [Retention](docs/explained/91-retention-and-legal-hold.md) · [Requests](docs/explained/237-personal-data-requests.md) · [Keys](docs/explained/238-customer-managed-keys.md) |
| **Integrations** | Webhooks, Slack, Jira and ServiceNow (both ways), Elastic, MISP and OpenCTI. [Integrations](docs/explained/23-api-and-integrations.md) · [Alerts](docs/explained/15-outbound-alerts.md) · [MISP/OpenCTI](docs/explained/242-misp-and-opencti.md) |
| **Plugins** | A plugin SDK for your own collectors, loaded only when allow-listed. [Plugin SDK](docs/explained/240-plugin-sdk.md) |
| **Owner console** | Plans, billing, the status page and platform settings for whoever runs the service. [Owner console](docs/explained/52-owner-console.md) |

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        UI[Web interface]
        CLI[argus / argus-remote]
        SDK[Python and TypeScript clients]
    end

    subgraph Argus
        API[API servers<br/>FastAPI, v1 + v2]
        Q[(Job queue)]
        W[Workers<br/>scans, imports, reports]
        S[Scheduler<br/>one elected]
        E[Recursive engine<br/>74 collector modules]
        KG[Knowledge graph<br/>DNS history, Argus Index]
    end

    DB[(PostgreSQL<br/>or SQLite)]
    OBJ[(S3-compatible<br/>evidence store)]
    OBS[Prometheus metrics<br/>OpenTelemetry traces]
    NET((Public sources<br/>through the egress guard))

    UI & CLI & SDK -->|HTTPS, WebSocket| API
    API --> Q
    S --> Q
    Q --> W
    W --> E
    E --> NET
    E --> KG
    API & W & KG --> DB
    API & W --> OBJ
    API & W -.-> OBS
```

- **The engine** expands each finding with every module that accepts it, in parallel, with per-module timeouts,
  retries with backoff, per-host rate limits and circuit breakers. Results stream live to the browser.
  [Engine and reliability](docs/explained/01-engine-and-reliability.md)
- **Jobs and workers.** Scans and other long work are jobs in a queue in the database. Any worker can run one, and a
  job left by a worker that stopped is picked up by another. [Job queue](docs/explained/196-job-queue.md) ·
  [Scans on workers](docs/explained/197-scans-on-workers.md)
- **One scheduler.** Replicas elect one scheduler, so scheduled work runs exactly once.
  [Elected scheduler](docs/explained/198-elected-scheduler.md)
- **Replicas share PostgreSQL** for scan ownership, locks, rate limits and live streams.
  [Kubernetes and PostgreSQL](docs/explained/11-kubernetes-and-postgresql.md)
- **Observability.** Prometheus metrics, OpenTelemetry traces and structured logs.
  [Observability](docs/explained/12-observability.md) · [Tracing](docs/explained/200-tracing.md)

The design in depth: [`ARCHITECTURE.md`](ARCHITECTURE.md).

---

## Quick start

### 1. On your machine (Python 3.12 or later)

```bash
git clone https://github.com/alanalbino2008/Argus.git
cd Argus
python -m venv venv
source venv/bin/activate          # Windows: .\venv\Scripts\activate
pip install -r requirements.txt
pip install -e . --no-deps
argus --serve
```

Open <http://127.0.0.1:8000>. Argus is secure by default: on first start it prints an admin key **once** in the log.
Sign in with it, create your own account or keys, then revoke it. Lost every admin key? `argus --create-api-key
recovery --role admin`.

To look around without scanning anything, `argus --load-demo` loads a fictional company (reserved `.example` domains
and TEST-NET addresses) that triggers every attack-path rule.

### 2. Docker, single node

```bash
docker compose up -d              # SQLite on a volume; open http://localhost:8000
```

### 3. A cluster on PostgreSQL (Docker Compose)

```bash
cp deploy/compose/.env.example deploy/compose/.env    # set real secrets
docker compose -f deploy/compose/cluster.yml up -d --build
```

PostgreSQL, a one-off migration job, two Argus replicas (each also runs queued jobs) and an nginx load balancer.
Add `-f deploy/compose/observability.yml` for Prometheus and Grafana with a ready-made dashboard.

### 4. Kubernetes (Helm)

```bash
helm install argus deploy/helm/argus --namespace argus --create-namespace \
  --set externalDatabase.existingSecret=argus-db     # omit to try it with a bundled PostgreSQL
```

Several replicas spread across nodes and zones, rolling updates with no downtime, a disruption budget, optional
autoscaling, separate workers, non-root read-only pods, and network policies that let Argus reach the internet but
never private ranges or the cloud metadata endpoint. CI installs the chart on a real cluster for every change.

### 5. Free hosting (Oracle Cloud + Coolify)

An always-free ARM server with automatic HTTPS, step by step: [`docs/hosting/oracle-coolify.md`](docs/hosting/oracle-coolify.md).

### Going to production

- Read the go-live checklist, [`docs/PRODUCTION.md`](docs/PRODUCTION.md), and the deployment notes,
  [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).
- Run `argus --preflight`. With `ARGUS_ENVIRONMENT=production` (the default in the image and the chart) Argus refuses
  to start with an unsafe configuration.
- Upgrading: `argus --check-upgrade` reports what the next version changes for your installation. Back up with
  `argus --backup-to` and test the backup with `argus --backup-check`.

Every release is signed with Sigstore and ships with an SBOM and build provenance. See [`SECURITY.md`](SECURITY.md).

---

## Using Argus

### The web interface

- **New** (top right) starts everything: investigate a domain or IP (`N`), investigate a person, open an empty case, or
  set up dark-web and exposure watches. Each scan asks for its purpose and confirmation that you are authorised, both
  recorded in the audit log.
- The graph builds live as findings arrive. Click a node for its confidence, sources and the other investigations it
  appears in. Switch to **Attack paths**, **People**, **Exposure**, **Ransomware** or **Ratings** for the analysis.
- **Ctrl K** (⌘K) opens the command palette: any page, recent investigation, case, setting or action. `?` lists every
  shortcut.

### The command line

```bash
argus example.com -d 1                              # scan a domain, one hop deep
argus example.com --passive-only                    # never touch the target's own systems
argus torvalds -t username                          # search for a username
argus 1.1.1.1 --export-json ip.json                 # scan an IP, save JSON
argus security@example.com --export-csv graph.csv   # an email address, Maltego CSV
argus --query 'type:subdomain -[RESOLVES_TO]-> ip' --on <investigation-id>
```

Operating commands:

| Command | What it does |
|---|---|
| `argus --serve` / `--worker` / `--scheduler` | Run the web server, a worker, or the scheduler |
| `argus --migrate` | Apply database migrations |
| `argus --preflight` · `--check` · `--check-upgrade` | Production checks; a check of the database, audit chain and evidence; an upgrade check |
| `argus --backup-to` · `--backup-check` · `--backup-restore` | Back up, test and restore |
| `argus --verify-report FILE` · `--verify-audit FILE` | Check a signed report, check an exported audit log |
| `argus --create-api-key NAME --role ROLE` · `--reset-authenticator EMAIL` | Recovery |
| `argus --knowledge-backfill` | Build the knowledge graph from earlier findings |
| `argus --new-plugin NAME` | Start a collector plugin |
| `argus --help` | Everything else |

---

## The API and clients

The full reference is [`docs/API.md`](docs/API.md), and every running server serves its own OpenAPI description.

**API v2** (`/api/v2`) is stable. Lists come in pages with a cursor (`?limit=&cursor=`, answered with `next_cursor`), and
errors have one shape. It covers investigations, cases, the knowledge graph (entities, matches, merges, reviews,
changes, claims, queries), DNS history, the Argus Index, registers, places, scoring quality and costs.
`docs/API.md` maps every v1 route to its v2 successor, and the contract in
[`docs/api-contract.json`](docs/api-contract.json) is checked in CI.

```bash
curl -H "Authorization: Bearer $ARGUS_API_KEY" "https://argus.example.com/api/v2/investigations?target=example.com"
```

**Python client** (`pip install ./clients/python`):

```python
from argus_client import ArgusClient

argus = ArgusClient("https://argus.example.com", api_key="…")
started = argus.scan("example.com", purpose="Annual external review", passive_only=True)
result = argus.wait(started["investigation_id"])
for inv in argus.investigations(target="example.com", limit=None):
    print(inv["id"], inv["status"])
```

It also installs **`argus-remote`**, a command for every API operation that catches a misspelt route or parameter
before anything is sent: `argus-remote ops cases`, `argus-remote call "GET /api/cases/{case_id}" -p case_id=…`,
`argus-remote pages /api/v2/investigations`. [argus-remote](docs/explained/246-remote-cli.md)

**TypeScript client** — attached to every release as `argus-client-X.Y.Z.tgz`, with no dependencies. It runs on Node
20.3+, Deno, Bun and in browsers.

```ts
import { ArgusClient } from "argus-client";

const argus = new ArgusClient({ baseUrl: "https://argus.example.com", apiKey: process.env.ARGUS_API_KEY });
const { investigation_id } = await argus.scan("example.com", { purpose: "Annual external review" });
const result = await argus.wait(investigation_id);
```

[TypeScript client](docs/explained/245-typescript-client.md) · [Clients on v2](docs/explained/249-clients-on-v2.md)

---

## Configuration

Argus reads its settings from `ARGUS_*` environment variables (or a `.env` file). The ones most installations set:

| Setting | Default | What it is |
|---|---|---|
| `ARGUS_DATABASE_URL` | `sqlite+aiosqlite:///./argus.db` | Use `postgresql+asyncpg://…` for more than one replica |
| `ARGUS_ENVIRONMENT` | `development` (`production` in the image and chart) | Production refuses unsafe settings |
| `ARGUS_PUBLIC_URL` | — | The address users open; needed for SSO and links in emails |
| `ARGUS_ENCRYPTION_KEY` | — | Encrypts secrets at rest; or `ARGUS_KMS_KEY` for a customer-managed key |
| `ARGUS_ROLE` | `all` | What this process does: `all`, `api`, … (run workers with `argus --worker`) |
| `ARGUS_SCANS_ON_WORKERS` | `true` | Run scans as queued jobs on workers |
| `ARGUS_KNOWLEDGE_GRAPH` · `ARGUS_DNS_HISTORY` · `ARGUS_PAGE_INDEX` | `true` | The 2.0 features |
| `ARGUS_EVIDENCE_STORE` | `database` | `s3` with `ARGUS_S3_*` for an S3-compatible bucket |
| `ARGUS_MAX_CONCURRENT_SCANS` · `ARGUS_SCANS_PER_MINUTE` | `5` · `10` | Abuse limits |
| `ARGUS_ALLOW_PRIVATE_TARGETS` | `false` | Allow scanning private ranges, for authorised internal tests |
| `ARGUS_TRACING_ENABLED` · `ARGUS_METRICS_ENABLED` | | OpenTelemetry traces, Prometheus metrics |
| `ARGUS_ANTHROPIC_API_KEY` | — | Turns on the AI analyst |

Optional modules unlock with their own key, for example `ARGUS_SHODAN_API_KEY`, `ARGUS_VIRUSTOTAL_API_KEY`,
`ARGUS_HIBP_API_KEY`, `ARGUS_GITHUB_TOKEN` or `ARGUS_COMPANIES_HOUSE_API_KEY`. The module tables below name the key each
one needs. All settings with their defaults: [`argus/core/settings.py`](argus/core/settings.py) and
[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

---

## Security model

Argus reads attacker-controlled data and makes outbound connections for its users, so the platform itself is treated
as attack surface.

| Control | How |
|---|---|
| **Sign-in** | Accounts with scrypt-hashed passwords and an authenticator app, or OIDC / SAML single sign-on; lock-out after repeated failures; `HttpOnly`, `SameSite` session cookies |
| **API keys** | 256-bit random, stored only as SHA-256 hashes, scoped to a workspace and role, with expiry and revocation |
| **Authorisation** | Roles (viewer, analyst, admin) per workspace; need-to-know access to cases with audited break-glass; two-person approval for sensitive actions |
| **Rules of engagement** | Every scan records its purpose and the user's confirmation that they are authorised |
| **Egress guard** | Private, loopback, link-local, CGNAT and internal names are blocked when a target is entered *and* again at connection time after DNS resolution, which defeats DNS rebinding |
| **Audit** | An append-only, hash-chained log with trusted timestamps; `argus --check` and `argus --verify-audit` detect tampering |
| **Encryption** | Secrets and, optionally, case values encrypted at rest, with keys you can hold in your own KMS |
| **Browser** | Strict CSP (`script-src 'self'`), `frame-ancestors 'none'`, `no-referrer`, no third-party requests, every OSINT value escaped |
| **Abuse limits** | Per-key rate limits, a cap on concurrent scans (queued scans count), request size limits, lock-out after repeated bad keys |
| **Production preflight** | Refuses to start with authentication off, trust-all proxies, a plain-HTTP public URL, no encryption key or CORS `*` |
| **Supply chain** | Hash-locked dependencies, a digest-pinned base image with no package installer, Sigstore-signed releases and images, SBOM and SLSA provenance |

Reviews of each major change are in [`docs/security-reviews/`](docs/security-reviews/). Reporting a vulnerability:
[`SECURITY.md`](SECURITY.md). The reasoning: [`docs/explained/03-platform-security.md`](docs/explained/03-platform-security.md).

---

## Collector modules

Argus ships **74 collector modules**; 55 work with no configuration. *Active* modules connect to the target's own
systems and are skipped by **Passive only**. *Key* modules need the setting named. `GET /api/modules` lists them on
a running server, with their MITRE ATT&CK techniques.

**Infrastructure and fingerprinting** (12)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `dns_recon` | domain, subdomain | Comprehensive DNS interrogation, mail exchange mapping, and email security verification |  |
| `favicon_pivot` | domain, subdomain | Favicon fingerprinting (Shodan/FOFA/ZoomEye/Censys hashes) linking hosts that share an icon | active |
| `http_fingerprint` | domain, IP, subdomain | Web technology fingerprinting, CDN detection, and HTTP security header compliance auditing | active |
| `ip_intelligence` | IP | IP Geolocation, Autonomous System (ASN), ISP, and Reverse DNS mapping |  |
| `jarm` | domain, port, subdomain | JARM active TLS fingerprinting: links servers configured the same way (Shodan/Censys searchable) | active |
| `network_ranges` | asn, IP, organisation | Who owns an IP's address block, every range its network announces, and a company's networks |  |
| `shodan_internetdb` | IP | Passive open port discovery, service tags, and known CVE vulnerability mapping via Shodan |  |
| `software_intel` | port, technology, vulnerability | Software end-of-life status and CVE intelligence (CISA KEV, EPSS, NVD CVSS) |  |
| `ssh_fingerprint` | port | SSH banner and HASSH-server fingerprint (no login attempt): links identically built SSH servers | active |
| `subdomain_finder` | domain | Passive subdomain enumeration via Certificate Transparency and public telemetry |  |
| `tls_analyzer` | domain, subdomain | TLS/SSL Certificate inspection, Subject Alternative Name (SAN) discovery, and cipher analysis | active |
| `whois_lookup` | domain | RDAP domain registration metadata, registrar identification, and ownership tracking |  |

**Discovery: what organisations forget** (7)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `cloud_storage` | domain | Amazon S3 / Google Cloud Storage buckets named after the target, and whether they are public | active |
| `code_leaks` | domain | Public GitHub code mentioning the domain: leaked secrets, internal hostnames, emails | key: `ARGUS_GITHUB_TOKEN` |
| `document_metadata` | url | Hidden metadata in public documents: authors, internal usernames, software versions |  |
| `passive_dns` | domain | Sub-domains from passive DNS and crawl datasets (HackerTarget, OTX, Anubis, CertSpotter, urlscan) |  |
| `site_crawler` | domain, subdomain | Reads a whole website (obeying robots.txt): emails, phones, wallets, social accounts, documents, IDs | active |
| `wayback` | domain | Internet Archive: forgotten sub-domains, exposed files, admin panels, APIs and documents |  |
| `web_recon` | domain, subdomain | Website exposure: security.txt, robots.txt, exposed files (.git, .env…), published contacts | active |

**Threat intelligence** (5)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `hibp` | email | Have I Been Pwned: public data breaches that included an email address | key: `ARGUS_HIBP_API_KEY` |
| `infrastructure_pivot` | domain | Related domains via shared analytics IDs, certificate organisation, name servers and IPs; impostor clusters |  |
| `lookalike_domains` | domain | Registered lookalike domains (typos, homographs, brand + keyword) that could impersonate the target |  |
| `shodan_host` | IP | Shodan host API: services, product versions, vulnerabilities and hostnames for an IP | key: `ARGUS_SHODAN_API_KEY` |
| `virustotal` | domain, IP, subdomain | VirusTotal reputation: how many security vendors flag a domain or IP as malicious | key: `ARGUS_VIRUSTOTAL_API_KEY` |

**People and accounts** (36)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `account_activity` | profile | The hours of the day an account posts at (Bluesky, Mastodon, GitHub public activity) |  |
| `aircraft_owners` | person | US civil aircraft register (FAA): aircraft registered to a person, with the registered address | optional |
| `app_publishers` | person | Apps published under the person's name on the App Store and Google Play, with the developer contact details Google Play lists |  |
| `archived_accounts` | username | Accounts with a username that the Internet Archive kept copies of, including deleted and renamed ones |  |
| `code_hosts` | username | GitLab, Codeberg and Bitbucket: the account, the addresses and names its commits are authored with, and its usual time zone |  |
| `developer_footprint` | username | A username on Stack Exchange and npm: profile, packages, and the address packages are published with |  |
| `domain_registrations` | email, person | The websites a person registered, now or in the past: WHOIS history searched by their email address and name (Whoxy; own key) | optional |
| `email_recon` | email | Email syntax validation, domain extraction, MX verification, and Gravatar profiling |  |
| `git_identity` | email, username | Public Git history: the GitHub accounts an email address commits as, the addresses a developer commits with, and their usual time zone |  |
| `github_hunter` | username | GitHub intelligence: extracts commit author emails, real names, SSH keys, and organizations |  |
| `github_org` | domain | Finds the target's GitHub organisation (verified against the domain) and its public members |  |
| `name_guesser` | person | Likely usernames and email addresses built from a person's name, kept only when a public profile with the same name, a Gravatar profile or a published key confirms them |  |
| `news_mentions` | person | News articles that name a person (Brave News and Google News), checked for the name | optional |
| `ownership_proofs` | domain, profile, username | Accounts proven to belong together: Keybase proofs looked up from a known account, and websites used as Bluesky handles |  |
| `page_archive` | url | Archived copies of the pages found about a person (Internet Archive): what they said, even after being changed or deleted, and the email addresses and accounts they named |  |
| `patents_trademarks` | person | Patents and trademarks in a person's name: US patents (PatentsView key), patents worldwide (The Lens key), and Google Patents and trademark registers through web search | optional |
| `people_data` | person | Commercial people data from People Data Labs, with your own key, only for people whose investigator recorded a lawful basis | key: `ARGUS_PDL_API_KEY` |
| `person_documents` | url | CVs and documents found by web search: hidden author, company and dates, and the addresses and links in them |  |
| `person_dorks` | email, person, phone, username | Targeted web searches (search operators, "dorks") from what is known about a person: the name with each known town, employer and school, LinkedIn, Facebook, link-in-bio pages, directories, school sites and communities, and a username on the sites handles are reused on (search engine; own key) | optional |
| `pgp_keyserver` | domain, email | Public PGP keys: real names and linked email addresses (one key = one owner) |  |
| `phone_recon` | phone | Phone numbers: valid or not, country and area, line type (mobile, VoIP...), carrier, time zone |  |
| `podcasts` | person | Podcasts the person hosts (Apple's podcast directory), with each show's website and owner email |  |
| `political_donations` | person | Political donations by name: the US FEC (employer, occupation, town; free key) and the UK Electoral Commission (free) |  |
| `professional_registers` | person | Official registers of licensed professionals: the US NPI Registry (healthcare) and the UK registers of financial advisers, solicitors, doctors, nurses, dentists, pharmacists, architects and accountants |  |
| `profile_enricher` | profile | Extracts public profile details (name, bio, location, website, linked accounts) via official platform APIs |  |
| `profile_history` | profile | Archived copies of a profile: how long it has existed, earlier names and bios, and accounts it once linked to |  |
| `profile_snippets` | profile | Public LinkedIn, X and Facebook profiles behind a sign-in page, as the web search engine summarises them: name, headline, employer, education, location (search engine; own key or credits) | optional |
| `profile_viewer` | profile, username | Public LinkedIn, X, Facebook and Instagram profiles that show automated visitors a sign-in page, read by SocialFetch as a logged-out visitor (your own key; costs its credits) | optional |
| `public_records` | person | Research and encyclopaedic records of a person: ORCID, OpenAlex and Wikidata |  |
| `reverse_image` | url | Where a confirmed profile picture appears on the web (TinEye, Google Lens, Yandex Images): other accounts and pages using it | optional |
| `site_history` | domain | Archived 'about', CV and contact pages of a personal website: addresses, accounts and jobs once listed |  |
| `site_trackers` | profile | Analytics, advertising and tag-manager IDs on the websites a profile links to (from the archived home page): accounts whose sites share an ID are probably run by the same person |  |
| `social_pages` | profile, username | Public profile pages on Instagram, Facebook, Threads, TikTok, Snapchat, YouTube, Telegram and Pinterest: the name, bio and picture they show without signing in |  |
| `username_hunter` | username | Sherlock-style cross-platform account discovery (hundreds of sites, self-calibrating) |  |
| `web_mentions` | email, person, phone, username | Where a phone number, email address, username or person appears on the web, including public profiles on the big social networks (search engine; own key or credits) | optional |
| `wikidata_accounts` | profile, username | Wikidata: the public figure's entry that lists a known account, and every other account it lists |  |

**Companies, ownership and sanctions** (10)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `companies_house` | organisation, person | UK Companies House: company details, directors, owners (PSC) and directors' other companies | optional |
| `finland_registry` | organisation | Finland's company register: details, former names, line of business, bankruptcy or liquidation (free) |  |
| `france_registry` | organisation, person | France's company register: company details, directors and partners; a person's French directorships (free) |  |
| `gleif` | organisation | Global LEI register: legal name, addresses, jurisdiction and parent companies (free) |  |
| `norway_registry` | organisation | Norway's company register: details, bankruptcy flags, managing director, board and auditor (free) |  |
| `offshore_leaks` | organisation, person | ICIJ Offshore Leaks Database (Panama, Paradise, Pandora Papers...): people and companies named |  |
| `opencorporates` | organisation, person | OpenCorporates: company registers of ~140 countries and their officers (own key, or Argus credits) | optional |
| `sanctions_screen` | organisation, person | Screens people and companies against the US (OFAC), UK, UN, EU, Canadian, Swiss and Australian sanctions lists by name |  |
| `sec_edgar` | organisation | SEC EDGAR: US-listed companies' filing ID, incorporation, addresses, former names, filings (free) | key: `ARGUS_SEC_USER_AGENT` |
| `sec_insiders` | person | SEC EDGAR insider filings: US-listed companies where someone of this name is an officer, director or 10% owner (free) | key: `ARGUS_SEC_USER_AGENT` |

**Legal records** (2)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `court_records` | organisation, person | US federal court cases naming a company or person, from CourtListener (own key, or Argus credits) | optional |
| `gazette_insolvency` | organisation, person | The UK Gazette: insolvency notices (winding-up, administration, bankruptcy) for a company or person (free) |  |

**Crypto wallets** (2)

| Module | Starts from | What it finds | Notes |
|---|---|---|---|
| `bitcoin_wallet` | wallet | Bitcoin wallet balance, payments, counterparties, same-owner addresses and sanctions (free API) |  |
| `evm_wallet` | wallet | Ethereum-style wallet balance, payments, token transfers, labels and sanctions (Blockscout, free) |  |

---

## Testing and verification

Every change runs the full pipeline in GitHub Actions:

| Check | What it proves |
|---|---|
| **Lint and types** — ruff (with bandit rules), mypy | Style, likely bugs, security smells; the engine, modules, storage and API agree |
| **Tests** — about 2,400 on Python 3.12, 3.13 and 3.14, coverage gate 85% | The engine, retries, egress guard, sign-in and workspace isolation, audit tampering, migrations, security regressions, and every collector's parsing against recorded responses, all offline |
| **PostgreSQL 16** — the whole suite again | Multi-replica coordination: scan ownership, locks, queues, exactly-once scheduling |
| **Benchmarks** | Engine and graph performance does not regress |
| **Kubernetes** — the Helm chart on kind | Installs in production mode with several replicas, passes `helm test`, survives a rolling restart under traffic |
| **Interface** — TypeScript checks and tests, and axe-core | WCAG 2.2 AA on every page, light and dark, desktop and phone |
| **TypeScript client** and **API contract** | The clients and the published contract match the server |
| **Package** — build, install into an empty environment, boot | No undeclared dependency or missing file |
| **Dependency audit** | No known vulnerability in the exact versions shipped; a stale lock fails |
| **Docker** — amd64 and ARM64 | The image is healthy, read-only, has no source tree or package installer, refuses an unsafe configuration |
| **CodeQL** | Static security analysis of Python and JavaScript |

Locally:

```bash
pip install -r requirements-dev.txt && pip install -e . --no-deps
ruff check . && ruff format --check argus tests clients && mypy argus
pytest
```

[`CONTRIBUTING.md`](CONTRIBUTING.md) has the full workflow, including the interface build (`npm ci && npm run build`).
The reasoning: [`docs/explained/04-engineering-quality.md`](docs/explained/04-engineering-quality.md).

---

## Documentation

| Document | For |
|---|---|
| [`docs/explained/`](docs/explained/README.md) | Plain-English explanations of every feature and design decision |
| [`docs/API.md`](docs/API.md) | The API, v1 and v2, and how to move from one to the other |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Deploying and operating Argus, with notes for each release |
| [`docs/PRODUCTION.md`](docs/PRODUCTION.md) | The go-live checklist |
| [`docs/UPGRADING-2.0.md`](docs/UPGRADING-2.0.md) | Upgrading from 1.x |
| [`docs/security-reviews/`](docs/security-reviews/README.md) | Security reviews of major changes |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | The design |
| [`CHANGELOG.md`](CHANGELOG.md) | Every release |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) | Contributing · reporting a vulnerability |

---

## Academic & Professional Portfolio Context

This project was built from the ground up as a practical portfolio project to demonstrate readiness for:
* **BSc (Hons) Ethical Hacking at Abertay University** (Demonstrating network protocol comprehension, passive reconnaissance principles, and defensive engineering).
* **Cyber Security Degree Apprenticeship at Amazon** (Demonstrating Amazon Leadership Principles: *Dive Deep*, *Customer Obsession*, *Ownership*, and scalable asynchronous system design).

For interview presentation notes and STAR-method responses, refer to [`PORTFOLIO_GUIDE.md`](./PORTFOLIO_GUIDE.md) and [`ARCHITECTURE.md`](./ARCHITECTURE.md).

---

## Licence, Legal & Ethical Notice

**Copyright © 2025-2026 Alan Albino. All rights reserved.** Argus is proprietary software: no part of it may be copied, modified, distributed, used commercially or presented as anyone else's work without the copyright holder's prior written permission. Access to the source code (for example for academic or job applications) is for evaluation only and grants no licence. See [`LICENSE`](LICENSE).


Argus is developed strictly for authorized security research, educational exploration, threat intelligence, and defensive posture evaluation. All data collection mechanisms leverage publicly available endpoints, standard protocols (DNS, RDAP, HTTP), and public Certificate Transparency logs. Users are responsible for complying with all applicable local, national, and international laws.
