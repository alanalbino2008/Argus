# Argus System Architecture & Design Specification

> **Project:** Argus OSINT & Visual Link Analysis Platform  
> **Author:** Aspiring Cyber Security & Ethical Hacking Candidate  
> **Target Institutions:** BSc (Hons) Ethical Hacking (Abertay University) & Amazon Cyber Security Degree Apprenticeship

---

## 1. Executive Architecture Summary

Argus is an event-driven Open Source Intelligence (OSINT) platform. It runs automated, recursive
reconnaissance across public sources and turns what it finds into an interactive directed property
graph. Around that core sit the workflows of a security team: cases and evidence, monitoring and
alerts, breach and dark-web exposure, ratings, supplier risk and reporting. It runs as one process
(SQLite) or as several stateless replicas behind a load balancer that coordinate through
PostgreSQL.

```
   Browser (vanilla ES modules, Cytoscape.js)          CLI (Rich)          Python client / SIEM / TAXII
                    │  REST + WebSocket tickets            │                      │
                    ▼                                      ▼                      ▼
   ┌──────────────────────────────────────────────────────────────────────────────────────┐
   │ FastAPI app — 381 operations in 52 routers, OpenAPI 3.1                              │
   │ middleware: observability → security headers → vault gate → licence gate →          │
   │             body-size limit → gzip                                                    │
   │ auth: API keys · SSO sessions (OIDC) · owner console (2FA) → workspace + role (RBAC) │
   └───────┬───────────────────────┬────────────────────────┬─────────────────────────────┘
           │                       │                        │
           ▼                       ▼                        ▼
   ┌────────────────┐     ┌──────────────────┐     ┌──────────────────────────────────────┐
   │ Recursive      │     │ Intelligence     │     │ Background workers (one each, every  │
   │ engine         │────▶│ (argus/intel)    │     │ replica; due work claimed atomically) │
   │ async queue,   │     │ graph analytics, │     │ monitor scheduler · exposure monitor │
   │ dedup, depth,  │     │ attack paths,    │     │ notification outbox · report sched.  │
   │ SSRF guard     │     │ ratings, people, │     │ brand & fingerprint watch · backups  │
   │                │     │ AQL, exposure…   │     │ retention · integrity check · …      │
   └───────┬────────┘     └──────────────────┘     └──────────────────────────────────────┘
           │ dispatches by entity type
           ▼
   ┌──────────────────────────────────────────────┐        ┌────────────────────────────────┐
   │ 57 collector modules (+ allow-listed plugins) │        │ Storage — async SQLAlchemy     │
   │ discovery · infrastructure · threat intel ·   │───────▶│ SQLite or PostgreSQL           │
   │ identity · companies · legal · crypto         │        │ 44 Alembic migrations          │
   └──────────────────────────────────────────────┘        │ hash-chained audit log         │
                                                           │ AES-256-GCM secrets at rest    │
                                                           └────────────────────────────────┘
```

---

## 2. Core Architectural Pillars

### 2.1. Directed Property Graph Data Model
All intelligence is a directed graph $G = (V, E)$, held in NetworkX and persisted per investigation.
- **Vertices ($V$):** `Entity` instances across 20 types (`DOMAIN`, `SUBDOMAIN`, `IP_ADDRESS`, `ASN`,
  `PORT`, `URL`, `EMAIL`, `PHONE`, `USERNAME`, `SOCIAL_PROFILE`, `PERSON`, `ORGANIZATION`,
  `CRYPTO_WALLET`, `CERTIFICATE`, `TECHNOLOGY`, `VULNERABILITY`, …). Each ID is derived from
  `hash(type + ":" + normalized_value)`, so deduplication across a recursive crawl is $O(1)$.
- Each entity carries a confidence ($0.0 \le c \le 1.0$) that rises as independent sources agree, and
  full provenance: the source module, discovery time and hop depth.
- **Edges ($E$):** `Relation` instances across 19 typed relations (`RESOLVES_TO`, `SUBDOMAIN_OF`,
  `HOSTED_ON`, `HAS_ACCOUNT`, `SECURED_BY`, `USES_TECH`, `EXPOSES`, `SENT_FUNDS`, `OFFICER_OF`, …).

### 2.2. Event-Driven Asynchronous Pipeline
- `asyncio` with bounded semaphores and a shared `HttpClient`: connection pooling, retries with
  backoff, per-host rate limits and the SSRF guard. Private and metadata addresses are refused at
  validation time and again after DNS resolution.
- Modules know nothing of the UI or storage. They yield `Entity` and `Relation` objects, and the
  event bus broadcasts discoveries to the recorder (persistence), the WebSocket stream and metrics.
- Error isolation: a failing source is recorded on its module's health and never stops the scan.

### 2.3. Bounded Recursive Crawling
1. **Hop depth:** each entity inherits its parent's depth $+ 1$. At `max_depth` it is recorded but
   not expanded.
2. **Visited sets:** normalised IDs are checked before dispatch.
3. **Typed dispatch:** each module declares `supported_entity_types`; *active* modules (those that
   touch the target's own systems) are skipped in **passive only** mode.
4. **Scope:** related domains found by pivoting are recorded *out of scope* until someone authorises
   them.

### 2.4. Real-Time Streaming
Discoveries stream to the browser over a WebSocket opened with a single-use, 30-second ticket.
Replicas relay events for scans running elsewhere through PostgreSQL, so any replica can serve any
viewer.

### 2.5. Multi-Replica Coordination (no broker)
- **Scans:** each replica owns the scans it runs and heart-beats them. Scans on a crashed replica are
  marked interrupted, and cancellation works from any replica.
- **Scheduled work:** monitors, reports, notifications and exposure checks are claimed atomically, so
  each runs exactly once across the cluster.
- **Shared state:** rate limits are shared in the database, and migrations, the bootstrap key and the
  audit chain are serialised with PostgreSQL advisory locks.

### 2.6. Tenancy and Access
- **Workspaces** isolate investigations, cases, monitors, keys and audit trails. Anything outside
  yours answers 404.
- **Roles:** `viewer`, `analyst` and `admin`, per workspace. Users come from SSO (OIDC, with groups
  mapped to roles) and SCIM provisioning.

---

## 3. Security Architecture

| Layer | Control |
|---|---|
| Edge | `X-Forwarded-For` trusted only from configured proxies; 4 MB request bodies (uploads: the evidence limit); strict CSP and security headers; no server banner |
| Identity | API keys (SHA-256 hashed, expiring, network-restricted); OIDC + PKCE sessions; owner console with TOTP; lockout after repeated wrong keys or passwords |
| Authorisation | Workspace isolation + RBAC on every route; approvals for sensitive actions; rules of engagement (purpose + authorisation) on every scan |
| Data | AES-256-GCM for secrets at rest; optional case vault (locked until unlocked, idle re-lock); evidence hashed with chain of custody; signed reports |
| Accountability | Append-only, hash-chained audit log, verifiable and streamable to a SIEM |
| Operations | Production preflight refuses unsafe configurations; hash-locked dependencies; digest-pinned, installer-free, signed image with SBOM and SLSA provenance |

The full audit, including what was attacked and held up, is in
[`docs/explained/128-security-audit.md`](docs/explained/128-security-audit.md).

---

## 4. Offensive Security & OSINT Design Considerations

| Capability | Threat Intel / Offensive Security Value | Defensive Engineering Counterpart |
| :--- | :--- | :--- |
| **Certificate Transparency** | Finds unlinked staging/dev subdomains without sending a packet to the target | Zero active footprint; public, append-only CT logs |
| **TLS SAN / JARM / HASSH** | Reveals internal hosts and links identically configured servers | Shows misconfiguration and shadow infrastructure |
| **Identity resolution** | Links accounts, emails and handles into people, with graded confidence | Measures phishing and credential-stuffing exposure; role inboxes are never treated as people |
| **Infostealer & breach data** | Shows which staff credentials are already in criminal hands | Drives password resets and session revocation |
| **Attack paths** | Chains findings into how an attacker would get in, mapped to MITRE ATT&CK | Prioritises remediation by real risk |
| **Graph centrality** | Uncovers "crown jewel" assets and single points of failure | Degree centrality and bridge-node detection |

---

## 5. Engineering Practices

- **Types and lint:** Pydantic v2 models, mypy across the package, ruff with bandit security rules.
- **Tests:** 1,400+ tests, all offline (collectors are tested against recorded responses), on
  Python 3.10–3.13 and PostgreSQL 16, with a coverage gate of 85 %. The Helm chart is installed on
  a real Kubernetes cluster in CI, and every page is checked against WCAG 2.1 AA.
- **Deployment:** one image runs Docker, Compose clusters and Kubernetes (Helm chart with HPA, PDB,
  network policies, read-only non-root pods). See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and
  the go-live checklist in [`docs/PRODUCTION.md`](docs/PRODUCTION.md).
- **Explained:** each feature has a plain-language design note in [`docs/explained/`](docs/explained/).
