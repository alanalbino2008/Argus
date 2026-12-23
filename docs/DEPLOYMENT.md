# Deploying Argus

Three supported shapes, all from the same container image:

| Shape | Database | Use it for |
|---|---|---|
| `docker compose up` | SQLite on a volume | A laptop, a lab, a single VM |
| `deploy/compose/cluster.yml` | PostgreSQL | A VM or two with high availability of the API |
| Helm chart (`deploy/helm/argus`) | PostgreSQL (managed, or bundled for evaluation) | Kubernetes, production |
| `deploy/coolify/docker-compose.yml` | PostgreSQL | One server managed with Coolify. Free on Oracle Cloud: [guide](hosting/oracle-coolify.md) |

Before going live, work through the [go-live checklist](PRODUCTION.md) and run `argus --preflight`.

---

## 1. Kubernetes with Helm

### Quick evaluation (bundled PostgreSQL)

```bash
helm install argus deploy/helm/argus --namespace argus --create-namespace
kubectl -n argus rollout status deploy/argus
kubectl -n argus port-forward svc/argus 8000:80        # http://localhost:8000
kubectl -n argus get secret argus -o jsonpath='{.data.bootstrap-admin-key}' | base64 -d; echo
```

The bundled database is a single pod with a persistent volume — fine to try Argus, not for
production (no backups, no failover).

### Production (managed PostgreSQL)

1. Create a PostgreSQL 14+ database (Amazon RDS, Google Cloud SQL, Azure Database for PostgreSQL…)
   with backups and high availability enabled, and a dedicated user that owns the database.
2. Store the connection URL in a Secret (`ssl=require` keeps traffic encrypted):

   ```bash
   kubectl -n argus create secret generic argus-db \
     --from-literal=database-url='postgresql+asyncpg://argus:PASSWORD@db.internal:5432/argus?ssl=require'
   ```

3. Optional: keep application secrets in your own Secret too (keys `bootstrap-admin-key`,
   `github-token`, `virustotal-api-key`, `hibp-api-key`, `shodan-api-key`), e.g. synced from a vault.
4. Install:

   ```bash
   helm install argus deploy/helm/argus -n argus \
     --set externalDatabase.existingSecret=argus-db \
     --set networkPolicy.databaseCIDRs='{10.20.0.0/16}' \
     --set ingress.enabled=true --set ingress.className=nginx \
     --set ingress.host=argus.example.com --set ingress.tls.enabled=true \
     --set autoscaling.enabled=true
   ```

   Released charts are also published as `oci://ghcr.io/alanalbino2008/charts/argus`.

`networkPolicy.databaseCIDRs` matters: private address ranges are blocked for Argus's egress by
default (see *Security* below), so the database's range must be allowed explicitly.

### What the chart sets up

| Concern | How |
|---|---|
| Availability | 2+ replicas spread across nodes and zones; PodDisruptionBudget; rolling updates with `maxUnavailable: 0` |
| Scaling | Optional HPA on CPU, scaling in slowly (a removed pod cancels the scans it was running) |
| Health | `startupProbe` and `livenessProbe` on `/api/live` (process only); `readinessProbe` on `/api/health` (database reachable). A database outage removes pods from the Service without restarting them |
| Shutdown | `preStop` drain, then running scans are cancelled and persisted within the grace period |
| Migrations | An init container runs `argus --migrate` before each pod starts; a PostgreSQL advisory lock makes concurrent runs safe |
| Configuration | ConfigMap + Secret; pods roll automatically when either changes |
| Security | Non-root UID 10001, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, no service-account token, NetworkPolicies |

### Day-2 operations

* **Upgrade**: `helm upgrade argus deploy/helm/argus -n argus --reuse-values`. New pods migrate the
  schema first; migrations are written to be backward compatible with the previous release (add
  columns and tables, never drop in the same release) so old and new pods can run side by side
  during the rollout.
* **Check**: `helm test argus -n argus` verifies the API is healthy, the database is reachable and
  traffic reaches several replicas.
* **Scale**: `--set replicaCount=4`, or enable autoscaling.
* **Back up**: back up PostgreSQL (managed snapshots or `pg_dump`). Argus keeps no other state —
  pods are disposable.
* **Rotate the bootstrap key**: create personal keys in *Settings → API keys*, then revoke the
  bootstrap key there.

### Single sign-on

Register Argus as a **confidential web application** (OpenID Connect, authorization code flow)
at your identity provider, with redirect URI **`https://<your Argus host>/auth/oidc/callback`**,
then:

```bash
kubectl -n argus create secret generic argus-secrets --from-literal=oidc-client-secret='<client secret>'
helm upgrade argus deploy/helm/argus -n argus --reuse-values \
  --set secrets.existingSecret=argus-secrets \
  --set sso.enabled=true --set sso.issuer=<issuer> --set sso.clientId=<client id> \
  --set sso.displayName=<label> --set 'sso.allowedDomains={acme.com}' --set 'sso.adminGroups={argus-admins}'
```

| Provider | Issuer | Notes |
|---|---|---|
| Google Workspace | `https://accounts.google.com` | No groups claim: use `adminEmails` and roles in *Settings*. `allowedDomains` matches the Workspace domain (`hd`). |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Set `requireVerifiedEmail: false` (Entra omits `email_verified`). Add a *groups* or *app roles* claim to the ID token; set `roleClaim: roles` for app roles. |
| Okta | `https://<org>.okta.com` (or a custom authorization server) | Add a `groups` claim to the ID token. |
| Keycloak | `https://<host>/realms/<realm>` | Add a *Group Membership* mapper (`full.path` off). A Keycloak inside your network also needs `networkPolicy.internalEgress`. |

* Roles: highest of `adminGroups` / `analystGroups` / `viewerGroups` found in `roleClaim`; otherwise
  `defaultRole` (`none` refuses the user). When group mapping is configured the provider is the source
  of truth and roles are refreshed at every sign-in; otherwise administrators set roles in *Settings*.
* `adminEmails` grants admin to named people — use it to bootstrap the first administrators.
* Sessions last `sessionTtlHours` (8 h). Disabling a user in *Settings* signs them out everywhere at once.
* API keys keep working for automation and break-glass access.

### Team workspaces

Each team gets its own workspace: investigations, monitors, alerts, API keys and audit entries
are invisible to other workspaces. A platform admin creates workspaces in *Settings*, and
workspace admins add members there by email. With SSO, the membership can come from the identity
provider:

```bash
helm upgrade argus deploy/helm/argus -n argus --reuse-values \
  --set sso.defaultWorkspace=default --set 'sso.workspaceGroups.argus-red-team=red-team'
```

* `defaultWorkspace`: every SSO user joins it on first sign-in (`""` = admins add people by hand).
* `workspaceGroups`: group → workspace slug, mirrored at every sign-in (leaving the group removes the
  membership).
* Automation: API keys belong to the workspace they were created in. Scripts may send
  `X-Argus-Workspace: <slug or id>`, but a bound key only ever sees its own workspace.

### Alert notifications (Slack, Teams, email, webhooks)

Workspace admins add destinations in *Monitoring → Notifications*. The operator only needs to:

* **Keep the encryption key safe.** The chart generates `encryption-key` in its Secret on first
  install and keeps it across upgrades. It encrypts destination URLs and signing secrets in the
  database, so back it up together with the database. With `secrets.existingSecret`, add an
  `encryption-key` entry (32+ random characters) yourself. To rotate it, put the old value in
  `ARGUS_ENCRYPTION_PREVIOUS_KEYS` (`config.extraEnv`) and set a new key.
* **Set `publicUrl`** (or an ingress host) so messages link back to Argus.
* **Email (optional)**:

  ```bash
  helm upgrade argus deploy/helm/argus -n argus --reuse-values \
    --set notifications.smtp.host=smtp.office365.com --set notifications.smtp.username=argus@acme.com \
    --set notifications.smtp.from=argus@acme.com --set secrets.smtpPassword='<password>'
  ```

  A relay inside your network also needs `networkPolicy.internalEgress` (port 587, 465 or 25).

Slack, Teams and public webhooks need nothing else: they use the normal internet egress, and
private addresses stay blocked. Watch `ArgusNotificationsFailing` and `ArgusNotificationBacklog`.

### Integrations (Jira, ServiceNow, Splunk, Microsoft Sentinel)

Cloud-hosted integrations (Jira Cloud, ServiceNow, Splunk Cloud, Sentinel) need nothing from the
operator. A **self-hosted** instance on a private network is refused unless you list its exact
host name. Wildcards are not accepted, and link-local and metadata addresses stay blocked:

```bash
helm upgrade argus deploy/helm/argus -n argus --reuse-values \
  --set 'notifications.integrationAllowedHosts={splunk-hec.corp.internal,jira.corp.internal}'
```

The pods also need a route there: add the hosts' network to `networkPolicy.internalEgress`. HTTPS
with a certificate the pods trust is required. Mount an internal CA bundle and set `SSL_CERT_FILE`
through `config.extraEnv` if needed. Setup for each integration is in [`API.md`](API.md#integrations).

### Breach and dark-web exposure

Exposure monitoring runs on every replica and needs no setup for its public sources: the HIBP
breach catalogue and the ransomware.live feed. The chart's network policy already allows the
public internet. Behind your own egress firewall, allow `haveibeenpwned.com` and `api.ransomware.live`
on port 443.

* **Breached staff accounts and infostealer logs** need a Have I Been Pwned API key
  (`secrets.hibpApiKey`). Stealer logs need a plan that includes them. HIBP only answers for
  domains verified in its domain search dashboard. Verify each domain your teams will watch.
* **Breach lookups in the People tab**, **dark-web index** and **paste and leak-forum monitor**
  providers are chosen in the owner console (Data sources): the provider, its address and its key.
  `ARGUS_BREACH_PROVIDER`, `ARGUS_BREACH_PROVIDER_URL`, `ARGUS_DARKWEB_INDEX_URL` and
  `ARGUS_PASTE_MONITOR_URL` still work; a value saved in the console wins.
* `config.ransomwareFeedUrl: ""` turns the ransomware feed off, and `config.exposureMonitoring:
  false` stops the loop.
* Closed findings are deleted after `ARGUS_EXPOSURE_RETENTION_DAYS` (default 365, via
  `config.extraEnv`). Set it to your data-retention policy.

### Evidence capture

Screenshots need a headless browser on the server. Argus looks for one automatically
(`ARGUS_CAPTURE_BROWSER=auto`) and prefers **chrome-headless-shell** (from Chrome for Testing):
* it has no Google services, so it never reveals investigation activity to Google;
* full Chromium or Chrome also work.

Without a browser, pages are still captured (response, text, headers) but with no screenshot,
and the capture says so.

* `ARGUS_EVIDENCE_TIMESTAMP_URL` (or the owner console, Data sources → *Evidence timestamp authority*): an RFC 3161 timestamp authority (for example a commercial TSA,
  or `https://freetsa.org/tsr`) for independent proof of when evidence existed. Only digests are
  sent.
* `ARGUS_AUDIT_TIMESTAMP_URL` (or the owner console, Security → *Audit timestamp authority*; unset: the evidence
  authority) and `ARGUS_AUDIT_TIMESTAMP_HOURS` (default 24, 0 = off): the audit log's newest hash is timestamped by
  that authority once per period when the log has grown, so a rewritten log can be told apart (1.248.0).
* `ARGUS_EVIDENCE_MAX_UPLOAD_MB` (default 25) limits uploaded evidence files.
* Evidence is stored in the database. Back it up like any other case material, and size the
  database for screenshots (typically 0.2–3 MB per capture).

### People and accounts

* **Community username catalog.** By default Argus downloads the WhatsMyName catalog
  (`ARGUS_USERNAME_CATALOG_URL`, CC BY-SA 4.0) when a username is first searched, and caches it
  for a week (`ARGUS_USERNAME_CATALOG_TTL_HOURS`). Offline installs can point
  `ARGUS_USERNAME_CATALOG_FILE` at a downloaded copy; set the URL to `""` to use only the built-in
  sites. If the catalog can't be loaded, the built-in sites are still searched.
* **Watched accounts** are checked by every replica's background loop (each due watch is claimed
  by exactly one). `ARGUS_ACCOUNT_WATCH_ENABLED` (default true) turns it off, and it also stops
  when `ARGUS_MONITORS_ENABLED` is false. `ARGUS_ACCOUNT_WATCH_POLL_SECONDS` (default 60) is how
  often due watches are looked for.

### Crypto investigations

All sources are free and need no keys:
* `ARGUS_BITCOIN_API_URL` (default `https://mempool.space/api`): any Esplora-compatible API.
  Point it at your own node's Esplora to keep lookups in-house.
* `ARGUS_EVM_CHAINS` (default Ethereum): Blockscout instances by chain, e.g.
  `{"ethereum": "https://eth.blockscout.com", "base": "https://base.blockscout.com"}`. Each extra
  chain is one more look-up per wallet.
* `ARGUS_SANCTIONS_SDN_URL` and `ARGUS_SANCTIONS_COMMENTS_URL` (OFAC's own files, cached for a
  day), or `ARGUS_SANCTIONS_FILE`: a folder with saved copies of `sdn.csv` and `sdn_comments.csv`
  for offline installs.
* `ARGUS_CRYPTO_COUNTERPARTIES` (default 12): counterparties kept per wallet.

### Companies, sanctions and leaks

Free sources, no keys:
* GLEIF (`ARGUS_GLEIF_URL`) and the ICIJ Offshore Leaks Database (`ARGUS_OFFSHORE_LEAKS_URL`).
  Offshore Leaks data is under the Open Database Licence: results credit ICIJ.
* Sanctions lists: `ARGUS_SANCTIONS_SDN_URL` and `ARGUS_SANCTIONS_ALT_URL` (US),
  `ARGUS_UK_SANCTIONS_URL` and `ARGUS_UN_SANCTIONS_URL`, cached daily. For offline installs, a
  saved-copy folder `ARGUS_SANCTIONS_FILE` holding `sdn.csv`, `alt.csv`,
  `UK-Sanctions-List.csv` and `consolidated.xml`. Each list loads on its own; one failing never
  stops the others.
* SEC EDGAR: set your organisation and a contact email (`"Your Organisation contact@example.com"`), as
  the SEC requires, in the owner console (Data sources → *SEC EDGAR contact*) or `ARGUS_SEC_USER_AGENT`.
* FEC (US political donations, with donors' employers): a free api.data.gov key in the owner console
  (Data sources → *FEC API key*) or `ARGUS_FEC_API_KEY`. The UK Electoral Commission needs nothing.
* Patents: a free PatentsView key (US patents, `ARGUS_PATENTSVIEW_API_KEY`) and a Lens token (patents
  worldwide, `ARGUS_LENS_API_KEY`), or both in the owner console (Data sources).
* FAA aircraft register (US aircraft owners): `ARGUS_FAA_REGISTRY_URL` set to
  `https://registry.faa.gov/database/ReleasableAircraft.zip` (downloaded weekly, about 60 MB, to the temp
  folder), or `ARGUS_FAA_REGISTRY_FILE` pointing at a saved copy of the zip or of `MASTER.txt`.
* People Data Labs (commercial people data, under your own contract): `ARGUS_PDL_API_KEY` or the owner
  console (Data sources). It is used only for people whose investigator recorded a lawful basis. Each workspace
  may make `ARGUS_PDL_MONTHLY_LOOKUPS` lookups a month (default 100; 0 is no limit); only matches count.
* Monthly limits for the other sources that charge per request, per workspace (0, the default, is no limit; the
  requests are counted either way and shown in the owner console under Data sources): `ARGUS_BRAVE_MONTHLY_SEARCHES`,
  `ARGUS_SERPER_MONTHLY_SEARCHES`, `ARGUS_SERPAPI_MONTHLY_SEARCHES`, `ARGUS_TINEYE_MONTHLY_SEARCHES`,
  `ARGUS_WHOXY_MONTHLY_LOOKUPS` and `ARGUS_SOCIALFETCH_MONTHLY_LOOKUPS`, or the owner console. A web search
  counts once against each engine it asks.
* Source health: `ARGUS_SOURCE_HEALTH_HOURS` (default 24; 0 turns it off). Once a day each source is asked
  about a public figure's known records, and one that stops working shows in the owner console and the owner's
  alert email. Only public figures' names are sent; paid lookups (People Data Labs) are not checked.
  A source failing its check twice running is paused: scans skip it (and say so) until a check passes, and
  it is checked again every hour meanwhile. `ARGUS_SOURCE_HEALTH_PAUSE=false` keeps every source in scans.

**UK Companies House** needs a free key (from developer.company-information.service.gov.uk):
* `ARGUS_COMPANIES_HOUSE_API_KEY` (or the owner console, Data sources): without it the source is off;
* `ARGUS_COMPANIES_HOUSE_OFFICER_LIMIT` (default 8): directors whose other companies are looked up
  per company.

**Web mentions** (where a phone number or email address appears on the web) use the Brave Search
API (from api-dashboard.search.brave.com): set `ARGUS_WEB_SEARCH_API_KEY` (or the owner console, Data
sources); without it the source is off.

**The case vault** (single-computer installations on SQLite) is turned
on by the investigator in Settings, with their own passphrase; there is nothing to configure.
`ARGUS_VAULT_IDLE_MINUTES` (default 15; 0 = never) sets how long it stays unlocked without
activity. It is not offered on PostgreSQL: protect shared database servers with their own
encryption at rest.

**The website crawler** (`site_crawler`) reads a target website's pages, obeying robots.txt:
* `ARGUS_CRAWL_MAX_PAGES` (default 40, up to 500): the most pages read on one site;
* `ARGUS_CRAWL_DELAY_SECONDS` (default 0.5): the pause between pages, so the site is never strained.
It contacts the website itself, so passive-only scans and anonymous cases skip it. It never visits
other websites the site links to.

**The AI analyst** (Claude, by Anthropic) needs a Claude API key (from console.anthropic.com):
* `ARGUS_ANTHROPIC_API_KEY` (or the owner console, AI analyst). Case material goes straight to
  Anthropic. On a server that charges for Argus, each request is paid for with the workspace's
  credits (`ARGUS_AI_CREDIT_PRICES`; refunded on failure);
* `ARGUS_ANALYST_MODEL` (default `claude-opus-5-5`; empty: the newest Claude Opus the key can use),
  `ARGUS_ANALYST_MODEL_READING` (reading accounts and documents; empty: the same model), `ARGUS_AI_CREDIT_PRICES`,
  `ARGUS_ANALYST_EFFORT` (`low` to `max`, default `high`), `ARGUS_ANALYST_MAX_CHARS` (default
  400,000: the most case material sent in one request; documents beyond it are listed as left out),
  `ARGUS_ANALYST_CACHE` (`5m` default, `1h` or `off`: how long Anthropic keeps a case's material cached
  between requests), `ARGUS_AI_DEFAULT` (`off` default or `on`: whether AI is on in workspaces whose
  administrators haven't chosen; [224](explained/224-ai-controls.md)).
* On a server that charges for Argus, customers' AI requests use their workspace's credits, and the
  owner console (AI analyst) sets all of the above and shows what AI costs: see
  [136](explained/136-ai-model-and-billing.md).

**Argus credits**: each plan's monthly allowance (trial 50, personal 500, professional 2,000)
renews on the 1st; purchased credits never expire. A payment provider's webhook handler adds
purchased credits with `POST /api/accounts/{id}/credits` (`kind: purchase`).

### Signing in: Argus accounts

With **`ARGUS_OWNER_EMAIL`** set (Helm: `config.ownerEmail`), browsers sign in with an **Argus
account**: email, password (at least 12 characters, checked against common passwords) and an
**authenticator app code, required for every account**. API keys stay for automation (`Authorization:
Bearer`) but are no longer accepted on the sign-in page.

1. **Claim the owner's account.** Open `https://<your host>/?setup` (it is not linked from the sign-in page) and enter
   your name, the owner email, a password and an administrator key of this server
   (`ARGUS_BOOTSTRAP_ADMIN_KEY`, the one printed in the log at first start, or one made with
   `argus --create-api-key NAME --role admin`). The key proves you control the server and is needed
   only this once. If you had set up the old owner-console sign-in, its authenticator entry and
   recovery codes carry over.
2. Scan the QR code, type the code, save the ten recovery codes.
3. **Other people:** invite them (workspace invitations), or let anyone sign up with
   `ARGUS_PUBLIC_SIGNUP=true`. Public sign-up needs email (`ARGUS_SMTP_HOST`): each address is
   confirmed with a 6-digit code, and each new person gets their own workspace.

Protection: five wrong passwords lock an account for 15 minutes (its holder is emailed); a code is
never accepted twice; each recovery code works once and its use is emailed; changing the password or
making new recovery codes asks for a fresh code; a password reset by email ends every session but
keeps the authenticator. Single sign-on also asks for the authenticator code
(`ARGUS_MFA_FOR_SINGLE_SIGN_ON`, default `true`; turn it off only if your identity provider already
enforces MFA).

Lost phone and recovery codes: `argus --reset-authenticator EMAIL` on the server.

**Continue with Google / Microsoft** (optional; also in the owner console): set
`ARGUS_GOOGLE_CLIENT_ID` and `ARGUS_GOOGLE_CLIENT_SECRET` (redirect URI
`https://<host>/auth/google/callback`), and/or `ARGUS_MICROSOFT_CLIENT_ID` and
`ARGUS_MICROSOFT_CLIENT_SECRET` (an Entra app registration for personal and work or school accounts,
redirect URI `https://<host>/auth/microsoft/callback`). A sign-in links to the account with the same
email only when the provider verified it (Google `email_verified`; Microsoft personal accounts, or the
`xms_edov` claim); people can also link one in *Settings → Your account*. The authenticator code is
asked for after either. Step-by-step: [`docs/hosting/oracle-coolify.md`](hosting/oracle-coolify.md).

Without `ARGUS_OWNER_EMAIL` (and without public sign-up) the sign-in page keeps offering API keys
and single sign-on, as before.

### The owner console (`/owner`)

Your own control panel for the server: health, payments, email, plans, data-source keys,
security and the activity log, changed from the browser instead of configuration files.

Sign in with the owner's account, open the account menu (your name, top right) and choose **Owner
console**. No second sign-in: your account's password and authenticator protect it, and changing a
setting asks for a fresh code. The console is hidden from everyone else: `/owner` sends anyone who did
not open it from that menu to the home page, `/admin` always does, and `/api/owner/...` answers 404.

Everything in the sections below (Stripe keys and prices, email server, sign-ups and trials,
data-source keys, plan allowances) can be set in the console instead; console values win over these
settings and apply at once. The server needs an encryption key to store secrets (Helm creates one;
otherwise set `ARGUS_ENCRYPTION_KEY`).

### Charging for Argus on your own server

`ARGUS_HOSTED_PLANS=true` (owner console: *Charge for Argus on this server*) turns a self-hosted Argus
into a service: each workspace made by sign-up chooses a plan (a free trial of `ARGUS_TRIAL_DAYS`, or
Personal, Professional, Business through Stripe), and new accounts give their details (personal or
business, with the business's name and address). Prices shown come from Stripe, or from the owner
console's Plans table (`ARGUS_PRICE_CURRENCY`). The owner's workspaces and ones created by an
administrator are never charged. The owner sees customers, revenue and credits on the **Business**
page, and the legal documents are published at `/legal/...`. Step by step:
`docs/hosting/oracle-coolify.md`.

Scheduled work (monitors' scans; account, person, breach, fingerprint and brand watches; scheduled reports)
runs only for workspaces whose plan is live, includes monitoring (the trial, Professional and Business),
and isn't closing. When a trial or plan ends, or a workspace moves to Personal, its schedules are kept but
don't run, and they start again as soon as a plan allows them.

#### Payments with Stripe

1. In the Stripe dashboard, create a product for each plan with a **recurring** price (Personal,
   Professional, and Business per seat).
2. Add a webhook endpoint `https://argus.example.com/api/billing/webhook` for the events
   `checkout.session.completed`, `checkout.session.async_payment_succeeded`,
   `customer.subscription.created`, `customer.subscription.updated`,
   `customer.subscription.deleted`, and for refunds and disputes `charge.refunded`,
   `charge.dispute.created` and `charge.dispute.closed`.
3. Turn on the **customer portal** (Settings → Billing → Customer portal) so customers can update
   their card, see invoices, change plan and cancel.
4. In Stripe's settings, turn on its customer emails (receipts, failed payments, renewals): Argus
   doesn't send billing emails itself.
5. Set (or enter in the owner console, under Payments):
   * `ARGUS_STRIPE_SECRET_KEY=sk_live_...` (Helm: `secrets.stripeSecretKey`);
   * `ARGUS_STRIPE_WEBHOOK_SECRET=whsec_...` (Helm: `secrets.stripeWebhookSecret`);
   * `ARGUS_STRIPE_PRICE_PERSONAL`, `ARGUS_STRIPE_PRICE_PROFESSIONAL`: the plans' recurring price ids
     (a plan with no price isn't offered);
   * `ARGUS_STRIPE_PRICE_BUSINESS`: the Business plan's price id. Make it a recurring price
     **per seat** (Stripe "per unit"), and in the customer portal settings allow customers to
     change the quantity, so owners can add and remove seats;
   * `ARGUS_STRIPE_PRICE_BUSINESS_SETUP` (optional): a **one-off** price charged once, with the
     first Business payment.

#### Tax (VAT and sales tax)

With `ARGUS_STRIPE_TAX=true` (owner console: Payments → *Collect tax with Stripe Tax*; Helm
`config.stripeTax`), Stripe works out the tax on each payment from the customer's billing address:

1. In Stripe, turn on **Stripe Tax** (Settings → Tax), set your business's address and add a
   **registration** for each place you must collect tax (for example UK VAT). Stripe charges a
   fee per transaction for this.
2. Give each plan's price a **tax behaviour**: *exclusive* (tax added on top: Argus shows "plus
   tax") or *inclusive* (tax included in the price: "tax included"). Software is usually tax code
   `txcd_10103001` (SaaS, business use).
3. Turn the setting on. Checkout then asks for the billing address and lets businesses enter a
   VAT or tax number (reverse charge where it applies). A business that gave its address and VAT
   number in Argus starts with them filled in.

Subscriptions that started before tax was turned on keep their old settings: turn on automatic tax
for them in the Stripe dashboard if they need it.

Try it first with test keys (`sk_test_...`) and Stripe's test cards. Card details never reach
Argus: customers pay on Stripe's own pages.

#### Customers' data: export and closing

Every workspace administrator can download everything in the workspace (Settings → *Your data*). The
customer who pays for a workspace can close it there: its subscription is cancelled at once, it
becomes read-only, and after `ARGUS_CLOSURE_GRACE_DAYS` (default 14; owner console: Accounts and
trials) a background job deletes everything in it, and the accounts of people in no other workspace.
Kept: the audit log (its hash chain must stay whole), the AI usage records and the billing account
with its payments (tax law). The legal documents promise that deleted data leaves your backups within
35 days: keep backups for no longer than that (`ARGUS_BACKUP_KEEP`, or your database's point-in-time
recovery window).

#### Email Argus sends

With an SMTP server set (`ARGUS_SMTP_HOST` and friends, as for notifications), Argus emails sign-in
codes and links, invitations, and alerts to the owner. On a server that charges for Argus it also
emails customers (`ARGUS_CUSTOMER_EMAILS`, on by default; owner console: Email): a **welcome** when
someone finishes setting up their account, a **reminder 3 days before** their free trial ends, and a
**note when it has ended** without a plan. Each is sent once. Set `ARGUS_SUPPORT_EMAIL` (owner console:
Email → Support address): Argus's emails then name it and replies go to it (`Reply-To`). `ARGUS_ACCOUNT_EMAIL_FROM` sets the sender (default
`ARGUS_SMTP_FROM`), e.g. `Argus <hello@example.com>`: set up SPF and DKIM for its domain so emails
aren't marked as spam. `ARGUS_PUBLIC_URL` must be the server's public address: links in emails use it.

#### The status page (`/status`)

On a server that charges for Argus or shows its home page, `/status` (and `/api/status` as JSON) tells
customers whether Argus is working: the website and API, scans and monitoring, sign-in emails and payments
(each shown only when this server uses it), checked live and cached for 15 seconds. When something goes
wrong, post an incident from the owner console (**Status page**: title, how bad, what it affects, a first
message), add updates as you go, and resolve it. Open incidents also show as a banner inside Argus;
resolved ones stay listed for 30 days. The page shows no versions, hosts or errors.

A page on the same server can't say the server is down. Point an external uptime monitor (for example
UptimeRobot, Better Stack or Pingdom) at `/healthz` and, if you like, give customers its public status page
too.

**Removed in 1.139.0:** the account service for the desktop app (`ARGUS_ACCOUNT_SERVICE_ENABLED`,
licences, `ARGUS_ACCOUNT_SIGNUP_ENABLED`, `ARGUS_LICENCE_OFFLINE_DAYS`, `ARGUS_STRIPE_PRICE_BYOK`,
`ARGUS_STRIPE_CREDIT_PACKS`, `ARGUS_BILLING_RETURN_URL`, `ARGUS_ACCOUNT_EMAILS_ENABLED`). They are
ignored if still set. Keep `ARGUS_LICENCE_SIGNING_KEY` only on a server without `ARGUS_ENCRYPTION_KEY`
whose owner console secrets were saved with it.

### Maps

* `ARGUS_MAP_TILE_URL` (default OpenStreetMap's tile server): map images. The **server** fetches
  them and serves them to the browser, caching 2,000 tiles per replica. For heavy use, point it at
  your own tile server or a commercial provider, as the OpenStreetMap tile policy asks. Set it to
  `""` to draw maps without a background.
* `ARGUS_MAP_ATTRIBUTION`: the credit shown on maps (keep the provider's required attribution).
* `ARGUS_GEOCODER_URL` (default OpenStreetMap's Nominatim): address look-up, used only when an
  investigator presses **Find on map**, at most once a second. Point it at your own Nominatim to
  keep addresses in-house, or set it to `""` to switch look-ups off.

### Investigator safety (Tor, VPN, proxy routes)

The people being investigated can see every request in their logs. Routes send captures and
scans through Tor, a VPN or a proxy instead. A route is any **HTTP CONNECT proxy**:

```bash
ARGUS_EGRESS_ROUTES='[
  {"name": "tor", "kind": "tor", "url": "http://127.0.0.1:9080", "description": "Tor"},
  {"name": "vpn-de", "url": "http://user:pass@de.vpn.example:3128", "anonymous": true}
]'
```

* **Tor**: run Tor next to Argus with `HTTPTunnelPort 9080` in its `torrc` (Tor 0.3.2 or newer),
  for example as a sidecar container. Tor routes are anonymous by default, and host names are
  passed to Tor unresolved.
* **VPN or proxy** (`kind` `proxy`, the default): set `"anonymous": true` only if whoever runs it
  is trusted not to reveal who uses it.
* Route URLs may carry credentials: keep the variable in a secret. In Kubernetes set
  `secrets.egressRoutes`; if the route runs in the cluster, allow it under
  `networkPolicy.internalEgress`.
* `ARGUS_EGRESS_CHECK_URL` (default `https://check.torproject.org/api/ip`) is the IP-echo service
  the route test asks. Any service that answers with the caller's address, as JSON (`IP`, `ip`
  or `origin`) or plain text, works.
* Routes carry web traffic. DNS lookups by scan modules still use the server's normal resolver:
  the subject's name servers see the **resolver's** address. Point the server at a shared public
  resolver (not one running on the server itself) so that address says nothing about you.

### Remediation

Remediation needs no setup. Its clock (overdue alerts, expiring risk acceptances) runs on every
replica alongside the monitor scheduler (`config.monitorsEnabled`). Each overdue task is claimed
once across replicas. Closed tasks are kept for two years of metrics, then deleted.

### Client reports

Reports need no setup: the image includes the fonts, and every report's fingerprint is
recorded in the database.

* Set `publicUrl` so the verification address printed in each report is the one clients can
  reach.
* `GET /api/reports/verify/<sha256>` is intentionally reachable **without signing in**, so
  recipients can check a report. It only answers for the exact file and is rate-limited. If
  Argus sits behind a VPN-only ingress, either expose this path publicly or verify reports for
  clients on request.

### Monitoring

```bash
helm upgrade argus deploy/helm/argus -n argus --reuse-values \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.labels.release=kube-prometheus-stack \
  --set metrics.prometheusRule.enabled=true \
  --set metrics.grafanaDashboard.enabled=true
```

* Every pod serves Prometheus metrics at `/metrics` (port 8000). Without the Prometheus Operator,
  pods carry `prometheus.io/scrape` annotations instead.
* `secrets.metricsToken` makes `/metrics` require a bearer token; the ServiceMonitor sends it.
* Logs are JSON by default in the chart (`config.logFormat`), one object per line with
  `request_id`, `investigation_id` and `instance` — ship them with your usual collector.
* Alert rules: `files/alerts.yaml` in the chart (unit tests: `files/alerts.test.yaml`).
  Dashboard: `files/argus-dashboard.json`, generated by `deploy/observability/build_dashboard.py`.
* **Traces (1.205.0)**: OpenTelemetry over OTLP/HTTP, off by default. One trace follows a request through the
  job it queues, the worker that runs it, the scan, each module, outside call and database statement.

  ```bash
  helm upgrade argus deploy/helm/argus -n argus --reuse-values \
    --set tracing.enabled=true \
    --set tracing.endpoint=http://otel-collector.observability:4318 \
    --set-json 'networkPolicy.internalEgress=[{"cidr":"10.96.0.0/12","port":4318}]'
  ```

  Settings: `ARGUS_TRACING_ENABLED`, `ARGUS_TRACING_ENDPOINT` (the collector's base address; without it
  `OTEL_EXPORTER_OTLP_ENDPOINT`), `ARGUS_TRACING_SAMPLE_RATIO` (default `0.1`; use `--set-json` with Helm, as
  `--set` passes `0.25` as a string) and `ARGUS_TRACING_SERVICE_NAME` (default `argus`). A caller's
  `traceparent` is followed, sampled or not. Spans hold route templates, ids, module names, entity types,
  counts, outcomes and error types, never targets, URLs, hosts, query strings, parameters or error messages;
  FastAPI's own telemetry, which records full paths, is turned off. The Docker image includes the SDK and
  exporter; a source install needs `pip install ".[otel]"`. JSON logs gain `trace_id` and `span_id`, and the
  Overview has a **Tracing** health line that warns when the collector refuses traces. A collector inside the
  cluster is in a private range, which the network policy blocks: add it to `networkPolicy.internalEgress`.

**Person search corrections (2.1.1).** Nothing to configure, and no migration. Shortly after the first start, "Second
review needed" alerts that nobody in the workspace can act on are resolved with a note, and addresses suggested by
mistake no longer show in **People**.

**Clients on v2 (2.1.0).** Nothing to configure on the server, and no migration. Scripts using the official clients'
`investigations()` or `cases()` get v2's items: read `entities`/`links` instead of `nodes_count`/`edges_count`.

**Argus 2.0 (2.0.0; Helm chart 1.0.0).** No migration. Four features are on by default: the knowledge graph,
scans on workers, DNS history and the Argus Index (`ARGUS_KNOWLEDGE_GRAPH`, `ARGUS_SCANS_ON_WORKERS`,
`ARGUS_DNS_HISTORY`, `ARGUS_PAGE_INDEX`; set any to `false` to keep it off). Servers with `ARGUS_ROLE=api` need
`argus --worker` processes (Helm: `workers.enabled: true`), or scans wait in the queue. v1 routes that v2 replaces
send `Deprecation` (1 January 2027) and `Sunset` (1 January 2028) headers; set `ARGUS_API_V1_DEPRECATED` and
`ARGUS_API_V1_SUNSET` to other dates, or empty for none. Helm: the chart's `knowledgeGraph.enabled`,
`dnsHistory.enabled` and `pageIndex.enabled` default to `true`, and `workers.scans` (default `true`) applies with
or without worker pods. Run `argus --check-upgrade` on the 1.x you have first, and follow
[UPGRADING-2.0.md](UPGRADING-2.0.md).

**Getting ready for 2.0 (1.252.0).** Migration 0079 adds `api_keys.v1_used_at`. Run `argus --check-upgrade`
(or open the owner console's Overview) to see what Argus 2.0 changes on this installation, and read
[UPGRADING-2.0.md](UPGRADING-2.0.md) before upgrading.

**argus-remote (1.251.0).** Nothing to configure on the server. Operators and CI jobs can install the Python
client (`pip install ./clients/python`) for the `argus-remote` command; give each job its own API key with the least
role it needs, in `ARGUS_API_KEY` or a private key file.

**The TypeScript client (1.250.0).** Nothing to configure on the server. If a separate browser front end uses
Argus (`ARGUS_CORS_ORIGINS`), CORS now also allows `PUT`, `PATCH` and the headers the clients send, and exposes
`ETag`, `Retry-After` and the deprecation headers; credentials (cookies) stay off. The release's
`argus-client-X.Y.Z.tgz` is for your API users: verify it with `gh attestation verify` before installing.

**The API contract (1.249.0).** Migration 0078 adds `idempotency_keys` (a write's answer kept for 24 hours for safe
retries; encrypted like case data when encryption is on). Every JSON answer to a `GET` now carries an `ETag`; a
cache or proxy in front of Argus may use it, and nothing needs configuring. `ARGUS_API_V1_DEPRECATED` and
`ARGUS_API_V1_SUNSET` (dates) announce the end of v1 routes that v2 replaces. (From 2.0.0 they default to
1 January 2027 and 1 January 2028; set them empty for no headers.)

**Audit timestamps and signed release files (1.248.0).** Migration 0077 adds `audit_anchors`. To anchor the audit
log, set `ARGUS_AUDIT_TIMESTAMP_URL` to an RFC 3161 authority you trust (or leave it unset to use
`ARGUS_EVIDENCE_TIMESTAMP_URL`); without either, nothing changes and nothing is sent. Only the 32-byte hash of the
newest entry leaves the server, once a day (`ARGUS_AUDIT_TIMESTAMP_HOURS`, 0 = off). The authority's host must be
reachable from the scheduler process. Alert on `argus_audit_anchor_last_timestamp_seconds` growing older than two
days. Release files now come with `.sigstore.json` signature bundles; verify them before installing
(`docs/explained/98-supply-chain-security.md`).

**MISP and OpenCTI (1.247.0).** Migration 0076 adds `intel_matches`; it runs at start-up like the others. MISP and
OpenCTI connections are added by workspace administrators and need `ARGUS_ENCRYPTION_KEY` (their keys are sealed
like every integration's). A MISP or OpenCTI inside your network needs its host in
`ARGUS_INTEGRATION_ALLOWED_HOSTS`. The MISP key's user needs to search attributes, add events and add sightings;
the OpenCTI token needs read access. Nothing reaches either platform until someone looks a case up or sends it.

**Elastic and two-way tickets (1.246.0).** No migration. Elastic destinations need an API key with the
`create_doc` privilege on their index (and `auto_configure` if the data stream doesn't exist yet); an Elasticsearch
inside your network needs its host in `ARGUS_INTEGRATION_ALLOWED_HOSTS`, like the other integrations. **Sync status
back** is off on existing Jira and ServiceNow destinations until an administrator ticks it. With it on, the Jira
account also needs to browse issues and add comments, and the ServiceNow user to read and update incidents. The sync
runs on the scheduler every `ARGUS_TICKET_SYNC_MINUTES` (default 10; set 0 to turn it off server-wide) and only when
notifications are enabled.

**Plugin SDK (1.245.0).** No migration, and nothing changes if `ARGUS_PLUGINS` is empty. If you allowlist plugins,
**each now needs a manifest** (`manifest = argus.sdk.PluginManifest(version=..., hosts=(...))` on its collector
class) or it is refused at start-up, with the reason under Settings → Plugins and `GET /api/plugins`. Plugins now run
in a sandboxed child process: they no longer see Argus's settings or keys except those they list in
`requires_settings`, and may contact only their manifest's hosts. For the network sandbox the host must allow
unprivileged user namespaces (Docker's default seccomp profile usually doesn't; `--preflight` says so). Choose
`ARGUS_PLUGIN_NETWORK_ISOLATION=require` to refuse to run plugins without it, and name plugins you trust to run
inside the server in `ARGUS_PLUGINS_IN_PROCESS`. Plugins are installed into the image, so they need a custom image
built from Argus's.

**SAML single sign-on (1.244.0).** Nothing changes unless you turn it on; no migration. To use it, set
`ARGUS_PUBLIC_URL`, add Argus at your identity provider from `<public URL>/auth/saml/metadata` (ACS URL
`<public URL>/auth/saml/acs`, entity id `<public URL>/auth/saml/metadata`), have it send a persistent NameID, email,
name and groups, turn assertion encryption off, then set `ARGUS_SAML_METADATA_URL` (or `ARGUS_SAML_METADATA_XML`).
Roles and workspaces follow the existing `ARGUS_OIDC_*` rules. With Helm: `saml.enabled=true` and
`saml.metadataUrl`; the `sso.*` role settings now also render when only SAML is on. The image gains signxml and
lxml (hash-locked).

**Customer-managed keys (1.243.0).** Migration `0075` adds the `data_keys` table; on PostgreSQL it also changes
the encrypted text columns to `TEXT` (a quick catalogue change for `VARCHAR` to `TEXT`) and drops two unused indexes.
Field encryption stays off until you set `ARGUS_FIELD_ENCRYPTION=true` (Helm: `fieldEncryption.enabled`). Choose who
holds the key that wraps the field keys with `ARGUS_KMS_PROVIDER` and `ARGUS_KMS_KEY`:

- `aws`: a symmetric KMS key ARN. The servers' role needs `kms:Encrypt` and `kms:Decrypt` on it (EKS IRSA, ECS task
  role, EC2 instance profile, or `ARGUS_KMS_AWS_ACCESS_KEY_ID`/`_SECRET_ACCESS_KEY`).
- `gcp`: `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`; the identity needs
  `roles/cloudkms.cryptoKeyEncrypterDecrypter` (GKE workload identity, or a service account key file).
- `azure`: the key's URL (an RSA key); the identity needs wrap and unwrap (`Key Vault Crypto User`), as a managed or
  workload identity, or a tenant, client id and `ARGUS_KMS_AZURE_CLIENT_SECRET`.
- `vault`: `ARGUS_KMS_ENDPOINT` (Vault's address) and `ARGUS_KMS_KEY=<mount>/<key>`; a policy allowing
  `encrypt` and `decrypt` on that Transit key, with `ARGUS_KMS_VAULT_TOKEN`, a token file, or `ARGUS_KMS_VAULT_K8S_ROLE`.
- `local` (the default): a key derived from `ARGUS_ENCRYPTION_KEY`. It protects copied databases and backups, but the
  key then lives with Argus's settings; the production preflight warns.

The key service must be reachable from every server (allow it in `networkPolicy` egress if it is in a private
range). Existing data is encrypted in the background after the first start; the owner console shows the progress.
Keep the key-service key for as long as you keep backups: without it, nothing encrypted in them can be read. Destroying
a retired field key in the owner console makes backups taken while it was in use unreadable. With field encryption on,
partial-match searches on scan targets and entity values read and match after decrypting, which is slower on large
workspaces.

**Personal-data requests (1.242.0).** Migration `0074` adds the `data_requests` table (the person's identifiers
are encrypted at rest like case data, where that is on, and replaced by counts once a request is erased). Nothing to set. Consider
protecting **Erase a person's data for a personal-data request** in **Two-person approval**. Erasure doesn't reach
backups taken before it: they keep the data until your backup retention removes them, which your records of
processing should say.

**Need-to-know access (1.241.0).** Migration `0073` adds `cases.lawful_basis` and two tables, `case_policies` and
`case_access_grants` (the break-glass reason is encrypted at rest like case data, where that is on). Existing workspaces keep the lawful
basis optional, so nothing stops working on upgrade; new workspaces need one before a person is researched. Choose
the level in Settings → **Case access**. Break-glass into restricted cases is off; if you allow it, consider
protecting **Open a restricted case by break-glass** in **Two-person approval**, and make sure high alerts reach a
channel someone watches. Deletions inside a case on legal hold are now refused, including by API clients that
deleted notes or evidence from held cases before.

**Review (1.240.0).** No migration and nothing to set. The new **Review** page reads what already exists
(approvals, alerts, AI-planned steps); on phones it takes Exposure's place in the bottom bar, and Exposure is under
**More**.

**Languages and right to left (1.239.0).** No migration and nothing to set. The translations ship in the package
(`argus/web/locales/*.json`, served at `/static/locales/`); each analyst chooses a language in Settings, in their own
browser. A reverse proxy or CDN that caches `/static/` should treat the locale files like the other static files.

**The report studio (1.238.0).** Migration `0072` adds the `case_report_drafts` table; it runs at start-up as
usual. Nothing to set: exported HTML is signed with the existing report-signing key.

**Competing hypotheses (1.237.0).** Migration `0071` adds the `case_questions` table; it runs at start-up as usual.
Nothing to set.

**The case board (1.236.0).** Migration `0070` adds the `case_tasks` table; it runs at start-up as usual. Nothing
to set.

**Working together on a case (1.235.0).** Migration `0069` adds three tables (comments, notifications, who has a
case open) and an index on the audit log; it runs at start-up as usual. Each open case page keeps one request open
for up to 25 seconds (`GET /api/cases/{id}/live`), so a proxy or load balancer in front of Argus must allow a
response to take at least 30 seconds (most default to 60). With several servers, they hear about each other's
changes through PostgreSQL `NOTIFY`, as scans already do: nothing to set.

**Linked case views (1.234.0).** Nothing to set: an interface change only.

**The typed interface (1.233.0).** Nothing to set, and nothing new to install: the TypeScript interface is built
before release and ships inside the package (`argus/web/js/app/`). Only people changing `frontend/` need Node
(`cd frontend && npm ci && npm run build`). A Content Security Policy written for earlier versions needs no change.

**Reading every document (1.232.0).** Migration 0068 adds the `ai_batches` table. Nothing to set. Batches are
collected by the scheduler (the `ai-batches` loop, in whichever process holds the scheduler lease); with no scheduler
running, a batch is collected when someone opens it. Each document costs half its usual credits.

**Translating evidence (1.231.0).** Nothing to set. A translation is an AI request (10 credits by default,
`translate=` in `ARGUS_AI_CREDIT_PRICES`), allowed only where AI is on, within the workspace's AI budget and approval
rules. Up to 60,000 characters of a document are translated per request.

**AI planner (1.230.0).** Migration 0067 adds the `case_plans` table. Nothing to set. Planning is an AI request (10
credits by default, `plan=` in `ARGUS_AI_CREDIT_PRICES`). Each planned step runs as an ordinary playbook run when an
investigator runs it. To require a second administrator for planned steps that search a person or use a paid
source, protect "Run an AI-planned search on a person or with a paid source" under Two-person approval.

**AI controls per workspace (1.229.0).** Migration 0066 adds the `workspace_ai` table. AI is now opt-in per
workspace: workspaces that have already used the AI analyst keep it on; every other workspace, and every new one,
starts with it off until an administrator turns it on (Settings → Workspace → AI analyst). To keep the old
behaviour for workspaces that never chose, set `ARGUS_AI_DEFAULT=on` (or owner console → AI analyst). Workspaces can
set a monthly AI budget, and protect "Send case material to the AI analyst" under Two-person approval.

**Verifying AI drafts (1.228.0).** Nothing to set. The case material sent to Claude is now cached for 5
minutes (`ARGUS_ANALYST_CACHE`, or owner console → AI analyst): a second request on the same case within that time
reads it at a twentieth of the input price, and the first pays a quarter more. Set it to `1h` if teams brief,
draft and verify a case in one sitting, or `off`. Verifying a draft is a new AI request (10 credits by default,
`verify=` in `ARGUS_AI_CREDIT_PRICES`). Notes drafted by the AI analyst are no longer part of the material it
reads.

**Grounded writing (1.227.0).** Nothing to set. A case whose AI analyst notes have uncited sentences can't be
exported (case report or evidence bundle) until they are cited or removed. Notes saved before 1.227.0 aren't
marked as the AI's and aren't checked.

**Calibration per workspace (1.226.0).** Migration `0065` adds a small table. Nothing to set: with
`ARGUS_SCORING=v2`, each workspace's scores are adjusted to its own decisions once it has 30, by the scheduler every
six hours. Administrators can turn it off per workspace in Settings.

**Scoring quality (1.225.0).** Nothing to set. With `ARGUS_SCORING=v2`, candidates are called likely from 85
instead of 70; scores are unchanged. Check a deployment's decisions in the owner console (Data sources → Scoring
quality) or with `argus --scoring-check` on a file from `GET /api/v2/scoring/labelled`.

**Name rarity (1.224.0).** Optional. Add `names` to `ARGUS_REGISTERS` (Helm: `registers.enabled`): the scheduler
downloads the Census surname file (13 MB) once. For first names, save `names.zip` from
https://www.ssa.gov/oact/babynames/limits.html into a folder and set `ARGUS_NAME_FILES` (Helm:
`registers.nameFiles`); Argus never fetches it, as ssa.gov refuses automated requests. Each process holds the
counts in about 4 MB of memory. Only scoring v2 uses them.

**Scoring v2 (1.223.0).** Off by default. `ARGUS_SCORING=v2` (Helm: `scoring.version: v2`) switches the person
search to evidence-weighted scores with explanations. Open candidates are rescored when they are next shown, and
setting it back to `v1` restores the old scores the same way. Expect fewer "likely" verdicts from a shared town or
a very common name, and more from a known email address, phone number or picture.

**Subdomains when crt.sh is down (1.222.0).** Nothing is required. Cert Spotter asks servers in production to
use an account: create a free one at sslmate.com and set **Cert Spotter API key** in the owner console (or
`ARGUS_CERTSPOTTER_API_KEY`). With DNS history on (`ARGUS_DNS_HISTORY=true`), names earlier scans resolved also
fill in.

**Cost per search (1.221.0).** Migration 0064 adds the `search_costs` table; it runs on start as usual. Nothing to
configure. Scans finished before the upgrade aren't counted, so the first full comparison appears after two
periods (60 days with the default 30). Two new Prometheus series: `argus_search_outbound_requests` and
`argus_search_lookups_total`. A release whose run failed part-way can now be run again for the same tag.

**International names (1.220.0).** Nothing to configure. Expect slightly more sanctions matches to review than
before: nicknames ("Bob" for Robert) and names written with or without particles ("Al-", "van", "de la") now
match. Matches on very common names are labelled as such in the details panel.

**Gazetteer (1.219.0).** Built-in country and US state names need nothing. For towns, save GeoNames'
`cities1000.zip` and `admin1CodesASCII.txt` (https://download.geonames.org/export/dump/) by hand into a folder the
server can read. Set `ARGUS_GEONAMES_FILES` to it (Helm: `registers.geonamesFiles`, on a mounted volume) and add
`geonames` to `ARGUS_REGISTERS`. Argus never downloads these files, as GeoNames' robots.txt asks. Without them, the
import fails with instructions in Owner console → Data sources → Register copies. Plan about 0.55 GB in the
database and two minutes for the first import. To update, replace the files; the next pass imports them.

**Register copies (1.218.0).** Off by default; `ARGUS_REGISTERS=gleif,companies_house,psc,sec` (Helm:
`registers.enabled`) turns on the ones you list. Plan the database for them: about 3 GB for `gleif`, 5 GB for
`companies_house` and 10 GB for `psc`, indexes included, and the same again in temporary space while a file is
compared (PostgreSQL's autovacuum reclaims it). The process holding the scheduler lease downloads the files
(`goldencopy.gleif.org`, `download.companieshouse.gov.uk`, `www.sec.gov`) into `ARGUS_REGISTER_DOWNLOAD_DIR` (the
temp folder by default; the largest, PSC, is 2.7 GB zipped) and imports them: the first full import of all four
takes about an hour. `sec` needs `ARGUS_SEC_USER_AGENT`. Offline installs put the publishers' files in
`ARGUS_REGISTER_FILES` (`*lei2*.csv.zip`, `*-rr-*.csv.zip`, `BasicCompanyData*.zip`,
`persons-with-significant-control-snapshot-*.zip`, `company_tickers*.json`). Migration 0063 adds the three tables.

**More sanctions lists (1.217.0).** On by default, like the US, UK and UN lists. The server now also downloads,
once a day, from `webgate.ec.europa.eu` (EU), `www.international.gc.ca` (Canada), `www.sesam.search.admin.ch`
(Switzerland, about 50 MB) and `www.dfat.gov.au` (Australia): allow those hosts through an egress proxy or
firewall, or set a list's URL to "" to turn it off. Reading all seven peaks at about 130 MB of memory in each process
that screens. Offline installs: add `eu-sanctions.xml`, `sema-lmes.xml`, `swiss-sanctions.xml` and
`regulation8_consolidated.xlsx` to the `ARGUS_SANCTIONS_FILE` folder; a missing file turns that list off. No
migration.

**Argus Index (1.216.0).** On by default from 2.0.0 (off before); `ARGUS_PAGE_INDEX=false` (Helm: `pageIndex.enabled`) turns it off. The
process holding the scheduler lease reads each capture's text once, 25 at a time, starting with every capture made
before it was turned on, so the first pass on a large evidence store takes a while (and reads evidence from object
storage, if you use it). Migration 0062 adds `index_pages`, which holds a second, encrypted copy of each page's text
(up to 500,000 characters), and `index_terms`, about one row per distinct word per page: plan for the database to
grow by roughly the size of the captured text again. Nothing new is fetched from the internet.

**DNS history (1.215.0).** On by default from 2.0.0 (off before); `ARGUS_DNS_HISTORY=false` (Helm: `dnsHistory.enabled`) turns it off.
Every process that runs scans (`all` and `worker` roles) buffers the DNS answers it sees and writes them every five
seconds, and once more on a clean stop; an answer seen in the last few seconds before a crash is lost, which only
moves its "last seen". Nothing new is sent over the network. Migration 0061 adds the `dns_history` table, about
one row per (scan, name, type, value): a large DNS reconnaissance scan adds a few thousand. A scan's rows go with
the scan; answers seen by brand-watch triage are kept `ARGUS_DNS_HISTORY_KEEP_DAYS` (365) after they were last
seen.

**Certificate Transparency follower (1.214.0).** Off by default; `ARGUS_CT_FOLLOWER=true` (Helm:
`ctFollower.enabled`) turns it on. It runs on the process holding the scheduler lease, with brand watch, and reads
every new certificate from every CT log. In December 2026 that was about 2,400 a second, several MB/s, mostly
from RFC 6962 logs' JSON. Allow outbound HTTPS to the logs, which are listed in Chrome's log list, and to
`www.gstatic.com` for the list (`ARGUS_CT_LOG_LIST_URL`, `''` to use only the list Argus ships with).
`ARGUS_CT_CONTACT` adds a contact (an email or URL) to the User-Agent: some logs slow down readers that give
none. `ARGUS_CT_LOGS` limits reading to the logs named, but logs left out count as not read: a crt.sh outage then
leaves a gap again unless every operator but one is still read. On first start the follower begins at each log's
current end; it never downloads a log's history. Migration 0060 adds three tables; matches are kept 30 days. Watch
the Overview's **Certificate Transparency** line, or `argus_ct_lag_seconds`.

**Change feed (1.213.0).** No new setting. Migration 0059 adds an index to `kg_claims`; on a large graph in
PostgreSQL it takes a moment to build, during which writes to the table wait. With this release the knowledge graph
is complete as planned. Before relying on it, rehearse the backfill on a copy of production (see "Knowledge graph
backfill (1.209.0)" below).

**Queries across all scans (1.212.0).** No new setting or migration. A query across all scans runs on the API
server that receives it: it reads the graph in batches, so a broad query reading tens of thousands of entities
takes a few seconds of database and CPU time. Each query reads for at most 20 seconds and loads at most 20,000
entities.

**Matching (1.211.0).** No new setting. Migration 0058 adds a column to `kg_entities` and two tables
(`kg_merges`, `kg_reviews`). On SQLite the column is added by rebuilding `kg_entities`, which takes a moment
on a large graph. Review items for scans already in the graph appear as their entities are opened. To make them all at once,
run the backfill again (Owner console → Background work → Knowledge graph). It now looks for contradictions in
every scan it checks.

**Across cases (1.210.0).** No new setting. Migration 0057 adds `case_scans`, which records which scans are in
which cases. Each server fills it from existing cases the first time someone looks something up in the knowledge
graph, which needs the case vault open (as it is for reading the cases). This takes a moment on a workspace with
many cases.

**Knowledge graph backfill (1.209.0).** No new setting. To add the scans from before the graph was turned on,
first rehearse on a copy of the production database (a restored backup) with the production
`ARGUS_ENCRYPTION_KEY`: `argus --knowledge-backfill` against the copy must end with "Every completed scan is
complete" (exit 0). Then turn the graph on in production and press **Add N scans and check the rest** under Owner console →
Background work → Knowledge graph. `argus --knowledge-backfill --check-only` checks the live graph at any time
without changing it.

**Knowledge graph (1.208.0; on by default from 2.0.0).** `ARGUS_KNOWLEDGE_GRAPH` (Helm: `knowledgeGraph.enabled`)
adds every finished scan to its workspace's knowledge graph, by a background job that any worker runs. It needs
no other setting. Set `ARGUS_ENCRYPTION_KEY` so each workspace's lookup key is sealed (without one, the key is
kept unsealed until one is set, and sealed then). Scans from before it was turned on are added by a later
release's backfill.

**Python 3.12 or newer (1.207.0).** A source install (`pip install .`) needs Python 3.12, 3.13 or 3.14. The
Docker image and Helm chart already run 3.12, so nothing changes for them.

**Evidence in object storage (1.206.0).** Captured pages and uploaded files can go to an S3-compatible bucket
instead of the database: `ARGUS_EVIDENCE_STORE=s3` with `ARGUS_S3_ENDPOINT`, `ARGUS_S3_BUCKET`,
`ARGUS_S3_REGION` (default `us-east-1`), `ARGUS_S3_ACCESS_KEY_ID`, `ARGUS_S3_SECRET_ACCESS_KEY`,
`ARGUS_S3_PATH_STYLE` (default `true`; `false` for AWS virtual-hosted addressing) and `ARGUS_S3_PREFIX`.
`ARGUS_ENCRYPTION_KEY` is required: files are sealed with it before upload. The key needs PutObject, GetObject,
DeleteObject and ListBucket on the bucket. Existing files stay in the database until the owner moves them
(Owner console → Background work → Evidence storage); to go back, set `ARGUS_EVIDENCE_STORE=database`, keep the
`ARGUS_S3_*` settings, and move them back. Back the bucket up with versioning or replication: SQLite backups
hold the database only. The case vault can't be used while evidence is in a bucket.

With Helm:

```bash
helm upgrade argus deploy/helm/argus -n argus --reuse-values \
  --set evidenceStorage.type=s3 \
  --set evidenceStorage.s3.endpoint=https://s3.eu-west-2.amazonaws.com \
  --set evidenceStorage.s3.bucket=argus-evidence \
  --set evidenceStorage.s3.region=eu-west-2 \
  --set evidenceStorage.s3.pathStyle=false \
  --set secrets.s3AccessKeyId=AKIA... \
  --set secrets.s3SecretAccessKey=...
```

A MinIO inside the cluster is in a private range: add it to `networkPolicy.internalEgress` (port 9000).

---

## 2. Clustered with Docker Compose

```bash
cp deploy/compose/.env.example deploy/compose/.env    # set POSTGRES_PASSWORD and ARGUS_BOOTSTRAP_ADMIN_KEY
docker compose -f deploy/compose/cluster.yml up -d --build
```

Starts PostgreSQL, a one-off `argus --migrate` job, two Argus replicas and an nginx load balancer
on port 8000 (round-robin — no sticky sessions needed).

Add monitoring with the observability overlay (set `GRAFANA_ADMIN_PASSWORD` in `.env`):

```bash
docker compose -f deploy/compose/cluster.yml -f deploy/compose/observability.yml up -d
```

Grafana on http://localhost:3000 opens on the *Argus OSINT* dashboard; Prometheus on
http://localhost:9090 shows targets, rules and alerts.

---

## 3. How several replicas work together

Replicas share nothing but PostgreSQL:

| Problem with several replicas | Solution |
|---|---|
| A scan runs in one pod; others must know it is alive | The owner records itself and refreshes a **heartbeat** about once a second |
| A pod crashes mid-scan | Every pod runs a **janitor**: scans without a heartbeat for `ARGUS_SCAN_STALE_SECONDS` (default 120) are marked failed. A pod that was only frozen is **fenced**: it stops the scan on its next heartbeat |
| A pod restarts | It fails only *its own* earlier scans — never other pods' live scans |
| "Cancel" lands on the wrong pod | It sets a flag in the database; the owner sees it on its next heartbeat |
| The browser's WebSocket lands on the wrong pod | That pod **tails the database**, streaming new findings as the owner checkpoints them |
| WebSocket tickets issued by one pod | Stored (hashed) in the database; redeemed atomically, once, anywhere |
| Every pod runs the monitor scheduler | Each due monitor is **claimed** with a conditional UPDATE: exactly one pod starts it |
| Two pods append to the tamper-evident audit log | A transaction-scoped **advisory lock** keeps the hash chain linear |
| Two pods start at once and migrate | An **advisory lock** serialises migrations |
| The concurrent-scan cap | Counted across the cluster (live heartbeats), not per pod |
| Background work asked for on one pod (1.201.0) | It is a **job** in the `jobs` table. A worker claims it with a lease (`FOR UPDATE SKIP LOCKED`), renews the lease while it runs, and gives it back if it is stopped; a job whose worker vanishes is queued again for another |

**Roles (1.201.0).** `ARGUS_ROLE` says what a process does:

* `all` (the default): the website, the API, the scheduled background checks, and a worker for queued jobs.
  One process is a complete server, as before.
* `api`: everything except the worker. Use it when separate worker processes run the jobs.
* `worker`: queued jobs only (no website, no scheduled checks). Start it with `argus --worker`; it stops on
  SIGTERM, finishing or giving back the jobs it is running. Separate workers need PostgreSQL.

`ARGUS_WORKER_CONCURRENCY` (default 4) is how many jobs one worker runs at once. **Owner console → Background
work** shows the jobs waiting, running and failed, and every worker. The Overview's health checks warn when jobs
wait with no worker running.

**Scans on workers (1.202.0; on by default from 2.0.0).** With `ARGUS_SCANS_ON_WORKERS=true`, starting a scan
queues it for a worker instead of running it in the web server (a single `all` server is its own worker). A worker that is shutting down hands its scans over at once: what they
found is saved and they wait for the next worker. A worker that crashes loses its lease, and another worker
takes the scan. Either way the next worker carries on from where the scan got to, keeping what it found and
skipping what it had finished with; the browser's live view follows it. The scans of playbooks and known-details
searches still run in the web server that started them. A queued scan counts towards
`ARGUS_MAX_CONCURRENT_SCANS` only once a worker starts it: how many run at once is the number of workers ×
`ARGUS_WORKER_CONCURRENCY`.

With Helm, `workers.enabled: true` adds a worker Deployment (`workers.replicas`, `workers.concurrency`,
`workers.resources`). The API pods then run with `ARGUS_ROLE=api` and, with `workers.scans: true` (the default),
every scan runs on the workers.

**Scheduled checks on one process (1.203.0).** The scheduled background checks (monitors, scheduled reports,
alerts, retention, the source check and the rest) run on one process at a time. The processes that may run them
(`all`, `api` and the new `scheduler` role) elect a leader through a lease in the database: the leader renews it
every 10 seconds; the others stand by and take over within about half a minute if it stops renewing (at once if
it shuts down cleanly). A leader that finds its lease taken stops its checks straight away. On SQLite the one
server is always the leader.

* `ARGUS_ROLE=scheduler`, started with `argus --scheduler`: the scheduled checks only, no website and no jobs.
  Run two for a standby.
* `ARGUS_SCHEDULED_CHECKS` (default `true`): set it to `false` on the web servers when `argus --scheduler`
  processes run the checks, so the web servers never do.

**Owner console → Background work → Scheduled checks** shows which server runs them and since when; the
Overview's health checks report "Running on <server>" or an error when no server holds the lease. With Helm,
`scheduler.enabled: true` adds a scheduler Deployment (`scheduler.replicas`, default 2) and sets
`ARGUS_SCHEDULED_CHECKS=false` on the web pods.

**Pushed signals (1.204.0).** On PostgreSQL the servers tell each other about their work at once with
`LISTEN`/`NOTIFY`: new jobs wake idle workers, Stop and scan cancels take effect at once, a browser following a
scan on another server gets each checkpoint, and owner console settings apply everywhere. Each process keeps
one connection of its pool listening. Nothing to configure, but behind PgBouncer in **transaction** mode
`LISTEN` doesn't hold: use a direct connection or a session-mode pool, or signals may not arrive and everything
falls back to looking every few seconds. The Overview's **Updates between servers** line warns while the
listening connection is down.

Per-key rate limits are enforced per pod: scan launches (`ARGUS_SCANS_PER_MINUTE`) and API
requests (`ARGUS_API_REQUESTS_PER_MINUTE`, `config.apiRequestsPerMinute`). The effective limit is
therefore that value × replicas.

---

## 4. Security notes

* **Egress**: OSINT needs the internet, but a scanner that can reach the cluster's own network is an
  SSRF risk. Argus already refuses private destinations in code; the NetworkPolicy adds a second,
  independent layer: egress to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`
  (cloud metadata) and `100.64.0.0/10` is blocked, except DNS and the database.
* **Secrets** live only in Kubernetes Secrets (or your own), never in values files committed to Git.
* Put Argus behind TLS (Ingress with a certificate) — API keys travel in an `Authorization` header.
* Set `config.corsOrigins` only if another web app must call the API from a browser.
* **Trusted proxies**: Argus reads the client address from `X-Forwarded-For` only when the connection
  comes from a trusted proxy. Set `config.trustedProxies` to your ingress controller's subnet (the
  default covers the private ranges). With Docker, set `FORWARDED_ALLOW_IPS`. Never use `*`: it lets
  anyone forge their address past allow-lists, rate limits and lockouts.
* **Production mode**: the chart sets `config.environment: production`, so a pod with an unsafe
  configuration fails to start and its log names the fix. Run `argus --preflight` in a pod to check
  first.
* **Request size**: bodies over `ARGUS_MAX_REQUEST_KB` (4 MB) are refused. Keep the ingress body limit
  at least as large as `ARGUS_EVIDENCE_MAX_UPLOAD_MB` + 1 MB so evidence uploads get through.
