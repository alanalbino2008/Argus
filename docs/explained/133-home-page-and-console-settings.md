# A public home page, and every setting in the owner console

## The home page

When anyone can sign up (or plans are charged), `/` shows visitors who aren't signed in a home page:

- what Argus does (eight areas: the graph, people and companies, infrastructure, brand protection,
  monitoring, cases and reports, the AI analyst, accountability);
- how it works, in three steps;
- prices, read live from the plans (and Stripe, when prices are set there), with the free trial;
- questions people ask; Sign in and Get started.

Signed-in people, any link with a query (`/?signin`, `/?signup=1`, `/?setup`, returns from Stripe or
Google) and private servers (sign-up closed, nothing charged) get the app as before. The page loads no
third-party scripts, fonts or trackers, works in light and dark, and on phones.

Owner console → Accounts and trials: **Public home page** (on or off) and **Home page headline**.
`GET /api/pricing` is the public data behind it (plans, prices, whether sign-up is open); it holds
nothing secret and is cached for a minute.

## Settings in the owner console, not environment variables

Everything an owner configures after the server starts now lives in the owner console: email, sign-up,
Google and Microsoft, Stripe, plans and prices, the home page, legal details, alerts, and the API keys
of every data source (now also Shodan, VirusTotal, Censys, Cert Spotter, HackerTarget, OpenCelliD and
the breach, dark-web and paste providers). The Coolify compose file keeps only what is needed to
start: database, public address, encryption key, owner email, admin key and metrics token.

How secrets are kept:

- encrypted with `ARGUS_ENCRYPTION_KEY` (in the deployment, not the database), so a copy of the
  database alone doesn't reveal them;
- never sent back to the browser: only "set" and the last four characters;
- changed only by the owner, with a fresh authenticator code; every change is audited;
- applied at once on every server of the deployment (within 30 seconds), no restart. A data source's
  key is used from the next scan.

Environment variables still work, for those who prefer them; a value saved in the console wins, and
clearing it goes back to the environment's.

## Simpler Settings (1.134.0)

Settings is grouped into pages, shown one at a time from the side list: **Your account** (profile,
password, authenticator, sign-in methods, sessions, appearance), **Plan and billing**, **Workspace**
(people, safety, approvals, branding, usage), **Data and evidence** (backups, vault, retention,
integrity, verifying a report) and **Access and integrations** (API keys, SCIM, network routes, audit
log, plugins). Each person sees only the groups and sections their role allows. *Find a setting*
searches all of them at once.

The owner console shows only what applies to the server: the desktop app's settings (its installer,
bring-your-own-keys, credit packs, licences) appear only where Argus Personal's account service runs.
