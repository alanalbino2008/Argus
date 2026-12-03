# 138. One edition: Argus is a server

Until 1.137.0 Argus came in two editions:

* **the server**: one Argus that a team, or paying customers, reach in their browser;
* **Argus Personal**: a desktop app on the investigator's own computer, unlocked by an Argus account.

From 1.138.0 there is only the server. Running one product is simpler to secure, test and support, and
the hosted service (sign-up, plans, Stripe, credits) now covers what Personal was for: one person
paying for their own Argus.

## What was removed

* **The desktop app**: the installers for Windows and macOS, the build workflow, and `argus --personal`.
* **The licence on each computer**: signing in to Argus Personal, the licence check before every
  request, working offline, and read-only mode when a subscription lapsed.
* **Keys saved on the computer**: Personal's *Your own API keys*. A server's keys are set in the owner
  console (Data sources and AI analyst) or its configuration, as before.
* **Lookups and AI through Argus Connect** from a desktop copy. Premium sources and the AI analyst use
  the server's own keys. On a server that charges for Argus, AI requests use the workspace's credits
  (see [136](136-ai-model-and-billing.md)).
* **Backups set up from Settings**, and restoring from the browser. Both were for the desktop app. A
  server sets backups in its configuration (`ARGUS_BACKUP_DIR`, `ARGUS_BACKUP_PASSWORD`) and restores
  with `argus backup restore`. Settings still shows how backups are doing, backs up now, tests a restore
  and checks a backup file.
* **The owner console's Desktop app tab**: the newest installer version and its download page.
* **`argus --generate-licence-keys`.**

## What stays

Everything on a server works as before: cases, evidence, monitoring, reports, workspaces, sign-in with
Argus accounts, single sign-on, hosted plans and billing.

The account service is still in this version: the part of a server that sold desktop licences, Argus
Connect lookups and team plans. It goes in 1.139.0, and its back office (payment emails, legal pages, the
Business dashboard) moves onto hosted billing.

## Upgrading

Nothing to do. Settings that only the desktop app used are ignored if they are still set:
`ARGUS_EDITION`, `ARGUS_ACCOUNT_SERVER_URL`, `ARGUS_LICENCE_PUBLIC_KEY`, `ARGUS_DESKTOP_LATEST_VERSION` and
`ARGUS_DESKTOP_DOWNLOAD_URL`. Values saved for them in the owner console are ignored too.

The browser used for evidence screenshots in CI is now fetched with `tools/fetch_browser.py`.
