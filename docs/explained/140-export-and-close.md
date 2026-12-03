# 140. Customers take their data away, and close their workspace

Under UK and EU data protection law, the people whose data a service holds can have a copy of it
and have it deleted. Before 1.140.0 only the server's administrator could delete a workspace, and
only an empty one. Now customers do both themselves, in **Settings → Your data**.

## Download everything

Any administrator of a workspace can download it, whatever its plan, even after the plan has ended
or while it's closing. The zip holds:

* `data/<kind>.jsonl`: one record per line, as JSON, for every kind of record the workspace has
  (cases, scans and their findings, evidence records, monitors, alerts, watches, reports, notes, its
  audit log, ...). Encrypted fields are decrypted: it is readable without Argus.
* `evidence/<capture>/<file>`: the evidence files themselves.
* `members.json`, `manifest.json` (counts, the Argus version, when), and a `README.txt`.

Left out: API keys, notification and audit-stream settings (they hold webhook secrets and tokens),
and sealed secrets. Hashes that prove integrity (the audit and custody chains) are kept.

## Closing a workspace

Only the customer who pays for the workspace can close it, by typing its name. Then:

1. its Stripe subscription is cancelled at once (no more charges, no refund for the rest of the
   period), and its billing account is marked cancelled;
2. the workspace is **read-only**: every change answers `409` (`X-Argus-Plan: closing`), while
   reading, exporting and deleting still work;
3. after `ARGUS_CLOSURE_GRACE_DAYS` (14 by default) a background job, on one replica at a time,
   deletes everything in it, the workspace itself, and the accounts of people in it who are in no
   other workspace (never the owner or a platform administrator).

Until then the customer can **reopen** it. It then needs a plan again, as its subscription was
cancelled. A workspace with a case on **legal hold** can't be closed until the hold is released.

### What is kept

* **The audit log.** It is hash-chained: removing a workspace's entries would break the proof that
  nothing in it was changed. The deletion itself is recorded (`workspace.deleted`).
* **AI usage records** (model, tokens, cost, credits): the server's own accounts.
* **The billing account and its payments**: tax law needs them, and Stripe keeps the invoices.

## Deleting your own account

Someone in another person's workspace can delete their own account (Settings → Your account), by
typing their email. They leave every workspace, and their sessions end. The person who pays for a
workspace closes it instead: their account goes with it.

## The legal documents

The Terms, Privacy Policy, Data Processing Agreement, Refunds and Subprocessors pages were still
written for the desktop app ("your cases stay on your computer"). They now describe the hosted
service: cases are stored on the server, encrypted, with the server's owner as the customer's
**processor**, and they explain export, closing and the waiting time (`{{closure_days}}`). They are
still drafts for the owner's lawyer to review before publishing.
