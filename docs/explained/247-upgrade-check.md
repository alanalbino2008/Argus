# Getting ready for Argus 2.0: a check that knows your installation

Argus 2.0.0 turns on four features that were previews through the 1.2xx releases, makes API v2 stable, and starts
the clock on the v1 routes that v2 replaces. None of that removes anything, but an operator should know what will
change on their server before it changes. 1.252.0 gives them a way to find out.

## One command

```bash
argus --check-upgrade
```

It reads the installation's settings and database, and prints a list. Each line is one of three things:

- **ACTION**: something to do first. For example, the web servers only serve the API and no worker has been seen,
  so after 2.0 scans would wait in a queue with nobody to run them. Or the database has migrations not yet applied.
- **CHANGES**: 2.0 behaves differently here, and nothing needs doing unless you want the old behaviour. The line
  says how to keep it.
- **OK**: nothing changes, or it's already the way 2.0 has it.

The numbers are this installation's own: how many completed scans aren't in the knowledge graph yet, how many
captures the index will read, how many scans the DNS history would have grown with last month. The owner console
shows the same list on its Overview page. Nothing is changed by looking.

## Who still uses the old API

The hardest part of retiring an API is finding out who uses it. Argus now notes, at most once an hour per key,
when an API key calls one of the v1 routes that v2 replaces. The check lists the keys that did in the last 30
days, by name, so the owner knows which integrations to move. Keys' secrets are never shown, and the note is only
made once the key is known to be valid.

## A guide to go with it

`docs/UPGRADING-2.0.md` explains each change, what it costs in disk and background work, how to keep the 1.x
behaviour, the steps to upgrade (latest 1.x first, check, back up, rehearse, upgrade, backfill), and how to go back
if needed.
