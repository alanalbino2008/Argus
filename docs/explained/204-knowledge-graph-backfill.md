# Adding earlier scans to the knowledge graph, and checking it

1.208.0 started the workspace knowledge graph (see [203](203-knowledge-graph.md)), but only for scans that
finish after it's turned on. Every scan from before was left out. 1.209.0 adds the **backfill**: one job that
puts the earlier scans in and checks that every scan is complete in the graph.

## One job: add, repair, check

The backfill goes through every completed scan with findings, oldest first. For each one it works out, from the
scan alone, every claim the graph should hold for it. It then compares that list with the graph:

- **A scan that isn't in the graph** (from before it was turned on) is added.
- **A scan that's only partly in it** (its adding was interrupted) gets the missing claims.
- **A scan that's complete** is only read.

It then checks each scan it filled in a second time. A scan still missing claims afterwards is counted as
**incomplete** and named in the result, so someone can look at it.

The checking works because every claim has a fingerprint made from what it says: which scan, which source, which
entities, which link. The fingerprint doesn't depend on database ids, so the expected list can be worked out
again at any time and compared claim by claim. Running the backfill twice changes nothing the second time.

## Running it in the owner console

**Owner console → Background work → Knowledge graph** shows:

| | |
|---|---|
| In the graph | how many entities and claims it holds |
| Completed scans | how many there are, and how many aren't in the graph yet |
| Last check | the last backfill's result: "All complete" with the scans checked and filled in, or the scans still incomplete |

The button reads **Add N scans and check the rest** while some are missing, and **Check every scan** when none
are. It starts the backfill as a background job (`knowledge.backfill`, shown as "Knowledge graph: add and
check"). Pressing it again while one is running shows the one already running rather than starting a second.
Starting one is recorded in the audit log (`owner.knowledge_backfill`).

The **Overview** gets a Knowledge graph line while the graph is on. It warns "N of M completed scan(s) aren't in
it yet" until the backfill has run, and is green ("Every completed scan is in it") after.

## Gentle on a busy server

- It goes **one scan at a time**, with a short pause between scans, so the server's own work always comes first.
- **Large scans** (over 2,000 entities) are worked out in a separate thread, so they don't hold up the server.
  This now also applies when a finished scan is added.
- **A worker that is stopping hands the job on.** The next worker starts again from the beginning, and the
  scans already complete are passed quickly, since they are only read.

## Rehearse it on a copy of production first

The graph is only relied on once the backfill comes out clean on real data. Before pressing the button in
production, run the backfill on a **copy** of the production database (a restored backup, see
[DEPLOYMENT](../DEPLOYMENT.md)) from the command line:

```bash
ARGUS_DATABASE_URL=postgresql+asyncpg://...copy... ARGUS_ENCRYPTION_KEY=... argus --knowledge-backfill
```

It prints how many scans it checked and filled in, and how many claims it added. It exits **1** if any scan is
still incomplete and lists them, so it can be a step in a script. Use the same `ARGUS_ENCRYPTION_KEY` as
production, so the copy's case vault and lookup keys open as they would there.

`--check-only` counts what's missing and adds nothing:

```bash
argus --knowledge-backfill --check-only
```

That lets you check the real graph at any time without changing it.

## What it doesn't do

- **Scans that found nothing, failed or were stopped** aren't added, as when a scan finishes.
- **It doesn't merge anything.** Identifiers join across scans as they do for new scans. People and organisations
  stay per scan until matching (a later release) suggests which may be the same, for an analyst to decide.
- **It only runs while the graph is turned on** (`ARGUS_KNOWLEDGE_GRAPH=true`). The button tells you so when it
  isn't. The command line runs whether or not the graph is on, for rehearsing on a copy.
