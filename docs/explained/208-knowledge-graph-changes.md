# What's new: the knowledge graph's change feed

A scan run today may confirm what last month's scans found, or it may find something new. It might be a new
email address for a person, a domain pointing somewhere else, or a director who has resigned. 1.213.0 tells these
apart. The **change feed** lists what the knowledge graph (see [203](203-knowledge-graph.md)) learned, in the
order it learned it. It covers one entity, or the whole workspace.

## New since you last looked

Click something in an investigation's graph. With the knowledge graph on, the details panel shows **New since you
last looked** when scans since then have found something new about it:

- **New**: it was found by another source, or a new link to it was found ("Officer of Acme Ltd (from 2004)").
- **Ended**: a source says a link ended ("Resolves to 192.0.2.10: ended 2021-06").

**Mark as seen** clears the list until something else is new. The first time you open an entity, there's nothing
to compare with yet: the list starts from then.

Where you last looked is kept in your browser, per workspace and entity. Another browser starts afresh, and so
does clearing your site data. It's a convenience for reading the feed; the feed itself stays on the server.

## What counts as new

Every claim (a source found something, or found a link) is one of:

| | |
|---|---|
| **new** | the first time this is known: the entity, or this kind of link between these two |
| **again** | another scan or source says what was known already |
| **ended** | a source says a link ended (an officer resigned, a domain stopped resolving), for the first time |

Two rules decide what counts as "first":

- **What you may see** (need-to-know, see [205](205-knowledge-graph-across-cases.md)). A claim from a scan in a
  restricted case you aren't on isn't shown to you. It doesn't make a later claim "again" either: if only a hidden
  scan knew it before, the first scan you can see shows it as new.
- **Merged entities are one** (see [206](206-knowledge-graph-matching.md)). After two people are merged, what was
  known about either is known about both. A later claim about the other is "again", and the feed names the
  merged entity.

The feed reads the graph as it is now. A merge, or its undo, changes what later reads call "new" or "again". It
doesn't change what was already read.

## API v2

| | |
|---|---|
| `GET /api/v2/changes` | The workspace's feed. `type` narrows it to changes about an entity type (either end of a link). |
| `GET /api/v2/entities/{id}/changes` | One entity's feed, with anything merged into it: what was learned about it and its links. |

Both take:

| Parameter | |
|---|---|
| `cursor` | the `next_cursor` from the previous call: changes since then |
| `since` | an ISO time to start from, or `now` |
| `include` | `new,ended` (the default), `all`, or any of `new`, `again`, `ended` separated by commas |
| `limit` | up to 200 |

Each change has:

| Field | |
|---|---|
| `change` | new, again or ended |
| `kind` | seen or link |
| `entity` | id, type and label |
| `link` | for a link: its type, the entity it goes `to`, `valid_from` and `valid_to` |
| `source` and `grade` | where it came from |
| `scan` | the scan that found it |
| `found` | when it was found |
| `at` | when Argus learned it |

**Unlike v2's other lists, the feed is oldest first.** You read it forward:

1. Keep `next_cursor`.
2. Ask again with it to get only what changed since.

The cursor moves past everything read, including claims that weren't changes you asked for, so polling never
reads the same claims twice. Start a new reader with `since=now` and keep the cursor it returns.

```bash
# Start from now; keep the cursor.
curl -H "Authorization: Bearer $KEY" "https://argus.example/api/v2/changes?since=now"
# Later: what's new since.
curl -H "Authorization: Bearer $KEY" "https://argus.example/api/v2/changes?cursor=$CURSOR"
```

While the knowledge graph is off, both answer 404 and say how to turn it on.

## Storage

Migration 0059 adds an index on `kg_claims` (workspace, when learned, id) so the feed reads in order without
sorting the workspace's claims each time.

## Phase 1, complete

With this release, everything planned for the knowledge graph is in:

| Release | What |
|---|---|
| 1.208.0 | claims and keyed lookups |
| 1.209.0 | the backfill and its check |
| 1.210.0 | lookups across cases with need-to-know |
| 1.211.0 | matching with merges and undo, and contradictions as review items |
| 1.212.0 | queries across all scans, as of a time and by source grade |
| 1.213.0 | the change feed |

What remains is to **rehearse the backfill on a copy of production**, as [`DEPLOYMENT.md`](../DEPLOYMENT.md)
describes under "Knowledge graph backfill (1.209.0)". It has to end with every completed scan complete, before the
graph is relied on.
