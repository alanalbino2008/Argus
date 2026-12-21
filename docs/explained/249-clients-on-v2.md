# The clients read API v2

Argus 2.0.0 made API v2 stable and started the clock on the three v1 routes it replaces, but the official clients'
two list helpers, `investigations()` and `cases()`, still called two of those routes. 2.1.0 moves them to v2, and
fills the gaps that would have made the move lose something.

## What the helpers do now

Python:

```python
argus.investigations()                         # the newest 50 scans
argus.investigations(target="acme", limit=None)  # every scan whose target contains "acme"
argus.investigations(status="completed")
argus.cases()                                  # every case you may see
```

TypeScript:

```ts
await argus.investigations({ target: "acme", limit: null });
await argus.cases();
```

They still return a plain list. Underneath, they follow v2's cursors page by page and stop as soon as they have
`limit` items, so asking for 10 reads one page, not the whole history. Nothing calls a deprecated route any more,
so these callers won't show up in the upgrade check's list of keys still on v1.

## What changed in the items

- Scans have `entities` and `links` where v1 had `nodes_count` and `edges_count`. The rest is the same: `id`,
  `name`, `target`, `target_type`, `status`, `created_at`, `completed_at`, `threat_exposure_score`.
- Cases come newest first by when they were opened (v1 sorted by last update), with their list fields, how you
  reach each one (`access`: owner, member, workspace or break-glass) and how many items of each kind it holds
  (`counts`). Open one case for everything else.

## What v2 gained

Moving the helpers showed where v2 fell short of v1, so v2 now has what was missing. These are additions, which
v2's stability promise allows:

- **`target` on `GET /api/v2/investigations`**: scans whose target contains the text, in any case. `%` and `_`
  are matched as themselves, not as wildcards. When targets are encrypted in the database, they are matched after
  decrypting, page by page, so the cursors still work.
- **Live numbers**: a scan running on this server shows its current status and counts, as v1 did.
- **`name` and `threat_exposure_score`** on each scan.
- **Break-glass on `GET /api/v2/cases`**: v1 listed a restricted case to an administrator holding a break-glass
  grant on it; v2 left it out, so the two lists disagreed for the very person who most needed to find the case. v2
  now lists it, marked `access: "break_glass"` with the grant, and stops listing it when the grant ends. Nothing
  else about who sees which case changed.
- **`purpose`, `access`, `counts`** and, when case reviews are on, **`review_due`** on each case.

## Moving your own code

The API guide (`docs/API.md`, "Versions, successors and deprecation") has a table of each replaced v1 route, its
v2 successor and what differs.
