# Across cases in the knowledge graph, with need-to-know

1.210.0 is the first release in which the knowledge graph (see [203](203-knowledge-graph.md) and
[204](204-knowledge-graph-backfill.md)) changes what analysts see. The same email, domain or phone number found in
two scans is now linked across them, and across the cases they're in. Restricted cases stay closed to everyone
who isn't on them.

## Seen in other scans

Click anything in an investigation's graph. With the knowledge graph on, the details panel's **Seen in other
scans** comes from it. For each other scan it shows:

| | |
|---|---|
| The scan | its target; click to open it |
| Sources | which sources found the value there |
| When | when it was found, as a date or a range |
| Cases | the cases the scan is in that you can open; click one to open it (a shield marks a restricted case you're on) |

Values match **however they were written**: `ALICE@Example.com`, ` alice@example.com` and `alice@example.com`
are one address; `+44 20 7946 0000` and `+442079460000` are one number; a domain in Unicode and in punycode is
one domain.

**Names are marked "same name".** People and organisations are kept per scan (see 203). Two scans that found
"Alice Smith" are listed, but as the same name, not the same person.

While the graph is off, the panel works as before: v1's search over earlier scans.

## Need-to-know

A **restricted case** is one only its owner and members can open. Since 1.210.0 that also covers what its scans
found:

- **A scan in a restricted case you aren't on is hidden** from every knowledge-graph answer: the panel, API v2
  and the counts.
- **Something only those scans found is "not found"** for you, exactly as if it didn't exist. It isn't shown as
  "hidden" or "restricted", which would give it away.
- **Counts and dates** (how many scans, first and last seen) come only from what you can see, so they don't give
  the hidden scans away either.
- A scan in a restricted case **and** an open case is hidden: one restricted case is enough.
- Being added to the case shows it at once. Removing the scan from the case, or opening the case up, does the
  same.

There is no administrator exception, as with restricted cases themselves.

### Which scans are in which cases

A case's scan items keep the scan's id inside their details, which are encrypted when the case vault is on, so
no query across the workspace could read it. A small table (`case_scans`) now records which scan is in which case
as plain ids. It's kept in step as scans are added to or removed from cases.

For cases from before 1.210.0, the server fills the table **the first time it needs it**, after the vault is
open. Nothing is answered until it's filled, so a scan can't slip through.

## API v2: entities and claims

Three resources, with v2's cursor pages and problem details (see [202](202-python-312-api-v2-benchmarks.md)):

| | |
|---|---|
| `GET /api/v2/entities` | Entities, most recently seen first. With `type` and `value`, the entities with that value in any spelling: one for an identifier, one per scan for a name. |
| `GET /api/v2/entities/{id}` | One entity, with the scans it was found in (each with its sources, dates and cases) and its cases. |
| `GET /api/v2/entities/{id}/claims` | What each source said about it, newest first: the source, when, when it was true, the reliability grade, the scan (with its cases) and, for a link, the entity at the other end. |

```bash
curl -H "Authorization: Bearer $KEY" "https://argus.example/api/v2/entities?type=email&value=Alice@Example.com"
```

All three apply need-to-know as above. While the graph is off they answer 404 and say how to turn it on.

## Not yet

- **Matching** (1.211.0): suggesting which people and organisations may be the same, for an analyst to decide,
  with merges that can be undone, and contradictions between sources as review items.
- **AQL over the graph** (1.212.0): `AT` and `DURING`, source quality, and a change feed.
