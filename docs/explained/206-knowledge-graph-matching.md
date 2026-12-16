# Matching in the knowledge graph: the same person, decided by an analyst

In the knowledge graph (see [203](203-knowledge-graph.md)), an email address, a phone number or a domain is one
entity across the workspace. People and organisations are not. They're kept per scan, because a name isn't proof:
two scans that found "Alice Smith" may have found two different people.

1.211.0 adds the next step. Argus **suggests** which people and organisations may be the same and shows the
evidence. **An analyst decides**, and a decision can be undone. Where sources disagree, Argus makes a **review
item** instead of choosing a value.

The rules:

| | |
|---|---|
| Exact identifiers | linked automatically, as before |
| People and organisations | never merged without an analyst |
| A merge | recorded, audited, and can be undone exactly |
| A contradiction | becomes a review item; no value is chosen |

## Suggestions

Open a person or organisation in an investigation's graph. With the knowledge graph on, the details panel shows
**Possibly the same person** (or organisation). Each suggestion lists its evidence, strongest first:

| Evidence | Weight |
|---|---|
| **The same email address, phone number, username, profile or wallet** — things a person owns | strong (3) |
| **The same domain or web address** | 2 |
| **Both linked to an organisation (or person) called X** | 1 |
| **The same name** | 1, counted only alongside other evidence |

A suggestion needs a score of at least 2, so **the same name alone is never suggested**, and neither is a
shared employer alone. The same name at the same employer is suggested. A person linked to the same email
address as another is suggested even under a different name.

Suggestions only use what you may see. A scan in a restricted case you aren't on (see
[205](205-knowledge-graph-across-cases.md)) adds no evidence and no candidates. A pair someone has already decided
on, merged or marked "not the same", isn't suggested again.

## Merging, and undoing it

**Same — merge** reads the two as one from then on:

- The panel, **Seen in other scans**, and API v2 show the merged entity's scans, sources and claims together.
- Another scan with the merged person is marked **"merged: the same"** instead of "same name".

**A merge is a pointer, not a rewrite.** The merged entity records which one it was merged into; no claim is
changed or moved. Merging a group into another takes the whole group.

**Undo** puts back exactly what the merge changed:

- Each entity it moved points where it did before.
- An entity merged again since then is left where it is now.
- The record stays, marked as undone, by whom and when.

Each merge is **recorded** with who made it, when, the evidence at the time and the reason given. It's audited
as `knowledge.merge`, and its undo as `knowledge.merge_undo`. The panel's **Merged** section lists a group's
merges, each with **Undo**.

**Not the same** is recorded the same way (audited as `knowledge.distinct`), so the pair isn't suggested again.

You can only merge entities you can see. Only people with people, and organisations with organisations, can be
merged; identifiers never need it. Merging and deciding need the Analyst role. Viewers see the suggestions and
the history.

## Sources that disagree

Argus looks for two kinds of contradiction in an entity and everything merged into it:

- **Dates.** Two sources give different dates for the same link. For example, Companies House says an officer
  was appointed on 2004-05-01, and another register says 2004-06-01. A less precise date ("2004", "2004-05")
  agrees with any date inside it. The item is kept on the link's subject (the person in "officer of"), so it's
  one item, not one at each end.
- **Facts there is only one of.** Two sources give different values for a date of birth, a nationality, a
  company number, a date of incorporation or a jurisdiction. Spacing and letter case don't count as a difference.

Each contradiction becomes a **review item**. The panel's **Sources disagree** shows each value with its source,
and two buttons:

| Button | What it does |
|---|---|
| **Checked** | resolves the item |
| **Not a problem** | dismisses the item |

Through the API, a note can say which value is right.

The same contradiction found again is the same item, so a dismissed one stays dismissed. An open item that no
longer holds is removed, for example when the merge that brought the values together is undone.

**When items are looked for:**

- when a scan is added to the graph (by the ingest job);
- for every scan the backfill checks, so running it once after upgrading makes the items for earlier scans;
- after a merge, or its undo;
- when an entity is opened.

The ingest job's result gives the count as `to_review`.

**Need-to-know.** An item names the claims it rests on. It's shown only to someone who can see every one of
them; otherwise its values would give a hidden scan away.

## API v2

All of these use v2's cursor pages and problem details (see [202](202-python-312-api-v2-benchmarks.md)) and apply
need-to-know.

| | |
|---|---|
| `GET /api/v2/entities/{id}` | Now with `merged` (how many entities are read as this one), `merges` (its history) and `reviews` (its open items). `found_in` gives each scan's `same`: `identifier`, `merged` or `name`. |
| `GET /api/v2/entities/{id}/matches` | Suggestions, best first, each with `score` and `evidence`. |
| `POST /api/v2/entities/{id}/merge` | `{"into": "…", "reason": "…"}` → 201 with the record. 409 if they're already one, or aren't two people or two organisations. |
| `POST /api/v2/entities/{id}/distinct` | `{"other": "…", "reason": "…"}` → 201. |
| `POST /api/v2/merges/{id}/undo` | Undoes a merge. 409 if it was undone already. |
| `GET /api/v2/reviews` | Review items, newest first. `status` is `open` (the default), `resolved`, `dismissed` or `all`. |
| `POST /api/v2/reviews/{id}` | `{"status": "resolved" \| "dismissed" \| "open", "note": "…"}`. |

An entity's id stays valid after it's merged: asking for it answers with the group it's now part of.

```bash
curl -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"into": "ke_…", "reason": "Same email and same company"}' \
  https://argus.example/api/v2/entities/ke_…/merge
```

## Storage

Migration 0058 adds:

- `kg_entities.merged_into`: the pointer a merge sets;
- `kg_merges`: merges and "not the same" decisions;
- `kg_reviews`: review items.

A decision's reason, and a review item's values and note, are encrypted at rest like the rest of the graph. All
three belong to the workspace and go with its data export and closure.

## Not yet

- **AQL over the graph** (1.212.0): `AT` and `DURING`, source quality, and a change feed.
