# Queries across all scans: as of a time, by source grade

Until 1.212.0, the Argus Query Language (AQL, see [59](59-query-language-and-link-analysis.md)) asked one
investigation's graph. A hunt ran the same query on each investigation in turn. With the knowledge graph on (see
[203](203-knowledge-graph.md)), one query can now ask **every scan in the workspace at once**. Two new kinds of
question come with it:

- **when**: only what held at a time;
- **how well sourced**: only what sources of a given reliability grade said.

## Across all scans

Run a query in an investigation's query box as usual. When the knowledge graph is on, the result has an
**Across all scans** button next to **Hunt across investigations**. Results show, for each entity:

| | |
|---|---|
| What found it | its sources |
| Grade | the best reliability grade among them |
| Scans | how many scans found it |
| Found | when |

A result that's also in the open investigation can be clicked to select it there. A pattern or a path shows each
link the way it points (`Alice Smith → officer of → Acme Ltd`). Hover over a link for its sources and dates.

The language is the one you know: filters, relation patterns, paths and `| sort`, `| limit`, `| count`,
`| group`. Merged people and organisations (see [206](206-knowledge-graph-matching.md)) are one result.

| Query | Finds |
|---|---|
| `type:email scans>=2` | Email addresses more than one scan found |
| `type:person -[OFFICER_OF]-> type:organization AT 2012` | Who was an officer of which company in 2012 |
| `type:domain -[RESOLVES_TO]-> type:ip_address DURING 2020..2021` | What the domains resolved to in 2020 and 2021 |
| `type:person GRADE A-B` | People found by official registers and archives |
| `path from type:email to type:organization max 4` | How email addresses connect to organisations |
| `* \| group type` | How many of each kind, across every scan |

## The new clauses

They go at the end of the query, before any `|`. Each can be used once, and they can be combined
(`… DURING 2018.. GRADE A-C | limit 20`).

### AT and DURING

- **`AT 2019`** (or `AT 2019-05`, `AT 2019-05-01`): only what held then.
- **`DURING 2018..2020`**: only what held at some time in the span. Either end may be left open: `DURING 2018..`
  or `DURING ..2005`.

When something held:

- **A claim dated by its source holds over those dates.** For example, an officer appointed on 2004-05-01 and
  resigned in March 2012 holds from 2004-05-01 to the end of March 2012.
  - A date given less precisely covers the whole year or month: `AT 2012-03` still finds them.
  - A start with no end holds from then on; an end with no start holds until then.
- **A claim with no dates holds when it was found.** A domain a scan found in 2026, with no dates from its source,
  isn't an answer to `AT 2019`.

An entity counts if anything about it holds then: it was found then, or a link to it held then. A person
appointed in 2004 is in `AT 2010` even if every scan that found them ran this year.

### GRADE

**`GRADE A-B`** (or `GRADE B`, a single grade): only what sources of those reliability grades said. The grades are
those of 1.169.0 (see [165](165-grading.md)), A the most reliable:

| Grade | Sources |
|---|---|
| B | official registers and archived copies |
| C | domain registrations, accounts and news |
| D | data breaches, data brokers and web pages found by searching |
| F | anything whose origin isn't known well enough to judge |

### Fields

All of the investigation graph's fields work, plus four from across the scans:

| Field | Means |
|---|---|
| `scans` | how many scans found it |
| `grade` | the best grade of what found it |
| `first_seen`, `last_seen` | when it was first and last found |

All four count only what the clauses let count. With `GRADE B`, `scans` is how many scans a grade-B source found
it in.

Link-analysis scores (`pagerank`, `key_score`, …), `seed`, `tag` and `note` belong to one investigation, so a query
across all scans says to run it there. The other way round, a query with `AT`, `DURING` or `GRADE` in one
investigation's box says to run it across all scans, and offers the button.

## Need-to-know

Queries see what you may see (see [205](205-knowledge-graph-across-cases.md)). A scan in a restricted case you
aren't on adds nothing:

- no results;
- no links, so no paths through it;
- nothing to the `scans` count.

Each query across all scans is audited as `knowledge.query`, with its result count and clauses.

## How much a query reads

A workspace's graph can be much larger than any one investigation's, so a query never loads all of it. It reads:

1. **The entities its first step can match** (a path's `from`). A plain `type:` there, such as `type:email` or
   `type:email OR type:phone`, narrows this in the database. A first step that doesn't name a type reads every
   entity, which works but takes longer.
2. **The links within as many hops as the query needs:** a pattern's steps, or a path's `max`. Nothing further.

Limits keep a query bounded:

| Limit | |
|---|---|
| Entities read for the first step | 100,000 |
| First-step matches followed outwards (patterns and paths only) | 5,000 |
| Entities loaded in all | 20,000 |
| Time to read | 20 seconds |

**A query that reaches a limit says so.** The answer has `complete: false` and the reason. The panel says
"Not everything was read" and suggests narrowing the first step. A plain filter, with no links to follow, is
capped only by how much it reads.

On a test graph of 34,000 entities from 300 scans in PostgreSQL:

| Query | Time |
|---|---|
| `type:domain` | under a second |
| `type:email` (12,000 matches) | about 2.5 seconds |
| `* \| group type` (everything) | about 7 seconds |

## API v2

| | |
|---|---|
| `POST /api/v2/query` | `{"query": "…"}` → `count`, `data` (rows), `groups`, `paths` (each with its `nodes` and `links`), `links` (for a pattern or path), `scope` (the clauses), `complete` and `incomplete_because`, `read` (how much was loaded). A mistake is a 400 that says what's wrong and where. |
| `GET /api/v2/query` | The syntax, with the new clauses, and examples. |

```bash
curl -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"query": "type:person -[OFFICER_OF]-> type:organization AT 2012 GRADE B"}' \
  https://argus.example/api/v2/query
```

While the knowledge graph is off, both answer 404 and say how to turn it on.

## Not yet

- **A change feed** (1.213.0): what's new about an entity, or across the workspace, since you last looked.
