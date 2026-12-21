# Python 3.12, the first of API v2, and benchmarks

1.207.0 lays three foundations for Argus 2.0. None of them changes what anyone sees in the app.

## Python 3.12 or newer

Argus now needs **Python 3.12, 3.13 or 3.14**. It is tested on all three on every change.

- **Who this affects:** only people who install Argus with `pip` on a computer of their own. The Docker image
  and the Helm chart already run Python 3.12.
- **Why:** Python 3.10 stops getting security fixes in October 2026 and 3.11 a year later. Supporting them meant
  testing on interpreters that are on their way out and leaving out newer language features. Argus 2.0 is built
  on 3.12 and newer.
- **The Python client stays on 3.10 or newer.** `clients/python` is the library customers put in their own
  scripts and pipelines, which may run an older Python. It talks to Argus over HTTP, so it doesn't need to move
  with the server.

The code was brought up to date at the same time (`datetime.UTC`, the built-in `TimeoutError`), with no change
in behaviour.

## API v2 (preview)

Argus's API has grown over 200 releases, and it shows: some lists take `offset`, some take nothing, and errors
come in a few different shapes. Argus 2.0's API is **v2**, under `/api/v2`. It starts here as a preview with two
resources. More are added through the 1.2xx releases, and it becomes stable with Argus 2.0.0.

**v1 is unchanged.** Everything under `/api/...` keeps working exactly as before, including the Python client.

v2 has three rules that apply to every resource added to it.

### Lists come in pages with a cursor

```
GET /api/v2/investigations?limit=50
→ {"data": [...50 scans, newest first...], "next_cursor": "eyJ0Ijo..."}

GET /api/v2/investigations?limit=50&cursor=eyJ0Ijo...
→ {"data": [...the next 50...], "next_cursor": null}
```

Keep passing `next_cursor` back until it is `null`. Pages are cut on a fixed order (creation time, then id), so
a scan started while you are paging never shifts a page or appears twice. With v1's `offset`, it could.

Repeat any filters with each cursor (`?status=completed&cursor=...`). A cursor marks a position, not a search.
A cursor Argus didn't give is refused with a 400, never guessed at.

### Errors are problem details

Every v2 error is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem, with
`Content-Type: application/problem+json`:

```json
{"type": "about:blank", "title": "Invalid input", "status": 422,
 "detail": "Some of the input isn't valid", "instance": "/api/v2/cases",
 "errors": [{"field": "limit", "message": "Input should be greater than or equal to 1"}]}
```

Tools that understand problem details (most HTTP libraries and API gateways) can read them as they are.

### Every response says its version

Each v2 response carries `Argus-API-Version: 2`, errors included.

### What v2 has so far

| | |
|---|---|
| `GET /api/v2` | What v2 offers, and whether it is a preview (stable from 2.0.0) |
| `GET /api/v2/investigations` | Scans, newest first; `limit` (1–200), `cursor`, `status`, `target` (2.1.0) |
| `GET /api/v2/cases` | Cases you may see (break-glass grants included from 2.1.0), newest first; `limit`, `cursor` |

Sign-in, API keys, workspaces, roles and need-to-know are the same as in v1. A restricted case you aren't on
doesn't appear in v2 either, and pages stay full when some cases are left out.

## Benchmarks

Argus's work grows with what customers put in: graphs of tens of thousands of entities, thousands of scans,
queues of jobs. A change that made one of those several times slower might not fail a single test.
`benchmarks/run.py` measures them:

| Benchmark | What it times |
|---|---|
| `graph.build_10k` | Building a graph of about 8,600 entities and 10,000 links |
| `graph.to_dict_10k` | Turning that graph into what the browser receives |
| `query.type_filter`, `query.traversal` | Two Argus Query Language queries over it |
| `evidence.seal_8mb`, `evidence.open_8mb` | Encrypting and decrypting an 8 MB evidence file |
| `db.list_investigations_5k` | A page from the middle of 5,000 scans |
| `jobs.enqueue_claim_finish_200` | Queueing 200 jobs, then claiming and finishing each one |

```
python benchmarks/run.py            # print the results and write benchmarks/results.json
python benchmarks/run.py --check    # also fail if anything is much slower than benchmarks/baseline.json
```

**Results are in machine units.** Before anything else, the script times a fixed piece of plain Python and
divides every result by it. A fast laptop and a slow CI runner then give similar numbers, so the baseline in the
repository means something on any computer.

**The check is deliberately loose.** It fails when a benchmark takes more than 2.5 times its baseline
(`--tolerance`), and only by at least a quarter of a unit, so a benchmark of a few milliseconds isn't failed by
a busy moment. It catches the slow query, the accidental query per row or the loop that grew quadratic, not 10%
of drift.

**CI runs it on every change** and keeps `results.json` with the run. With `ARGUS_TEST_DATABASE_URL` set, the
database benchmarks run on that PostgreSQL. The baseline is from SQLite, so in that case only the
database-free benchmarks are checked. The script only ever deletes the rows it added itself.

After a change that is meant to make something slower (or faster), save a new baseline with `--save-baseline`
and commit it with the change.
