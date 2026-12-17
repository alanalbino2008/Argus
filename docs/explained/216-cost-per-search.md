# Cost per search

Phase 2 of Argus 2.0 moved collection in-house:
- the Certificate Transparency follower ([209](209-ct-follower.md));
- DNS history ([210](210-dns-history.md)), the Argus Index ([211](211-argus-index.md)) and four more sanctions lists
  ([212](212-more-sanctions-lists.md));
- local copies of open registers ([213](213-register-copies.md));
- the gazetteer ([214](214-gazetteer.md)).

The aim was that a search costs less: fewer requests to other people's services, fewer paid lookups, fewer rate
limits hit. 1.221.0 measures that, scan by scan, so the claim can be checked rather than assumed.

## What is counted

Each scan gets a ledger when it starts (`argus/core/costs.py`). It sits in a context variable, so every module and
worker of that scan counts into it, and nothing outside a scan is counted. When the scan finishes, Argus keeps one
row per scan in `search_costs`:

| Column | What it holds |
|---|---|
| `requests` | Requests to outside sources, retries included (the scan's HTTP client counted these already) |
| `retries`, `throttled` | Retries, and answers that said "too many requests" |
| `paid` | Lookups a paid source charged for (People Data Labs, Serper, SerpApi...). A reservation that was refunded doesn't count |
| `local` | Lookups answered by a copy Argus keeps (Companies House, PSC, GLEIF, SEC, GeoNames) |
| `api` | Lookups that went to the live source because the copy had nothing, or isn't loaded |
| `duration_seconds` | How long the scan took |
| `detail` | The same three counts, by source |

The row holds numbers, the workspace and the target type, and nothing about the target itself. It stays when the
investigation is deleted, so the history isn't skewed by clean-ups. Closing a workspace purges its rows, and the
workspace export includes them, like every other workspace table.

Scans saved before 1.221.0 have no ledger and are not counted, so the first comparison starts from the upgrade.

## Where to see it

- **Owner console → Data sources → Cost per search**: the last 30 days against the 30 days before, across every
  workspace. It shows:
  - searches;
  - requests per search (with the median and the 90th percentile);
  - paid lookups per search;
  - the share of lookups Argus's own copies answered;
  - rate limits hit.

  A green "lower" or amber "higher" pill shows the change. A table under it splits the lookups by source.
- **API v2:** `GET /api/v2/costs?days=30` gives the same report for one workspace (any member can read it).
- **Prometheus:**
  - `argus_search_outbound_requests` is a histogram of requests per finished scan;
  - `argus_search_lookups_total{source, answered_by}` counts lookups, where `answered_by` is `local`, `api` or
    `paid`.

Above 100,000 searches in a period, the latest 100,000 are counted, and the report says so (`sampled`).

## Reading it

"Requests per search went down" is only meaningful between like and like. The report also splits by target type
(`by_type`) and by day (`daily`). A month of domain scans after a month of person searches will look cheaper for
the wrong reason. The share answered locally is the cleanest signal of Phase 2's effect. It rises as the register
copies and the gazetteer are loaded, and it doesn't depend on which kinds of searches people ran.

## Not yet covered

- The Certificate Transparency follower feeds brand watch only. The subdomain finder still asks crt.sh directly,
  so a crt.sh outage still left gaps there. 1.222.0 closes that gap ([217](217-subdomains-without-crtsh.md)).
- Sanctions screening has always used downloaded lists, so it adds nothing to either side of the comparison.

## Releases that can be resumed

The release workflow could fail half-way: for example, 1.215.0's image build failed when Docker Hub answered
"429 Too Many Requests". Before 1.221.0 it then couldn't be run again, because the tag already existed. Now:
- if the tag exists, points at the same commit, and the release exists, the workflow carries on;
- it re-uploads the files with `--clobber` and builds what is missing;
- a tag on a different commit is still refused;
- the image scanner now comes from GitHub's registry (`ghcr.io/aquasecurity/trivy`), not Docker Hub, so one rate
  limit fewer can stop a release.

## Files

- `argus/core/costs.py`: the per-scan ledger.
- `argus/collect/local.py`, `argus/intel/paid_lookups.py`: count local, live and paid lookups.
- `argus/core/engine.py`: opens the ledger, stores it in `http_stats["cost"]`, updates the metrics.
- `argus/storage/db.py` (`SearchCostRow`), migration `0064_search_costs`, `argus/storage/repository.py`: the row,
  written with the investigation.
- `argus/storage/cost_repo.py`: the period-on-period report.
- `argus/api/owner_console_routes.py`, `argus/api/v2.py`, `argus/web/js/admin.js`: where it shows.
- `.github/workflows/release.yml`: resumable releases.
- Tests: `tests/test_search_costs.py`.
