# Security review: Argus 2.0.0 defaults

Scope: the defaults that change in 2.0.0 (`argus/core/settings.py`): the knowledge graph, scans on workers, DNS
history and the Argus Index on by default; v1 routes that v2 replaces deprecated by default
(`ARGUS_API_V1_DEPRECATED` 2027-01-01, `ARGUS_API_V1_SUNSET` 2028-01-01, empty for none); API v2 marked stable
(`argus/api/v2.py`); the Helm chart 1.0.0 (`deploy/helm/argus/values.yaml`, `templates/configmap.yaml`). The
features themselves were reviewed when they were added (reviews for 1.202.0, 1.208.0, 1.215.0 and 1.216.0); this
review covers what changes when they are on for everyone. Tests: `tests/test_scans_on_workers.py`,
`tests/test_knowledge_access.py`, `tests/test_knowledge_backfill.py`, `tests/test_dns_history.py`,
`tests/test_argus_index.py`, `tests/test_api_contract.py`, `tests/test_api_v2.py`, `tests/test_upgrade_check.py`,
`tests/test_privacy_requests.py`, and the whole suite, which now runs with the 2.0 defaults.

## Assets

- **Case data across a workspace**: what one case found, which the graph and the index make findable from others.
- **Restricted cases**: their findings, which only the people on the case may see.
- **Personal data kept longer**: DNS answers and the text of captured pages, now kept by default.
- **Scan continuity**: scans no longer fail when the server running them stops.
- **API callers**: integrations that depend on v1 routes.

## Actors

- **Workspace members** with different case access.
- **Operators** upgrading, who may not read every release note.
- **Data subjects** asking for their data to be erased.
- **API integrations** written against v1.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | With the graph on everywhere, a member finds what was found only in a restricted case they aren't on | Need-to-know applies to the graph, its views and v2 entities as before; the whole suite now runs with the graph on, so every existing access test covers it | `tests/test_knowledge_access.py` |
| Information disclosure | With the index on everywhere, a member searches the text of a restricted case's captures | Index searches leave out restricted cases the caller isn't on; unchanged, now tested under the default | `tests/test_argus_index.py` |
| Information disclosure | Data kept by default outlives the thing it came from, or an erasure request | A privacy erasure deletes the knowledge graph's claims about the person's identifiers and the scans whose target is them; a deleted scan takes its graph claims and DNS answers with it; an index page is deleted with its capture (foreign key, cascade); a deleted workspace takes its DNS history. Captures that only mention the person are listed for someone to deal with by hand, as before, and their index pages go when they do | `tests/test_privacy_requests.py`, `tests/test_dns_history.py`, `tests/test_argus_index.py` |
| Information disclosure | Page text is kept a second time | The index's copy is encrypted like the capture when case encryption is on, as since 1.216.0 | `tests/test_argus_index.py` |
| Tampering (process) | An operator who wants the 1.x behaviour can't keep it | Every default has a variable (and Helm value) to turn it off; an explicit `false` set before upgrading stays off; the upgrade check names each and how to keep it off | `test_on_by_default_and_can_be_turned_off` (index, DNS history), `test_turned_off_scans_run_in_the_web_server`, `test_previews_that_2_0_turns_on_are_named_with_how_to_keep_them_off` |
| Denial of service | On API-only servers (`ARGUS_ROLE=api`) with no workers, scans wait forever | A single `all` server runs its own worker; the upgrade check flags API-only servers with no worker seen in the last day; the Helm chart documents `workers.scans` | `test_by_default_a_scan_runs_as_a_job_on_a_worker`, `test_api_only_servers_need_workers_before_scans_move_to_them` |
| Denial of service | With scans queued for workers, more scans are accepted than `ARGUS_MAX_CONCURRENT_SCANS` allows (a queued scan has no heartbeat yet) | The cluster-wide count adds scans held by jobs (waiting or running) to those with a live heartbeat, without counting one twice; the cap, the scheduler and playbooks all use it | `test_a_scan_waiting_for_a_worker_counts_towards_the_cap`, `test_concurrent_scan_cap` |
| Denial of service | Turning on the index and the graph on a large installation floods the database at upgrade | The index reads earlier captures 25 at a time on the scheduler; earlier scans join the graph only when the owner starts the backfill | `tests/test_knowledge_backfill.py` |
| Denial of service (callers) | Integrations break when v1 routes go | Nothing goes in 2.0: the routes only announce dates (deprecated 2027-01-01, sunset 2028-01-01), name their successor, and are marked in OpenAPI and both SDKs; the upgrade check lists the keys still calling them | `test_v1_routes_name_their_successor_and_are_deprecated_by_default`, `test_keys_still_calling_replaced_v1_routes_are_listed` |
| Tampering | An empty or malformed date in `ARGUS_API_V1_*` breaks start-up or sends a bad header | Empty means no date (no headers); anything else must be an ISO date or start-up fails with a clear settings error | `test_v1_routes_name_their_successor_and_are_deprecated_by_default` |
| Repudiation | Callers aren't told v2 is now a promise | `GET /api/v2` says `"status": "stable"`; the API guide states the rule (only additions; removal after deprecation and a sunset at least a year later), and the contract check enforces it in CI | `tests/test_api_v2.py`, `tests/test_api_contract.py` |

## Residual risk

- **Disk.** Kept data grows with use. The upgrade check gives each installation's numbers, and the guide says to
  plan for the database to grow by roughly the size of the scans and captures it holds. DNS answers seen outside
  a scan expire after `ARGUS_DNS_HISTORY_KEEP_DAYS` (365).
- **Helm.** The chart passes every value to Argus, so upgrading the chart applies its new defaults unless the
  operator's own values file says otherwise. The guide and the chart's comments say so.
- **The clients' list helpers.** In 2.0.0 the official clients' `investigations()` and `cases()` still call the v1 routes (they read v2 from 2.1.0);
  they keep working until the sunset date, and new code should read the v2 lists (`pages` / `paginate`).
