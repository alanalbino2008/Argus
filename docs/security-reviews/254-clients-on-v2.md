# Security review: the clients on API v2 (2.1.0)

Scope: `GET /api/v2/investigations` (the `target` filter, live numbers, `name`, `threat_exposure_score`) and
`GET /api/v2/cases` (break-glass grants, `access`, `counts`, `purpose`, `review_due`) in `argus/api/v2.py`;
`CaseRepository.as_seen_by` (`argus/storage/case_repo.py`), now shared by the v1 and v2 case lists; the Python and
TypeScript clients' `investigations()` and `cases()`. Tests: `tests/test_api_v2.py`, `tests/test_case_access.py`,
`tests/test_cases.py`, `tests/test_integrations.py`, `clients/typescript/test/client.test.mjs`.

## Assets

- **Restricted cases**: that they exist, and what they are about.
- **Scan targets**, encrypted in the database when value encryption is on.
- **Availability** of the list routes.

## Actors

- **Workspace members** with different case access, including administrators holding a break-glass grant.
- **Integrations** using the official clients.
- An **attacker** with a viewer key.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | The v2 case list shows restricted cases to people not on them | v1 and v2 now call one method (`as_seen_by`), so they can't drift apart: a restricted case is listed only to its owner, its members, or someone holding a break-glass grant on it now | `test_cases_leave_out_restricted_ones`, `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Information disclosure | A break-glass case stays listed after the grant ends | Grants are looked up as active at the time of each request; once the owner ends the grant the case is gone from both lists | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Information disclosure | `counts` reveals what a hidden case holds | Counts are read only for cases already found visible to the caller | `test_cases_leave_out_restricted_ones` |
| Information disclosure | The `target` filter is used to probe other workspaces' scans | The query is always limited to the caller's workspace before the filter applies | `test_investigations_by_target` |
| Tampering | `%` or `_` in `target` turns the filter into a pattern (or a slow scan) | The text is escaped (`autoescape`): it is matched as written | `test_investigations_by_target` |
| Information disclosure | With encrypted targets, the filter is done in SQL on ciphertext and leaks, or misses | Encrypted targets are decrypted and matched in the application, page by page, keeping cursor order | `test_investigations_by_target` |
| Denial of service | Filtering encrypted targets reads the whole table for one page | It reads in pages of `limit + 1` (at most 201 rows at a time) and stops when the page is full; the same rate limits apply as to any list | `test_investigations_by_target` |
| Denial of service | The clients read a whole history when asked for a few | They stop paging as soon as they have `limit` items, and ask for pages of at most 200 | `test_the_python_client_against_the_real_api`, `investigations() and cases() read the v2 lists, page by page` |

## Residual risk

- **Item shape.** Code that read v1's `nodes_count` or `edges_count` from the helpers' items must read `entities`
  and `links`; a missing key fails loudly rather than giving a wrong answer. The CHANGELOG and the upgrade guide
  say so.
- **Order.** Cases are now listed by creation rather than last update; code relying on the old order needs to sort.
