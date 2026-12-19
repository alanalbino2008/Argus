# Security review: personal-data requests, records of processing, DPIA (1.242.0)

Scope: finding, exporting and erasing one person's data across a workspace; the records of processing; the draft
impact assessment. Code: `argus/privacy/requests.py` (find, export, erase), `argus/privacy/store.py`,
`argus/privacy/ropa.py`, `argus/privacy/dpia.py`, `argus/api/privacy_routes.py`. Tests:
`tests/test_privacy_requests.py`.

## Assets

- **Everything the workspace holds about people**: a workspace-wide search by identifier is a powerful lookup, and
  an export is a dossier.
- **Restricted cases**: their content must stay with their owner and members, whoever handles the request.
- **Material under legal hold**: must survive an erasure.
- **The request record itself**: it names the person and their identifiers.
- **The audit log**: must show what was searched, exported and erased, without becoming a second copy of the data.

## Actors

- Workspace administrators (the people who answer for data protection); analysts and viewers, who must not run
  these searches.
- A **curious administrator** using a "request" as a pretext to profile someone across the workspace.
- A **compromised administrator account**, aiming to destroy evidence through erasure.
- The **requester**, whose identifiers are supplied by someone else and may be wrong or someone else's.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Elevation of privilege | An analyst or viewer searches the workspace for a person | Every request, export, erasure and the records of processing need the administrator role | `test_only_admins_handle_requests_and_bad_ones_are_refused` |
| Information disclosure | A request reveals restricted cases' content to an administrator who isn't on them | Matches there are reduced to case id, owner, status and count; no title, purpose, names or values; the export lists them as withheld; break-glass grants are not consulted (the finder uses the strict member check) | `test_a_request_finds_everything_and_counts_restricted_cases_without_showing_them`, `test_the_export_answers_an_access_request` |
| Information disclosure | The audit log becomes a copy of the person's data | Entries name the request's id and counts only; a test asserts no identifier appears in any `privacy.*` entry | `test_a_request_finds_everything_and_counts_restricted_cases_without_showing_them` |
| Information disclosure | The request record outlives an erasure, keeping the identifiers that were erased | After erasure the identifiers are replaced by counts; a dealt-with request can be deleted; identifiers are in an encrypted column (encrypted wherever case data is) and left out of the request list | `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases`, `test_a_request_record_is_deleted_only_once_dealt_with` |
| Information disclosure | Exports cached by a browser or proxy | Downloads are sent with `Cache-Control: no-store` and as attachments | `test_the_export_answers_an_access_request` |
| Information disclosure | The records of processing leak names, targets or case titles | Built from counts and categories only; a test asserts no name, target or case title appears | `test_records_of_processing_hold_counts_not_people` |
| Tampering | A malicious workspace name or value runs as a formula when the CSV is opened | Cells starting `=`, `+`, `-`, `@`, tab or carriage return are written as text | `test_csv_cells_cannot_run_as_formulas` |
| Tampering | Erasure is used to destroy evidence under legal hold | Held cases' records, scans and claims are kept, listed with the reason; each deletion re-checks the hold in its own transaction; knowledge-graph claims from held scans are kept, so their entities survive | `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases` |
| Tampering | Erasure reaches into restricted cases the administrator can't open | Kept, listed as restricted, re-checked as it goes | `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases` |
| Tampering | Erasure deletes records about other people (a shared name, a note naming several people) | Only records *about* the person (identifier matches, confirmed findings, scans whose target is them) are deleted; mentions in notes, comments and evidence, and name-only matches, are listed for a person to handle; the plan is shown before erasing | `test_a_person_is_matched_by_any_spelling_and_names_alone_are_weak`, `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases` |
| Elevation of privilege | One compromised administrator erases alone | Erasure can need a second administrator's approval (`privacy.erase`), which nobody gives themselves | `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases` |
| Repudiation | "I never exported that" | `privacy.request`, `privacy.search`, `privacy.export` and `privacy.erase` are audited with who, when and counts, in the hash-chained log | `test_a_request_finds_everything_and_counts_restricted_cases_without_showing_them` |
| Spoofing | Someone requests another person's data with their identifiers | Out of scope for software: the organisation verifies the requester's identity before exporting; the export is a download for the administrator, never sent to the requester by Argus | (process) |
| Denial of service | A request with many identifiers or very short names scans the workspace for everything | At most 20 of each kind; names need 4 characters, phones 7 significant digits; the search decrypts and reads the workspace once per request | `test_a_person_is_matched_by_any_spelling_and_names_alone_are_weak` |
| Tampering | The DPIA helper bypasses need-to-know | It goes through the shared case lookup, so restricted cases answer 404 to outsiders | `test_a_case_gets_a_draft_impact_assessment` |

## Residual risk

- **Pretext searches.** An administrator can record a "request" to look someone up. The audit log records every
  request and search, and the search returns nothing an administrator couldn't already open case by case; organisations
  should review `privacy.*` audit entries as part of their data-protection oversight.
- **Free text is matched, not understood.** A note that spells a phone number unusually, or refers to someone by a
  nickname, won't be found. The plan and export say what was found; the person handling the request is expected to
  check the cases listed.
- **Erasure is per workspace.** Backups taken before the erasure still hold the data until they expire; the
  organisation's backup retention governs that. Files already exported or reported outside Argus are out of reach.
- **The DPIA is a draft.** Its "no" answers are computed from what the case holds today; a case that changes needs it
  generated again.
