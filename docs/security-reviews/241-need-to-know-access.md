# Security review: need-to-know access (1.241.0)

Scope: lawful basis on cases and the workspace case policy, break-glass into restricted cases, legal hold over
everything inside a case. Code: `argus/security/case_access.py`, `argus/api/case_access_routes.py`, the case lookup
in `argus/api/case_routes.py` (`_case`), and `argus/storage/case_repo.py`. Tests: `tests/test_case_access.py`.

## Assets

- **Restricted cases**: their existence is visible to administrators who are not members only when break-glass is
  allowed (and then without title or purpose); their content must stay confidential to their owner and members.
- **The record of access**: who opened which case and why must be complete and tamper-evident.
- **Kept material under legal hold**: must not be destroyed.
- **The policy itself**: lowering it must not be quiet.

## Actors

- Case owners and members (analysts); workspace administrators; viewers.
- A **curious or malicious administrator**: the main threat to restricted cases, since administrators otherwise run
  the workspace.
- A **compromised administrator account or API key**.
- An outsider without a valid session: sees nothing (all routes need workspace membership).

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | An administrator reads a restricted case silently | Break-glass is off by default; when on, each opening raises a high alert, notifies the owner and every member in their inbox, and is audited with the reason; each view through it is audited as such | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner`, `test_break_glass_is_off_until_an_admin_allows_it` |
| Information disclosure | Turning break-glass on, opening a case, then turning it off to hide it | Allowing break-glass raises an alert to the workspace; the policy change and the opening are each in the hash-chained audit log, which an administrator can't edit | `test_break_glass_is_off_until_an_admin_allows_it` |
| Information disclosure | The list of restricted cases leaks what they are about | It shows id, owner, member count, status and hold only, never title or purpose; the alert headline doesn't name the case | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Information disclosure | A grant widens access beyond the case (knowledge graph, Index) | Grants are consulted only by the case repository; cross-case lookups still use the member-only check | `test_a_grant_does_not_reach_cross_case_lookups` |
| Information disclosure | A grant outlives its purpose | Hours capped by the workspace (24 at most); ends when the case stops being restricted or the holder becomes a member; the owner, a member or the holder can end it | `test_grants_end_when_no_longer_needed_and_visible_cases_need_none` |
| Tampering | An administrator alters or destroys the case through break-glass | Every non-GET request through the shared case lookup is refused when access comes from a grant; deleting the case is refused too | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Tampering | Routes that look a case up without the shared lookup (starting a scan in a case, legal hold) are used to write through a grant | Found in this review: starting a scan attached to a case and releasing a legal hold now refuse break-glass access; putting a hold on is allowed (it only preserves); Review leaves out planned steps in break-glass cases | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Tampering | Material on legal hold is deleted piece by piece | Every DELETE inside a held case is refused in the shared case lookup, after authentication; the test enumerates every DELETE route under a case from the OpenAPI description, so a new route that skips the check fails | `test_legal_hold_stops_every_deletion_inside_the_case` |
| Information disclosure | A legal-hold refusal before sign-in reveals which case ids exist or are held | The check runs inside the authenticated case lookup, after the visibility check, so outsiders and non-members get 401/404 as before | (by construction; `test_legal_hold_stops_every_deletion_inside_the_case` exercises the path) |
| Repudiation | "I never opened it" | Audit entries `case.break_glass` (with reason, hours, expiry) and `case.view` with the grant id; the case keeps a record of grants | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Elevation of privilege | An analyst or viewer uses break-glass | Opening needs the workspace administrator role; ending one needs to be the owner, a member or the holder | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Elevation of privilege | One compromised administrator opens cases alone | The workspace can require a second administrator's approval for each opening (`case.break_glass`); nobody approves their own request | `test_break_glass_can_need_a_second_admin` |
| Spoofing | The reason is a placeholder | 20 characters at least, kept with the grant, shown to the case's people, who can end it and challenge it | `test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner` |
| Tampering | A case loses its lawful basis after people were researched in it | With the policy at "people", a case with people keeps a basis; at "all", none can be cleared; changes are audited | `test_the_policy_starts_off_for_existing_workspaces_and_on_for_new_ones`, `test_only_admins_set_the_policy_and_all_means_every_case` |
| Elevation of privilege | An analyst lowers the policy | Only administrators can change it, and changes are audited with before and after | `test_only_admins_set_the_policy_and_all_means_every_case` |
| Denial of service | Policy reads add load to every case request | Read through a 30-second cache per process; grants are looked up only for cases the person couldn't otherwise see | (design) |

## Residual risk

- **A lawful basis is a declaration, not a proof.** Argus records and enforces that one is chosen; whether it truly
  applies is the organisation's judgement (its data-protection officer, its legal advisers). The audit log makes the
  choice attributable.
- **An administrator who controls the server** (database, configuration) is outside what the application can stop.
  Encryption at rest with customer-managed keys (1.243.0) and the audit chain's independent timestamps narrow this.
- **Notifications reach the inbox, not a phone.** The high alert goes through the workspace's notification channels
  (email, Slack, Teams, SIEM) where configured; organisations relying on break-glass should configure one.
- **New routes that bypass the shared case lookup.** A route that reads a case through the repository directly, not
  through `_case`, must check `access == "break_glass"` itself before writing. This review found three (scan start,
  hold release, Review's steps); new case routes should use `_case`.
- **Workspaces made before 1.241.0 keep "optional"** until an administrator changes it. This keeps upgrades safe;
  the Settings card shows the setting, and the documentation recommends "before a person is researched".
