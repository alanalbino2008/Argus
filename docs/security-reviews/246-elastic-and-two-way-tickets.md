# Security review: the Elastic channel and two-way tickets (1.246.0)

Scope: the Elastic notification channel and audit-stream target; **Sync status back** on Jira and ServiceNow
channels, in both directions: closed tickets resolving alerts (`TicketSync`), and alerts closed in Argus commenting
on their tickets (`alert.resolved` deliveries). Code: `argus/notify/channels.py` (validation), `argus/notify/integrations.py`
(`elastic`, `elastic_document`, `_jira_resolved`, `_servicenow_resolved`, `_jira_search`), `argus/notify/ticket_sync.py`,
`NotificationRepository.sync_channels` and `enqueue_ticket_update` in `argus/storage/notification_repo.py`,
`_closed_now` and `_tell_tickets` in `argus/api/monitor_routes.py`, the `ticket-sync` loop in `argus/api/server.py`.
Tests: `tests/test_ticket_sync.py`, `tests/test_integrations.py`.

## Assets

- **Integration credentials**: the Elastic API key, Jira API token, ServiceNow password. Sealed at rest, as before.
- **Alert state**: whether an alert is open, who closed it, and why. Alerts drive the team's work.
- **The audit trail**: who changed an alert.
- **Alert contents** sent outside Argus: headlines, notes, who closed it.
- **The server's network position**, for every new outbound request.

## Actors

- A **workspace administrator** configuring a channel (trusted for their workspace, not for the server).
- A **ticketing-system user** who is not an Argus user, but can label, edit and close tickets.
- A **compromised or hostile Jira, ServiceNow or Elasticsearch server**, answering with crafted data.
- An **Argus analyst** closing alerts, whose note travels to the ticket.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Spoofing | A ticket labelled with another workspace's alert id closes that alert | The sync looks up each alert **in the channel's own workspace** only; any other alert is not found | `test_a_closed_ticket_resolves_its_alert_once_and_only_in_its_workspace` |
| Spoofing / Tampering | A ticketing user closes alerts the team still wants open | Sync is off unless an administrator switches it on per channel; only alerts that are open or investigating change; a ticket resolves its alert **once**: if someone reopens the alert, the same ticket can't close it again; the activity names the ticket and its resolution | `test_status_sync_is_off_unless_asked_and_kept_on_edits_that_dont_mention_it`, `test_a_closed_ticket_resolves_its_alert_once_and_only_in_its_workspace` |
| Spoofing | An issue carrying several alerts' labels (copied or edited) closes all of them | An issue whose labels name no alert, or more than one, is skipped; severity labels (`argus-severity-*`) never count as alert ids | `test_closed_jira_issues_are_read_page_by_page`, `test_which_labels_name_an_alert` |
| Tampering | Ticket fields injected into Argus: markup, control characters, huge strings in the status or resolution name | Only the key, status and resolution name are read; each is cleaned (control characters removed) and cut to 32 or 60 characters before it is written into the activity note | `test_closed_jira_issues_are_read_page_by_page`, `test_closed_servicenow_incidents_are_read` |
| Tampering | A hostile ticketing server returns an issue key or sys_id that rewrites the follow-up URL (`../../myself`) | A Jira key must match `PROJECT-123`, a ServiceNow sys_id must be 32 hex characters; anything else means "nothing to update", and no second request is sent | `test_an_alert_closed_in_argus_comments_on_its_jira_issue`, `test_an_alert_closed_in_argus_adds_a_work_note_to_its_incident` |
| Tampering | An analyst's note, or a name found online in an alert, adds links, mentions or macros to the Jira comment | The comment is a `{noformat}` block, inside which Jira interprets nothing; the closing tag is neutralised in the text (unchanged helper from issue creation). ServiceNow work notes are plain text | `test_an_alert_closed_in_argus_comments_on_its_jira_issue` |
| Tampering | An Elastic index name that rewrites the request path (`a/../b`, `_internal`) or a URL with a path | The index must match Elasticsearch's own rule (lower case, no leading `_`, `-` or `+`, no `/`); the URL must be the endpoint only; both are quoted in the request | `test_elastic_channels_are_validated` |
| Repudiation | Alerts change without a human, and nobody can tell why | Every sync resolution is audited as `alert.update` by `integration:<channel id>` (named after the channel) with the ticket and its resolution; the alert's activity says `Ticket SEC-12 closed: Done (Fixed)` | `test_a_closed_ticket_resolves_its_alert_once_and_only_in_its_workspace` |
| Information disclosure | Closing an alert sends its note to every ticketing channel | Only channels that have sync on **and** delivered this alert's ticket are told; channels that never saw the alert get nothing, and closing an already-closed alert sends nothing again | `test_closing_an_alert_in_argus_queues_a_comment_for_its_synced_ticket_only` |
| Information disclosure / Spoofing | A channel pointed at an internal host (SSRF), or a changed host keeping old credentials | Unchanged channel rules apply to Elastic: public hosts only unless the operator allowlists the host; private addresses are refused at connect time; changing the host requires entering the API key again | `test_elastic_channels_are_validated` |
| Information disclosure | The Elastic API key leaks through the API or the UI | Stored sealed with the other channel secrets; never returned; the public settings hold only the endpoint, host and index | `test_elastic_channels_are_validated`, `test_elastic_is_offered_and_can_stream_the_audit_log` |
| Elevation of privilege | Over-privileged integration accounts | The docs ask for an Elastic key with only `create_doc` on one index; for sync, Jira and ServiceNow accounts need only read and comment / work-note rights on Argus tickets | documentation (`docs/API.md`) |
| Denial of service | A loop: Argus resolves an alert from a ticket, which comments on the ticket, which ... | Resolutions made by the sync go straight to the alert store and enqueue nothing; only a person's change through the API tells tickets. Comments don't change a ticket's status | `test_a_closed_ticket_resolves_its_alert_once_and_only_in_its_workspace` |
| Denial of service | A ticketing server answering with endless pages, or slowly | At most 10 pages of 100 tickets per channel per run, over the last 7 days; the shared transport's timeouts and body limits apply; one channel's failure is logged and doesn't stop the others | `test_closed_jira_issues_are_read_page_by_page` |
| Denial of service | Retried Elastic deliveries filling the index with duplicates | Each event is written with `_create` under its own event id; a retry gets 409 and counts as delivered | `test_a_retried_elastic_delivery_is_not_a_duplicate`, `test_audit_entries_stream_into_elastic_once_each` |

## Residual risk

- **Anyone who can close an Argus ticket can resolve its alert.** That is the feature: the team works in Jira or
  ServiceNow. Whoever administers the ticketing project decides who can close tickets there; switch sync on only
  for projects whose members you would trust to resolve alerts. The audit trail and the alert's activity say which
  ticket did it, and reopening the alert sticks.
- **Alert ids are not secrets.** A ticketing user who learns another alert id in the same workspace could label an
  issue with it and close it. The workspace boundary holds; within a workspace, the residual risk above applies.
- **Comments are one-way.** Argus tells the ticket what happened but doesn't move the ticket through its workflow,
  because workflows differ per team. A ticket can stay open after its alert closes.
- **Sync is polled.** A closed ticket resolves its alert within the sync interval (10 minutes by default), and only
  if it was closed in the last 7 days.
- **Data in the SIEM is out of Argus's hands.** Elastic retention, access and deletion follow the cluster's own
  policies; personal-data requests in Argus (1.242.0) don't reach documents already indexed there.
