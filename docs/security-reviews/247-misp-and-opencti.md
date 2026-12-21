# Security review: MISP and OpenCTI connections (1.247.0)

Scope: MISP and OpenCTI as workspace connections; looking a case's indicators up in them; reporting MISP sightings
back; sending a case to MISP as an event; the matches kept with a case. Code: `argus/notify/threat_platforms.py`,
`argus/notify/integrations.py` (`misp`, `opencti` connection checks), `argus/notify/channels.py` (validation,
`INTEL`), `argus/storage/notification_repo.py` (`intel_connections`, the outbox skipping `INTEL`),
`argus/storage/intel_repo.py`, `IntelMatchRow` and migration 0076, `argus/api/intel_routes.py`, the deletes in
`InvestigationRepository.delete_investigation`, `NotificationRepository.delete_channel` and the personal-data
erasure (`argus/privacy/requests.py`). Tests: `tests/test_threat_platforms.py`, `tests/test_privacy_requests.py`.

## Assets

- **Platform credentials**: the MISP automation key and OpenCTI token. A MISP key can create events and sightings
  that a whole sharing community sees.
- **Case indicators** leaving Argus: domains, IP addresses, URLs, and email addresses that can identify people.
- **The MISP community's trust**: what Argus publishes into it (events, sightings) is read by others.
- **The case and the workspace's tags**: what a platform says is written back into Argus.
- **The server's network position**, for every new outbound request.

## Actors

- An **analyst** looking up or sending a case; a **viewer** who can read the case.
- A **workspace administrator** configuring a connection (trusted for their workspace, not for the server).
- A **hostile or compromised MISP or OpenCTI server**, or one with poisoned data, answering with crafted values,
  ids, links and text.
- **Another workspace** on the same server.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | A case's indicators sent to a platform that isn't the workspace's | Connections belong to one workspace and are used only for that workspace's cases (a case in another workspace is "not found"); credentials are sealed per row, never returned, and must be re-entered when the host changes | `test_sending_a_case_to_misp_is_audited_and_only_for_misp`, `test_connections_are_validated_and_take_no_alerts` |
| Information disclosure | Alerts and reports (which can name people) delivered to a threat-intel platform by mistake | The outbox never queues events for `misp` or `opencti` connections, whether from alerts, scheduled reports or ticket updates; only their connection check is delivered; the report schedule picker doesn't offer them | `test_without_a_connection_a_lookup_says_so_and_alerts_never_reach_one`, `test_the_connection_test_checks_the_version` |
| Information disclosure | A case shared with a whole MISP community by accident | Events are never published, are tagged `tlp:amber`, and use the connection's distribution, which defaults to *your organisation only*; every attribute inherits it; `to_ids` is off | `test_a_case_becomes_one_unpublished_misp_event_and_later_sends_add_only_whats_new` |
| Spoofing / SSRF | A connection pointed at an internal service or cloud metadata | The same rules as every integration: public hosts only unless the operator allowlists the host; private addresses refused at connect time by the guarded resolver; no redirects followed | `test_connections_are_validated_and_take_no_alerts` |
| Tampering | A platform answers with near misses (MISP `%` wildcards, OpenCTI free-text search) that would mark unrelated entities as known | A hit counts only when the platform's value equals the indicator Argus asked about (case-insensitively) | `test_misp_lookup_keeps_only_exact_values`, `test_opencti_lookup_batches_searches_and_keeps_only_exact_values` |
| Tampering | A crafted attribute UUID or observable id that rewrites a follow-up URL (`../../users/delete`) | Ids must be lower-case UUIDs before they are used in a sighting URL or a link; otherwise no sighting is sent and no link shown | `test_misp_lookup_keeps_only_exact_values`, `test_misp_sightings_go_to_the_attribute_by_uuid` |
| Tampering | Injected markup or control characters in event titles, tags and creator names shown in the case | Every text is cleaned (control and direction-changing characters removed, whitespace collapsed) and cut short; the page escapes every value; links are built by Argus from the connection's own address and a validated id, never taken from the answer | `test_misp_lookup_keeps_only_exact_values` |
| Tampering | GraphQL injection through an indicator value | Values travel as GraphQL variables; the query text holds only aliases Argus numbers itself | `test_opencti_lookup_batches_searches_and_keeps_only_exact_values` |
| Tampering | A failed or hostile lookup wipes what a case knew | A failed lookup leaves earlier matches as they were; an answer Argus can't read (too large, not JSON) is a failure, not "nothing known" | `test_a_failed_lookup_keeps_what_was_known`, `test_misp_lookup_reports_what_went_wrong` |
| Tampering / Repudiation | Duplicate MISP events or sightings when a request is retried or two people press the button | Events have a fixed UUID per workspace, case and connection; Argus searches for it first, so a retry after a lost answer adds to the same event. A sighting is claimed in the database before it is sent, released only if MISP refuses it | `test_a_case_becomes_one_unpublished_misp_event_and_later_sends_add_only_whats_new`, `test_a_lookup_keeps_matches_tags_entities_and_reports_each_sighting_once` |
| Repudiation | Who sent a case to MISP, or looked it up | `investigation.intel_lookup` and `investigation.export` (format `misp`, with the event UUID and result) are audited, the latter also when MISP refuses | `test_a_lookup_keeps_matches_tags_entities_and_reports_each_sighting_once`, `test_sending_a_case_to_misp_is_audited_and_only_for_misp` |
| Elevation of privilege | A viewer sends a case out | Looking up and sending need an analyst; viewers can only read the matches | covered by the route dependencies (`ANALYST`) |
| Denial of service | Huge cases or answers | At most 1,000 indicators per case; MISP searched 50 values at a time, at most 5 pages of 200; OpenCTI 20 searches per request; at most 5 hits per indicator; answers capped at 4 MiB (8 MiB for a whole event); the shared transport's timeouts apply | `test_indicators_are_the_entities_a_platform_can_know_normalised_once_each` |
| Information disclosure | Platform answers outliving the data they describe | Matches are encrypted at rest like other case data and deleted with the scan, with the connection, and with the entity when a personal-data erasure cuts it out of a scan | `test_deleting_the_scan_or_the_connection_removes_its_matches`, `test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases` |

## Residual risk

- **What is sent stays in the platform.** Argus can't recall a MISP event or a sighting, and a personal-data erasure
  in Argus doesn't reach MISP or OpenCTI. Email addresses in a case are personal data: send to a platform your
  organisation controls, keep distribution at *your organisation only* unless sharing is intended, and handle
  erasure there too.
- **Lookups reveal interest.** Asking a platform about an indicator tells whoever runs it, and whoever can read its
  logs, that the workspace is looking at it. Connect only platforms you trust with that.
- **Tags reach the TAXII feed.** A matched entity is tagged, and the workspace's TAXII feed publishes tagged
  entities to its clients. That is usually the point (indicators confirmed by MISP are worth sharing), but a
  workspace that shares its feed widely should know it.
- **Restricted cases.** Investigations are reached by id within the workspace, as every investigation endpoint
  (the STIX export included) is; a case's restriction applies to the case, its items and subjects, not to scans
  attached to it.
- **Platform data is someone's claim.** A MISP event or OpenCTI score is shown as what that platform says, with
  its source; Argus doesn't grade it.
