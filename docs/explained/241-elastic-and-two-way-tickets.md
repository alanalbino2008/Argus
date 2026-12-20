# Elastic, and tickets that stay in step with alerts

Argus could already send alerts to Splunk and Microsoft Sentinel, and open one Jira issue or ServiceNow incident
per alert. 1.246.0 adds Elastic to the SIEMs, and makes tickets work in both directions.

## Elastic

Add a destination of type **Elastic** with your Elasticsearch endpoint and an API key. Every Argus event (alerts,
scheduled reports, tests, and audit entries if you stream the audit log there) becomes one document in
`logs-argus.events-default`, or the index or data stream you name.

Two details make it pleasant to run:

- **No duplicates.** Each document is written under its event's own id with `_create`. If a delivery is retried
  because a response was lost, Elasticsearch says the document already exists, and Argus counts that as delivered.
- **Elastic Common Schema.** Documents use the field names Elastic Security and Kibana expect: `@timestamp`,
  `message`, `event.kind` (`alert` for alerts), `event.severity` (21, 47, 73 or 99 for low to critical), `log.level`,
  `url.full` (the link back to Argus), with the whole Argus event under `argus` for anything else.

The key needs nothing more than the `create_doc` privilege on that one index.

## Two-way tickets

On a Jira or ServiceNow destination, tick **Sync status back**. From then on:

**When your team closes the ticket, Argus resolves the alert.** Every 10 minutes Argus asks Jira for issues
labelled `argus` that reached a *Done* status, or ServiceNow for incidents whose correlation id starts `argus-` and
that are Resolved or Closed, over the last week. Each ticket names its alert (`argus-alert_1a2b3c…`), so Argus
resolves that alert, if it is still open or being investigated. Its activity says what happened:

> Jira SEC-12 · open → resolved · Ticket SEC-12 closed: Done (Fixed)

**When someone closes the alert in Argus, the ticket hears about it.** Resolving an alert or marking it a false
positive adds a comment to its Jira issue, or a work note to its ServiceNow incident, saying who closed it and
with what note. Argus doesn't move the ticket through your workflow; your team does that.

Some things it deliberately won't do:

- It never touches an alert in another workspace, even if someone copies a label onto a ticket.
- It resolves an alert **once** per ticket. If someone reopens the alert because the fix didn't hold, the old
  closed ticket won't close it again. Open a new ticket, or close the alert by hand.
- It doesn't comment on tickets for alerts it resolved itself, so the two systems never ping-pong.
- Only channels that created the alert's ticket are told when it closes.

Every change the sync makes is in the audit log, by `integration:<channel id>`, with the ticket that caused it.

## Setting it up

- **Elastic**: create an API key with `create_doc` on the index (plus `auto_configure` if the data stream doesn't
  exist yet), and paste the encoded key.
- **Jira**: the account also needs to browse the project's issues and add comments.
- **ServiceNow**: the integration user also needs to read and update incidents (the `itil` role covers both).
- **Interval**: `ARGUS_TICKET_SYNC_MINUTES` (default 10; 0 turns the sync off for the whole server).

The details, with example requests, are in `docs/API.md` under *Ticket status sync* and *Elastic*. The security
review is `docs/security-reviews/246-elastic-and-two-way-tickets.md`.
