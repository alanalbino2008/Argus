# 143. The status page

When Argus is slow or down, customers want to know whether it's them or us, and whether anyone is on it.
Without a status page they write to support, or leave. Before 1.143.0 there was nowhere to tell them.

## What customers see

`/status` (and `/api/status` as JSON), public on a server that charges for Argus or shows its home page:

* **Overall**: *All systems working*, *Planned maintenance in progress*, *Some things are slow or failing*,
  or *Argus is having an outage*.
* **Components**: the website and API, scans and monitoring, sign-in emails and payments, each shown only
  when this server uses it. The website and API are checked live (the database answers in 3 seconds);
  scans by whether the scan scheduler is running.
* **Now**: open incidents with every update, newest first.
* **Past 30 days**: resolved incidents.

The result is cached for 15 seconds. The page doesn't reload itself (a timed reload is an accessibility
failure); Argus's own banner checks every two minutes. It shows nothing
internal: no versions, hosts or error messages. The home page links to it, and while an incident is open
Argus shows a banner at the top of every page (dismissible for the session).

## Incidents

The owner posts them from the owner console, *Status page* tab: a title, how bad it is (**minor**, which
shows the components affected as degraded; **major**, an outage; or planned **maintenance**), what it
affects (nothing ticked means everything), and a first message. Updates move it through *investigating*,
*identified*, *monitoring* and *resolved*. Maintenance can be posted as *scheduled* ahead of time: it
changes nothing until it starts. Posting, updating and deleting are in the audit log; deleting needs a
fresh authenticator code.

Incidents are kept in `app_state`: the last 100, with resolved ones dropped after 90 days.

## What it can't do

A status page served by Argus can't say Argus is down: when the server is unreachable, so is its page.
Use an external uptime monitor on `/healthz` too (see the deployment guide); most offer a public status
page of their own.
