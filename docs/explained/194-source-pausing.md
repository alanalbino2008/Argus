# Failing sources are paused in scans

The daily source health check (1.193.0) tells you when a source stops working. Until 1.199.0 every scan still
asked a failing source anyway: a register that answers *HTTP 500*, or a site that blocks this server, was asked
again for every person searched. Each scan spent its time on retries and time-outs, and filled its source errors
with the same failure.

## What happens

A source **failing its health check twice running** is **paused**:

- **Scans skip it.** Each scan's warnings say which source was skipped and why ("Module patents_trademarks was
  skipped: it has failed its health check twice running (PatentsView: HTTP 500); it is back as soon as a check
  passes"). That way, a source not searched can't be mistaken for one that found nothing.
- **It is checked again every hour**, not once a day, and it is back in scans as soon as a check passes.
- **A scan that asks for the source by name still runs it.** An investigator can still try it.

Only **failing** sources are paused: one that raised an error, or whose every request failed. A **quiet** source
(answers, finds nothing for the test search) is reported to you, as before, but not paused: it still answers, and
may still find something for someone else.

Two checks in a row means a source has failed for at least a day. A short outage doesn't pause anything.

## Where you see it

**Owner console → Data sources → Source health** marks a paused source *Paused in scans*. The health check in the
owner console (and the alert email) says "paused in scans" beside it.

## Several servers

The checks run on one server at a time, and the result is shared. Each server takes up which sources are paused
when it starts, after each check and every hour. A server that has stopped pauses nothing.

## Turning it off

`ARGUS_SOURCE_HEALTH_PAUSE=false` keeps every source in scans; the checks and alerts carry on.
`ARGUS_SOURCE_HEALTH_HOURS=0` turns off the checks, and with them pausing.
