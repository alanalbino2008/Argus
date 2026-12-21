# Argus 2.0: what was a preview is now how Argus works

Through the 1.2xx releases, Argus 2.0 was built in pieces, each one off by default so nobody's server changed
under them. 2.0.0 is the release where those pieces become the default. It removes nothing, and no stored data
changes shape: an installation on the latest 1.x upgrades like any other release. What changes is what happens
when you haven't said otherwise, and what the API promises.

## Four features on by default

| Feature | What it does | To turn it off |
|---|---|---|
| Knowledge graph | Every finished scan is added to one graph per workspace, so a value found in one case can be found from another | `ARGUS_KNOWLEDGE_GRAPH=false` |
| Scans on workers | A scan is a queued job: if the server running it restarts or fails, another one carries on from where it got to | `ARGUS_SCANS_ON_WORKERS=false` |
| DNS history | Every DNS answer scans and brand watches see is kept, with when it was first and last seen | `ARGUS_DNS_HISTORY=false` |
| Argus Index | The text of every captured page can be searched by word across the workspace's cases | `ARGUS_PAGE_INDEX=false` |

None of them sends anything new over the internet. They use disk (the graph, the history and the index grow with
your scans and captures) and some background work (earlier captures are indexed 25 at a time; earlier scans join
the graph when the owner starts the backfill). Need-to-know applies to all of them as before: what was found only
in restricted cases stays with the people on those cases.

A single server (the usual `ARGUS_ROLE=all`) runs its own worker, so scans on workers needs nothing new. Servers
that only serve the API (`ARGUS_ROLE=api`) need `argus --worker` processes, which the upgrade check warns about.

Two things stay as they were: the Certificate Transparency follower (it reads several megabytes a second, so it
is only for those who plan for it) and the person search's scoring, which stays v1 unless `ARGUS_SCORING=v2`.

## API v2 is stable

`/api/v2` was a preview while its resources were added. From 2.0 it is stable: it changes only by adding (new
resources, fields, optional parameters), and anything removed is deprecated first, with a sunset date at least a
year later. The API contract check (`docs/api-contract.json`) enforces that in every build.

## The v1 routes that v2 replaces start their clock

Three v1 routes have a v2 successor: `GET /api/cases`, `GET /api/investigations` and `GET /api/knowledge/entity`.
They already said so with a `Link` header. From 2.0 they also say:

```
Deprecation: @1798761600
Sunset: Sat, 01 Jan 2028 00:00:00 GMT
```

That is: deprecated from 1 January 2027, and may be removed from 1 January 2028. **They keep working until then.**
The OpenAPI document and both SDKs' types mark them deprecated, so editors show it. An operator who needs a
different timetable sets `ARGUS_API_V1_DEPRECATED` and `ARGUS_API_V1_SUNSET` to other dates, or to empty for no
headers. Every other v1 route is unaffected.

## The Helm chart is 1.0.0

The chart's version follows the change. Its values keep their names; the defaults above change, and
`workers.scans` now applies whether or not separate worker pods run (without them, the API pods are their own
workers).

## How to upgrade

`docs/UPGRADING-2.0.md` has the steps. In short: upgrade to the latest 1.x first, run `argus --check-upgrade` and
deal with what it marks ACTION, take a backup, then upgrade. The check still works on 2.0, where it confirms the
same things: which features are on, whether workers are running, which keys still call the replaced routes, and
whether migrations are applied.
