# Monthly limits for every paid source

1.195.0 gave each workspace a monthly limit on People Data Labs lookups. The other sources Argus can use under
your own keys also charge per request: Brave Search, Serper, SerpApi, TinEye, Whoxy and SocialFetch. A person
search runs dozens of web searches, so a busy workspace, or many workspaces, could use up a plan's searches long
before the month ends, leaving every other workspace with none.

From 1.198.0 every request to these sources is counted against the workspace whose scan made it, and each
source can have a monthly limit per workspace.

## The limits

**Owner console → Data sources**, one for each source, or in the configuration:

| Source | Setting | Counted |
|---|---|---|
| People Data Labs | `ARGUS_PDL_MONTHLY_LOOKUPS` (default 100) | matches only |
| Brave Search | `ARGUS_BRAVE_MONTHLY_SEARCHES` | each search |
| Serper (Google) | `ARGUS_SERPER_MONTHLY_SEARCHES` | each search |
| SerpApi | `ARGUS_SERPAPI_MONTHLY_SEARCHES` | each search, on each engine |
| TinEye | `ARGUS_TINEYE_MONTHLY_SEARCHES` | each search |
| Whoxy | `ARGUS_WHOXY_MONTHLY_LOOKUPS` | each lookup |
| SocialFetch | `ARGUS_SOCIALFETCH_MONTHLY_LOOKUPS` | each lookup |

Except for People Data Labs, the default is **0, no limit**: the requests are still counted, so you can see the
usage before choosing a limit.

- A web search asks every engine with a key, and **counts once against each engine it asks**. With Brave and
  SerpApi on Google and Bing, one search counts once against Brave and twice against SerpApi, as those
  services charge it.
- **A workspace that reaches a source's limit is not sent to that source again until the next month.** The
  others still run: a web search goes on with the engines that have searches left, and says in the scan's source
  errors which one was not asked. When no engine is left, the search stops, as it does when an account is out of
  credits.
- **A request the source refused (a bad key, no credits) or that failed is not counted.**
- The request is reserved before it is sent, so two scans at once can't both take the last one.
- If the count cannot be checked (the database is unreachable), the source is not asked, rather than charged
  without a check, and the scan says so.
- Free sources (Companies House, CourtListener) and subscriptions (OpenCorporates) are not counted.

## Usage

**Owner console → Data sources → Paid sources this month** lists each source with a key set, or used this
month: the requests since the 1st, the limit, and the workspace that used most (the rest are under *more*), marked
when a workspace has reached it.

Scans run from the command line, outside a server, are not counted.
