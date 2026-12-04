# 147 — Search dorks for a person, and search pacing (1.149.0)

## Why person searches found little

1. **Rate limits.** Brave's free plan allows one search a second. A person search starts several
   sources at once (`web_mentions`, `profile_snippets`, `person_documents` and others), so most searches
   got "429 too many requests", and each source stopped at its first refusal.
2. **Details never searched.** Schools and past employers only scored what was found. The town and the
   employer were searched in one query (`"Name" "Town" "Employer"`), which finds only pages naming both.

## Pacing (`argus/accounts/connectors.py`)

Every request to a rate-limited source waits its turn: one request per `1.05 / rate` seconds, per
source, per event loop. The rate is **Brave searches per second** in the owner console (`web_search_per_second`,
default 1). A 429 is waited out (its `Retry-After`, or 1.5 s, 3 s, 4.5 s) and retried up to 3 times.

## The dork plan (`argus/modules/identity/person_dorks.py`)

Runs on the person's name and each known username (the starting points only, depth 0).

| For | Searches |
|---|---|
| Name | `"Name" "detail"` for each of town, employer, past employers, schools (up to 8, deduplicated) |
| | `intitle:"Name"` · `"Name" site:linkedin.com/in` · `"Name" site:facebook.com` |
| | link-in-bio sites · people directories · `site:ac.uk OR site:sch.uk OR site:edu` (when a school is known) · communities |
| Username | handle-reuse sites · link-in-bio sites · `intitle:"handle"` |

At most 14 searches for a name and 3 for a username. Results must contain the name (words in order,
a middle name allowed) or the exact handle. Each kept result records the query that found it and which
known details it names (`matched`); results naming more known details come first. They become profile
or page candidates, scored by `subjects.score` like any other.
