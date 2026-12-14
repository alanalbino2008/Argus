# Source health: noticing a source that stops working

Many sources read a web page or an API whose shape can change: a store redesigns its developer page, a register
moves its search, a key expires. When that happens the source rarely fails loudly. It finds nothing, and
"nothing found" looks exactly like "nothing there", for every person searched, until someone wonders why.

From 1.193.0 Argus checks its sources itself.

## The daily check

Once a day, each of these sources is asked about a public figure whose records it is known to hold:

| Source | Asked about | Expected |
| --- | --- | --- |
| App publishers | an independent app developer | their apps |
| Podcasts | the same developer, who hosts a podcast | their show |
| Political donations | a well-known political donor | their donations |
| Patents and trademarks | a prolific inventor | their patents |
| Wikidata accounts | a well-known developer's GitHub account | the other accounts their Wikidata entry lists |
| Code hosts | a well-known GitLab username | the account |
| Aircraft register | a name | only that the register can be read (who owns which aircraft changes) |

Each answer is recorded as one of:
- **Working**: it found what it is known to have.
- **Quiet**: it answered but found nothing. The page or API has probably changed.
- **Failing**: it raised an error, or every request failed. A refused or expired key shows here.
- **Off**: it is not set up on this server.

Only these public figures' names are sent, never anything a customer searched. People Data Labs is not
checked, because every lookup is charged.

## Where it shows

- **Owner console → Data sources** has a *Source health* table: each source, what it answered, when it last
  worked, and how many checks in a row it has not. **Check now** runs every check straight away (at most once
  every 5 minutes; it takes a minute or two).
- **The overview's health checks** have a *Data sources* line:
  - a *Check* warning when a source was quiet or failing at the last check;
  - a *Problem* when one has been quiet or failing for **two checks in a row**.
- **Owner alerts**: like every other health check, a problem is emailed to the owner (when alerts and email are
  set up), with a reminder each day while it lasts, and a "fixed" email when the source works again.

## What to do

- **Quiet** usually means the site changed: update Argus, since a newer version may read it again.
- **Failing** with an HTTP 401 or 403 usually means a key to replace (owner console → Data sources). Other
  errors usually mean the site is down for now; a source that recovers clears itself at the next check.

## Settings

`ARGUS_SOURCE_HEALTH_HOURS` (default `24`): how often the sources are checked. `0` turns the checks off. The
check runs only where scheduled work runs (`ARGUS_MONITORS_ENABLED`), and on one server at a time when there are
several. The first check is about ten minutes after the server starts.
