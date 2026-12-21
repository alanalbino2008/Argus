# Upgrading to Argus 2.0

Argus 2.0.0 finishes what the 1.2xx releases built in preview. Nothing is removed and no data changes shape: an
installation on the latest 1.x upgrades like any other release. Most of what is different is which features are
on when you haven't said, and what the API promises.

Start with one command on the 1.x you run now (1.252.0 or later; on 2.0 it confirms the same things):

```bash
argus --check-upgrade
```

It reads this installation's settings and database and lists what 2.0 changes **here**, and anything to do first.
The owner console shows the same list on its Overview page ("Upgrading to Argus 2.0"). Exit status 0 means
ready; 1 means something to do first. `--json` prints it for scripts. It changes nothing.

## What changes

### Four previews are on by default

| Feature | What it does | To keep it off |
|---|---|---|
| Knowledge graph | Every finished scan is added to one graph per workspace, so a value found in one case is found from another | `ARGUS_KNOWLEDGE_GRAPH=false` (Helm: `knowledgeGraph.enabled: false`) |
| Scans on workers | Scans run as queued jobs: a scan whose server restarts carries on where it got to instead of failing | `ARGUS_SCANS_ON_WORKERS=false` (Helm: `workers.scans: false`) |
| DNS history | Every DNS answer scans see is kept, with when it was first and last seen | `ARGUS_DNS_HISTORY=false` (Helm: `dnsHistory.enabled: false`) |
| Argus Index | The text of every captured page is indexed, so evidence can be searched by word | `ARGUS_PAGE_INDEX=false` (Helm: `pageIndex.enabled: false`) |

If you already set one of these to `false` in your environment, it stays off. With Helm, the chart passes its
values to Argus, so the 2.0 chart's new defaults apply unless your own values file says otherwise.

What they cost:

- **Disk.** The knowledge graph, DNS history and the index grow with your scans and captures. The check gives this
  installation's numbers (scans not yet in the graph, captures to index, scans in the last 30 days). Plan for the
  database to grow by roughly the size of the scans and captures it holds.
- **Background work.** Earlier captures are indexed 25 at a time by the scheduler. Earlier scans are added to the
  knowledge graph by a backfill you start (owner console → Background work → Knowledge graph, or
  `argus --knowledge-backfill`).

The **CT follower** stays off (it reads several MB/s from the Certificate Transparency logs), and the person
search keeps **scoring v1** unless you set `ARGUS_SCORING=v2`.

### Scans on workers

A single server (`ARGUS_ROLE=all`, the default) runs its own worker: nothing to do. If your web servers run only
the API (`ARGUS_ROLE=api`), scans now wait for `argus --worker` processes, so start them before upgrading (Helm:
`workers.enabled: true`). The check warns when an API-only server has seen no worker in the last day.

### API v2 is stable; v1 routes that v2 replaces are deprecated

- `/api/v2` leaves preview. From 2.0 it changes only by adding: new operations, new optional parameters, new
  fields. Breaking changes wait for 3.0, and the API contract check enforces that.
- The v1 routes that have a v2 successor (`GET /api/cases`, `GET /api/investigations`,
  `GET /api/knowledge/entity`) answer with `Deprecation` (1 January 2027) and `Sunset` (1 January 2028), next to
  the `Link` header naming the v2 route, and are marked deprecated in the OpenAPI document and both SDKs' types. **They keep working until the sunset date.** Other v1 routes are
  unaffected.
- The check lists the API keys that called those routes in the last 30 days, so their owners can move. Set your own
  dates with `ARGUS_API_V1_DEPRECATED` and `ARGUS_API_V1_SUNSET`, or leave both empty to send no deprecation
  headers.
- The official clients' `investigations()` and `cases()` helpers read the v2 lists from 2.1.0 (in 2.0.0 they still
  called the v1 routes). Their items have v2's fields: `entities` and `links` where v1 had `nodes_count` and
  `edges_count`, and cases come newest first by creation. To page through a list yourself:
  `client.pages("/api/v2/cases")` in Python, `client.paginate("/api/v2/cases")` in TypeScript.

### The Helm chart is 1.0.0

The chart's version follows the change: 1.0.0 goes with Argus 2.0.0. Its values keep their names; the four
defaults above change, and `workers.scans` now applies whether or not separate worker pods run (without them the
API pods run their own worker).

## Upgrading, step by step

1. **Upgrade to the latest 1.x first** and let its migrations run (`argus --migrate`, or the chart's migration
   Job). Upgrade one major version at a time, from a schema that is current.
2. **Run `argus --check-upgrade`** and deal with every item marked ACTION.
3. **Take a backup**: `argus --backup-to <folder>`, then check it with `argus --backup-check <file>`.
4. **Rehearse on a copy** if your database is large: restore the backup elsewhere, upgrade it, and run
   `argus --knowledge-backfill --check-only` to see what the backfill will add.
5. **Upgrade** the image or package to 2.0.0 (Helm: chart 1.0.0). Migrations run as usual.
6. **Afterwards**: start the knowledge graph backfill from the owner console, and watch the index catch up
   (`GET /api/v2/index/status`) and the database's size over the next days.

## Going back

Migrations only go forward, so going back to 1.x means restoring the backup from step 3. To keep 2.0 but turn
a feature back off, set its variable to `false` (the table above): what it stored stays, unused, and is used
again if you turn it back on.
