# 144. Scheduled work follows the plan

On a server that charges for Argus, a workspace whose trial ended became read-only: nothing new could be
started. But what it had already scheduled kept running: monitors kept scanning, watches kept checking, and
scheduled reports kept rendering, for customers who weren't paying, using the server and paid data sources.
The same went for a workspace being closed, and for one on Personal, which doesn't include monitoring.

## What runs now

Before each scheduled job runs, it asks one question (`hosted.runs_scheduled`): does this workspace's plan
allow scheduled work? Yes when the plan is live (trial, active, or a failed payment still in its grace
period), includes monitoring (the trial, Professional and Business), and the workspace isn't closing. A
server that doesn't charge, the owner's own workspaces, and work that belongs to no workspace always run.

It covers every scheduled job that works for a workspace:

| Job | What it does |
|---|---|
| Monitor scheduler | Re-scans watched targets |
| Account watches | Check a case's accounts for changes |
| Person watches | Search again for a person's details every week |
| Exposure watches | Check breach and dark-web sources |
| Fingerprint watches | Run saved Shodan and Censys searches |
| Brand watches | Look for lookalike domains |
| Report scheduler | Render and send scheduled reports |

A skipped job isn't claimed, so it stays due: when the customer chooses a plan, everything that was waiting
runs on the next tick, once. Nothing is deleted or turned off. The plan is cached for 20 seconds, so the
check costs almost nothing. If the check itself fails (the database is down), the job runs, rather than
silently stopping a paying customer's monitoring.

## Creating watches

Creating or changing monitors, account, exposure and report schedules already needed monitoring. Fingerprint,
brand and person watches now need it too (`403` with `upgrade`, as for the others). Acting on what a watch
already found, such as a takedown request or opening a case from a lookalike, works on every plan.
