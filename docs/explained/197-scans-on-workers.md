# Scans on workers, resumed after a crash

1.201.0 added a job queue in the database and worker processes to run it. 1.202.0 puts scans on it.

Until now a scan ran inside the web server that started it. If that server was restarted for an upgrade, or the
machine failed, the scan was marked failed and had to be run again from the start. Every finding it had made,
and every request to a data source, had to be made again.

## Turning it on

Set `ARGUS_SCANS_ON_WORKERS=true`. Starting a scan then saves it and queues it; a worker runs it.

- **One server** (`ARGUS_ROLE=all`, the default) has a worker of its own. A scan still runs on that server, but
  if the server restarts mid-scan, the scan carries on after the restart.
- **Several servers** run `ARGUS_ROLE=api` web servers and `argus --worker` processes. With Helm, set
  `workers.enabled: true`; see [the deployment guide](../DEPLOYMENT.md).

It was off by default at first; from Argus 2.0.0 it is on by default (`ARGUS_SCANS_ON_WORKERS=false` turns it off).

## When a worker stops

| What happens | What Argus does |
|---|---|
| The worker is shutting down (an upgrade, scaling down) | It hands its scans over at once. What they found is saved, they stay running, and their jobs go back to the queue without counting as a failed attempt. The next worker carries on |
| The worker crashes, or loses the database | It stops renewing its lease on the job (a minute long). Within about a minute and a half the job is queued again and another worker takes the scan |
| A frozen worker comes back after its scan was taken over | At its next lease renewal it finds the job is no longer its own and hands the scan over as a stopping worker does. It never marks the scan cancelled or finished, and the new worker's next checkpoint (within a second) brings the record up to date |

The janitor that fails scans whose server stopped answering leaves these scans alone: they are not lost, only
moving. A scan whose job finally gives up (after three attempts) is failed as before.

## Carrying on from where it got to

At every checkpoint (about once a second) a scan saves what it has found. It also saves which findings it has
**finished with**: every data source has been asked about them. That list is saved only after everything those
findings led to has been saved, so it never claims more than was done.

The next worker:

1. loads the scan's findings so far;
2. skips the findings it had finished with, so no data source is asked the same question again;
3. looks into the rest, in order of depth, as the scan would have;
4. writes a line in the scan's log: "Resumed on another worker: 42 findings kept, 7 still to look into".

The scan ends with the same findings it would have had without the interruption, each found once.

## What else moves with it

- **The live view.** The browser's live view already followed a scan running on another server, by reading its
  checkpoints, so it follows the scan from worker to worker.
- **Cancelling.** A scan still waiting for a worker is cancelled at once. A running scan stops at its next
  checkpoint, as before.
- **Follow-ups.** When the scan finishes, the worker records the scan as remediation evidence, checks a
  monitor's drift alerts and the saved-query alerts, and, for a scan started from a case, adds the people it is
  sure of to the case.
- **Routes.** A scan meant to leave through an egress route (Tor, a VPN) carries the route's name, never its
  address. A worker without that route fails the scan and says why, rather than run it without the route.

## Not yet on workers

The scans of playbooks and known-details searches still run in the web server that started them, because the
playbook waits for each one. They move with the scheduler in a later release.

A scan waiting in the queue counts towards the server's limit of scans at once (`ARGUS_MAX_CONCURRENT_SCANS`)
only once a worker starts it. How many scans run at once is then the number of workers ×
`ARGUS_WORKER_CONCURRENCY`.
