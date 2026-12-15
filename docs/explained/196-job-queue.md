# Durable background jobs and worker processes

Until 1.201.0 everything Argus did in the background ran as a task inside the web server's own process. Those
tasks included scans, the daily source checks and the owner's "Check now". If that process restarted, work in
progress was lost, and a busy server had no way to hand work to another machine.

1.201.0 adds a **job queue in the database**: the base that scans, scheduled checks and report rendering will
move onto in the next releases of Argus 2.0.

## How a job runs

1. Something asks for work (for now, the owner's **Data sources → Check now**). Argus saves a **job**: what kind
   of work, for which workspace, and its details (encrypted when the case vault is on). The request answers at
   once with the job.
2. A **worker** takes the job. It holds a **lease** on it, which it renews every few seconds while the job runs.
3. When the job finishes, the worker saves the result. The owner console's button waits for that and then says
   every source was checked.

## When things go wrong

| What happens | What Argus does |
|---|---|
| The job fails (a source times out, the network drops) | Tried again after about 10 s, then 20 s, 40 s and so on, up to an hour. Each wait is a little random, so jobs that failed together are not all retried together |
| It keeps failing | After its last attempt it is marked **given up** and listed under **Background work → Failed**, with the last error, for the owner to retry |
| Trying again cannot help (what it was about was deleted) | It is marked **failed** at once, without retries |
| The worker crashes or loses the database | Its lease runs out, and the job is queued again for another worker (and counts as an attempt) |
| The worker is shut down | It lets running jobs finish for up to 20 s, then gives the rest back to the queue (this does not count as an attempt) |
| The owner presses **Stop** | A waiting job is cancelled; a running one is stopped at the worker's next lease renewal |
| The same job is asked for twice | A job with an idempotency key is queued once. The "Check now" button returns the check already waiting or running |
| A job runs for longer than its kind allows | It is stopped and counts as a failed attempt |

## Several workers

With PostgreSQL, any number of processes can take jobs from the same queue:

- **No job is taken twice.** A worker locks the jobs it is choosing between with `FOR UPDATE SKIP LOCKED`, so
  other workers skip them rather than wait. (SQLite, for one computer, uses a compare-and-swap on the job's
  status instead.)
- **Fair shares.** Among jobs of the same priority that are ready, a worker takes one from the workspace with
  the fewest jobs running. One workspace with hundreds of jobs cannot hold up everyone else's.
- A worker does not take jobs while the case vault is locked, because their details are encrypted until it is
  unlocked.

## Roles

`ARGUS_ROLE` says what a process does:

| Role | Website and API | Scheduled checks | Runs queued jobs |
|---|---|---|---|
| `all` (default) | yes | yes | yes |
| `api` | yes | yes | no |
| `worker` (`argus --worker`) | no | no | yes |

A single server needs nothing new: `all` runs everything, as before. A larger deployment runs `api` replicas
behind the load balancer and as many `argus --worker` processes as it needs. `ARGUS_WORKER_CONCURRENCY` (default
4) sets how many jobs each worker runs at once. In a later release scans move onto workers, and the scheduled
checks get a role of their own.

## In the owner console

**Background work** shows:

- how many jobs are waiting (and how long the oldest has waited), running, done in the last week, failed and
  cancelled;
- every worker, what it runs, how busy it is, and when it was last seen (a worker not seen for two minutes is
  marked **Stopped**);
- the jobs running now, with **Stop**;
- failed jobs with their last error, with **Retry** (attempts start again).

The Overview's health checks include **Background work**. They show a problem when jobs have waited over five
minutes with no worker running, and a warning when jobs wait over 15 minutes or have failed. Retrying and
stopping jobs are recorded in the activity log.

Finished jobs are kept for a week and failed ones for a month, then removed.

## For developers

A kind of job is a function registered with `@job("kind", timeout=..., max_attempts=..., priority=...)` in
`argus/jobs/handlers.py`. It gets the job, the server's state and an event that is set when the owner asks it
to stop, and returns a small result. Raise `PermanentError` when trying again cannot help. Queue a job with
`app.state.jobs.enqueue(kind, payload, workspace_id=..., **defaults(kind))`.
