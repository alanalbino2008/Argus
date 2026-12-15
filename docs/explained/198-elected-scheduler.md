# One process runs the scheduled checks

1.201.0 moved work that someone asks for onto a job queue, and 1.202.0 put scans on it. 1.203.0 deals with the
other kind of background work: the checks that run on a timetable.

## What they are

Argus runs about twenty regular checks in the background. Among them:

- scheduled scans and monitors;
- scheduled reports;
- notifications;
- the owner's alerts;
- data retention;
- the daily data-source check;
- backups;
- the watches on accounts, brands, fingerprints and people;
- the janitor that fails scans whose server stopped.

Until now **every web server ran all of them**. Each check was written to be safe that way: a due item is
claimed once, in the database, before it is acted on. But with five web servers, five copies of every check woke
up, read the database and mostly found that another had already done the work. Adding web servers for more
traffic multiplied the background load as well.

## How the leader is chosen

The processes that may run the checks stand for election. They are:

- web servers (`ARGUS_ROLE=all` or `api`);
- the new scheduler processes (`ARGUS_ROLE=scheduler`, started with `argus --scheduler`).

The election is a **lease**: a row in the `leases` table that says who holds it and until when.

| Step | What happens |
|---|---|
| A process starts | It tries to take the lease. If nobody holds it, or the holder's lease has run out, it becomes the leader and starts the checks |
| Every 10 seconds | The leader renews the lease for another 30 seconds. Each standby tries to take it and fails while it is still running |
| The leader shuts down cleanly | It stops its checks and gives up the lease. A standby takes over at its next try, within 10 seconds |
| The leader crashes or loses the database | It stops renewing. When the lease runs out, a standby takes over: within about 40 seconds |
| A leader froze and comes back | At its next renewal it finds the lease is no longer its own and stops its checks at once |
| The leader can't reach the database to renew | It stops its checks, since it can't tell whether another process has taken over, and starts them again when it can renew |

Taking the lease is a single update that succeeds only when it is your lease or it has run out. Two processes
racing for a free lease can't both win, on SQLite or on PostgreSQL. On SQLite there is only one server, and it
is always the leader.

A check that a new leader starts begins from where the database says the work is: due monitors are due, alerts
already sent are recorded as sent. So a change of leader repeats nothing.

Some background work stays on every process, because it belongs to that process:

- the owner's settings sync, which applies settings changed in the owner console;
- the idle lock on the case vault, which protects that process's key;
- the job worker.

## Running it

**One server.** There is nothing to do: it is the leader.

**Several web servers.** There is nothing to do either: one of them is elected. To keep the checks off the web
servers altogether:

- run two `argus --scheduler` processes (a leader and a standby);
- set `ARGUS_SCHEDULED_CHECKS=false` on the web servers.

With Helm, `scheduler.enabled: true` does both. The scheduler pods serve no traffic and need little memory.

## Seeing it

**Owner console → Background work → Scheduled checks** shows:

- which server runs the checks, and since when;
- which checks it runs;
- whether the server you are looking at is standing by.

On the Overview, the health lines for scheduled scans and notifications say **Running** when this server runs
them, or **Running on** another server's name. They show an error when no server holds the lease. The fix is to
start a web server or `argus --scheduler`.
