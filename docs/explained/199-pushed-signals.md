# Servers tell each other at once

1.201.0 to 1.203.0 spread Argus's work over several processes: web servers, workers and a scheduler. They share
one database, and until now they found out about each other's work only by looking at it every so often.

| Who waits | For what | How often it looked |
|---|---|---|
| An idle worker | A job queued on another server | Every half second to 5 seconds |
| A worker running a job | The owner pressing Stop on another server | At its next lease renewal: up to 20 seconds |
| A scan | A cancel asked on another server | At its next checkpoint, about every second |
| A browser following a scan run on another server | New findings | Every checkpoint interval (a second), with a database query each time, per browser |
| Every server | The owner's new settings | Every 30 seconds |
| The owner console | A job it started finishing | A request every 1.5 seconds |

1.204.0 adds **signals**. The server that does something tells the others at once, and they look then.

## How a signal travels

- **PostgreSQL.** Signals use `NOTIFY` on one channel. Each process keeps one database connection listening
  (`LISTEN`). A signal reaches every process within milliseconds.
- **SQLite** (one computer). The signal goes straight to the listeners in the same process.

A signal carries only a nudge, such as "job X is done" or "scan Y saved a checkpoint". It never carries the
work itself, and nothing secret: whoever hears it reads the database, as before. So a lost signal costs only
time. Everything that listens still looks every so often in case one was missed, just much less often. A
browser following a scan on another server looks every 10 seconds instead of every second.

If the listening connection drops (the database restarted, a network blip), the process listens again with a
back-off of 1 to 30 seconds. When it is back, every listener is nudged once to look again, for anything it
missed meanwhile. Until then everything falls back to looking as it did before 1.204.0. Sending a signal
never fails what sent it.

## What is signalled

| Signal | Sent when | Who listens and what they do |
|---|---|---|
| `jobs` | A job is queued, queued again, or given back by a stopping worker | Every idle worker looks for work at once |
| `job` | A job finishes, fails, is cancelled or queued again | The owner console, waiting for that job |
| `job.cancel` | The owner stops a running job | The worker running it stops it at once |
| `scan` | A scan saves a checkpoint with something new, and when it ends | Browsers following that scan through another server load what is new at once |
| `scan.cancel` | Someone cancels a scan running on another server | The server running it checks the database and stops it at once |
| `config` | The owner saves settings or plans in the owner console | Every server applies them at once |

## What changes for you

- A scan you start on a deployment with workers begins straight away. It no longer waits for a worker's next look.
- **Stop** in the owner console, and cancelling a scan on another server, take effect at once.
- The live view of a scan running on another server keeps up with every checkpoint. It also queries the
  database far less often for each browser watching it.
- Settings saved in the owner console apply on every server at once.
- **Check now** in the owner console waits for the check to finish rather than asking again and again.

## Seeing it

**Owner console → Background work → Scheduled checks → Updates between servers** says one of:

- **Pushed at once**;
- **One server: no need** (SQLite);
- **Not connected** (the listening connection is down and the servers are looking every few seconds instead).

On PostgreSQL the Overview has an **Updates between servers** health line. It warns while the listening
connection is down.

There is nothing to set up. Signals need no extra service: PostgreSQL's `LISTEN`/`NOTIFY` is part of every
PostgreSQL.

Connection poolers are the exception. Behind PgBouncer in transaction mode, a `LISTEN` does not stay on one
database connection, so signals may silently not arrive. The console can still say "Pushed at once", because
the listening connection itself looks fine. Everything still works, only at the slower fallback pace. For
pushed signals, point Argus at the database directly or at a session-mode pool.
