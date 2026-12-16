# Reading the Certificate Transparency logs ourselves

Brand watch looks for lookalike domains as soon as they get a certificate (see [Phase 71](71-brand-watch.md)).
Until 1.214.0 it asked two services: crt.sh, by keyword, and Cert Spotter, by name. crt.sh is free and very
useful, and often overloaded. When it failed, the run was partial, and a lookalike certified meanwhile was found
only once crt.sh answered again.

1.214.0 adds the **CT follower**. Argus reads the Certificate Transparency logs themselves, the same logs crt.sh
reads. It is the first part of Argus 2.0's Phase 2, collection we run ourselves.

## What it does

Every publicly trusted certificate is published in Certificate Transparency logs, run by Google, Cloudflare,
DigiCert, Sectigo, Let's Encrypt and others. The follower:

1. **Knows which logs exist** from the list Chrome uses (`log_list.json`). Argus ships with a snapshot and
   refreshes it from Google once a day. It follows every log that is trusted (or about to be) and whose window
   includes certificates being issued now. In December 2026 that is 86 logs from 11 operators.
2. **Reads every new entry**, about 256 at a time, from both kinds of log:
   - **RFC 6962 logs**: `ct/v1/get-sth` for the size, `ct/v1/get-entries` for the entries;
   - **static CT logs** (tiled logs, [c2sp.org/static-ct-api](https://c2sp.org/static-ct-api)): `checkpoint`
     for the size, `tile/data/…` for the entries, served as plain files.
3. **Matches each certificate against every brand watch** with brand watch's own rules (`classify`): the
   brand under another suffix, the brand inside another name (`acmebank-login.com`), look-alike letters
   (`acrnebank.com`) and the brand as a subdomain elsewhere. The brand's own domains, and those on the watch's
   allow list, are ignored, as before.
4. **Saves what matched with the position reached, in one transaction.** A crash or a restart neither skips
   an entry nor records one twice. A precertificate and its certificate count once: both have the same issuer
   and serial number.

Each brand watch run then adds what the follower found since its last run to what crt.sh and Cert Spotter
found. Everything after that (triage, alerts, takedowns) is unchanged.

## When crt.sh is down

A run whose crt.sh search fails is still **complete** when the follower has read every log up to now. The
watch shows crt.sh as **covered**: "crt.sh could not be reached; Argus read every Certificate Transparency log
itself meanwhile". It isn't retried within the hour, because nothing was missed.

"Every log" needs care, because the follower can fall behind on one log (it is down, or it asks us to slow
down). Browsers only trust a certificate that comes with proof it was logged by **at least two different log
operators**. So when every operator but one has been read up to now, every trusted certificate has been seen.
That is the rule `covered()` applies:

| Logs read up to now | Complete? |
|---|---|
| All of them | yes |
| All but one operator's | yes: each certificate is also in another operator's log |
| Two or more operators behind | no: the run is partial, as before |
| Only one operator followed | no |

A log left out on purpose (`ARGUS_CT_LOGS`) counts as not read. The run must also start where the last complete
run ended: from the last time crt.sh answered, or, for a brand too short to search by keyword, the last run.

**The first run still needs crt.sh.** It records which lookalikes exist already, and only crt.sh has that
history. The follower reads forward from when it was switched on. A first run without crt.sh shows the CT logs as
**waiting**, and keeps what the follower found for the next run.

## Not reading everything twice

The follower starts each log where it is when the follower first runs: it never downloads a log's history. A log
added to the list later starts at its first entry, because a new shard is small. A log first seen with over a
million entries starts at its end, since it was in use before Argus knew about it. That leaves the time before
as a gap the coverage rule knows about.

It reads up to 8 logs at once and stops each pass after 50 seconds. That way new brand watches and the daily log
list are picked up. When every log is read to its end, it waits 30 seconds before looking again.

## Being a good reader

- **Rate limits are respected.** A log that answers 429 or 503 is left alone for as long as its `Retry-After`
  says (between 30 seconds and an hour), or for 5 minutes if it doesn't say. Other errors back off exponentially,
  from 30 seconds up to an hour.
- **A contact, if you give one.** Some logs slow down readers that don't say who they are: Geomys's logs ask
  for an email address in the User-Agent. Argus names itself; `ARGUS_CT_CONTACT` adds your contact. Argus never
  sends one unless you set it.
- **Read, not audited.** Argus reads the logs; it doesn't check their signatures or inclusion proofs. That is
  the job of a CT monitor, and brand watch doesn't need it.

## How much it reads

Measured in December 2026 over two minutes, the followed logs grew by about **2,400 entries a second** (Geomys's
logs not counted). The busiest single logs, Let's Encrypt's, grow by about 200 a second.

| | |
|---|---|
| Entries | about 2,400 a second, 200 million a day |
| Download | several MB a second: a tiled entry is about 0.8 KB gzipped, an RFC 6962 entry about 6 KB of JSON (with its chain) |
| CPU | reading a certificate takes about 0.1 ms; matching it against brand watches about 5 µs |
| Database | only matches are stored, kept 30 days |

That's why it is **off by default** (`ARGUS_CT_FOLLOWER=false`). Turn it on where the bandwidth is
affordable. It runs on the process holding the scheduler lease (see [198](198-elected-scheduler.md)), with
brand watch.

## Seeing it work

- **Owner console → Overview** has a **Certificate Transparency** line: "86 logs read up to now", or "Behind:"
  with the operators that are, and why.
- **`GET /api/owner/console/ct`** lists each log: its kind, position and tree size, how far behind it is, its last
  error and when it may be read again.
- **Metrics:**
  - `argus_ct_entries_read_total{operator}`;
  - `argus_ct_matches_total`;
  - `argus_ct_errors_total{operator}`;
  - `argus_ct_lag_seconds{operator,log}`.
- Each brand watch's sources show **CT logs** with how many certificates it read and whether it was complete.

## Tests

`tests/test_ct_follower.py`:

- **Parsing:**
  - certificates and precertificates built with `cryptography`, in both kinds of log;
  - the same certificate's precertificate counts once;
  - an unreadable certificate doesn't stop the log;
  - real entries from a tiled log and an RFC 6962 log (the operators' own test certificates).
- **The log list:** which logs are followed, and `ARGUS_CT_LOGS`.
- **Matching:** the brand watch rules; the brand's own domains and allow list; short brands.
- **Coverage:** every operator, all but one, two behind, a log read only from later, a log left out, a retired log.
- **Following, against stand-in logs of both kinds:**
  - the first pass starts at the end;
  - new entries are read in batches and matched;
  - nothing is read or recorded twice;
  - a 429 is respected as `Retry-After` asks;
  - a new small shard is read from its first entry, a large one from its end.
- **Brand watch:**
  - a crt.sh outage with the follower current: complete, crt.sh covered, the lookalike found and alerted;
  - the same with every log behind: partial;
  - the first run without crt.sh: waiting.
- **Owner console:** the endpoint and the health line, off and on.

Run on SQLite and PostgreSQL. The reader was also run against live logs of both kinds: recent entries from
DigiCert and Let's Encrypt read without an unreadable certificate.
