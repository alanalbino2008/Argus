# The workspace knowledge graph

Until now, every scan in Argus has had a graph of its own. A phone number found in one case is unknown to the
next unless someone searches for it again, and Argus can say a person was an officer of a company but not
"from 2004 to 2012".

1.208.0 lays the base of Argus 2.0's **knowledge graph**: one graph per workspace, built from all of its scans,
in which every fact says where it came from and when it was true. It started as a preview, off unless you turned it on;
from Argus 2.0.0 it is on by default (`ARGUS_KNOWLEDGE_GRAPH=false` turns it off). Later 1.2xx releases add the earlier scans (the backfill), lookups across cases,
matching and AQL over it. It is on by default from Argus 2.0.

## What's in it

**Entities.** One per thing: an email address, a domain, a phone number, a wallet. Each records when it was
first and last seen.

**Claims.** What one source said in one scan. Each claim records:

| | |
|---|---|
| What | the source found the entity (`seen`), or two entities are linked (`OFFICER_OF`, `RESOLVES_TO`...) |
| Source | the module that collected it, and the scan it came from |
| Retrieved | when the source said it |
| True from / to | when the fact was true, where the source said: an officer appointed in 2004 and resigned in 2012, a certificate's validity, the date of a register record |
| Reliability | how far the source can be relied on, A to F, as in the case findings (1.169.0): a register is B, a breach D |
| Details | the confidence and everything else the source reported |

Dates keep the precision the source gave. "2004" means the year, not 1 January 2004.

## One spelling per value

Values are put into a single form for their type before they are compared:

| Type | Example | Stored as |
|---|---|---|
| Phone | `+44 (0)20-7946-0000` | `+442079460000` (E.164, when the number has its country code) |
| Email | `Alice@Bücher.EXAMPLE` | `alice@xn--bcher-kva.example` |
| Domain | `Bücher.Example.` | `xn--bcher-kva.example` |
| IP address | `2001:0db8:0000::0001` | `2001:db8::1` |
| URL | `HTTPS://Example.com:443` | `https://example.com/` |
| Wallet | `0xAbCdEf` | `0xabcdef` (case is kept for Bitcoin's base58 addresses, where it matters) |

## Identifiers are shared, names are not

An email address, domain, phone number, IP address, wallet or username is the same thing wherever it's found,
so each is **one entity across the workspace**. Its claims show every scan that found it.

People, organisations, places and anything generic are **kept per scan**. Two people called John Smith are not
one person, and Argus never merges people without an analyst's say-so. Matching (a later release) will suggest
which ones may be the same, for an analyst to decide.

## Lookups without exposing values

Values are found by a **keyed hash** (HMAC-SHA256) of their normalised form, never by an index on the value itself:

- **Each workspace has its own random key.** The same address gives unrelated hashes in two workspaces, so
  nothing can be matched across customers.
- **The key is sealed** with the installation's encryption key (`ARGUS_ENCRYPTION_KEY`) and kept out of
  account-closure exports. Someone with a copy of the database alone can't check whether an address is in it
  by hashing guesses.
- **Rotating the encryption key** re-seals the key; the hashes stay valid.
- With the **case vault** on, the values, labels and details are encrypted like the rest of the case data.

## When scans are added

When a scan finishes, a background job (`knowledge.ingest`) adds it to the graph. That keeps the server
responsive on a large scan, and an interrupted job is simply run again. Adding a scan is idempotent: each claim
has a fingerprint, so adding the same scan twice changes nothing. Only completed scans are added. The job shows
up in the owner console under Background work as "Knowledge graph".

## Deleting

- **Deleting a scan** deletes its claims, and any entity that no other scan found goes with it. Nothing lingers
  in the graph after the scan that found it is gone.
- **Closing an account** exports the graph with the rest of the workspace's data (without its key) and then
  deletes it.

## Not yet

These come in the next releases:

- the scans from before it was turned on (the backfill);
- looking things up across cases, honouring restricted cases;
- matching;
- AQL over time and source quality;
- a change feed.

Turning it on now starts the graph growing from new scans.
