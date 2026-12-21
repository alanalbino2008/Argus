# Our own DNS history

"What did this name point to last spring?" and "what else has pointed to this address?" are everyday questions
in an investigation. The usual answer is passive DNS: a provider that has recorded DNS answers for years and
sells lookups. Argus already asks some free ones (the `passive_dns` module).

Argus also resolves names itself, all the time: DNS reconnaissance, a domain's mail servers, reverse lookups for
addresses, lookalike domains and brand-watch triage. Until 1.215.0 it used each answer once and forgot it.
1.215.0 keeps them. It is the second part of Argus 2.0's Phase 2, collection we run ourselves (after the
[Certificate Transparency follower](209-ct-follower.md)).

## What is recorded

Every module that resolves names uses one resolver, `ObservedResolver` (`argus/collect/resolver.py`). It is
dnspython's resolver, and it passes each answer on to the DNS history. Only the answer matters: the lookup isn't
slowed down, changed or retried, and a problem recording an answer never breaks the lookup.

For each answer Argus keeps the name, the record type (A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, CAA, SRV), the
value, the TTL, which module saw it, and **when it was first and last seen**. When a name resolves through a
CNAME chain, each step of the chain is kept too.

Values have one spelling: addresses are written in their shortest form, host names in lower case without the
final dot, and a mail server is kept by its host name, so a lookup by host name finds it. TXT records are kept
as they are.

## Whose history it is

- **Per workspace.** An answer is recorded for the workspace whose scan (or brand watch) saw it. Nothing is
  pooled across workspaces: an answer one customer's scan saw never shows up for another customer.
- **Per scan.** Each record says which scan saw it. Reading the history applies need-to-know, as the
  knowledge graph does ([cross-case lookups](205-knowledge-graph-across-cases.md)): answers seen only by scans in a
  restricted case you can't open are left out. Deleting a scan deletes what it saw.
- **Brand watches** record their triage answers for the watch's workspace, with no scan. Those are kept for
  `ARGUS_DNS_HISTORY_KEEP_DAYS` (365 by default) after they were last seen.
- **Outside a scan or a watch**, nothing is recorded.

## Stored so it can be looked up, not listed

Names and values are stored twice:

- as **keyed hashes** (HMAC-SHA-256 with the workspace's knowledge-graph lookup key), which is what lookups use:
  by name, by value, and by registered domain (`www.shop.acme.co.uk` is under `acme.co.uk`);
- as **encrypted text**, with the rest of Argus's encrypted columns, to show the answer.

So the table alone doesn't say which names a workspace has been investigating.

## Written in batches

A scan can resolve thousands of names. Writing each answer as it comes would make the scan wait on the database.
Instead every process that runs scans keeps the answers in memory and writes them every five seconds, and once
more when it stops. An answer seen again before the write only moves "last seen" and adds to the count. Writing
is one upsert per answer: the first time seen is kept, the last time seen and the count move on.

## Looking it up

- **In the graph.** Select a domain or an address: the details panel shows **DNS history**: what the name
  pointed to, or which names pointed to the address, each with the first and last day it was seen.
- **In the API.** `GET /api/v2/dns` with one of `name`, `value` or `zone`:

  ```
  GET /api/v2/dns?name=www.acme.example
  GET /api/v2/dns?value=192.0.2.10
  GET /api/v2/dns?zone=acme.example
  ```

  Each item is one (name, type, value), with `first_seen`, `last_seen`, `seen` (how many times), `ttl`, the
  modules that saw it and how many of your scans did. Most recently seen first, up to 500.

## Turning it on

On by default from Argus 2.0.0 (off before): `ARGUS_DNS_HISTORY=false` (Helm: `dnsHistory.enabled`) turns it off. Migration
0061 adds the `dns_history` table. Nothing is sent anywhere new: the history only keeps answers Argus was getting
anyway.

## Tests

`tests/test_dns_history.py` checks the spelling of values, that nothing is recorded outside a workspace, that
the resolver passes on a whole answer (CNAME chain included) without changing it, that a broken recorder never
breaks a lookup, first and last seen across repeated answers, that hashed keys hide the names, that deleting a
scan deletes its answers (even those still waiting to be written), pruning, lookups by name, value and zone, and
need-to-know for a restricted case. A browser check covers the details panel in both themes and on a phone.
