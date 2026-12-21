# Audit timestamps: proof the audit log wasn't rewritten, and signed release files

Argus' audit log is a hash chain: each entry carries the hash of the one before, so editing or deleting an entry
breaks every hash after it, and *Verify integrity* says so. There was one gap. Someone with write access to the
database could change an entry and then recompute every hash after it. The chain would link up again, and the
check would pass. 1.248.0 closes that gap, and signs the release files the way the image was already signed.

## What an anchor is

Once a day, if anything was written to the log since the last time, Argus takes the hash of the newest entry and
sends it to a **timestamp authority** (RFC 3161, the standard behind signed PDFs and code-signing timestamps). The
authority signs "this hash existed at this time" with its own key and sends back a small token. Argus keeps the
token next to the entry it anchors. That's an **anchor**.

Argus never holds the authority's key, so nobody who controls the Argus server can make a token for a different
hash, or for an earlier time. If someone later rewrites the log from some point on, the anchored entry's hash
changes, and it no longer matches the one in the token. The rewrite is caught, however carefully the hashes were
recomputed.

Only the 32-byte hash leaves the server. It tells the authority nothing about any entry.

## Setting it up

Set `ARGUS_AUDIT_TIMESTAMP_URL` to an authority's address (or set it in the owner console under Security). If you
already use a timestamp authority for evidence (`ARGUS_EVIDENCE_TIMESTAMP_URL`), Argus uses that one when no audit
authority is set. Without either, nothing changes.

`ARGUS_AUDIT_TIMESTAMP_HOURS` (default 24) sets how often. A shorter period shortens the window in which entries
could be changed unnoticed, since a forger has to stop before the latest anchor.

Pick an authority your auditors accept: a qualified trust service if you need evidence that holds up in court in the
EU or UK, or your organisation's own. A free public one is better than none.

## Checking

- **In Argus.** *Verify integrity* on the Audit log card in Settings (platform administrators) now also checks every
  anchor. "Audit log was rewritten" means an anchored entry no longer has the hash that was timestamped. The weekly integrity check
  and `argus --check` do the same.
- **Without Argus.** Each anchor's token downloads from `GET /api/audit/anchors/{id}/token`. OpenSSL checks it:

  ```bash
  openssl ts -reply -in anchor.tsr -text
  openssl ts -verify -in anchor.tsr -digest <the anchored hash> -CAfile <the authority's CA certificate>
  ```

- **In an export.** An audit export (JSON Lines) now lists the anchors over its span, with their tokens, inside its
  signed manifest. `argus --verify-audit export.jsonl` checks that every anchored entry in the file still has the
  anchored hash.

Each anchor is also written to the audit log itself (`audit.anchor`). If you stream the log to a SIEM, the SIEM
keeps a copy of every anchor outside Argus' database. That matters: someone who rewrites the log could also delete
anchor rows, and only an outside copy proves they existed.

## Signed release files

The image Argus publishes has been signed with Sigstore since the supply-chain work (explainer 98). Now the other
release files are too: the Python wheel, the source archive, the Helm chart and the SBOM. Each has a
`<file>.sigstore.json` signature bundle next to it on the GitHub release, and a build-provenance attestation saying
which workflow built it from which commit. Explainer 98 has the commands to check them. It also had a mistake that
this release fixes: its image check only accepted releases made from a tag, and refused genuine ones started from
the Actions page.
