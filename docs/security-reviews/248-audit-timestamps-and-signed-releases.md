# Security review: audit chain timestamps and signed release files (1.248.0)

Scope: trusted (RFC 3161) timestamps on the audit chain's head; checking them in `AuditLog.verify`, the integrity
check and audit exports; the anchor routes; Sigstore signatures and build provenance for the release files. Code:
`argus/security/audit_anchor.py`, `AuditAnchorRow` and migration 0077, `AuditLog.verify`
(`argus/storage/security_repo.py`), `argus/storage/integrity.py` (`audit_chain`), `argus/api/audit_routes.py`
(anchors, the export manifest), `argus/api/security_routes.py` (`/api/audit/verify`),
`argus/security/audit_export.py` (`check_anchors`), `trusted_timestamp` (`argus/evidence/capture.py`),
`.github/workflows/release.yml`. Tests: `tests/test_audit_anchors.py`, `tests/test_security.py`,
`tests/test_cluster.py`.

## Assets

- **The audit log's integrity**: evidence for auditors, regulators and courts that what it says happened, happened.
- **The audit log's content**: who did what, on which case. None of it should leave the server for a timestamp.
- **The release files** people install: the wheel, the source archive, the Helm chart, the SBOM.

## Actors

- A **platform administrator** (anchors, the check, exports).
- An **insider or intruder with write access to the database**, who wants to change or remove history unnoticed.
- A **hostile or failing timestamp authority**, or someone on the network path to it.
- An **attacker who replaces a release file** (a compromised mirror, a man in the middle, a hijacked release).

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Tampering | An entry edited and every later hash recomputed, so the chain is consistent again | The head's hash is timestamped by an authority whose key Argus doesn't hold; `verify` fails when an anchored entry's hash differs from the anchored one, even though the chain links up | `test_a_rewritten_chain_fails_its_anchors` |
| Tampering | History cut off after an anchor (entries deleted from the end) | An anchor whose entry is gone is reported as broken | `test_an_anchored_entry_that_disappears_is_caught` |
| Tampering | Anchors deleted from the database along with the rewrite | Each anchor is also an audit entry (`audit.anchor`, with the hash), so it reaches SIEM audit streams and exports outside this database; exports carry the tokens. The database alone can't prove an anchor never existed: keep a stream or periodic exports | `test_the_head_is_anchored_once_until_the_chain_grows`, `test_exports_carry_the_anchors_and_verify_them` |
| Tampering | An exported file's chain rewritten together with its manifest's anchors | The manifest, anchors included, is signed with the server's Ed25519 key; `--verify-audit` checks every anchored entry in the export against its anchor, and that each token is for the hash it claims | `test_exports_carry_the_anchors_and_verify_them`, `test_an_export_of_a_rewritten_chain_fails_against_its_anchor` |
| Spoofing | An authority, or someone in the path, returns a token for another hash, garbage, or an oversized answer | A token is kept only if granted (`timestamp_granted`), at most 64 KiB, and it carries the head's hash; otherwise nothing is stored and the failure is counted (`argus_audit_anchor_failures_total`). Argus doesn't check the authority's certificate chain itself: `openssl ts -verify` with the authority's CA does, and the docs say so | `test_a_token_that_is_missing_or_for_another_hash_is_refused` |
| Information disclosure | Audit content sent to a third party | Only the 32-byte hash of the newest entry is sent (it reveals nothing about any entry); the request goes through the same guarded resolver as evidence timestamps (no private addresses unless allowed, no redirects) | `test_the_head_is_anchored_once_until_the_chain_grows` |
| Denial of service | A failing or slow authority stalls the scheduler or floods it with requests | One request per period, only when the log grew; 20-second timeout; failures are logged and counted, never raised; manual anchors are limited to 5 a minute per administrator | `test_an_authority_that_fails_is_reported_not_raised` |
| Repudiation | Who took an anchor by hand | `POST /api/audit/anchors` records the administrator as the anchor entry's actor | `test_only_platform_administrators_see_or_take_anchors` |
| Elevation of privilege | A workspace administrator reads or triggers anchors (they cover every workspace's entries) | Anchor routes and `/api/audit/verify` need a platform administrator | `test_only_platform_administrators_see_or_take_anchors` |
| Tampering (supply chain) | A replaced wheel, source archive, chart or SBOM | Each is signed keylessly with Sigstore by the release workflow (bundle on the release) and has a build-provenance attestation; the docs give the `cosign verify-blob` and `gh attestation verify` commands with the workflow identity pinned | release workflow (`release.yml`), docs 98 |
| Spoofing (supply chain) | The documented identity check refusing genuine releases, so people stop checking | Releases dispatched from Actions are signed as `refs/heads/main`; the documented pattern now accepts that and tags, nothing else | docs 98 |

## Residual risk

- **An anchor proves a hash existed at a time, not that the log was honest before.** Entries written between two
  anchors can be changed undetectably by someone who also rewrites everything after them, until the next anchor.
  Shorten `ARGUS_AUDIT_TIMESTAMP_HOURS` if that window matters.
- **Trust moves to the authority.** Choose one your auditors accept (a qualified trust service under eIDAS, or your
  organisation's own). A free public authority is better than none but may not be accepted as evidence.
- **Anchors deleted with the database** can't be proved missing from the database alone. Stream the audit log to a
  SIEM or keep exports elsewhere: those copies hold every `audit.anchor` entry.
- **Signatures are only as good as checking them.** Nothing forces an operator to verify a file before installing
  it; admission policies (Kyverno, Sigstore's policy-controller) can enforce it for the image.
