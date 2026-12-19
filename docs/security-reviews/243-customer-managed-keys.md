# Security review: field encryption with customer-managed keys (1.243.0)

Scope: encrypting case data in the database with field keys wrapped by a key service (AWS KMS, Google Cloud KMS,
Azure Key Vault, Vault Transit, or a local key); per-case keys for evidence files; unwrapping at start; rotation,
re-wrapping, the re-encryption pass and destroying keys. Code: `argus/security/keyring.py` (formats, keys in memory),
`argus/security/kms.py` (key service clients), `argus/storage/key_store.py` (loading, rotation, the pass, case keys),
`argus/security/vault.py` (the encrypted column types), migration `0075`, the owner console routes under
`/api/owner/console/encryption`. Tests: `tests/test_field_keys.py`.

## Assets

- **Case data at rest**: titles, purposes, notes, scan targets and findings, evidence, audit details, in the
  database, its replicas and its backups.
- **Evidence files**, including copies that outlive their case in object storage or backups.
- **Field keys and case keys**: whoever has them reads the data.
- **The key-encryption key** in the customer's key service, and the credentials that let Argus use it.
- **Availability**: Argus must not lose data while keys change, nor run without being able to read what it stored.

## Actors

- Someone with a **copy of the database or a backup** (a stolen backup, a cloud operator, a careless export).
- Someone with **write access to the database** but not the servers (a compromised database account), who may tamper
  with stored values or wrapped keys.
- The **owner** of the installation, who rotates and destroys keys; a compromised owner session.
- The **key service**, trusted to hold the KEK, and the network path to it.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | A copied database or backup reveals case data | Sensitive columns are sealed with AES-256-GCM under field keys; field keys are stored only wrapped by the KEK, which never leaves the key service | `test_case_data_is_encrypted_and_keys_rotate_while_argus_runs`, `test_rows_never_hold_a_key` |
| Information disclosure | Evidence copies outlive their case (bucket versions, replicas, bucket backups) | Each case's files are sealed with that case's key; the key is a row tied to the case (`ON DELETE CASCADE`), so deleting the case deletes the key | `test_evidence_files_are_sealed_with_their_case_key_and_go_with_the_case` |
| Tampering | A sealed value is copied into another column or row, or relabelled with another key's id | The associated data binds each value to its column and key id; opening fails instead of returning the other value | `test_values_name_their_key_and_are_bound_to_their_column` |
| Tampering | A wrapped field key is moved onto another key's row | The wrapped payload carries its key id (`argus-field-key/1|<id>|<key>`), checked after unwrapping; AWS and Google also bind it as encryption context / associated data | `test_every_key_service_wraps_and_unwraps` |
| Spoofing / information disclosure | A tampered wrapped Azure key points at an attacker's host, so Argus sends its bearer token there | The key version URL from a stored key is accepted only on the configured vault's scheme and host; anything else is refused before a token is requested | `test_a_stored_azure_key_never_sends_the_token_elsewhere` |
| Information disclosure | Key material or tokens in logs and errors | Errors carry the service, operation, HTTP status and the service's error code, never its message, a key or a token; the status endpoint lists key ids, states and counts only | `test_errors_name_the_service_never_the_key`, `test_case_data_is_encrypted_and_keys_rotate_while_argus_runs` |
| Information disclosure | Field keys cross the network in clear | The production preflight refuses a plain-http key service address (except loopback); a custom CA can be given for a private one | (preflight) |
| Denial of service | The key service is down at start, and Argus runs without its keys, failing on every read or writing data unencrypted | Argus waits: the API answers 503 with Retry-After, readiness fails, nothing encrypted is written until the active key is in memory; it retries every few seconds and carries on by itself | `test_argus_waits_for_the_key_service` |
| Tampering / denial of service | Changing keys loses data written meanwhile | A new key becomes active only after every server has had time to load it; the pass rewrites under row locks on PostgreSQL (SQLite serialises writers); values name their key, so a value written with the earlier key is still read and is moved by a later sweep; the pass is only complete after a settling period | `test_case_data_is_encrypted_and_keys_rotate_while_argus_runs` |
| Denial of service | A key still needed is destroyed | Only a retired key can be destroyed, and only when a fresh scan finds no value and no case key using it; the owner types the key's id to confirm | `test_case_data_is_encrypted_and_keys_rotate_while_argus_runs`, `test_the_owner_rotates_and_destroys_keys_in_the_console` |
| Elevation of privilege | Someone other than the owner rotates, re-wraps or destroys keys | The routes need the owner console's full session (password and authenticator), a code from the last 10 minutes for changes, and same-origin requests | `test_the_owner_rotates_and_destroys_keys_in_the_console` |
| Repudiation | "I didn't destroy that key" | Rotation, re-wrapping and destruction are in the hash-chained audit log | `test_the_owner_rotates_and_destroys_keys_in_the_console` |
| Denial of service | A sealed value is longer than its VARCHAR column, or than PostgreSQL's limit for an index entry | Migration 0075 makes the encrypted text columns TEXT on PostgreSQL and drops the two indexes on encrypted columns (never used by the searches, which use `lower()`/`contains`) | `test_migrations_match_models_exactly` (on PostgreSQL) |
| Tampering | Field encryption and the case vault both seal values, and the pass undoes the vault's | The two are refused together at start; the pass leaves vault-sealed values alone | `test_the_case_vault_and_field_encryption_are_never_both_on` |
| Information disclosure | A workspace export ships wrapped keys | `data_keys` is not exported; evidence files are exported opened, as the customer's own data | (export) |

## Residual risk

- **A running server holds its keys.** Encryption at rest protects copies of the data, not a compromised server or
  its memory. Python cannot reliably wipe memory; keys are dropped when the process stops. Restrict who can reach the
  servers, and use the key service's policy and audit log to see and limit which identities may unwrap.
- **Database backups keep a deleted case's key until they expire.** A case's key is deleted with the case, but a
  database backup taken before then still holds the wrapped key, so a deleted case's files are only beyond reach once
  such backups age out (and only with access to the key service). Say so in your retention policy.
- **The local provider keeps the KEK with Argus.** `ARGUS_KMS_PROVIDER=local` wraps field keys with a key derived from
  `ARGUS_ENCRYPTION_KEY`: a copied database alone is protected, but someone with both the database and the settings
  is not. The preflight warns; use a key service for separation of duties.
- **Searches on encrypted values happen after decryption.** Partial matches on targets and entity values read the
  candidates and match them in memory, which costs more on large workspaces; identifier lookups use the knowledge
  graph's keyed lookups instead.
- **Plain values written by a lagging server.** During the minute after a rotation or turning encryption on, a
  server that hasn't refreshed may write with the earlier key (or, when first turning it on, a server on an older
  version may write plain values). Later sweeps move them; destroying the earlier key is refused while any remain.
- **An evidence file that happens to begin with Argus's sealed-file marker** (`ACF1` and 16 hex characters) would be
  taken for a sealed file. The chance is negligible, and such a file fails closed (it can't be opened) rather than
  being misread.
