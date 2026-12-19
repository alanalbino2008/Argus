# Customer-managed keys: field encryption with your own key service

Argus has always encrypted the secrets it must read back (webhook addresses, signing keys, API keys for data
sources), and the case vault encrypts a single investigator's database with their passphrase. What a shared server
didn't have, until 1.243.0, was encryption of the case data itself (case titles and notes, scan targets and what
scans found, evidence, audit details) under keys the organisation controls. Now it does.

## What changes when it is on

With `ARGUS_FIELD_ENCRYPTION=true`, the sensitive columns of the database are encrypted value by value, the same
columns the case vault covers. Someone who copies the database, a backup of it or a replica sees ciphertext where
case titles, targets, findings and notes were. Identifiers, dates, statuses and counts stay readable, so Argus can
still find and order things.

Each case's **evidence files** get one more layer: a key of their own, made for that case. Deleting the case deletes
its key, so any copy of those files that outlives the deletion (an old version in a bucket with versioning, a replica,
a backup of the bucket) can no longer be opened.

## Where the keys live

There are three levels:

1. **Your key**, in your own key service: AWS KMS, Google Cloud KMS, Azure Key Vault or HashiCorp Vault's Transit
   engine. It never leaves the service. Argus can ask the service to wrap and unwrap keys with it, if your service's
   policy lets it; you can see every use in the service's own audit log, and you can take the permission away.
2. **Field keys**, random keys that encrypt the columns. They are stored in Argus's database only *wrapped* by your
   key. Each server unwraps them when it starts, so nobody has to type a passphrase, and keeps them only in memory.
3. **Case keys**, one per case, wrapped by a field key, sealing that case's evidence files.

Without a key service, `ARGUS_KMS_PROVIDER=local` wraps the field keys with a key derived from
`ARGUS_ENCRYPTION_KEY`. That still protects a copied database or backup, but the key lives with Argus's other
settings rather than in a separate service, so the preflight check warns about it in production.

Argus talks to each service's REST API itself, as it does for object storage. It uses the service's normal
credentials: an IAM role (EKS, ECS or EC2), Google workload identity or a service account key, an Azure managed or
workload identity or a client secret, and a Vault token or Vault's Kubernetes login.

## If the key service doesn't answer

A server that can't unwrap its keys can't read what it stored, so it doesn't pretend to. It keeps trying, every few
seconds; meanwhile its API answers *503: waiting for its encryption keys* and `/api/health` reports it unready, so a
load balancer sends people to a server that has its keys. The owner console stays reachable and shows why. When the
service answers, the server carries on by itself.

## Changing keys without stopping

Every encrypted value says which key sealed it (`ak1:<key id>:...`), so any key Argus has can read it. That is what
lets keys change while people work:

- **Rotate** (owner console → Background work → Field encryption) makes a new field key. It waits about a minute,
  so that every server has loaded it, then becomes the one new values are written with. In the background, Argus
  rewrites every value still under the earlier key, a batch at a time. On PostgreSQL each batch locks only its own
  rows, so nothing anyone saves meanwhile is lost. The earlier key is then **retired**: kept, so backups taken before
  the rotation can still be read, until you choose to destroy it.
- **Wrap again** re-wraps the field keys with your key service's key, without rewriting any value. Use it after
  changing `ARGUS_KMS_KEY` (Argus also does it by itself when it notices the setting changed), or to move between
  services: the old key only needs to work long enough to unwrap the field keys once.
- **Destroy** removes a retired key for good. Argus refuses while any value or case key still needs it. Backups taken
  while it was in use can no longer be read, which may be exactly what you want.

## Turning it on and off

Turning it on encrypts what is already there, in the same background pass. Turning it off
(`ARGUS_FIELD_ENCRYPTION=false`) writes everything back as it is; evidence files stay sealed with their case keys,
which stay readable. The pass picks up where it was if a server restarts.

On PostgreSQL, upgrading to 1.243.0 widens the encrypted text columns to `TEXT`, because a sealed value is longer
than the text it holds, and drops two indexes on encrypted columns that searches never used.

## What it doesn't do

- **Search inside encrypted values in the database.** Searches that match part of a target or entity value read the
  candidates and match them after decrypting, as they do with the case vault. Lookups by identifier use the
  knowledge graph's keyed lookups, which were designed for this.
- **Protect against someone who controls a running server.** A server holds its field keys in memory while it runs.
  Encryption at rest protects copies of the data, not a compromised server.
- **Replace the case vault.** The vault is for one investigator's own computer and their passphrase; the two are
  never on together.

See the [security review](../security-reviews/243-customer-managed-keys.md) for the threats considered.
