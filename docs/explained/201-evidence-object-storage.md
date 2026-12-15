# Evidence files in object storage

Captured web pages, screenshots and uploaded files have always been kept in the database, encrypted, next to
everything else. That is simple, and right for one computer. On a server it makes the database grow by every
file anyone adds: backups take longer, restores take longer, and a managed PostgreSQL charges database prices
for what is really file storage.

1.206.0 can keep evidence files in an **S3-compatible bucket** instead: AWS S3, MinIO, Cloudflare R2, Backblaze
B2, Wasabi, Ceph, or Google Cloud Storage's S3 interface. The database keeps what it always had about each file
(its name, type, size and SHA-256, the capture's manifest and digest, the chain of custody) and where the file
is. The file itself goes to the bucket.

Nothing changes unless you turn it on.

## What the bucket sees

Only ciphertext under meaningless names.

- **Encrypted before it leaves Argus.** Each file is sealed with the installation's encryption key
  (`ARGUS_ENCRYPTION_KEY`, AES-256-GCM), so the bucket's owner, a cloud provider, or someone holding the
  bucket's credentials gets nothing readable. The bucket's own encryption is still worth turning on, but Argus
  doesn't rely on it.
- **Bound to its place.** The sealing covers the object's name, so an object copied over another, altered, or
  sealed with another key is refused, never shown.
- **No file names.** Objects are stored as `evidence/<workspace>/<capture>/<random>`. A file name can say whose
  passport it is; object names say nothing.
- **Old keys still open old files.** After the encryption key is rotated (`ARGUS_ENCRYPTION_PREVIOUS_KEYS`),
  files sealed with the old key still open.

## Integrity

Verifying a capture works as before. It fetches each file from the bucket and checks it against the manifest,
which is still in the database. A file changed in the bucket is reported as **changed**, and one deleted from
the bucket as **missing**. If the bucket isn't answering, Argus says so (HTTP 503, "try again shortly") rather
than calling the evidence damaged. A viewing or download that fails is not written to the chain of custody.

## Deleting

When a case, a workspace or an account is deleted, the database forgets its evidence at once and Argus deletes
the objects straight after. If the bucket is down just then, an hourly **clean-up**, run by the elected
scheduler, finds objects that no file points to and deletes them. It leaves anything younger than an hour
alone, so a capture still being saved is never swept.

Closing an account still gives the customer a complete export: files in the bucket are fetched and included in
the zip like the rest.

## Moving existing files

Turning object storage on doesn't move what is already in the database. The owner console's **Background work →
Evidence storage** shows how many files are in each place, and **Move N files to object storage** moves them as
a background job, in small batches. A file is uploaded first and the database updated after, so a move that
stops part-way (a worker restarting) loses nothing; the job carries on where it got to.

Going back works the same way. Set `ARGUS_EVIDENCE_STORE=database` but keep the `ARGUS_S3_*` settings so the
bucket can still be read, then **Move N files to the database**. A file whose object is missing or damaged stays
where it is and is counted, never silently dropped.

## The case vault

The case vault encrypts one computer's database with an investigator's passphrase. It keeps evidence in that
one file, so it can't be set up while evidence is in a bucket, and while a vault is set up new files stay in the
database.

## Turning it on

| Setting | Default | What it does |
|---|---|---|
| `ARGUS_EVIDENCE_STORE` | `database` | Where new evidence files go: `database` or `s3` |
| `ARGUS_S3_ENDPOINT` | — | The service's address: `https://s3.eu-west-2.amazonaws.com`, `http://minio:9000`, `https://<account>.r2.cloudflarestorage.com` |
| `ARGUS_S3_BUCKET` | — | The bucket |
| `ARGUS_S3_REGION` | `us-east-1` | The bucket's region (`auto` for R2) |
| `ARGUS_S3_ACCESS_KEY_ID`, `ARGUS_S3_SECRET_ACCESS_KEY` | — | A key that may read, write, delete and list in the bucket, and nothing else |
| `ARGUS_S3_PATH_STYLE` | `true` | The bucket in the path (MinIO, most self-hosted stores); `false` for `bucket.host` addressing |
| `ARGUS_S3_PREFIX` | — | Keep Argus's objects under this prefix, to share a bucket |

`ARGUS_ENCRYPTION_KEY` is required. A server set to `s3` with a setting missing, or without the key, refuses to
start and says which setting is missing.

The key needs `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject` and `s3:ListBucket` on the bucket. Turn on
the bucket's versioning or replication for backups: Argus's own SQLite backups contain the database, not the
bucket.

The owner console's Overview has an **Evidence storage** line. It is an error when the bucket can't be reached
or files are in a bucket that isn't configured, and a warning while files are still waiting to be moved.

Argus signs its requests itself (AWS Signature Version 4, checked against AWS's published examples) over the
`aiohttp` it already uses, so there is no new dependency. Traces record each object call's operation and
outcome, never its key.
