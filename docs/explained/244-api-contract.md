# The API contract: retries that happen once, edits that don't collide, and a promise kept

Companies that build on an API need three things from it. A write they retry after a network error must not
happen twice. Two people or programs editing the same thing must not silently overwrite each other. And the API
must not change under them without warning. 1.249.0 gives Argus all three.

## Retrying a write

A program creates a case, and the connection drops before the answer arrives. Did the case get created? Without
help, the program can't know. Retrying might make a second case, and not retrying might lose the first.

Now the program sends an **Idempotency-Key** header with the write: any unique string, usually a random UUID. If it
retries with the same key, Argus recognises it and sends back the first answer instead of doing the work again. The
answer is marked `Idempotent-Replayed: true`. Argus keeps keys for 24 hours.

Some details keep this safe:

* A key belongs to the credential that used it. Another API key using the same string starts afresh, so nobody can
  read someone else's answer by guessing their key.
* Reusing a key for a *different* request is refused, so a bug in a client can't quietly get the wrong answer.
* If the first request is still running, the retry is told to wait (`409`) rather than starting a second one.
* Failures on Argus' side (errors `500` and up) aren't kept, so a retry gets a real second try.
* Routes that hand out secrets, such as creating an API key or signing in, ignore the header. Argus never stores a
  secret just so it could send it again.

The official Python client does this for you on every `POST` and `PATCH`. It also now retries when there was no
answer at all, which is safe because of the key.

## Edits that don't collide

Every answer to a read (`GET`) now carries an **ETag**: a fingerprint of exactly what was returned. It has two uses.

* **Cheap polling.** Ask again with `If-None-Match` and the ETag. If nothing changed, Argus answers `304 Not
  Modified` with no body.
* **Safe edits.** Send the ETag back with a change, as `If-Match`. If someone changed the resource in the
  meantime, the fingerprint no longer matches and Argus refuses the change (`412 Precondition Failed`) instead of
  overwriting theirs. The program reads again, reapplies its change and retries.

## Saying what will change, before it does

v2 of the API (`/api/v2`) is replacing parts of v1. Each v1 route with a replacement now says where to go, in a
`Link` header with `rel="successor-version"`. When the people running an Argus server decide when v1 will end, they
set two dates. Those routes then also answer with a `Deprecation` header (from that date) and a `Sunset` header (the
date they may stop working). These are the standard headers that API tools and gateways understand, and the OpenAPI
document marks the routes deprecated too.

## A promise written down

`docs/api-contract.json` summarises every one of Argus' 531 API operations: the parameters each takes, the fields it
accepts, and the fields it answers with (where the code declares them). A test compares it with the code on every
change:

* A change that would break existing clients fails the build: removing an operation, requiring something that was
  optional, changing a type, or dropping a field from an answer.
* Any other change fails too until the file is updated, so every change to the API shows up in review as a change
  to that file.

A breaking change is still possible, but only on purpose (`--allow-breaking`), and it should come with a new major
version or after a deprecation has run its course. Within a version, Argus only adds things, and clients should
ignore fields and values they don't know yet.
