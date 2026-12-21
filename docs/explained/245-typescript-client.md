# The TypeScript client: Argus from JavaScript, with mistakes caught before they run

Most companies that build on an API write some of it in TypeScript: a dashboard, a serverless function, a
connector between two systems. Until 1.250.0, Argus had an official Python client and nothing for them; they wrote
their own `fetch` calls, guessed at field names and handled retries (or didn't). Now there is an official
TypeScript client, and it is built from the same description of the API that the server publishes.

## Typed from the API itself

Argus describes every one of its 531 operations in its OpenAPI document. A small generator
(`python -m argus.api.sdk_typescript --write`) turns that document into TypeScript types: an interface for each
request and response shape, and a map of every operation with its path parameters, query parameters and body.

The client's `call()` uses that map:

```ts
await argus.call("PATCH /api/alerts/{alert_id}", { path: { alert_id: "a1" }, body: { status: "resolved" } });
```

If the operation doesn't exist, a required parameter is missing, a field is misspelt or a value isn't allowed
(`status: "done"`), the program doesn't compile. The mistake is found by the developer, not by a customer at three
in the morning. A test fails whenever the API changes and the types weren't regenerated, so they can't drift apart.

## The hard parts, done once

Calling an API well takes more than `fetch`. The client does what the Python one does, the same way:

- **Retries that are safe.** When Argus is busy (`429`, `503`) the client waits as long as Argus asks and tries
  again. When the network drops or an attempt times out, it tries again too. That is safe because every write
  carries an `Idempotency-Key`, the same on each retry, and Argus (since 1.249.0) does a write only once per key.
- **No lost updates.** Pass the ETag you read as `ifMatch`, and if someone else changed the thing meanwhile, your
  change is refused (`PreconditionFailed`) instead of silently overwriting theirs.
- **Cheap polling.** It remembers answers that have an ETag and asks "has this changed?"; while nothing has, Argus
  answers in a few bytes.
- **Errors you can act on.** `NotFound`, `PermissionDenied`, `ValidationError` and the others, each with the
  server's explanation.
- **Pages and feeds.** `paginate()` walks a v2 list to the end; `taxiiObjects()` reads a threat-intelligence feed
  the way a SIEM connector does.
- **Webhooks.** `verifyWebhook()` checks that a delivery really came from Argus and isn't an old one replayed.

## Safe by default

The client holds an API key, so it is careful with it. It refuses to send it over plain `http` to another machine,
refuses a key written into the address, and never follows a redirect, so the key only ever goes to the server it
was given. It has no dependencies at all, so there is nothing else to trust or keep patched.

## From a browser

A separate web front end can use the client too, once its address is listed in `ARGUS_CORS_ORIGINS`. Argus now
lets such a front end send the headers the client uses (`Idempotency-Key`, `If-Match`, the workspace) and read the
ones it needs (`ETag`, `Retry-After`, deprecation notices). Cookies are still never sent across sites. Code that
runs in a browser can be read by its users, so a front end should use a key with the least role it needs, or go
through its own server.

## Getting it

Every release now carries `argus-client-<version>.tgz`, signed with Sigstore and with a record of how it was built,
like the server's own files. Check it with `gh attestation verify`, then `npm install` the file. It isn't
published to the npm registry, so nobody can slip in a look-alike under its name there.

## How it is tested

Unit tests drive it against a fake server. Compile-time tests check that typed calls still reject mistakes. And an
end-to-end test starts a real Argus and runs the built client against it: a write repeated with the same key
creates one case, a list is paged to the end, an unchanged read comes back as `304`, a stale `If-Match` is refused,
and a webhook signed by Argus' own code is accepted while a tampered one is not.
