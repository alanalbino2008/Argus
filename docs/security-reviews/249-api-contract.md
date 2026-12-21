# Security review: the API contract (1.249.0)

Scope: Idempotency-Key replay, ETags with `If-None-Match` and `If-Match`, successor and deprecation headers, problem
details on request, the API contract snapshot and check, and the Python client's retries. Code:
`argus/api/http_contract.py` (`HttpContractMiddleware`), `IdempotencyKeyRow` and migration 0078,
`argus/api/openapi.py`, `argus/api/contract.py`, `docs/api-contract.json`, `clients/python/argus_client`. Tests:
`tests/test_api_contract.py`.

## Assets

- **Answers kept for replay**: whatever a write returned, for 24 hours (case details, identifiers).
- **Secrets the API hands out**: new API keys, session tokens, vault recovery codes.
- **Data integrity**: one write per intent, no lost updates.
- **Clients' trust** that the API won't change under them.

## Actors

- An **API client** (a script, an integration) with its own credential, honest but buggy or retrying.
- **Another user or key** in the same or another workspace.
- An **attacker** without a valid credential.
- A **developer** changing the API.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | Someone replays another user's write and reads its answer by sending the same key | A key is stored under a hash of the credential that sent it plus the key; another credential with the same key string runs its own request | `test_keys_belong_to_the_credential_that_sent_them` |
| Information disclosure | Requests without a credential (sign-in, public forms) share a replay space | Only requests with an `Authorization` or `X-API-Key` header take part; others ignore the header | `test_secret_issuing_routes_and_anonymous_requests_ignore_the_key` |
| Information disclosure | A new API key, session or recovery code stored in plain form for replay | Routes that issue secrets (`/api/keys`, `/api/auth`, `/api/account`, `/api/vault`, SSO, SAML, invitations, MFA, users) ignore the header, so nothing is stored; `Set-Cookie` is never replayed (only a fixed list of headers is kept); stored answers are encrypted at rest like case data when encryption is on, and deleted after 24 hours | `test_secret_issuing_routes_and_anonymous_requests_ignore_the_key`, `test_keys_expire_after_a_day` |
| Tampering | A buggy client reuses a key for another request and gets a wrong, plausible answer | The request's method, path, query and body are fingerprinted; a different fingerprint is refused (`422`) | `test_the_same_key_for_a_different_request_is_refused` |
| Tampering | Two concurrent requests with the same key both run | The key is claimed by inserting its row first (primary key); the second sees it and gets `409` | `test_a_key_still_running_is_a_conflict_until_it_goes_stale` |
| Denial of service | A key claimed by a request whose process died blocks retries forever | A claim with no answer after 5 minutes is released to the next retry | `test_a_key_still_running_is_a_conflict_until_it_goes_stale` |
| Denial of service | Huge answers stored, or streams buffered in memory | Answers over 1 MiB aren't kept; anything that isn't one-piece JSON (event streams, files) passes through as it is made, unbuffered and untagged; request bodies are already capped by the body limit outside | `test_streamed_answers_pass_through_untouched` |
| Denial of service | Server errors kept, so a retry never gets a real second try | Answers of `500` and above and `429` release the key | `test_refusals_are_kept_and_server_errors_are_not` |
| Tampering | Lost updates: two editors overwrite each other | `If-Match` is checked against a fresh internal `GET` of the same resource with the caller's own credentials (so it can't reveal anything the caller can't read), one write per resource at a time in this process | `test_a_write_with_a_stale_etag_is_refused` |
| Information disclosure | ETags leak information across users | An ETag is a hash of the answer the caller itself received; the `If-Match` probe runs as the caller | `test_reads_carry_an_etag_and_answer_304_while_unchanged` |
| Repudiation | Who did a replayed write | The first request was audited as usual; a replay does nothing, so nothing new is audited | covered by the replay tests |
| Tampering (process) | A breaking API change ships unnoticed | The contract test fails on breaking changes and on unrecorded changes; writing a breaking contract needs `--allow-breaking` | `test_breaking_changes_are_named`, `test_writing_a_breaking_contract_needs_saying_so`, `test_the_api_matches_its_contract` |

## Residual risk

- **`If-Match` across replicas.** The check and the write are serialised per resource within one process; two
  replicas can still interleave a check and a write within milliseconds. Resources that need strict guarantees
  should keep their own version checks in the database.
- **The contract sees declared shapes.** Many v1 routes return untyped JSON; for those only parameters and request
  fields are checked. New routes should declare response models.
- **Replays reflect the past.** A replayed answer is what was true when the write ran, even if the resource changed
  since. That is the point of idempotency, and clients should read the resource again if they need it current.
