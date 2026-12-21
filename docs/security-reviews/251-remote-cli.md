# Security review: argus-remote and the generated Python client (1.251.0)

Scope: the `argus-remote` command line (`clients/python/argus_client/cli.py`, also `python -m argus_client`), the
Python client's checked `call()` and `pages()`, and the generated `clients/python/argus_client/api.py` with its
generator `argus/api/sdk_python.py`. Tests: `tests/test_remote_cli.py`.

## Assets

- **The API key** the command uses, with that key's role in its workspace.
- **The operator's terminal**: what a server answer can make it display or do.
- **Data integrity**: a write meant once happens once; a call reaches the operation meant.
- **Webhook receivers' trust** in a delivery they check offline.

## Actors

- An **operator or script** using Argus from a shell, a cron job or CI.
- **Other users of the same machine**, who can list processes and their arguments.
- A **malicious or compromised server**, or anyone who can put text into answers (a case title, an alert).
- A **network attacker** between the command and Argus.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | The API key read from the process list (`ps`), shell history or CI logs because it was passed as an argument | There is no option that takes the key: it comes from `ARGUS_API_KEY` or a file (`--api-key-file`); abbreviations are off, so `--api-key <key>` is an error rather than a file name | `test_the_key_is_never_taken_from_the_command_line_or_sent_in_clear` |
| Information disclosure | A key file other users can read | Refused, as ssh refuses such a private key, until it is `chmod 600` | `test_the_key_is_never_taken_from_the_command_line_or_sent_in_clear` |
| Information disclosure | A key passed by mistake as `--api-key-file <key>` echoed in an error | The error gives the reason (`No such file or directory`), not the file name | `test_the_key_is_never_taken_from_the_command_line_or_sent_in_clear` |
| Information disclosure | The key sent in clear | `http://` is refused unless the host is this machine; another host needs `--insecure-http`; credentials in the address are refused | `test_the_key_is_never_taken_from_the_command_line_or_sent_in_clear` |
| Tampering | Server-controlled text (a case title, an error's detail) carrying terminal escape sequences that rewrite the screen, set the window title or, on some terminals, worse | Answers are printed as JSON, which escapes every control character; messages printed outside JSON (errors) have C0 and C1 control characters replaced | `test_server_text_cannot_drive_the_terminal` |
| Tampering | A path parameter (`../`, `?`, `#`) reaching another route | Values are percent-encoded with nothing kept (`quote(value, safe="")`) | `test_calls_are_checked_before_anything_is_sent` |
| Tampering | A typo sending a request to the wrong operation or with a parameter the server silently ignores | `call()` and `argus-remote call` check the operation, path and query parameters and the body against the generated description before sending anything | `test_calls_are_checked_before_anything_is_sent`, `test_call_and_pages_against_the_api` |
| Tampering | A write retried by a script after a failure happens twice | Writes carry an `Idempotency-Key`; `--idempotency-key` lets a script reuse its own across runs | `test_call_and_pages_against_the_api`, `test_the_command_line_calls_the_api` |
| Spoofing | A forged or replayed webhook accepted when checked by hand | `verify-webhook` uses the client's Standard Webhooks check (constant-time comparison, 5-minute window); the secret comes from an environment variable, not an argument | `test_verify_webhook` |
| Repudiation | Who did what through the command | Every call is made with the operator's own key and audited by the server as usual; `scan` requires `--purpose`, recorded in the audit log | covered by the server's audit tests |
| Denial of service | A script hammering the server | The client's limited retries after `Retry-After` apply; `pages` follows the server's cursor and page size | covered by the client's retry tests |
| Elevation of privilege | Generated code running something when imported | The generated module only defines `TypedDict`s, aliases and a dict literal; annotations are strings, so nothing in them is evaluated, and names are made identifiers | `test_types_from_schemas` |

## Residual risk

- **Environment variables** can be read by the same user's other processes and by root. That is the usual place
  for credentials on a machine; a key file (which must be private) is the alternative.
- **Output files** (`-o`) are written where the operator says, with their permissions; the command doesn't
  decide where reports belong.
- **Answers piped elsewhere** are JSON with control characters escaped, but a tool that unescapes and prints them
  to a terminal is beyond this command's reach.
