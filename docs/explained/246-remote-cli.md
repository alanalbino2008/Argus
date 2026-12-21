# argus-remote: Argus from a terminal, and a Python client that checks your calls

Not everything that talks to Argus is a program someone writes. An analyst wants a quick answer from a terminal. A
nightly job exports the new domains to a file. A CI pipeline starts a scan after every deployment and fails if the
rating drops. Until 1.251.0 each of those meant writing a Python script or a `curl` command with the headers right.
Now there is a command for it: `argus-remote`.

## One command for every operation

Installing the Python client (`pip install ./clients/python`) also installs `argus-remote`. It knows every
operation of the API, without asking the server:

```bash
argus-remote ops cases
```

lists the operations to do with cases, and

```bash
argus-remote call "GET /api/cases/{case_id}" -p case_id=c_123
```

calls one. Path parameters go in `-p`, query parameters in `-q`, a JSON body in `-d` (inline, from a file, or from
standard input). Common jobs have short forms: `me`, `scan` (with `--wait`), `wait`, `cases`, `alerts`, `pages`
(every item of a v2 list) and `taxii` (a threat-intelligence feed). Answers come out as JSON, and lists as one JSON
object per line, so they go straight into `jq`, a file or another program.

## Mistakes caught before they are sent

The list of operations is generated from the API's own description, the same way as the TypeScript client's
types. So `argus-remote` (and the Python client's new `call()`) can tell, before sending anything, that
`GET /api/case` doesn't exist and suggest `GET /api/cases`, that a path parameter is missing, that `limt` isn't a
parameter of that operation, or that a write needs a body. A typo is a clear message, not a confusing answer from
the server or, worse, a parameter quietly ignored.

The Python client also gains `TypedDict`s for every request and response shape, so an editor can complete field
names and a type checker can flag a misspelt one, and `pages()` to walk a v2 list to its end.

## Careful with the key

A command line is a risky place for a secret: other users of the machine can see the arguments of running
programs, and shells keep a history. So `argus-remote` has no option for the key at all. It reads it from
`ARGUS_API_KEY` or from a file, and refuses a file that other users can read, as `ssh` does with private keys. It
won't send the key over plain `http` to another machine.

## Careful with the terminal

Answers contain text people typed into Argus: case titles, notes, alert details. A terminal treats some
characters as commands (to clear the screen, change the window title, and on some terminals more). Printed as
JSON, those characters are escaped; in error messages they are replaced. Text from the server can't take over the
operator's terminal.

## Webhooks, checked by hand

`argus-remote verify-webhook` checks a saved webhook delivery against its signature, offline, with the secret
taken from an environment variable. Useful when setting up a receiver, or when a delivery looks suspicious.

## Scripts can rely on it

Each outcome has its own exit status: `0` done, `1` refused by the server, `2` a mistake in the command, `3` the
server not reachable, `4` gave up waiting for an investigation. A write retried by a script carries the same
`Idempotency-Key` (`--idempotency-key`), so the server does it once even if the script runs twice.
