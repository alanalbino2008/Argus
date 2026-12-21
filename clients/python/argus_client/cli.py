"""``argus-remote``: use an Argus server from a terminal or a script (1.251.0).

    export ARGUS_URL=https://argus.example.com ARGUS_API_KEY=argus_…
    argus-remote me
    argus-remote scan example.com --purpose "Annual assessment, ticket SEC-42" --wait
    argus-remote ops cases                        # find an operation
    argus-remote call "GET /api/cases/{case_id}" -p case_id=c_123
    argus-remote call "POST /api/cases" -d @case.json --idempotency-key order-42
    argus-remote pages /api/v2/entities -q type=domain > entities.jsonl
    argus-remote taxii tagged --added-after 2026-12-01T00:00:00Z

The API key is read from ``ARGUS_API_KEY`` or a file (``--api-key-file``), never from the command line, where
other users of the machine could see it. Answers are printed as JSON; lists from ``pages`` and ``taxii`` as JSON
Lines. Exit status: 0 done, 1 refused by the server (or a webhook not authentic), 2 a mistake in the command,
3 the server not reachable, 4 gave up waiting for an investigation.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

import httpx

from argus_client import (
    OPERATIONS,
    ArgusClient,
    ArgusError,
    WebhookVerificationError,
    __version__,
    prepare_call,
    verify_webhook,
)

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")  # terminal escape sequences and other control characters


class UsageError(Exception):
    """A mistake in the command: exit status 2."""


def clean(text: object) -> str:
    """Text from the server, safe to print to a terminal (no escape sequences that could rewrite the screen)."""
    return _CONTROL.sub("?", str(text))


def _emit(value: Any, out: TextIO, *, compact: bool = False) -> None:
    # json.dumps escapes every control character, so server text can't carry terminal escapes through it.
    out.write(json.dumps(value, ensure_ascii=False, indent=None if compact else 2, default=str) + "\n")


def _lines(items: Iterable[Any], out: TextIO) -> int:
    count = 0
    for item in items:
        _emit(item, out, compact=True)
        count += 1
    return count


def _pairs(values: Sequence[str] | None, what: str) -> dict[str, Any]:
    pairs: dict[str, Any] = {}
    for value in values or []:
        name, sep, text = value.partition("=")
        if not sep or not name:
            raise UsageError(f"{what} must be name=value, not {value!r}")
        if name in pairs:  # a repeated name is a list (?tag=a&tag=b)
            pairs[name] = [*pairs[name], text] if isinstance(pairs[name], list) else [pairs[name], text]
        else:
            pairs[name] = text
    return pairs


def _data(value: str | None) -> Any:
    """``-d '{"a":1}'``, ``-d @file.json`` or ``-d @-`` (standard input)."""
    if value is None:
        return None
    if value.startswith("@"):
        source = value[1:]
        text = sys.stdin.read() if source == "-" else Path(source).read_text()
    else:
        text = value
    try:
        return json.loads(text)
    except ValueError as exc:
        raise UsageError(f"The body is not valid JSON: {exc}") from exc


def _api_key(args: argparse.Namespace) -> str | None:
    if args.api_key_file:
        try:
            path = Path(args.api_key_file)
            if os.name == "posix" and path.stat().st_mode & 0o077:  # like ssh with a private key
                raise UsageError("Other users can read the API key file; make it private (chmod 600)")
            return path.read_text().strip() or None
        except OSError as exc:
            raise UsageError(f"Cannot read the API key file ({exc.strerror})") from None  # not its name: maybe a key
    return os.environ.get("ARGUS_API_KEY") or None


def client(args: argparse.Namespace, http: httpx.Client | None = None) -> ArgusClient:
    url = (args.url or os.environ.get("ARGUS_URL") or "").rstrip("/")
    if not url:
        raise UsageError("Say which server: --url or ARGUS_URL")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise UsageError("The server address must start with https:// (or http:// for this machine)")
    if parts.username or parts.password:
        raise UsageError("Don't put credentials in the address: use ARGUS_API_KEY or --api-key-file")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS and not args.insecure_http:
        raise UsageError("Refusing to send the API key over plain http; use https (or --insecure-http)")
    workspace = args.workspace or os.environ.get("ARGUS_WORKSPACE") or None
    return ArgusClient(url, _api_key(args), workspace=workspace, timeout=args.timeout, http=http)


# ---------------------------------------------------------------------------------------------- commands
def cmd_ops(args: argparse.Namespace, out: TextIO) -> int:
    words = [w.lower() for w in args.search]
    for name, spec in OPERATIONS.items():
        line = f"{name}  {spec['summary']}{'  (deprecated)' if spec['deprecated'] else ''}"
        if all(w in line.lower() for w in words):
            out.write(line + "\n")
    return 0


def cmd_call(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    path, query = _pairs(args.path, "-p"), _pairs(args.query, "-q")
    body = _data(args.data)
    try:
        prepare_call(args.operation, path, query, body)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    raw = bool(args.output)
    answer = argus.call(args.operation, path=path, query=query, body=body, raw=raw, accept=args.accept,
                        idempotency_key=args.idempotency_key, if_match=args.if_match, approval=args.approval)  # fmt: skip
    if raw:
        Path(args.output).write_bytes(answer.content)
        out.write(f"Saved {len(answer.content)} bytes to {args.output}\n")
    elif answer is not None:
        _emit(answer, out)
    return 0


def cmd_pages(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    if not args.path.startswith("/api/v2/"):
        raise UsageError("pages reads /api/v2 lists (they have cursors), e.g. /api/v2/cases")
    _lines(argus.pages(args.path, **_pairs(args.query, "-q")), out)
    return 0


def cmd_scan(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    started = argus.scan(args.target, purpose=args.purpose, depth=args.depth, passive_only=args.passive)
    if not args.wait:
        _emit(started, out)
        return 0
    _emit(argus.wait(started["investigation_id"], timeout=args.timeout_wait), out)
    return 0


def cmd_wait(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    _emit(argus.wait(args.investigation, timeout=args.timeout_wait), out)
    return 0


def cmd_taxii(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    _lines(argus.taxii_objects(args.collection, added_after=args.added_after), out)
    return 0


def cmd_simple(args: argparse.Namespace, out: TextIO, argus: ArgusClient) -> int:
    if args.command == "me":
        _emit(argus.me(), out)
    elif args.command == "workspaces":
        _emit(argus.workspaces(), out)
    elif args.command == "cases":
        _emit(argus.cases(), out)
    elif args.command == "alerts":
        _emit(argus.get("/api/alerts", status=args.status, limit=args.limit), out)
    return 0


def cmd_verify_webhook(args: argparse.Namespace, out: TextIO) -> int:
    secret = os.environ.get(args.secret_env) or ""
    if not secret:
        raise UsageError(f"Put the webhook secret in ${args.secret_env}")
    headers = {}
    for line in args.header or []:
        name, sep, value = line.partition(":")
        if not sep:
            raise UsageError(f"--header must be 'name: value', not {line!r}")
        headers[name.strip()] = value.strip()
    body = sys.stdin.buffer.read() if args.body == "-" else Path(args.body).read_bytes()
    try:
        verify_webhook(secret, headers, body, tolerance=args.tolerance)
    except WebhookVerificationError as exc:
        out.write(f"Not authentic: {exc}\n")
        return 1
    out.write("Authentic: signed with the webhook secret, and fresh\n")
    return 0


# ---------------------------------------------------------------------------------------------- parser
def parser() -> argparse.ArgumentParser:
    # allow_abbrev=False: otherwise "--api-key <the key>" would be taken as --api-key-file, putting the key in argv.
    top = argparse.ArgumentParser(prog="argus-remote", description="Use an Argus server from a terminal or script.",
                                  epilog="The API key comes from ARGUS_API_KEY or --api-key-file.",
                                  allow_abbrev=False)  # fmt: skip
    top.add_argument("--version", action="version", version=f"argus-remote {__version__}")
    top.add_argument("--url", help="the server, e.g. https://argus.example.com (default: $ARGUS_URL)")
    top.add_argument("--workspace", help="workspace slug or id (default: $ARGUS_WORKSPACE, else the key's own)")
    top.add_argument("--api-key-file", metavar="PATH", help="read the API key from this file (default: $ARGUS_API_KEY)")
    top.add_argument("--timeout", type=float, default=30.0, help="seconds per request (default 30)")
    top.add_argument("--insecure-http", action="store_true", help="allow plain http to another machine")
    sub = top.add_subparsers(dest="command", required=True, metavar="COMMAND")

    ops = sub.add_parser("ops", help="list the API's operations (offline); words narrow the list")
    ops.add_argument("search", nargs="*")
    call = sub.add_parser("call", help='call any operation, e.g. call "GET /api/cases/{case_id}" -p case_id=…')
    call.add_argument("operation", help='"METHOD /path" as `ops` lists it')
    call.add_argument("-p", "--path", action="append", metavar="NAME=VALUE", help="a path parameter")
    call.add_argument("-q", "--query", action="append", metavar="NAME=VALUE", help="a query parameter (repeatable)")
    call.add_argument("-d", "--data", metavar="JSON|@FILE|@-", help="the JSON body")
    call.add_argument("--idempotency-key", help="reuse this key to retry a write safely later")
    call.add_argument("--if-match", metavar="ETAG", help="refuse the write if the resource changed since this ETag")
    call.add_argument("--approval", metavar="ID", help="a second administrator's approval for a protected action")
    call.add_argument("--accept", help="the media type to ask for")
    call.add_argument("-o", "--output", metavar="FILE", help="save the answer's bytes (reports, exports) to a file")
    pages = sub.add_parser("pages", help="every item of a /api/v2 list, as JSON Lines")
    pages.add_argument("path")
    pages.add_argument("-q", "--query", action="append", metavar="NAME=VALUE")
    scan = sub.add_parser("scan", help="start an investigation (you confirm you are authorised)")
    scan.add_argument("target")
    scan.add_argument("--purpose", required=True, help="why: recorded in the audit log")
    scan.add_argument("--depth", type=int, default=2)
    scan.add_argument("--passive", action="store_true", help="passive sources only")
    scan.add_argument("--wait", action="store_true", help="wait for it to finish and print it")
    scan.add_argument("--timeout-wait", type=float, default=1800.0, metavar="SECONDS")
    wait = sub.add_parser("wait", help="wait for an investigation to finish")
    wait.add_argument("investigation")
    wait.add_argument("--timeout-wait", type=float, default=1800.0, metavar="SECONDS")
    taxii = sub.add_parser("taxii", help="STIX objects of a TAXII collection, as JSON Lines")
    taxii.add_argument("collection", help="tagged, lookalikes, fingerprint-servers, campaigns or an id")
    taxii.add_argument("--added-after", metavar="TIMESTAMP")
    for name, text in (("me", "who the key belongs to"), ("workspaces", "the workspaces you can use"),
                       ("cases", "the cases you can open")):  # fmt: skip
        sub.add_parser(name, help=text)
    alerts = sub.add_parser("alerts", help="alerts in the workspace")
    alerts.add_argument("--status", choices=["open", "investigating", "resolved", "false_positive"])
    alerts.add_argument("--limit", type=int, default=100)
    hook = sub.add_parser("verify-webhook", help="check a saved webhook delivery's signature (offline)")
    hook.add_argument("--secret-env", default="ARGUS_WEBHOOK_SECRET", metavar="VAR", help="variable with the secret")
    hook.add_argument("--header", action="append", metavar="'NAME: VALUE'", help="a delivery header (repeat)")
    hook.add_argument("--body", required=True, metavar="FILE|-", help="the raw body as received")
    hook.add_argument("--tolerance", type=int, default=300, help="oldest delivery accepted, in seconds")
    return top


ONLINE = {"call": cmd_call, "pages": cmd_pages, "scan": cmd_scan, "wait": cmd_wait, "taxii": cmd_taxii,
          "me": cmd_simple, "workspaces": cmd_simple, "cases": cmd_simple, "alerts": cmd_simple}  # fmt: skip


def main(argv: Sequence[str] | None = None, *, out: TextIO | None = None, err: TextIO | None = None,
         http: httpx.Client | None = None) -> int:  # fmt: skip
    out, err = out or sys.stdout, err or sys.stderr
    args = parser().parse_args(argv)
    try:
        if args.command == "ops":
            return cmd_ops(args, out)
        if args.command == "verify-webhook":
            return cmd_verify_webhook(args, out)
        with client(args, http) as argus:
            return ONLINE[args.command](args, out, argus)
    except UsageError as exc:
        err.write(f"argus-remote: {clean(exc)}\n")
        return 2
    except ArgusError as exc:
        err.write(f"argus-remote: the server refused: HTTP {exc.status_code}: {clean(exc.detail)}\n")
        return 1
    except httpx.HTTPError as exc:
        err.write(f"argus-remote: the server could not be reached: {clean(type(exc).__name__)}: {clean(exc)}\n")
        return 3
    except TimeoutError as exc:  # wait / scan --wait gave up; the investigation carries on
        err.write(f"argus-remote: {clean(exc)}\n")
        return 4
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
