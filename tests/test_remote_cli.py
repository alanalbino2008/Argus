"""1.251.0: the Python client's generated operation list and checked ``call()``, cursor pages, and the
``argus-remote`` command line (key handling, output, exit statuses, webhook checks)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from argus.api import sdk_python, server
from argus.notify.signing import new_secret, sign_headers
from tests.conftest import ADMIN_KEY

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients" / "python"))
from argus_client import (  # noqa: E402
    OPERATIONS,
    ArgusClient,
    cli,
    prepare_call,
)

CASE = {"title": "Phishing kit", "purpose": "Customer report R-1201, phishing site", "confirmed": True}


# ---------------------------------------------------------------------------------------------- generated
def test_the_generated_module_matches_the_api():
    assert sdk_python.PATH.read_text() == sdk_python.current(), (
        "clients/python/argus_client/api.py is out of date: python -m argus.api.sdk_python --write"
    )
    assert sdk_python.main([]) == 0
    spec = server.app.openapi()
    assert len(OPERATIONS) == sum(
        1 for item in spec["paths"].values() for m in ("get", "post", "put", "patch", "delete") if m in item
    )


def test_types_from_schemas():
    py = sdk_python.py
    assert py({"anyOf": [{"type": "integer"}, {"type": "null"}]}) == "int | None"
    assert py({"enum": ["b", "a"]}) == "Literal['a', 'b']"  # sorted: some enums come from sets
    assert py({"type": "array", "items": {"$ref": "#/components/schemas/Body_x-Input"}}) == "list[Body_x_Input]"
    assert sdk_python.type_name("class") == "class_"
    source = sdk_python.PATH.read_text()
    assert "Role: TypeAlias = \"Literal['admin', 'analyst', 'viewer']\"" in source
    compile(source, "api.py", "exec")


# ---------------------------------------------------------------------------------------------- call()
def test_calls_are_checked_before_anything_is_sent():
    assert prepare_call("GET /api/cases/{case_id}", {"case_id": "a/../b?x"}, {}, None) == (
        "GET",
        "/api/cases/a%2F..%2Fb%3Fx",
    )
    mistakes = [
        (("GET /api/case", {}, {}, None), "did you mean 'GET /api/cases'"),
        (("GET /api/cases/{case_id}", {}, {}, None), "missing path parameter(s) case_id"),
        (("GET /api/cases/{case_id}", {"case_id": "c", "x": 1}, {}, None), "no path parameter(s) x"),
        (("GET /api/v2/cases", {}, {"limt": 1}, None), "no query parameter(s) limt (it takes: limit, cursor)"),
        (("POST /api/cases", {}, {}, None), "needs a body (CaseRequest)"),
        (("GET /api/v2/cases", {}, {}, {"a": 1}), "takes no body"),
    ]
    for (op, path, query, body), message in mistakes:
        with pytest.raises(ValueError, match=message.replace("(", r"\(").replace(")", r"\)")):
            prepare_call(op, path, query, body)


def test_call_and_pages_against_the_api(client):
    argus = ArgusClient("http://localhost", ADMIN_KEY, http=client)
    made = argus.call("POST /api/cases", body=CASE, idempotency_key="cli-test-1")
    assert argus.call("POST /api/cases", body=CASE, idempotency_key="cli-test-1")["id"] == made["id"]
    assert argus.call("GET /api/cases/{case_id}", path={"case_id": made["id"]})["title"] == "Phishing kit"
    argus.call("POST /api/cases", body={**CASE, "title": "Second"})
    assert len(list(argus.pages("/api/v2/cases", limit=1))) == 2  # two pages of one
    sent = []
    client.event_hooks["request"].append(sent.append)
    with pytest.raises(ValueError, match="missing path parameter"):
        argus.call("GET /api/cases/{case_id}")
    assert sent == []  # refused before anything was sent


# ---------------------------------------------------------------------------------------------- argus-remote
def _run(client, *argv, env=None, monkeypatch=None, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    if monkeypatch is not None:
        monkeypatch.delenv("ARGUS_URL", raising=False)
        monkeypatch.setenv("ARGUS_API_KEY", ADMIN_KEY)
        for k, v in (env or {}).items():
            monkeypatch.setenv(k, v)
    if stdin is not None:
        monkeypatch.setattr(sys, "stdin", stdin)
    code = cli.main(list(argv), out=out, err=err, http=client)
    return code, out.getvalue(), err.getvalue()


def test_the_command_line_calls_the_api(client, monkeypatch, tmp_path):
    run = lambda *a, **k: _run(client, "--url", "http://localhost", *a, monkeypatch=monkeypatch, **k)  # noqa: E731
    code, out, _ = run("me")
    assert code == 0 and json.loads(out)
    (tmp_path / "case.json").write_text(json.dumps(CASE))
    code, out, err = run("call", "POST /api/cases", "-d", f"@{tmp_path / 'case.json'}", "--idempotency-key", "k1")
    assert code == 0, err
    case_id = json.loads(out)["id"]
    code, out, _ = run("call", "GET /api/cases/{case_id}", "-p", f"case_id={case_id}")
    assert code == 0 and json.loads(out)["id"] == case_id
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({**CASE, "title": "From stdin"})))
    assert run("call", "POST /api/cases", "-d", "@-")[0] == 0
    code, out, _ = run("pages", "/api/v2/cases", "-q", "limit=1")
    assert code == 0 and len(out.splitlines()) == 2 and all(json.loads(line)["id"] for line in out.splitlines())
    code, out, _ = run("cases")
    assert code == 0 and case_id in out


def test_mistakes_exit_2_and_refusals_exit_1(client, monkeypatch):
    run = lambda *a, **k: _run(client, *a, monkeypatch=monkeypatch, **k)  # noqa: E731
    code, _, err = run("--url", "http://localhost", "call", "GET /api/case")
    assert code == 2 and "did you mean" in err
    code, _, err = run("--url", "http://localhost", "call", "POST /api/cases", "-d", "{not json")
    assert code == 2 and "not valid JSON" in err
    code, _, err = run("--url", "http://localhost", "call", "GET /api/cases/{case_id}", "-p", "case_id=nope")
    assert code == 1 and "HTTP 404" in err
    code, _, err = run("me")
    assert code == 2 and "ARGUS_URL" in err


def test_the_key_is_never_taken_from_the_command_line_or_sent_in_clear(client, monkeypatch, tmp_path):
    with pytest.raises(SystemExit):  # not even as an abbreviation of --api-key-file
        cli.parser().parse_args(["--api-key", ADMIN_KEY, "me"])
    code, _, err = _run(client, "--url", "http://localhost", "--api-key-file", "argus_not-a-file", "me",
                        monkeypatch=monkeypatch)  # fmt: skip
    assert code == 2 and "argus_not-a-file" not in err  # a key passed by mistake isn't echoed
    run = lambda *a, **k: _run(client, *a, monkeypatch=monkeypatch, **k)  # noqa: E731
    code, _, err = run("--url", "http://argus.example.com", "me")
    assert code == 2 and "plain http" in err
    code, _, err = run("--url", "https://user:pw@argus.example.com", "me")
    assert code == 2 and "credentials" in err
    code, _, err = run("--url", "ftp://argus.example.com", "me")
    assert code == 2
    key_file = tmp_path / "key"
    key_file.write_text(ADMIN_KEY + "\n")
    key_file.chmod(0o644)
    code, _, err = _run(client, "--url", "http://localhost", "--api-key-file", str(key_file), "me",
                        monkeypatch=monkeypatch)  # fmt: skip
    assert code == 2 and "chmod 600" in err
    key_file.chmod(0o600)
    monkeypatch.setenv("ARGUS_URL", "http://localhost")
    monkeypatch.delenv("ARGUS_API_KEY", raising=False)
    assert cli.main(["--api-key-file", str(key_file), "me"], out=io.StringIO(), err=io.StringIO(), http=client) == 0


def test_server_text_cannot_drive_the_terminal(client, monkeypatch):
    assert cli.clean("ok\x1b[2J\x1b]0;owned\x07\x9b") == "ok?[2J?]0;owned??"
    out = io.StringIO()
    cli._emit({"title": "a\x1b[31mred"}, out)
    assert "\x1b" not in out.getvalue() and "\\u001b" in out.getvalue()
    run = lambda *a: _run(client, "--url", "http://localhost", *a, monkeypatch=monkeypatch)  # noqa: E731
    code, _, err = run("call", "GET /api/cases/{case_id}", "-p", "case_id=\x1b[2Jx")
    assert code == 1 and "\x1b" not in err


def test_ops_lists_operations_offline():
    out = io.StringIO()
    assert cli.main(["ops", "v2", "cases"], out=out) == 0
    assert "GET /api/v2/cases" in out.getvalue()
    assert all("v2" in line.lower() and "cases" in line.lower() for line in out.getvalue().splitlines())


def test_verify_webhook(monkeypatch, tmp_path):
    secret = new_secret()
    body = b'{"type":"alert.created"}'
    (tmp_path / "body").write_bytes(body)
    headers = [f"{k}: {v}" for k, v in sign_headers([secret], "msg_1", body).items()]
    monkeypatch.setenv("ARGUS_WEBHOOK_SECRET", secret)
    args = ["verify-webhook", "--body", str(tmp_path / "body")] + [x for h in headers for x in ("--header", h)]
    out = io.StringIO()
    assert cli.main(args, out=out) == 0 and "Authentic" in out.getvalue()
    (tmp_path / "body").write_bytes(body + b" ")
    out = io.StringIO()
    assert cli.main(args, out=out) == 1 and "Not authentic" in out.getvalue()
    monkeypatch.delenv("ARGUS_WEBHOOK_SECRET")
    assert cli.main(args, out=io.StringIO(), err=io.StringIO()) == 2


def test_it_installs_as_a_command():
    text = (ROOT / "clients" / "python" / "pyproject.toml").read_text()
    assert 'argus-remote = "argus_client.cli:main"' in text
