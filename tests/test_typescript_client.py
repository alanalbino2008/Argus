"""The official TypeScript client (1.250.0): its generated types match the API, its version matches Argus, and the
built client works against a real server (idempotent replays, cursor pages, ETags, typed errors, webhook signatures).

The end-to-end test needs Node and a built client (``npm ci && npm run build`` in clients/typescript); CI's
"TypeScript client" job has both and sets ARGUS_REQUIRE_TS_CLIENT so that it fails instead of skipping."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

import argus
from argus.api import sdk_typescript, server
from argus.notify.signing import new_secret, sign_headers

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "clients" / "typescript"
KEY = "argus_ts-client-admin-key-0123456789abcdefghijklmnopqrs"
BOOT = "import uvicorn, sys; from argus.api import server; uvicorn.run(server.app, host='127.0.0.1', port=int(sys.argv[1]), log_level='warning')"


def test_the_generated_types_match_the_api():
    assert sdk_typescript.PATH.read_text() == sdk_typescript.current(), (
        "clients/typescript/src/api.ts is out of date: python -m argus.api.sdk_typescript --write"
    )
    assert sdk_typescript.main([]) == 0


def test_every_operation_is_typed():
    text = sdk_typescript.PATH.read_text()
    for path, item in server.app.openapi()["paths"].items():
        for method in sdk_typescript.METHODS:
            if method in item:
                assert f'"{method.upper()} {path}": {{' in text


def test_types_from_schemas():
    ts = sdk_typescript.ts
    assert ts({"type": "string"}) == "string"
    assert ts({"anyOf": [{"type": "integer"}, {"type": "null"}]}) == "number | null"
    assert ts({"enum": ["b", "a"]}) == '"a" | "b"'  # sorted: some enums come from sets
    assert ts({"type": "array", "items": {"$ref": "#/components/schemas/Body_x-Input"}}) == "Body_x_Input[]"
    assert ts({"type": "object", "additionalProperties": {"type": "integer"}}) == "Record<string, number>"
    shape = ts(
        {"type": "object", "properties": {"a": {"type": "string"}, "b-c": {"type": "boolean"}}, "required": ["a"]}
    )
    assert "  a: string;" in shape and '  "b-c"?: boolean;' in shape
    assert ts({"description": "*/ alert(1) /*", "type": "string"}) == "string"
    assert sdk_typescript._doc("ends */ here", "").count("*/") == 1  # a description cannot end the comment


def test_its_version_is_argus_version():
    package = json.loads((CLIENT / "package.json").read_text())
    assert package["version"] == argus.__version__
    assert f'export const VERSION = "{argus.__version__}";' in (CLIENT / "src" / "index.ts").read_text()
    assert package.get("dependencies") is None  # no runtime dependencies
    for name, version in package["devDependencies"].items():
        assert version[0].isdigit(), f"{name} must be pinned exactly"


def _built() -> bool:
    return shutil.which("node") is not None and (CLIENT / "dist" / "index.js").exists()


if os.environ.get("ARGUS_REQUIRE_TS_CLIENT") and not _built():
    raise RuntimeError("ARGUS_REQUIRE_TS_CLIENT is set but Node or clients/typescript/dist is missing")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def argus_server(tmp_path):
    port = _free_port()
    env = {**os.environ, "ARGUS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'ts.db'}",
           "ARGUS_BOOTSTRAP_ADMIN_KEY": KEY, "ARGUS_MONITORS_ENABLED": "false",
           "ARGUS_EXPOSURE_MONITORING_ENABLED": "false", "ARGUS_RANSOMWARE_FEED_URL": ""}  # fmt: skip
    log = (tmp_path / "argus.log").open("wb")  # a file, not a pipe nobody reads (which would block the server)
    proc = subprocess.Popen([sys.executable, "-c", BOOT, str(port)], cwd=ROOT, env=env,  # noqa: S603
                            stdout=log, stderr=subprocess.STDOUT)  # fmt: skip
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 60
        while True:
            try:
                with urllib.request.urlopen(f"{base}/api/health", timeout=5) as resp:  # noqa: S310 - our own server
                    if resp.status == 200:
                        break
            except OSError:
                pass
            if time.monotonic() > deadline or proc.poll() is not None:
                log.flush()
                raise RuntimeError(
                    "Argus did not start:\n" + (tmp_path / "argus.log").read_text(errors="replace")[-5000:]
                )
            time.sleep(0.3)
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        log.close()


@pytest.mark.skipif(not _built(), reason="Node or the built TypeScript client (npm run build) is missing")
@pytest.mark.timeout(180)
def test_the_client_against_a_real_server(argus_server):
    secret = new_secret()
    body = '{"type":"alert.created","data":{"id":"a1"}}'
    webhook = {"secret": secret, "body": body, "headers": sign_headers([secret], "msg_ts_1", body.encode())}
    result = subprocess.run([shutil.which("node"), "test/live.mjs", argus_server, KEY, json.dumps(webhook)],  # noqa: S603
                            cwd=CLIENT, capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert result.returncode == 0, result.stderr[-3000:]
    seen = json.loads(result.stdout)
    assert seen["me"] is True
    assert seen["replayedSameCase"] is True  # the same Idempotency-Key created one case
    assert seen["paginated"] == [seen["caseId"]]
    assert seen["notModified"] >= 1  # the second identical read was a 304
    assert seen["notFound"] is True
    assert seen["preconditionFailed"] is True
    assert seen["webhookVerified"] is True
    assert seen["tamperedRefused"] is True


def test_a_browser_front_end_may_use_the_client():
    """With ARGUS_CORS_ORIGINS set, a listed origin may send the client's writes and headers and read its answers."""
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.testclient import TestClient

    from argus.api.http_contract import CORS_EXPOSED, CORS_HEADERS, CORS_METHODS

    app = FastAPI()
    app.add_middleware(CORSMiddleware, allow_origins=["https://ui.example.com"], allow_credentials=False,
                       allow_methods=list(CORS_METHODS), allow_headers=list(CORS_HEADERS),
                       expose_headers=list(CORS_EXPOSED))  # fmt: skip
    app.get("/x")(lambda: {"ok": True})
    with TestClient(app) as client:
        preflight = client.options("/x", headers={
            "Origin": "https://ui.example.com", "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization, idempotency-key, if-match, x-argus-workspace"})  # fmt: skip
        assert preflight.status_code == 200
        assert "PATCH" in preflight.headers["access-control-allow-methods"]
        refused = client.options(
            "/x", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"}
        )
        assert refused.status_code == 400
        exposed = client.get("/x", headers={"Origin": "https://ui.example.com"}).headers[
            "access-control-expose-headers"
        ]
        assert {"ETag", "Idempotent-Replayed", "Deprecation", "Sunset"} <= {h.strip() for h in exposed.split(",")}
    server_source = (ROOT / "argus" / "api" / "server.py").read_text()
    assert "expose_headers=list(CORS_EXPOSED)" in server_source and "allow_credentials=False" in server_source
