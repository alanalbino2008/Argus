"""Field encryption with customer-managed keys (1.243.0): the key services, keys changing while Argus runs,
waiting for the key service, and case keys that go with their case.

The key services are stand-ins served here (AWS KMS, Google Cloud KMS, Azure Key Vault, Vault Transit): no test
reaches a real one.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
from datetime import timedelta

import pytest
from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select, text

from argus.core.settings import Settings
from argus.evidence.capture import Capture, build
from argus.security import keyring, kms
from argus.security.crypto import SecretBox
from argus.storage import key_store
from argus.storage.db import DataKeyRow
from tests.test_billing import fake_stripe  # noqa: F401 - used by the owner console fixture
from tests.test_cases import new_case
from tests.test_owner_console import clock, console  # noqa: F401 - the owner console's fixtures

ENC_KEY = "field-keys-test-encryption-key-0123456789abcdef"


# ---------------------------------------------------------------------------- the stand-in key services
class FakeKeyServices:
    """AWS KMS, Google Cloud KMS, Azure Key Vault and Vault Transit, enough of each for wrapping keys."""

    def __init__(self):
        self.master = AESGCM(os.urandom(32))
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.gcp_account = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.down = False
        self.calls: list[str] = []
        self.url = ""
        self._loop: asyncio.AbstractEventLoop | None = None

    # -- helpers
    def _seal(self, data: bytes, aad: bytes) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self.master.encrypt(nonce, data, aad)).decode()

    def _open(self, blob: str, aad: bytes) -> bytes:
        raw = base64.b64decode(blob)
        return self.master.decrypt(raw[:12], raw[12:], aad)

    @web.middleware
    async def _gate(self, request, handler):
        self.calls.append(f"{request.method} {request.path}")
        if self.down:
            return web.json_response({"error": "unavailable"}, status=503)
        return await handler(request)

    # -- AWS KMS
    async def aws(self, request):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 Credential=AKIDTEST/") or "/kms/aws4_request" not in auth:
            return web.json_response({"__type": "UnrecognizedClientException"}, status=400)
        body = await request.json()
        aad = json.dumps(body.get("EncryptionContext", {}), sort_keys=True).encode()
        target = request.headers["X-Amz-Target"]
        if target == "TrentService.Encrypt":
            return web.json_response({"CiphertextBlob": self._seal(base64.b64decode(body["Plaintext"]), aad),
                                      "KeyId": body["KeyId"]})  # fmt: skip
        try:
            plain = self._open(body["CiphertextBlob"], aad)
        except Exception:
            return web.json_response({"__type": "InvalidCiphertextException"}, status=400)
        return web.json_response({"Plaintext": base64.b64encode(plain).decode()})

    # -- Google
    async def gcp_token(self, request):
        form = await request.post()
        head, body, signature = str(form["assertion"]).split(".")
        pad = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))  # noqa: E731
        self.gcp_account.public_key().verify(pad(signature), f"{head}.{body}".encode(), padding.PKCS1v15(),
                                             hashes.SHA256())  # fmt: skip
        assert json.loads(pad(body))["scope"] == kms.GcpToken.SCOPE
        return web.json_response({"access_token": "gcp-token", "expires_in": 3600})

    async def gcp(self, request):
        if request.headers.get("Authorization") != "Bearer gcp-token":
            return web.json_response({"error": {"status": "UNAUTHENTICATED"}}, status=401)
        name, op = request.match_info["rest"].rsplit(":", 1)
        body = await request.json()
        aad = name.encode() + base64.b64decode(body.get("additionalAuthenticatedData", ""))
        if op == "encrypt":
            return web.json_response({"name": name, "ciphertext": self._seal(base64.b64decode(body["plaintext"]), aad)})
        try:
            return web.json_response({"plaintext": base64.b64encode(self._open(body["ciphertext"], aad)).decode()})
        except Exception:
            return web.json_response({"error": {"status": "INVALID_ARGUMENT"}}, status=400)

    # -- Azure
    async def azure_token(self, request):
        form = await request.post()
        if form.get("client_secret") != "azure-secret" or form.get("scope") != kms.AzureToken.SCOPE:
            return web.json_response({"error": "invalid_client"}, status=401)
        return web.json_response({"access_token": "azure-token", "expires_in": 3600})

    async def azure(self, request):
        if request.headers.get("Authorization") != "Bearer azure-token":
            return web.json_response({"error": {"code": "Unauthorized"}}, status=401)
        body = await request.json()
        assert body["alg"] == "RSA-OAEP-256"
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        value = base64.urlsafe_b64decode(body["value"] + "=" * (-len(body["value"]) % 4))
        if request.match_info["op"] == "wrapkey":
            wrapped = self.rsa.public_key().encrypt(value, oaep)
            return web.json_response({"kid": f"{self.url}/keys/argus/v1",
                                      "value": base64.urlsafe_b64encode(wrapped).rstrip(b"=").decode()})  # fmt: skip
        plain = self.rsa.decrypt(value, oaep)
        return web.json_response({"kid": f"{self.url}/keys/argus/v1",
                                  "value": base64.urlsafe_b64encode(plain).rstrip(b"=").decode()})  # fmt: skip

    # -- Vault Transit
    async def vault(self, request):
        if request.headers.get("X-Vault-Token") != "vault-token":
            return web.json_response({"errors": ["permission denied"]}, status=403)
        body = await request.json()
        if request.match_info["op"] == "encrypt":
            return web.json_response(
                {"data": {"ciphertext": "vault:v1:" + self._seal(base64.b64decode(body["plaintext"]), b"")}}
            )
        sealed = body["ciphertext"].removeprefix("vault:v1:")
        return web.json_response({"data": {"plaintext": base64.b64encode(self._open(sealed, b"")).decode()}})

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._gate])
        app.router.add_post("/", self.aws)
        app.router.add_post("/token", self.gcp_token)
        app.router.add_post("/v1/{rest:projects/.+}", self.gcp)
        app.router.add_post("/tenant/oauth2/v2.0/token", self.azure_token)
        app.router.add_post("/keys/argus/{op:wrapkey}", self.azure)
        app.router.add_post("/keys/argus/v1/{op:unwrapkey}", self.azure)
        app.router.add_post("/v1/transit/{op:encrypt|decrypt}/argus", self.vault)
        return app

    def start(self) -> None:
        ready = threading.Event()

        def serve():
            loop = asyncio.new_event_loop()
            self._loop = loop
            runner = web.AppRunner(self.app())
            loop.run_until_complete(runner.setup())
            site = web.TCPSite(runner, "127.0.0.1", 0)
            loop.run_until_complete(site.start())
            self.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"  # type: ignore[union-attr]
            self._runner = runner
            ready.set()
            loop.run_forever()
            loop.run_until_complete(runner.cleanup())
            loop.close()

        self._thread = threading.Thread(target=serve, daemon=True)
        self._thread.start()
        ready.wait(10)

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(10)

    def gcp_credentials(self, tmp_path) -> str:
        path = tmp_path / "sa.json"
        pem = self.gcp_account.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()).decode()  # fmt: skip
        path.write_text(json.dumps({"type": "service_account", "client_email": "argus@test.iam",
                                    "private_key": pem, "token_uri": f"{self.url}/token"}))  # fmt: skip
        return str(path)


@pytest.fixture
def services():
    fake = FakeKeyServices()
    fake.start()
    yield fake
    fake.stop()


def settings(**values) -> Settings:
    return Settings(_env_file=None, encryption_key=ENC_KEY, **values)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------- formats
def test_values_name_their_key_and_are_bound_to_their_column():
    keyring.RING.keys["a1b2c3d4"] = os.urandom(32)
    sealed = keyring.encrypt_text("Operation Nightjar", "cases.title", "a1b2c3d4")
    assert sealed.startswith("ak1:a1b2c3d4:") and "Nightjar" not in sealed
    assert keyring.key_of(sealed) == "a1b2c3d4" and keyring.key_of("plain") is None
    assert keyring.decrypt_text(sealed, "cases.title") == "Operation Nightjar"
    with pytest.raises(keyring.FieldKeyError):
        keyring.decrypt_text(sealed, "cases.summary")  # copied into another column
    keyring.RING.keys["ffffffff"] = os.urandom(32)
    with pytest.raises(keyring.FieldKeyError):  # relabelled with another key's id
        keyring.decrypt_text(sealed.replace("a1b2c3d4", "ffffffff"), "cases.title")
    blob = keyring.encrypt_bytes(b"\x89PNG...", "evidence_files.data", "a1b2c3d4")
    assert keyring.key_of(blob) == "a1b2c3d4" and keyring.decrypt_bytes(blob, "evidence_files.data") == b"\x89PNG..."
    keyring.RING.keys.clear()
    with pytest.raises(keyring.KeysUnavailable):
        keyring.decrypt_text(sealed, "cases.title")


# ---------------------------------------------------------------------------- the key services
async def test_every_key_service_wraps_and_unwraps(services, tmp_path):
    configs = {
        "aws": settings(kms_provider="aws", kms_key="arn:aws:kms:eu-west-2:111122223333:key/abc", kms_endpoint=services.url,
                        kms_aws_access_key_id="AKIDTEST", kms_aws_secret_access_key="secret"),
        "gcp": settings(kms_provider="gcp", kms_key="projects/p/locations/europe/keyRings/r/cryptoKeys/argus",
                        kms_endpoint=services.url, kms_gcp_credentials_file=services.gcp_credentials(tmp_path)),
        "azure": settings(kms_provider="azure", kms_key=f"{services.url}/keys/argus", kms_azure_tenant_id="tenant",
                          kms_azure_client_id="argus", kms_azure_client_secret="azure-secret"),
        "vault": settings(kms_provider="vault", kms_key="transit/argus", kms_endpoint=services.url,
                          kms_vault_token="vault-token"),
        "local": settings(),
    }  # fmt: skip
    os.environ["AZURE_AUTHORITY_HOST"] = services.url
    try:
        for name, config in configs.items():
            provider = kms.configured(config, SecretBox(ENC_KEY))
            key = os.urandom(32)
            wrapped = await provider.wrap(key, "a1b2c3d4")
            assert key.hex() not in wrapped and await provider.unwrap(wrapped, "a1b2c3d4") == key, name
            with pytest.raises(kms.KeyServiceError):  # a wrapped key moved onto another key's row
                await provider.unwrap(wrapped, "ffffffff")
            await provider.close()
    finally:
        os.environ.pop("AZURE_AUTHORITY_HOST", None)
    assert any(c.startswith("POST /v1/projects/") for c in services.calls)


async def test_errors_name_the_service_never_the_key(services):
    provider = kms.configured(settings(kms_provider="vault", kms_key="transit/argus", kms_endpoint=services.url,
                                       kms_vault_token="wrong"), None)  # fmt: skip
    with pytest.raises(kms.KeyServiceError, match=r"Vault refused encrypt: HTTP 403 permission denied"):
        await provider.wrap(os.urandom(32), "a1b2c3d4")
    services.down = True
    kms.BACKOFF = 0.0
    with pytest.raises(kms.KeyServiceError, match="HTTP 503"):
        await provider.wrap(os.urandom(32), "a1b2c3d4")
    await provider.close()
    kms.BACKOFF = 0.5


async def test_a_stored_azure_key_never_sends_the_token_elsewhere(services):
    os.environ["AZURE_AUTHORITY_HOST"] = services.url
    try:
        provider = kms.configured(settings(kms_provider="azure", kms_key=f"{services.url}/keys/argus",
                                           kms_azure_tenant_id="tenant", kms_azure_client_id="argus",
                                           kms_azure_client_secret="azure-secret"), None)  # fmt: skip
        tampered = json.dumps({"kid": "https://evil.example/keys/argus/v1", "value": "AAAA"})
        before = len(services.calls)
        with pytest.raises(kms.KeyServiceError, match="outside the configured vault"):
            await provider.unwrap(tampered, "a1b2c3d4")
        assert len(services.calls) == before  # not even a token was asked for
        await provider.close()
    finally:
        os.environ.pop("AZURE_AUTHORITY_HOST", None)


# ---------------------------------------------------------------------------- in Argus
def restart(c, make_client, **env):
    """Stop this server and start another on the same database with other settings."""
    c.__exit__(None, None, None)
    return make_client(**env)


def raw(client, sql: str, **params):
    async def run():
        async with client.app.state.db.engine.connect() as conn:
            return (await conn.execute(text(sql), params)).all()

    return client.portal.call(run)


def test_case_data_is_encrypted_and_keys_rotate_while_argus_runs(make_client, monkeypatch):
    c = make_client(encryption_key=ENC_KEY, field_encryption="true", monitors_enabled="false")
    keys = c.app.state.field_keys
    case = new_case(c, title="Operation Nightjar").json()
    stored = raw(c, "SELECT title, purpose FROM cases WHERE id = :v", v=case["id"])[0]
    assert stored[0].startswith("ak1:") and "Nightjar" not in stored[0] and stored[1].startswith("ak1:")
    assert c.get(f"/api/cases/{case['id']}").json()["title"] == "Operation Nightjar"
    first = keyring.RING.active
    status = c.portal.call(keys.status)
    assert (
        status["enabled"]
        and status["keys"][0]["state"] == "active"
        and "key" not in json.dumps(status["keys"][0]).replace('"kek"', "")
    )

    monkeypatch.setattr(key_store, "PROMOTE_AFTER", timedelta(0))
    monkeypatch.setattr(key_store, "REFRESH", 0.0)
    made = c.portal.call(keys.rotate)
    assert made["state"] == "pending" and keyring.RING.active == first  # not written with until every server has it
    done = c.portal.call(keys.maintain)
    second = keyring.RING.active
    assert second == made["id"] != first and done["finished"] and done["rewritten"] >= 2
    stored = raw(c, "SELECT title FROM cases WHERE id = :v", v=case["id"])[0][0]
    assert stored.startswith(f"ak1:{second}:")
    states = {k["id"]: k["state"] for k in c.portal.call(keys.status)["keys"]}
    assert states == {first: "retired", second: "active"}
    assert c.get(f"/api/cases/{case['id']}").json()["title"] == "Operation Nightjar"

    with pytest.raises(ValueError, match="Only a retired key"):
        c.portal.call(keys.destroy, second)
    c.portal.call(keys.destroy, first)  # nothing needs it any more
    assert {k["id"] for k in c.portal.call(keys.status)["keys"]} == {second}


def test_turning_it_on_encrypts_what_is_there_and_off_decrypts_it(make_client, monkeypatch):
    monkeypatch.setattr(key_store, "REFRESH", 0.0)
    c = make_client(encryption_key=ENC_KEY, monitors_enabled="false")
    case = new_case(c, title="Plain to start with").json()
    assert raw(c, "SELECT title FROM cases WHERE id = :v", v=case["id"])[0][0] == "Plain to start with"

    c = restart(c, make_client, encryption_key=ENC_KEY, field_encryption="true", monitors_enabled="false")
    c.portal.call(c.app.state.field_keys.maintain)
    assert raw(c, "SELECT title FROM cases WHERE id = :v", v=case["id"])[0][0].startswith("ak1:")
    assert c.get("/api/investigations").status_code == 200

    c = restart(c, make_client, encryption_key=ENC_KEY, field_encryption="false", monitors_enabled="false")
    assert c.get(f"/api/cases/{case['id']}").json()["title"] == "Plain to start with"  # still readable
    c.portal.call(c.app.state.field_keys.maintain)
    assert raw(c, "SELECT title FROM cases WHERE id = :v", v=case["id"])[0][0] == "Plain to start with"
    assert {k["state"] for k in c.portal.call(c.app.state.field_keys.status)["keys"]} == {"retired"}
    new_case(c, title="Written as it is")
    assert any(t == "Written as it is" for (t,) in raw(c, "SELECT title FROM cases"))


def test_argus_waits_for_the_key_service(make_client, services):
    services.down = True
    monkey_backoff = kms.BACKOFF
    kms.BACKOFF = 0.0
    try:
        c = make_client(encryption_key=ENC_KEY, field_encryption="true", kms_provider="vault", kms_key="transit/argus",
                        kms_endpoint=services.url, kms_vault_token="vault-token", monitors_enabled="false")  # fmt: skip
        waiting = c.get("/api/cases")
        assert waiting.status_code == 503 and waiting.json()["keys_waiting"] and waiting.headers["Retry-After"]
        assert c.get("/api/health").status_code == 503
        assert "Vault" in c.portal.call(c.app.state.field_keys.status)["problem"]
        services.down = False
        c.portal.call(c.app.state.field_keys.maintain)  # (every process also retries on its own)
        assert c.get("/api/health").status_code == 200 and c.get("/api/cases").status_code == 200
        case = new_case(c, title="Kept by Vault").json()
        assert raw(c, "SELECT title FROM cases WHERE id = :v", v=case["id"])[0][0].startswith("ak1:")
        row = raw(c, "SELECT provider, kek FROM data_keys WHERE purpose = 'field'")[0]
        assert tuple(row) == ("vault", "transit/argus")
    finally:
        kms.BACKOFF = monkey_backoff


def test_changing_the_key_service_rewraps_the_keys(make_client, services):
    c = make_client(encryption_key=ENC_KEY, field_encryption="true", monitors_enabled="false")
    case = new_case(c, title="Moved between services").json()
    assert raw(c, "SELECT provider FROM data_keys")[0][0] == "local"
    c = restart(c, make_client, encryption_key=ENC_KEY, field_encryption="true", kms_provider="vault",
                kms_key="transit/argus", kms_endpoint=services.url, kms_vault_token="vault-token",
                monitors_enabled="false")  # fmt: skip
    c.portal.call(c.app.state.field_keys.maintain)
    assert tuple(raw(c, "SELECT provider, kek FROM data_keys")[0]) == ("vault", "transit/argus")
    c = restart(c, make_client, encryption_key="a-different-key-entirely-0123456789abcdef", field_encryption="true",
                    kms_provider="vault", kms_key="transit/argus", kms_endpoint=services.url,
                    kms_vault_token="vault-token", monitors_enabled="false")  # fmt: skip
    # ARGUS_ENCRYPTION_KEY no longer matters to the field keys: Vault holds the key that unwraps them
    assert c.get(f"/api/cases/{case['id']}").json()["title"] == "Moved between services"


def test_evidence_files_are_sealed_with_their_case_key_and_go_with_the_case(make_client):
    c = make_client(encryption_key=ENC_KEY, field_encryption="true", monitors_enabled="false")
    case = new_case(c, title="Shredding").json()
    photo = b"\x89PNG\r\n\x1a\n" + os.urandom(200)
    manifest, digest = build({"kind": "upload", "original_filename": "photo.png", "captured_at": "2026-12-19T10:00:00+00:00"},
                             {"photo.png": ("image/png", photo)})  # fmt: skip
    capture = c.portal.call(lambda: c.app.state.cases.add_capture(
        case["id"], "ws_default", Capture(manifest=manifest, digest=digest, files={"photo.png": ("image/png", photo)}),
        by="test"))  # fmt: skip
    got = c.get(f"/api/evidence/{capture['id']}/files/photo.png")
    assert got.status_code == 200 and got.content == photo
    assert c.post(f"/api/evidence/{capture['id']}/verify").json()["intact"] is True

    async def stored():
        from argus.storage.db import EvidenceFileRow

        async with c.app.state.db.session() as s:
            return (await s.get(EvidenceFileRow, (capture["id"], "photo.png"))).data

    sealed = c.portal.call(stored)  # (the column is opened; the case key's seal is still on it)
    case_kid = keyring.file_kid(sealed)
    assert sealed.startswith(keyring.FILE_PREFIX) and photo not in sealed and case_kid
    assert raw(c, "SELECT case_id FROM data_keys WHERE id = :v", v=case_kid)[0][0] == case["id"]

    assert c.delete(f"/api/cases/{case['id']}").status_code in (200, 204)
    assert raw(c, "SELECT count(*) FROM data_keys WHERE id = :v", v=case_kid)[0][0] == 0
    keyring.RING.case_keys.clear()
    with pytest.raises(keyring.KeysUnavailable, match="case was deleted"):  # any copy left anywhere stays shut
        c.portal.call(c.app.state.field_keys.open_file, sealed)


def test_the_case_vault_and_field_encryption_are_never_both_on(tmp_path):
    from argus.security import vault
    from argus.storage import Database
    from argus.storage.key_store import KeyService
    from argus.storage.subscriber_repo import AppStateRepository
    from tests.conftest import database_url

    async def run():
        db = Database(database_url(tmp_path, "v.db"))
        vault.STATE.enabled = True
        try:
            with pytest.raises(RuntimeError, match="can't both be on"):
                await KeyService(db, AppStateRepository(db), settings(field_encryption=True), SecretBox(ENC_KEY)).load()
        finally:
            vault.reset()
            await db.dispose()

    asyncio.run(run())


def test_rows_never_hold_a_key(make_client):
    c = make_client(encryption_key=ENC_KEY, field_encryption="true", monitors_enabled="false")

    async def rows():
        async with c.app.state.db.session() as s:
            return (await s.scalars(select(DataKeyRow))).all()

    key = keyring.RING.keys[keyring.RING.active]
    for row in c.portal.call(rows):
        assert key.hex() not in row.wrapped and base64.b64encode(key).decode() not in row.wrapped


# ---------------------------------------------------------------------------- the owner console
@pytest.fixture
def field_encryption_on(monkeypatch):
    monkeypatch.setenv("ARGUS_FIELD_ENCRYPTION", "true")


def test_the_owner_rotates_and_destroys_keys_in_the_console(field_encryption_on, console, clock):  # noqa: F811
    from tests.test_owner_console import set_up, sign_in

    secret, _ = set_up(console, clock)
    sign_in(console, clock, secret)
    status = console.get("/api/owner/console/encryption").json()
    assert status["enabled"] and status["key_service"].startswith("local key") and len(status["keys"]) == 1
    active = status["keys"][0]["id"]
    made = console.post("/api/owner/console/encryption/rotate")
    assert made.status_code == 202 and made.json()["state"] == "pending"
    assert console.post("/api/owner/console/encryption/rotate").status_code == 409  # one at a time
    assert (
        console.request("DELETE", f"/api/owner/console/encryption/keys/{active}", json={"confirm": "nope"}).status_code
        == 422
    )
    refused = console.request("DELETE", f"/api/owner/console/encryption/keys/{active}", json={"confirm": active})
    assert refused.status_code == 409 and "retired" in refused.json()["detail"]
    assert console.post("/api/owner/console/encryption/rewrap").json() == {"rewrapped": 2, "skipped": 0}
    actions = [e["action"] for e in console.get("/api/owner/console/activity").json()["events"]]
    assert "owner.keys_rotate" in actions and "owner.keys_rewrap" in actions
