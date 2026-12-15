"""1.206.0: evidence files in S3-compatible object storage, sealed before upload, moved and swept."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
from xml.sax.saxutils import escape

import pytest
from aiohttp import web

from argus.evidence.capture import Capture, build
from argus.security import vault
from argus.security.crypto import SecretBox
from argus.storage import Database, evidence_files
from argus.storage.case_repo import CaseRepository
from argus.storage.db import EvidenceFileRow
from argus.storage.migrate import upgrade_database
from argus.storage.objects import (
    EMPTY_SHA256,
    EvidenceObjects,
    ObjectDamaged,
    ObjectStoreError,
    S3Store,
    sign,
)
from tests.conftest import database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_cases import new_case
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

ACCESS, SECRET, REGION, BUCKET = "AKIAARGUSTEST", "test-secret-access-key", "eu-west-2", "argus-evidence"
KEY = "evidence-objects-test-encryption-key-0123456789"
NAME = "passport-of-jane-doe.jpg"
CONTENT = b"\xff\xd8\xff\xe0 the scan of Jane Doe's passport"


# ---------------------------------------------------------------------------- a fake S3 that checks signatures
class FakeS3:
    """Enough of S3 for Argus: path-style PUT, GET, DELETE, HEAD bucket and ListObjectsV2 (``page`` keys a page).
    Each request's signature is recomputed from what actually arrived, so the URL, headers and body Argus sends
    must be the ones it signed."""

    def __init__(self, page: int = 1000):
        self.objects: dict[str, tuple[bytes, datetime]] = {}
        self.page, self.down, self.refuse = page, False, False
        self.calls: list[str] = []
        self.loop = asyncio.new_event_loop()
        self.url = ""

    def start(self) -> None:
        ready = threading.Event()

        def run() -> None:
            asyncio.set_event_loop(self.loop)
            app = web.Application()
            app.router.add_route("*", "/{tail:.*}", self.handle)
            runner = web.AppRunner(app)
            self.loop.run_until_complete(runner.setup())
            site = web.TCPSite(runner, "127.0.0.1", 0)
            self.loop.run_until_complete(site.start())
            self.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"  # type: ignore[union-attr]
            ready.set()
            self.loop.run_forever()
            self.loop.run_until_complete(runner.cleanup())

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        ready.wait(10)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)

    def _signed_correctly(self, request: web.Request, body: bytes) -> bool:
        auth = request.headers.get("Authorization", "")
        parts = dict(p.strip().split("=", 1) for p in auth.removeprefix("AWS4-HMAC-SHA256 ").split(","))
        signed = parts["SignedHeaders"].split(";")
        payload = request.headers.get("x-amz-content-sha256", "")
        if payload != (hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256):
            return False
        extra = {h: request.headers[h] for h in signed if h not in ("host", "x-amz-date", "x-amz-content-sha256")}
        when = datetime.strptime(request.headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        expected = sign(request.method, request.headers["Host"], unquote(request.raw_path.split("?")[0]),
                        dict(request.query), extra, payload, access_key=ACCESS, secret_key=SECRET, region=REGION,
                        now=when)  # fmt: skip
        return expected["Authorization"] == auth

    async def handle(self, request: web.Request) -> web.Response:
        body = await request.read()
        self.calls.append(request.method)
        if self.down:
            return web.Response(status=503)
        if not self._signed_correctly(request, body):
            return web.Response(status=403, body=b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        path = unquote(request.raw_path.split("?")[0]).lstrip("/")
        bucket, _, key = path.partition("/")
        if bucket != BUCKET:
            return web.Response(status=404, body=b"<Error><Code>NoSuchBucket</Code></Error>")
        if self.refuse:
            message = f"<Error><Code>AccessDenied</Code><Message>No access to {escape(key)}</Message><Key>{escape(key)}</Key></Error>"
            return web.Response(status=403, body=message.encode())
        if not key:
            if request.method == "HEAD":
                return web.Response(status=200)
            return self._list(request.query)
        if request.method == "PUT":
            self.objects[key] = (body, datetime.now(timezone.utc))
            return web.Response(status=200)
        if request.method == "GET":
            found = self.objects.get(key)
            return (
                web.Response(body=found[0])
                if found
                else web.Response(status=404, body=b"<Error><Code>NoSuchKey</Code></Error>")
            )
        if request.method == "DELETE":
            self.objects.pop(key, None)
            return web.Response(status=204)
        return web.Response(status=405)

    def _list(self, query) -> web.Response:
        keys = sorted(k for k in self.objects if k.startswith(query.get("prefix", "")))
        start = int(query.get("continuation-token", "0"))
        page = keys[start : start + self.page]
        more = start + self.page < len(keys)
        items = "".join(f"<Contents><Key>{escape(k)}</Key><Size>{len(self.objects[k][0])}</Size>"
                        f"<LastModified>{self.objects[k][1].strftime('%Y-%m-%dT%H:%M:%S.000Z')}</LastModified></Contents>"
                        for k in page)  # fmt: skip
        token = f"<NextContinuationToken>{start + self.page}</NextContinuationToken>" if more else ""
        xml = (f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
               f"<Name>{BUCKET}</Name><IsTruncated>{'true' if more else 'false'}</IsTruncated>{token}{items}</ListBucketResult>")  # fmt: skip
        return web.Response(body=xml.encode(), content_type="application/xml")

    def age(self, key: str, by: timedelta) -> None:
        data, when = self.objects[key]
        self.objects[key] = (data, when - by)


@pytest.fixture
def s3():
    fake = FakeS3()
    fake.start()
    yield fake
    fake.stop()


def store(fake: FakeS3, **kw) -> S3Store:
    return S3Store(endpoint=fake.url, bucket=BUCKET, region=REGION, access_key=ACCESS, secret_key=SECRET, **kw)


@pytest.fixture
async def repo(tmp_path, s3):
    db = Database(database_url(tmp_path, "evidence.db"))
    await upgrade_database(db)
    cases = CaseRepository(db)
    cases.objects = EvidenceObjects(store(s3), SecretBox(KEY))
    cases.write_objects = True
    yield cases
    await cases.objects.close()
    await db.dispose()


def upload(name: str = NAME, data: bytes = CONTENT) -> Capture:
    files = {name: ("image/jpeg", data)}
    manifest, digest = build({"kind": "upload", "original_filename": name, "captured_at": "2026-12-15T10:00:00+00:00",
                              "method": "upload"}, files)  # fmt: skip
    return Capture(manifest, digest, files)


async def new_case_row(cases: CaseRepository, workspace: str = "ws_default") -> str:
    case = await cases.create(workspace_id=workspace, by="analyst", title="Fraud", purpose="Investigating a fraud")
    return case["id"]


# ---------------------------------------------------------------------------- the store
def test_requests_are_signed_as_aws_documents():
    """AWS's own Signature Version 4 examples for S3 (GET with a range, PUT with a body, a bucket listing)."""
    kw = {"access_key": "AKIAIOSFODNN7EXAMPLE", "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          "region": "us-east-1", "now": datetime(2013, 5, 24, tzinfo=timezone.utc)}  # fmt: skip
    host = "examplebucket.s3.amazonaws.com"

    def signature(*args) -> str:
        return sign(*args, **kw)["Authorization"].rsplit("Signature=", 1)[1]

    assert signature("GET", host, "/test.txt", {}, {"Range": "bytes=0-9"}, EMPTY_SHA256) == (
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")  # fmt: skip
    body = hashlib.sha256(b"Welcome to Amazon S3.").hexdigest()
    assert signature("PUT", host, "/test$file.text", {}, {"Date": "Fri, 24 May 2013 00:00:00 GMT",
                     "x-amz-storage-class": "REDUCED_REDUNDANCY"}, body) == (
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")  # fmt: skip
    assert signature("GET", host, "/", {"max-keys": "2", "prefix": "J"}, {}, EMPTY_SHA256) == (
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")  # fmt: skip


def test_bucket_addressing():
    s = S3Store(endpoint="https://s3.eu-west-2.amazonaws.com:443/", bucket="b", region=REGION, access_key="a",
                secret_key="s", path_style=False, prefix="/argus/")  # fmt: skip
    assert s._target("evidence/x") == ("b.s3.eu-west-2.amazonaws.com", "/argus/evidence/x")
    assert s._target(None) == ("b.s3.eu-west-2.amazonaws.com", "/")
    p = S3Store(endpoint="http://minio:9000/base", bucket="b", region=REGION, access_key="a", secret_key="s")
    assert p._target("evidence/x") == ("minio:9000", "/base/b/evidence/x") and p._target(None) == (
        "minio:9000",
        "/base/b",
    )
    assert "s" not in p.describe().split() and p.describe() == "bucket b at http://minio:9000/base"
    with pytest.raises(ValueError, match="http:// or https://"):
        S3Store(endpoint="minio:9000", bucket="b", region=REGION, access_key="a", secret_key="s")


async def test_put_get_list_and_delete(s3):
    s3.page = 2
    s = store(s3, prefix="tenant")
    try:
        await s.check()
        for i in range(5):
            await s.put(f"evidence/w/c/{i}", f"object {i}".encode())
        await s.put("other/x", b"not evidence")
        assert await s.get("evidence/w/c/3") == b"object 3" and await s.get("evidence/none") is None
        assert set(s3.objects) == {f"tenant/evidence/w/c/{i}" for i in range(5)} | {"tenant/other/x"}
        listed = [o.key async for o in s.list("evidence/")]  # three pages
        assert listed == [f"evidence/w/c/{i}" for i in range(5)] and s3.calls.count("GET") >= 4
        await s.delete("evidence/w/c/0")
        await s.delete("evidence/w/c/0")  # already gone: fine
        assert [o.key async for o in s.list("evidence/")] == [f"evidence/w/c/{i}" for i in range(1, 5)]
    finally:
        await s.close()


async def test_errors_name_the_problem_never_the_key(s3, monkeypatch):
    from argus.storage import objects

    monkeypatch.setattr(objects, "BACKOFF", 0)
    s = store(s3)
    try:
        s3.refuse = True
        with pytest.raises(ObjectStoreError) as refused:
            await s.put(f"evidence/w/c/{NAME}", b"x")
        assert "AccessDenied" in str(refused.value) and NAME not in str(refused.value)
        assert s3.calls.count("PUT") == 1  # refused: not tried again
        s3.refuse, s3.down = False, True
        with pytest.raises(ObjectStoreError, match="HTTP 503"):
            await s.get("evidence/w/c/k")
        assert s3.calls.count("GET") == 3  # failing: tried again
        s3.down = False
        wrong = S3Store(endpoint=s3.url, bucket=BUCKET, region=REGION, access_key=ACCESS, secret_key="wrong")
        missing = S3Store(endpoint=s3.url, bucket="nope", region=REGION, access_key=ACCESS, secret_key=SECRET)
        try:
            with pytest.raises(ObjectStoreError, match="SignatureDoesNotMatch"):
                await wrong.get("evidence/k")
            with pytest.raises(ObjectStoreError, match="HTTP 403 \\(access denied: check the access key\\)"):
                await wrong.check()  # HEAD: no body, so no code
            with pytest.raises(ObjectStoreError, match="HTTP 404 \\(no such bucket\\)"):
                await missing.check()
        finally:
            await wrong.close()
            await missing.close()
    finally:
        await s.close()


async def test_the_bucket_holds_only_sealed_bytes(s3):
    objects = EvidenceObjects(store(s3), SecretBox(KEY))
    try:
        key = objects.new_key("ws_default", "ev_1")
        assert key.startswith("evidence/ws_default/ev_1/") and NAME not in key
        await objects.put(key, CONTENT)
        stored = s3.objects[key][0]
        assert b"Jane" not in stored and b"passport" not in stored
        assert await objects.get(key) == CONTENT
        # Bound to its key: an object copied over another is refused, as is a foreign or altered one.
        other = objects.new_key("ws_2", "ev_2")
        await objects.store.put(other, stored)
        with pytest.raises(ObjectDamaged):
            await objects.get(other)
        await objects.store.put(other, stored[:-1] + bytes([stored[-1] ^ 1]))
        with pytest.raises(ObjectDamaged):
            await objects.get(other)
        await objects.store.put(other, b"plain bytes")
        with pytest.raises(ObjectDamaged):
            await objects.get(other)
        # After the key is rotated, files sealed with the old one still open.
        rotated = EvidenceObjects(objects.store, SecretBox("a-new-encryption-key-for-evidence-0123456789", [KEY]))
        assert await rotated.get(key) == CONTENT
        with pytest.raises(ObjectDamaged):
            await EvidenceObjects(objects.store, SecretBox("another-installations-key-0123456789abcdef")).get(key)
    finally:
        await objects.close()
    with pytest.raises(ValueError, match="ARGUS_ENCRYPTION_KEY"):
        EvidenceObjects(store(s3), SecretBox(None))


# ---------------------------------------------------------------------------- cases and their evidence
async def test_evidence_lives_in_the_bucket(repo, s3):
    case_id = await new_case_row(repo)
    saved = await repo.add_capture(case_id, "ws_default", upload(), by="analyst")
    async with repo.db.session() as s:
        row = await s.get(EvidenceFileRow, (saved["id"], NAME))
    assert row.data is None and row.object_key in s3.objects and row.size == len(CONTENT)

    assert await repo.file(saved["id"], NAME, by="analyst", action="viewed") == ("image/jpeg", CONTENT)
    assert await repo.files(saved["id"]) == {NAME: ("image/jpeg", CONTENT)}
    assert await repo.image_files([saved["id"]]) == [(saved["id"], NAME, CONTENT)]
    assert (await repo.verify(saved["id"]))["intact"]
    assert [e["action"] for e in await repo.custody(saved["id"])] == ["captured", "viewed"]
    assert await evidence_files.counts(repo.db) == {"database": {"files": 0, "bytes": 0},
                                                    "objects": {"files": 1, "bytes": len(CONTENT)}}  # fmt: skip

    # The store is down: the file can't be read, and no viewing is recorded.
    s3.down = True
    with pytest.raises(ObjectStoreError):
        await repo.file(saved["id"], NAME, by="analyst", action="viewed")
    s3.down = False
    assert len(await repo.custody(saved["id"])) == 2

    # Altered or removed in the bucket: verification says so.
    blob, when = s3.objects[row.object_key]
    s3.objects[row.object_key] = (blob[:-1] + bytes([blob[-1] ^ 1]), when)
    assert (await repo.verify(saved["id"]))["problems"] == [
        f"{NAME} has changed (its stored copy is not the one Argus saved)"
    ]
    del s3.objects[row.object_key]
    assert (await repo.verify(saved["id"]))["problems"] == [f"{NAME} is missing"]
    assert await repo.file(saved["id"], NAME, by="analyst", action="viewed") is None


async def test_a_capture_that_fails_to_save_leaves_nothing_behind(repo, s3, monkeypatch):
    case_id = await new_case_row(repo)

    async def broken(*_a, **_k):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(repo, "_custody", broken)
    with pytest.raises(RuntimeError):
        await repo.add_capture(case_id, "ws_default", upload(), by="analyst")
    assert s3.objects == {}


async def test_the_vault_keeps_evidence_in_the_database(repo, s3, monkeypatch):
    monkeypatch.setattr(vault.STATE, "enabled", True)
    monkeypatch.setattr(vault.STATE, "key", b"k" * 32)
    case_id = await new_case_row(repo)
    saved = await repo.add_capture(case_id, "ws_default", upload(), by="analyst")
    assert s3.objects == {} and (await repo.files(saved["id"]))[NAME][1] == CONTENT
    with pytest.raises(ValueError, match="vault"):
        await evidence_files.move(repo.db, repo.objects, "s3")


async def test_deleted_evidence_leaves_the_bucket(repo, s3):
    case_id = await new_case_row(repo)
    kept = await new_case_row(repo)
    await repo.add_capture(case_id, "ws_default", upload(), by="analyst")
    keep = await repo.add_capture(kept, "ws_default", upload("note.jpg", b"keep me"), by="analyst")
    assert len(s3.objects) == 2
    assert await repo.delete(case_id, workspace_id="ws_default", who="analyst")
    assert len(s3.objects) == 1 and (await repo.files(keep["id"]))["note.jpg"][1] == b"keep me"

    # The sweep deletes objects nothing points to (a delete while the store was down, a crash mid-save),
    # but only once they are an hour old: a capture being saved right now is left alone.
    for name in ("old", "new"):
        await repo.objects.put(f"evidence/ws_default/ev_gone/{name}", b"leftover")
    s3.age("evidence/ws_default/ev_gone/old", timedelta(hours=2))
    for key in list(s3.objects):
        if not key.endswith("/new"):
            s3.age(key, timedelta(hours=3))
    assert await evidence_files.sweep(repo.db, repo.objects) == 1
    assert sorted(k.rsplit("/", 1)[1] for k in s3.objects if "ev_gone" in k) == ["new"]
    assert (await repo.files(keep["id"]))["note.jpg"][1] == b"keep me"


async def test_moving_files_both_ways(repo, s3):
    repo.write_objects = False
    case_id = await new_case_row(repo)
    ids = [(await repo.add_capture(case_id, "ws_default", upload(f"f{i}.jpg", f"file {i}".encode()), by="a"))["id"]
           for i in range(5)]  # fmt: skip
    assert s3.objects == {} and (await evidence_files.counts(repo.db))["database"]["files"] == 5

    stop = asyncio.Event()
    stop.set()
    assert await evidence_files.move(repo.db, repo.objects, "s3", stop=stop) == {"moved": 0, "left": 5, "unreadable": 0}
    assert await evidence_files.move(repo.db, repo.objects, "s3", batch=2) == {"moved": 5, "left": 0, "unreadable": 0}
    assert len(s3.objects) == 5 and (await evidence_files.counts(repo.db))["objects"]["files"] == 5
    assert [(await repo.verify(i))["intact"] for i in ids] == [True] * 5

    # Back again; a file whose object is gone stays as it is and is counted.
    async with repo.db.session() as s:
        lost = await s.get(EvidenceFileRow, (ids[0], "f0.jpg"))
    del s3.objects[lost.object_key]
    assert await evidence_files.move(repo.db, repo.objects, "database") == {"moved": 4, "left": 0, "unreadable": 1}
    assert s3.objects == {} and (await repo.files(ids[3]))["f3.jpg"][1] == b"file 3"
    assert await evidence_files.health(repo.db, repo.objects, "database") == {
        "name": "Evidence storage", "status": "warn",
        "detail": f"New files stay in the database; 1 file(s) are still in the bucket {BUCKET} at {s3.url}",
        "fix": "Move them under Evidence storage"}  # fmt: skip


# ---------------------------------------------------------------------------- the server
@pytest.fixture
def bucket(s3, monkeypatch):
    for name, value in {"EVIDENCE_STORE": "s3", "S3_ENDPOINT": s3.url, "S3_BUCKET": BUCKET, "S3_REGION": REGION,
                        "S3_ACCESS_KEY_ID": ACCESS, "S3_SECRET_ACCESS_KEY": SECRET}.items():  # fmt: skip
        monkeypatch.setenv(f"ARGUS_{name}", value)
    return s3


def test_the_server_refuses_to_start_half_configured(make_client, monkeypatch):
    monkeypatch.setenv("ARGUS_EVIDENCE_STORE", "s3")
    with pytest.raises(RuntimeError, match="ARGUS_S3_ENDPOINT, ARGUS_S3_BUCKET"):
        make_client()


def test_object_storage_needs_the_encryption_key(make_client, bucket):
    with pytest.raises(RuntimeError, match="ARGUS_ENCRYPTION_KEY"):
        make_client()


def test_uploads_go_to_the_bucket(make_client, bucket):
    client = make_client(encryption_key=KEY)
    case = new_case(client).json()
    saved = client.post(f"/api/cases/{case['id']}/uploads", files={"file": (NAME, CONTENT, "image/jpeg")}).json()
    assert len(bucket.objects) == 1 and all(b"Jane" not in blob for blob, _ in bucket.objects.values())
    assert client.get(f"/api/evidence/{saved['id']}/files/{NAME}").content == CONTENT
    assert client.post(f"/api/evidence/{saved['id']}/verify").json()["intact"]
    bucket.down = True
    down = client.get(f"/api/evidence/{saved['id']}/files/{NAME}")
    assert down.status_code == 503 and down.headers["Retry-After"] == "30" and NAME not in down.text
    bucket.down = False
    assert client.delete(f"/api/cases/{case['id']}").status_code == 204
    assert bucket.objects == {}


def test_evidence_storage_in_the_owner_console(bucket, console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    case = new_case(c).json()
    c.app.state.cases.write_objects = False  # files saved before object storage was set up
    for i in range(3):
        c.post(f"/api/cases/{case['id']}/uploads", files={"file": (f"f{i}.jpg", f"file {i}".encode(), "image/jpeg")})
    c.app.state.cases.write_objects = True
    ev = c.get("/api/owner/console/evidence-storage").json()
    assert ev["store"] == "s3" and ev["where"] == f"bucket {BUCKET} at {bucket.url}" and SECRET not in str(ev)
    assert ev["counts"]["database"]["files"] == 3 and ev["moving"] is None

    def health() -> dict:
        return {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Evidence storage"]

    assert health()["status"] == "warn" and "3 older file(s) are still in the database" in health()["detail"]

    job = c.post("/api/owner/console/evidence-storage/move").json()["job"]
    assert job["kind"] == "evidence.move"
    done = c.get(f"/api/owner/console/jobs/{job['id']}?wait=20").json()
    assert done["status"] == "done", done
    assert (
        len(bucket.objects) == 3
        and c.get("/api/owner/console/evidence-storage").json()["counts"]["objects"]["files"] == 3
    )
    assert health() == {**health(), "status": "ok"} and "3 file(s) in the bucket" in health()["detail"]
    assert c.post("/api/owner/console/evidence-storage/move").status_code == 409  # nothing left to move

    bucket.down = True
    assert health()["status"] == "error" and "HTTP 503" in health()["detail"]
    bucket.down = False
    # The case vault keeps everything in one database file: not while evidence is in a bucket.
    refused = c.post("/api/vault/enable", json={"passphrase": "a long vault passphrase", "understood": True})
    assert refused.status_code == 409 and "object storage" in refused.json()["detail"]


async def test_closing_a_workspace_exports_then_deletes_its_files(repo, s3):
    import zipfile

    from argus.accounts import closure

    case_id = await new_case_row(repo)
    saved = await repo.add_capture(case_id, "ws_default", upload(), by="analyst")
    path = await closure.export(repo.db, {"id": "ws_default", "name": "Team"}, [], repo.objects)
    try:
        with zipfile.ZipFile(path) as zf:
            assert zf.read(f"evidence/{saved['id']}/{NAME}") == CONTENT  # fetched from the bucket
            assert "object_key" not in zf.read("data/evidence_files.jsonl").decode()
            assert '"evidence_files": 1' in zf.read("manifest.json").decode()
    finally:
        path.unlink()
    await closure.purge(repo.db, "ws_default", objects=repo.objects)
    assert s3.objects == {} and await evidence_files.counts(repo.db) == {
        "database": {"files": 0, "bytes": 0}, "objects": {"files": 0, "bytes": 0}}  # fmt: skip
