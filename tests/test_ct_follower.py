"""1.214.0: the Certificate Transparency follower: logs read directly, brand watches matched as certificates appear."""

from __future__ import annotations

import base64
import contextlib
import gzip
import json
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from sqlalchemy import update

from argus.collect import ct
from argus.collect.ct_follower import CtFollower, Matcher, covered
from argus.intel import brand_watch
from argus.intel.brand_watch import SourceFailed
from argus.storage.ct_repo import UNSTARTED
from argus.storage.db import CtLogRow
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

KEY = ec.generate_private_key(ec.SECP256R1())
REAL = json.loads((Path(__file__).parent / "data" / "ct" / "real_entries.json").read_text())
NOW = datetime.now(UTC)


def _cert(*names: str, serial: int = 1, issuer: str = "Test CA 1") -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0].lstrip("*."))])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
                             x509.NameAttribute(NameOID.COMMON_NAME, issuer)])  # fmt: skip
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(KEY.public_key())
            .serial_number(serial).not_valid_before(datetime(2026, 12, 1, tzinfo=UTC))
            .not_valid_after(datetime(2027, 3, 1, tzinfo=UTC))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(KEY, hashes.SHA256()))  # fmt: skip


def _signed(cert: x509.Certificate, precert: bool, ts: int = 1_765_000_000_000) -> bytes:
    if precert:
        tbs = cert.tbs_certificate_bytes
        return struct.pack(">QH", ts, 1) + b"\x11" * 32 + len(tbs).to_bytes(3, "big") + tbs + b"\0\0"
    der = cert.public_bytes(Encoding.DER)
    return struct.pack(">QH", ts, 0) + len(der).to_bytes(3, "big") + der + b"\0\0"


def _leaf(cert: x509.Certificate, precert: bool = False) -> str:
    return base64.b64encode(b"\0\0" + _signed(cert, precert)).decode()


def _tile_leaf(cert: x509.Certificate, precert: bool = False) -> bytes:
    body = _signed(cert, precert)
    if precert:
        der = cert.public_bytes(Encoding.DER)
        body += len(der).to_bytes(3, "big") + der
    return body + (64).to_bytes(2, "big") + b"\x22" * 64  # two chain fingerprints


# ----------------------------------------------------------------------------- reading certificates
def test_certificates_and_precertificates_are_read():
    cert = _cert("acmebank-login.com", "*.acmebank-login.com", "www.acmebank-login.com", serial=77)
    full = ct.read_leaf(5, base64.b64decode(_leaf(cert)))
    pre = ct.read_leaf(6, base64.b64decode(_leaf(cert, precert=True)))
    assert full.index == 5 and not full.precert and pre.precert
    assert full.cert.names == ("acmebank-login.com", "*.acmebank-login.com", "www.acmebank-login.com")
    assert full.cert.issuer == "Test Org, Test CA 1" and full.cert.not_before.startswith("2026-12-01")
    assert full.cert.key == pre.cert.key  # a precertificate and its certificate are one
    assert ct.read_certificate(_cert("x.example", serial=78).public_bytes(Encoding.DER)).key != full.cert.key
    (a, b) = ct.read_tile(512, _tile_leaf(cert) + _tile_leaf(cert, precert=True))
    assert (a.index, b.index, a.cert.names, b.cert.key) == (512, 513, full.cert.names, full.cert.key)
    broken = b"\0\0" + struct.pack(">QH", 1, 0) + (4).to_bytes(3, "big") + b"\x30\x02\x01\x01" + b"\0\0"
    assert ct.read_leaf(9, broken).cert is None  # unreadable: kept, so the position still moves
    with pytest.raises(ct.CtError):
        ct.read_tile(0, _tile_leaf(cert)[:-10])


def test_real_entries_from_both_kinds_of_log():
    tile = ct.read_tile(0, base64.b64decode(REAL["tile"]["data"]))
    assert len(tile) == 3 and [e.precert for e in tile] == [False, True, False]
    leaves = [ct.read_leaf(i, base64.b64decode(x)) for i, x in enumerate(REAL["rfc6962"]["leaf_input"])]
    for entry in [*tile, *leaves]:
        assert entry.cert is not None and "flowers-to-the-world.com" in entry.cert.names
        assert entry.cert.issuer and entry.cert.not_before and len(entry.cert.key) == 64


def test_tile_paths():
    assert ct.tile_path(0) == "tile/data/000" and ct.tile_path(1234067) == "tile/data/x001/x234/067"
    assert ct.tile_path(1000, 5) == "tile/data/x001/000.p/5"


def test_the_log_list():
    logs = ct.parse_log_list(ct.bundled_log_list())
    assert {log.kind for log in logs} == {"rfc6962", "tiled"} and all(log.url.endswith("/") for log in logs)
    now = datetime(2026, 12, 16, tzinfo=UTC)
    followed = ct.followed(logs, now)
    assert followed and all(log.state in ct.FOLLOWED_STATES for log in followed)
    assert all(log.end is None or log.end > now - timedelta(days=1) for log in followed)
    assert len({log.operator for log in followed}) >= 3
    one = followed[0]
    assert ct.followed(logs, now, [one.url.rstrip("/")]) == [one]


# ----------------------------------------------------------------------------- matching
def test_matching_follows_brand_watch_rules():
    m = Matcher([{"id": "w1", "workspace_id": "ws", "domain": "acmebank.com", "allow": ["acmebank.de"]},
                 {"id": "w2", "workspace_id": "ws2", "domain": "hp.com", "allow": []}])  # fmt: skip

    def who(name):
        return sorted(r.watch_id for r in m.match(name))

    assert who("acmebank-login.com") == ["w1"] and who("*.secure-acmebank.net") == ["w1"]
    assert who("acrnebank.com") == ["w1"]  # a look-alike letter: from the candidates
    assert who("acmebank.co") == ["w1"] and who("acmebank.com.evil.example") == ["w1"]
    assert who("www.acmebank.com") == [] and who("acmebank.de") == [] and who("unrelated.example") == []
    assert who("hp.net") == ["w2"]  # a short brand: only the brand itself and its typo candidates
    assert who("hpx-shop.com") == [] and who("chopper.com") == []


def test_coverage_needs_all_operators_but_one():
    def log(operator, reached, covers_from=None, position=10, followed=True, state="usable"):
        return {"operator": operator, "followed": followed, "position": position, "reached_at": reached,
                "covers_from": covers_from, "state": state}  # fmt: skip

    since, until = NOW - timedelta(days=1), NOW - timedelta(minutes=5)
    fresh = NOW
    assert covered([log("A", fresh), log("B", fresh)], since, until)[0]
    assert covered([log("A", fresh), log("B", NOW - timedelta(hours=2)), log("C", fresh)], since, until)[0]
    ok, why = covered([log("A", fresh), log("B", NOW - timedelta(hours=2)), log("C", None)], since, until)
    assert not ok and "B" in why and "C" in why
    assert not covered([log("A", fresh)], since, until)[0]  # one operator is never enough
    late = log("B", fresh, covers_from=NOW - timedelta(hours=1))  # started reading after "since"
    assert not covered([log("A", fresh), late, log("C", fresh, position=UNSTARTED)], since, until)[0]
    # A log left out on purpose (ARGUS_CT_LOGS) is not read; a retired one no longer matters.
    assert not covered([log("A", fresh), log("B", fresh, followed=False), log("C", fresh, followed=False)],
                       since, until)[0]  # fmt: skip
    assert covered([log("A", fresh), log("B", fresh), log("C", None, followed=False, state="dropped")],
                   since, until)[0]  # fmt: skip


# ----------------------------------------------------------------------------- following logs
class _Resp:
    def __init__(self, status, body=b"", headers=None):
        self.status, self.body, self.headers = status, body, headers or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def read(self):
        return self.body

    async def json(self, content_type=None):
        return json.loads(self.body)


class _Logs:
    """Two logs from two operators: one RFC 6962 (sends 2 entries at a time), one tiled (gzipped tiles)."""

    RFC = "https://rfc.example/log/"
    TILED = "https://tiles.example/log/"

    def __init__(self):
        self.rfc: list[str] = []
        self.tiled: list[bytes] = []
        self.limited: str | None = None
        self.requests: list[str] = []

    def document(self):
        def log(name, url, key):
            return {"description": name, "log_id": name + "=", key: url, "mmd": 60,
                    "state": {"usable": {}}, "temporal_interval": {"end_exclusive": "2099-01-01T00:00:00Z"}}  # fmt: skip

        return {"operators": [{"name": "Alpha", "logs": [log("alpha", self.RFC, "url")]},
                              {"name": "Beta", "tiled_logs": [log("beta", self.TILED, "monitoring_url")]}]}  # fmt: skip

    def get(self, url, params=None, timeout=None, **_):
        self.requests.append(url)
        if self.limited and url.startswith(self.limited):
            return _Resp(429, b"slow down", {"Retry-After": "120"})
        if url == self.RFC + "ct/v1/get-sth":
            return _Resp(200, json.dumps({"tree_size": len(self.rfc)}).encode())
        if url == self.RFC + "ct/v1/get-entries":
            start, end = int(params["start"]), min(int(params["end"]), int(params["start"]) + 1)
            rows = [{"leaf_input": x, "extra_data": ""} for x in self.rfc[start : end + 1]]
            return _Resp(200, json.dumps({"entries": rows}).encode())
        if url == self.TILED + "checkpoint":
            return _Resp(200, f"tiles.example/log\n{len(self.tiled)}\nAAAA\n\n— sig\n".encode())
        if url.startswith(self.TILED + "tile/data/"):
            path = url[len(self.TILED) :]
            n = int(path.split("/")[2].split(".")[0])
            width = int(path.rsplit("/", 1)[1]) if ".p/" in path else ct.TILE
            return _Resp(200, gzip.compress(b"".join(self.tiled[n * ct.TILE : n * ct.TILE + width])))
        return _Resp(404)


@pytest.fixture
def follower(make_client):
    c = make_client(encryption_key="k" * 40, monitors_enabled="false", notifications_enabled="false",
                    ct_follower="true")  # fmt: skip
    logs = _Logs()
    logs.rfc = [_leaf(_cert(f"old{i}.example", serial=i + 1)) for i in range(3)]
    logs.tiled = [_tile_leaf(_cert(f"old{i}.example", serial=100 + i)) for i in range(3)]

    async def log_list():
        return logs.document(), "test"

    state = c.app.state
    f = CtFollower(state.ct, state.settings, http_factory=lambda: contextlib.nullcontext(logs), log_list=log_list)
    state.ct_follower = f
    return c, f, logs


def _pass(c, f):
    return c.portal.call(f.tick)


def test_the_follower_reads_new_entries_and_records_lookalikes(follower):
    c, f, logs = follower
    watch = c.post("/api/brand-watches", json={"domain": "acmebank.com"}).json()
    first = _pass(c, f)  # the first look: every log starts where it is now
    assert first["read"] == 0 and first["caught_up"]
    stored = {log["name"]: log for log in c.portal.call(f.repo.logs)}
    assert stored["alpha"]["position"] == 3 and stored["beta"]["position"] == 3
    assert stored["alpha"]["covers_from"] is not None and stored["alpha"]["reached_at"] is not None

    lookalike = _cert("acmebank-login.com", "www.acmebank-login.com", serial=500)
    logs.rfc += [_leaf(lookalike, precert=True), _leaf(_cert("other.example", serial=501)), _leaf(lookalike)]
    logs.tiled += [_tile_leaf(_cert("secure-acmebank.net", serial=600), precert=True),
                   _tile_leaf(_cert("www.acmebank.com", serial=601))]  # fmt: skip
    second = _pass(c, f)
    assert second["read"] == 5 and second["caught_up"] and not second["failed"]
    hits = c.portal.call(f.repo.hits, watch["id"], 0, 100)
    assert sorted(h["name"] for h in hits) == ["acmebank-login.com", "secure-acmebank.net", "www.acmebank-login.com"]
    assert len({h["id"] for h in hits}) == 3  # the precertificate and certificate counted once
    assert all(h["issuer"] == "Test Org, Test CA 1" for h in hits)
    assert _pass(c, f)["read"] == 0  # nothing new, nothing again
    assert len(c.portal.call(f.repo.hits, watch["id"], 0, 100)) == 3
    status = c.get("/api/owner/console/ct")
    assert status.status_code in (401, 403, 404)  # the owner's only


def test_a_log_that_rate_limits_is_left_alone_as_it_asks(follower):
    c, f, logs = follower
    _pass(c, f)
    logs.tiled.append(_tile_leaf(_cert("x.example", serial=700)))
    logs.limited = _Logs.TILED
    out = _pass(c, f)
    assert out["failed"] == ["beta"]
    beta = next(log for log in c.portal.call(f.repo.logs) if log["name"] == "beta")
    assert beta["errors"] == 1 and "Rate limited" in beta["last_error"]
    assert timedelta(seconds=100) < beta["wait_until"] - datetime.now(UTC) <= timedelta(seconds=120)
    logs.requests.clear()
    _pass(c, f)
    assert not any(u.startswith(_Logs.TILED) for u in logs.requests)  # not asked again before then
    now = datetime.now(UTC)
    ok, _ = covered(c.portal.call(f.repo.logs), now, now - timedelta(minutes=1))
    assert ok  # one operator behind still leaves every trusted certificate read


def test_logs_left_out_and_new_logs(follower, monkeypatch):
    c, f, logs = follower
    f.settings.ct_logs = [_Logs.RFC]
    try:
        _pass(c, f)
        stored = {log["name"]: log for log in c.portal.call(f.repo.logs)}
        assert stored["alpha"]["followed"] and not stored["beta"]["followed"]  # kept, unread
        logs.tiled.append(_tile_leaf(_cert("y.example", serial=800)))
        assert _pass(c, f)["logs"] == 1 and "tiles.example" not in " ".join(logs.requests[-3:])
        status = c.portal.call(f.status)
        assert {log["name"]: log["followed"] for log in status["logs"]} == {"alpha": True, "beta": False}
    finally:
        f.settings.ct_logs = []
    # A shard new to the list is read from its first entry, unless it is already large.
    from argus.collect import ct_follower

    monkeypatch.setattr(ct_follower, "NEW_LOG_LIMIT", 4)
    real = logs.document

    def with_new_shards():
        doc = real()
        doc["operators"][1]["tiled_logs"].append({**doc["operators"][1]["tiled_logs"][0], "log_id": "small=",
                                                   "description": "small"})  # fmt: skip
        doc["operators"][0]["logs"].append(
            {**doc["operators"][0]["logs"][0], "log_id": "large=", "description": "large"}
        )
        return doc

    logs.document = with_new_shards
    c.portal.call(f.refresh, True)
    logs.rfc += [_leaf(_cert(f"n{i}.example", serial=900 + i)) for i in range(2)]  # alpha and "large": 5 entries
    _pass(c, f)
    stored = {log["name"]: log for log in c.portal.call(f.repo.logs)}
    assert stored["small"]["position"] == len(logs.tiled) and stored["small"]["covers_from"] is None  # all read
    assert stored["large"]["position"] == 5 and stored["large"]["covers_from"] is not None  # from its end


# ----------------------------------------------------------------------------- brand watch
@pytest.fixture
def watched(follower, monkeypatch):
    c, f, logs = follower
    state = {"crtsh": None}

    async def fake_crtsh(http, brand):
        if state["crtsh"]:
            raise SourceFailed(state["crtsh"])
        return []

    async def fake_certspotter(http, name, key):
        return []

    async def no_dns(name):
        return None

    monkeypatch.setattr(brand_watch, "crtsh", fake_crtsh)
    monkeypatch.setattr(brand_watch, "certspotter", fake_certspotter)
    watcher = c.app.state.brand_watcher
    watcher.kick, watcher.http_factory, watcher.dns_lookup = (lambda: None), contextlib.nullcontext, no_dns
    return c, f, logs, state


def _run(c, watch_id):
    assert c.post(f"/api/brand-watches/{watch_id}/run").status_code == 202
    (out,) = c.portal.call(c.app.state.brand_watcher.tick)
    return out, c.get("/api/brand-watches").json()[0]


def test_a_crtsh_outage_leaves_no_gap(watched):
    c, f, logs, state = watched
    assert c.app.state.brand_watcher.ct is c.app.state.ct
    watch = c.post("/api/brand-watches", json={"domain": "acmebank.com"}).json()
    _pass(c, f)
    out, listed = _run(c, watch["id"])  # the first run: crt.sh records what exists
    assert out["status"] == "ok" and listed["baselined"] and listed["keyword_at"]

    state["crtsh"] = "crt.sh answered 502"
    logs.rfc.append(_leaf(_cert("acmebank-verify.com", serial=900)))
    _pass(c, f)
    out, listed = _run(c, watch["id"])
    assert out["status"] == "ok" and out["recorded"] == 1  # complete, though crt.sh was down
    assert listed["sources"]["crt.sh"]["status"] == "covered"
    assert listed["sources"]["CT logs"] == {"status": "ok", "certificates": 1,
                                             "message": "1 certificate(s) read from the logs"}  # fmt: skip
    assert listed["recent"][0]["name"] == "acmebank-verify.com" and listed["ct_after"] > 0
    out, listed = _run(c, watch["id"])
    assert out["recorded"] == 0 and listed["sources"]["CT logs"]["certificates"] == 0  # read once

    # Every log behind: crt.sh's outage is a gap again, and the run says so.
    c.portal.call(_age_logs, c.app.state.db)
    out, listed = _run(c, watch["id"])
    assert out["status"] == "partial" and listed["sources"]["crt.sh"]["status"] == "error"
    assert listed["sources"]["CT logs"]["status"] == "behind"


async def _age_logs(db):
    async with db.session() as s, s.begin():
        await s.execute(update(CtLogRow).values(reached_at=datetime.now(UTC) - timedelta(hours=3)))


def test_the_first_run_still_needs_crtsh(watched):
    c, f, _logs, state = watched
    watch = c.post("/api/brand-watches", json={"domain": "acmebank.com"}).json()
    _pass(c, f)
    state["crtsh"] = "crt.sh answered 502"
    out, listed = _run(c, watch["id"])
    assert out["status"] == "partial" and listed["sources"]["CT logs"]["status"] == "waiting"
    assert listed["ct_after"] == 0 and listed["sources"]["crt.sh"]["status"] == "error"


def test_off_by_default(make_client):
    c = make_client(monitors_enabled="false")
    assert c.app.state.settings.ct_follower is False and c.app.state.brand_watcher.ct is None


def test_the_owner_sees_every_log_and_whether_it_is_current(console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    off = c.get("/api/owner/console/ct").json()
    assert off == {"enabled": False, "current": False, "why": "", "list": None, "logs": []}
    health = {h["name"] for h in c.get("/api/owner/console/overview").json()["health"]}
    assert "Certificate Transparency" not in health  # nothing said while it's off

    logs = _Logs()
    logs.rfc, logs.tiled = [_leaf(_cert("a.example"))], [_tile_leaf(_cert("b.example", serial=2))]

    async def log_list():
        return logs.document(), "test"

    state = c.app.state
    state.settings.ct_follower = True
    try:
        state.ct_follower = CtFollower(state.ct, state.settings, http_factory=lambda: contextlib.nullcontext(logs),
                                       log_list=log_list)  # fmt: skip
        line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Certificate Transparency"]
        assert line["status"] == "warn" and line["detail"] == "No log read yet"
        c.portal.call(state.ct_follower.tick)
        status = c.get("/api/owner/console/ct").json()
        assert status["current"] and status["list"]["source"] == "test"
        assert {(log["name"], log["kind"], log["behind"]) for log in status["logs"]} == {("alpha", "rfc6962", 0),
                                                                                       ("beta", "tiled", 0)}  # fmt: skip
        line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Certificate Transparency"]
        assert line["status"] == "ok" and line["detail"] == "2 logs read up to now"
    finally:
        state.settings.ct_follower = False
