"""1.248.0: trusted (RFC 3161) timestamps on the audit chain's head, and what they catch."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, select, update

from argus.security import audit_anchor
from argus.security.audit_export import VerificationError, check_anchors, verify
from argus.storage import integrity
from argus.storage.db import AuditEventRow
from argus.storage.security_repo import GENESIS_HASH, AuditLog

TSA = "https://tsa.example.test/tsr"


def token_for(digest_hex: str, when: str = "20261221093000Z") -> bytes:
    """Enough of a TimeStampResp for Argus' checks: granted status, the stamped hash, then the genTime."""
    imprint = b"\x04\x20" + bytes.fromhex(digest_hex)
    return (
        b"\x30\x82\x01\x00\x30\x03\x02\x01\x00" + b"\x30\x31" + imprint + b"\x02\x01\x07" + b"\x18\x0f" + when.encode()
    )


class FakeAuthority:
    def __init__(self, reply=None):
        self.calls: list[tuple[str, str]] = []
        self.reply = reply

    async def __call__(self, digest_hex: str, url: str) -> bytes | None:
        self.calls.append((digest_hex, url))
        return self.reply(digest_hex) if self.reply else token_for(digest_hex)


@pytest.fixture
def c(make_client):
    client = make_client(encryption_key="k" * 40, notifications_enabled="false", monitors_enabled="false",
                         audit_timestamp_url=TSA)  # fmt: skip
    client.app.state.audit_anchors.stamp = FakeAuthority()
    for name in ("first", "second"):
        assert client.post("/api/keys", json={"name": name, "role": "viewer"}).status_code == 201
    return client


def _anchors(c):
    return c.app.state.audit_anchors


def test_reading_a_token():
    digest = "ab" * 32
    token = token_for(digest)
    assert audit_anchor.stamps(token, digest) and not audit_anchor.stamps(token, "cd" * 32)
    assert not audit_anchor.stamps(token, "not hex")
    assert audit_anchor.stamped_at(token, digest) == datetime(2026, 12, 21, 9, 30, tzinfo=UTC)
    assert audit_anchor.stamped_at(token_for(digest, "2026122109300.5Z"), digest) is None  # not a GeneralizedTime
    assert audit_anchor.stamped_at(token, "cd" * 32) is None


def test_the_head_is_anchored_once_until_the_chain_grows(c):
    anchors = _anchors(c)
    authority = anchors.stamp
    head = c.portal.call(c.app.state.audit.head)

    result = c.portal.call(anchors.anchor)
    assert result["anchored"] and authority.calls == [(head["hash"], TSA)]
    anchor = result["anchor"]
    assert anchor["event_id"] == head["id"] and anchor["hash"] == head["hash"]
    assert anchor["authority"] == "tsa.example.test" and anchor["stamped_at"] == "2026-12-21T09:30:00+00:00"
    entry = c.get("/api/audit", params={"action": "audit.anchor"}).json()[0]
    assert entry["resource"] == anchor["id"] and entry["details"]["hash"] == head["hash"]

    again = c.portal.call(anchors.anchor)  # only the anchor's own entry since: nothing to timestamp
    assert not again["anchored"] and again["reason"] == "nothing new since the last anchor"
    assert len(authority.calls) == 1

    c.post("/api/keys", json={"name": "third", "role": "viewer"})
    assert c.portal.call(anchors.anchor)["anchored"] and len(authority.calls) == 2
    listed = c.get("/api/audit/anchors").json()
    assert listed["authority"] == "tsa.example.test" and listed["every_hours"] == 24
    assert [a["event_id"] for a in listed["anchors"]] == sorted(
        (a["event_id"] for a in listed["anchors"]), reverse=True
    )


def test_without_an_authority_nothing_is_sent(make_client):
    client = make_client(encryption_key="k" * 40, notifications_enabled="false", monitors_enabled="false")
    client.app.state.audit_anchors.stamp = authority = FakeAuthority()
    result = client.portal.call(client.app.state.audit_anchors.anchor)
    assert not result["anchored"] and "no timestamp authority" in result["reason"] and authority.calls == []
    assert client.post("/api/audit/anchors").status_code == 409


def test_the_evidence_authority_is_used_when_no_audit_one_is_set(make_client, monkeypatch):
    client = make_client(encryption_key="k" * 40, notifications_enabled="false", monitors_enabled="false",
                         evidence_timestamp_url="https://evidence-tsa.example.test/")  # fmt: skip
    seen = []

    async def trusted_timestamp(digest_hex, settings, *, url=None):
        seen.append(url)
        return token_for(digest_hex)

    monkeypatch.setattr("argus.evidence.capture.trusted_timestamp", trusted_timestamp)
    assert client.portal.call(client.app.state.audit_anchors.anchor)["anchored"]
    assert seen == ["https://evidence-tsa.example.test/"]


@pytest.mark.parametrize("reply", [lambda d: None, lambda d: token_for("cd" * 32), lambda d: b"x" * 70_000])
def test_a_token_that_is_missing_or_for_another_hash_is_refused(c, reply):
    anchors = _anchors(c)
    anchors.stamp = FakeAuthority(reply)
    result = c.portal.call(anchors.anchor)
    assert not result["anchored"] and "no valid token" in result["reason"]
    assert c.get("/api/audit/anchors").json()["anchors"] == []
    assert c.post("/api/audit/anchors").status_code == 502


def test_an_authority_that_fails_is_reported_not_raised(c):
    async def broken(digest_hex, url):
        raise ConnectionError("down")

    _anchors(c).stamp = broken
    assert not c.portal.call(_anchors(c).anchor)["anchored"]


def test_a_rewritten_chain_fails_its_anchors(c):
    anchor = c.portal.call(_anchors(c).anchor)["anchor"]
    c.post("/api/keys", json={"name": "later", "role": "viewer"})
    assert c.get("/api/audit/verify").json()["valid"]

    async def rewrite():
        """An insider edits entry 2 and recomputes every hash after it, as a careful forger would."""
        async with c.app.state.db.session() as s, s.begin():
            await s.execute(update(AuditEventRow).where(AuditEventRow.id == 2).values(actor_name="mallory"))
            prev = GENESIS_HASH
            for row in (await s.scalars(select(AuditEventRow).order_by(AuditEventRow.id))).all():
                row.prev_hash, row.hash = prev, AuditLog._digest(prev, AuditLog._entry(row))
                prev = row.hash

    c.portal.call(rewrite)
    result = c.get("/api/audit/verify").json()
    assert result["first_invalid_id"] is None  # the chain itself is consistent again...
    assert not result["valid"] and result["anchors"]["broken"] == [anchor["id"]]  # ...but not with its anchor
    check = c.portal.call(integrity.audit_chain, c.app.state.audit)
    assert not check["ok"] and "was rewritten" in check["problems"][0]


def test_an_anchored_entry_that_disappears_is_caught(c):
    anchor = c.portal.call(_anchors(c).anchor)["anchor"]

    async def cut():
        async with c.app.state.db.session() as s, s.begin():
            await s.execute(delete(AuditEventRow).where(AuditEventRow.id >= anchor["event_id"]))

    c.portal.call(cut)
    result = c.portal.call(c.app.state.audit.verify)
    assert result["first_invalid_id"] is None and result["anchors"]["broken"] == [anchor["id"]]


def test_the_token_downloads_for_openssl(c):
    anchor = c.post("/api/audit/anchors").json()["anchor"]
    r = c.get(f"/api/audit/anchors/{anchor['id']}/token")
    assert r.status_code == 200 and r.headers["content-type"] == "application/timestamp-reply"
    assert r.headers["argus-anchored-hash"] == anchor["hash"] and r.content == token_for(anchor["hash"])
    assert c.get("/api/audit/anchors/anc_missing/token").status_code == 404


def test_only_platform_administrators_see_or_take_anchors(c):
    key = c.post("/api/keys", json={"name": "ws admin", "role": "admin"}).json()["key"]
    c.headers["Authorization"] = f"Bearer {key}"
    for method, path in (("get", "/api/audit/anchors"), ("post", "/api/audit/anchors"),
                         ("get", "/api/audit/anchors/anc_x/token")):  # fmt: skip
        assert getattr(c, method)(path).status_code == 403


def test_exports_carry_the_anchors_and_verify_them(c):
    anchor = c.post("/api/audit/anchors").json()["anchor"]
    c.post("/api/keys", json={"name": "after", "role": "viewer"})
    data = c.get("/api/audit/export", params={"scope": "all"}).content
    manifest = json.loads(data.splitlines()[-1])["manifest"]
    assert [a["id"] for a in manifest["anchors"]] == [anchor["id"]]
    assert base64.b64decode(manifest["anchors"][0]["token"]) == token_for(anchor["hash"])
    result = verify(data)
    assert result["anchors"] == {"in_manifest": 1, "checked": 1, "latest": "2026-12-21T09:30:00+00:00"}


def test_an_export_of_a_rewritten_chain_fails_against_its_anchor():
    lines = [json.dumps({"id": 1, "hash": "aa" * 32}).encode(), json.dumps({"id": 2, "hash": "bb" * 32}).encode()]
    honest = {"id": "anc_1", "event_id": 2, "hash": "bb" * 32,
              "token": base64.b64encode(token_for("bb" * 32)).decode()}  # fmt: skip
    assert check_anchors(lines, [honest])["checked"] == 1
    with pytest.raises(VerificationError, match="rewritten"):
        check_anchors(lines, [{**honest, "hash": "cc" * 32, "token": base64.b64encode(token_for("cc" * 32)).decode()}])
    with pytest.raises(VerificationError, match="not for the hash"):
        check_anchors(lines, [{**honest, "token": base64.b64encode(token_for("dd" * 32)).decode()}])
    assert check_anchors(lines, [{**honest, "event_id": 9}])["checked"] == 0  # outside this export: nothing to compare
