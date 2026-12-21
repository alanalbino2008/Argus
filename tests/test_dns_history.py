"""Argus's own DNS history (1.215.0): every DNS answer scans see, with when it was first and last seen."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import dns.asyncresolver
import dns.rrset
import pytest
from sqlalchemy import select, update

from argus.collect import dns_history, resolver
from argus.collect.dns_history import DnsHistory, clean_value, zone_of
from argus.collect.resolver import ObservedResolver, current_source
from argus.core.runctx import current_investigation, current_workspace
from argus.storage.db import DnsHistoryRow
from tests.test_knowledge_access import world  # noqa: F401  (a fixture: three scans, one in a restricted case)
from tests.test_knowledge_graph import _graph, _scan


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", dns_history="true", monitors_enabled="false",
                       notifications_enabled="false", report_schedules_enabled="false")  # fmt: skip


def _answer(*rrsets: dns.rrset.RRset) -> SimpleNamespace:
    return SimpleNamespace(response=SimpleNamespace(answer=list(rrsets)), rrset=rrsets[-1])


def _in(workspace: str | None, scan: str | None):
    """Set the scan context the engine sets; returns a function that undoes it."""
    tokens = current_workspace.set(workspace), current_investigation.set(scan)

    def undo() -> None:
        current_investigation.reset(tokens[1])
        current_workspace.reset(tokens[0])

    return undo


def test_values_have_one_spelling():
    assert clean_value("AAAA", "2001:DB8:0:0::1") == "2001:db8::1"
    assert clean_value("CNAME", "Edge.CDN.example.") == "edge.cdn.example"
    assert clean_value("MX", "10 Mail.Acme.example.") == "mail.acme.example"  # found by the host name
    assert clean_value("TXT", "v=spf1 include:_spf.Acme.example -all") == "v=spf1 include:_spf.Acme.example -all"
    assert zone_of("www.shop.acme.co.uk") == "acme.co.uk" and zone_of("localhost") == "localhost"


def test_nothing_is_noted_outside_a_workspace():
    history = DnsHistory(db=None, keys=None)  # type: ignore[arg-type]
    assert history.observe("www.acme.example", "A", ["192.0.2.1"]) == 0  # not in a scan
    undo = _in("ws_default", "inv_1")
    try:
        assert history.observe("www.acme.example", "A", ["192.0.2.1"]) == 1
        assert history.observe("www.acme.example", "SPF", ["x"]) == 0  # types not kept
        assert DnsHistory(db=None, keys=None, enabled=False).observe("a.example", "A", ["192.0.2.1"]) == 0  # type: ignore[arg-type]
    finally:
        undo()
    [(key, seen)] = history.buffer.items()
    assert key == ("ws_default", "inv_1", "www.acme.example", "A", "192.0.2.1") and seen.source == "argus"


async def test_the_resolver_reports_the_whole_answer(monkeypatch):
    chain = dns.rrset.from_text("WWW.Acme.example.", 300, "IN", "CNAME", "edge.cdn.example.")
    addresses = dns.rrset.from_text("edge.cdn.example.", 60, "IN", "A", "192.0.2.7", "192.0.2.8")
    spf = dns.rrset.from_text("acme.example.", 300, "IN", "TXT", '"v=spf1 " "-all"')

    async def resolve(self, qname, rdtype="A", *args, **kwargs):
        return _answer(spf) if str(rdtype) == "TXT" else _answer(chain, addresses)

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
    history = DnsHistory(db=None, keys=None)  # type: ignore[arg-type]
    resolver.install(history)
    undo = _in("ws_default", "inv_1")
    token = current_source.set("dns_recon")
    try:
        answer = await ObservedResolver().resolve("www.acme.example", "A")
        assert [r.to_text() for r in answer.rrset] == ["192.0.2.7", "192.0.2.8"]  # the lookup is unchanged
        await ObservedResolver().resolve("acme.example", "TXT")
    finally:
        current_source.reset(token)
        undo()
        resolver.uninstall(history)
    assert resolver.installed() is None
    noted = {(k[2], k[3], k[4]): v.ttl for k, v in history.buffer.items()}
    assert noted == {("www.acme.example", "CNAME", "edge.cdn.example"): 300, ("edge.cdn.example", "A", "192.0.2.7"): 60,
                     ("edge.cdn.example", "A", "192.0.2.8"): 60, ("acme.example", "TXT", "v=spf1 -all"): 300}  # fmt: skip
    assert {v.source for v in history.buffer.values()} == {"dns_recon"}


async def test_a_broken_recorder_never_breaks_a_lookup(monkeypatch):
    async def resolve(self, qname, rdtype="A", *args, **kwargs):
        return "an answer"

    class Broken:
        def observe_answer(self, answer):
            raise RuntimeError("database gone")

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
    broken = Broken()
    resolver.install(broken)
    try:
        assert await ObservedResolver().resolve("acme.example") == "an answer"
    finally:
        resolver.uninstall(broken)


def _rows(client) -> list[DnsHistoryRow]:
    async def go():
        async with client.app.state.db.session() as s:
            return list((await s.scalars(select(DnsHistoryRow).order_by(DnsHistoryRow.rtype))).all())

    return client.portal.call(go)


def _see(client, scan: str, name: str, rtype: str, *values: str) -> None:
    history = client.app.state.dns_history

    async def go() -> None:
        undo = _in("ws_default", scan)
        try:
            history.observe(name, rtype, values, 300)
        finally:
            undo()
        await history.flush()

    client.portal.call(go)


def test_answers_are_kept_with_first_and_last_seen(client):
    client.portal.call(_scan, client.app.state.db, "inv_a", _graph())
    _see(client, "inv_a", "www.acme.example", "A", "192.0.2.1")
    [first] = _rows(client)
    assert first.seen == 1 and first.first_seen == first.last_seen and first.source == "argus"
    assert first.data == {"name": "www.acme.example", "value": "192.0.2.1"}
    assert len(first.name_key) == 64 and "acme" not in first.name_key + first.value_key + first.zone_key
    _see(client, "inv_a", "WWW.acme.example.", "A", "192.0.2.1")  # seen again, spelled differently
    [again] = _rows(client)
    assert again.seen == 2 and again.first_seen == first.first_seen and again.last_seen > first.last_seen
    assert client.app.state.dns_history.buffer == {}


def test_a_deleted_scan_takes_its_answers_with_it(client):
    db = client.app.state.db
    client.portal.call(_scan, db, "inv_gone", _graph())
    _see(client, "inv_gone", "www.acme.example", "A", "192.0.2.1")
    assert len(_rows(client)) == 1
    assert client.portal.call(client.app.state.repo.delete_investigation, "inv_gone")
    assert _rows(client) == []
    _see(client, "inv_gone", "www.acme.example", "A", "192.0.2.1")  # noted before the delete, written after
    assert _rows(client) == []


def test_answers_seen_outside_a_scan_are_pruned(client):
    history: DnsHistory = client.app.state.dns_history
    client.portal.call(_scan, client.app.state.db, "inv_a", _graph())
    _see(client, "", "old.acme.example", "A", "192.0.2.1")  # brand-watch triage
    _see(client, "inv_a", "kept.acme.example", "A", "192.0.2.2")

    async def age() -> None:
        async with history.db.session() as s, s.begin():
            await s.execute(update(DnsHistoryRow).values(last_seen=datetime.now(UTC) - timedelta(days=400)))

    client.portal.call(age)
    assert client.portal.call(history.prune) == 1
    assert [r.data["name"] for r in _rows(client)] == ["kept.acme.example"]  # a scan's go with the scan


def test_lookups_by_name_value_and_zone_with_need_to_know(client, world):  # noqa: F811
    _see(client, "inv_open", "www.acme.example", "CNAME", "edge.cdn.example.")
    _see(client, "inv_secret", "www.acme.example", "CNAME", "edge.cdn.example")
    _see(client, "inv_secret", "vpn.acme.example", "A", "198.51.100.9")
    _see(client, "inv_loose", "mail.other.example", "MX", "10 mx.acme.example.")
    _see(client, "", "lookalike.example", "A", "198.51.100.9")  # brand-watch triage: no scan

    def get(headers=None, **params):
        r = client.get("/api/v2/dns", params=params, headers=headers or {})
        assert r.status_code == 200, r.text
        return r.json()["items"]

    [cname] = get(name="WWW.ACME.EXAMPLE.")
    assert (cname["type"], cname["value"], cname["seen"], cname["scans"]) == ("CNAME", "edge.cdn.example", 2, 2)
    assert cname["first_seen"] <= cname["last_seen"] and cname["sources"] == ["argus"]
    assert {r["name"] for r in get(value="198.51.100.9")} == {"vpn.acme.example", "lookalike.example"}
    assert [r["name"] for r in get(value="MX.acme.example")] == ["mail.other.example"]  # a mail server, by host
    assert {r["name"] for r in get(zone="shop.acme.example")} == {"www.acme.example", "vpn.acme.example"}
    jo = world["jo"]  # not on the restricted case
    [seen_by_jo] = get(jo, name="www.acme.example")
    assert seen_by_jo["seen"] == 1 and seen_by_jo["scans"] == 1
    assert [r["name"] for r in get(jo, value="198.51.100.9")] == ["lookalike.example"]
    assert get(name="nothing.example") == []
    assert client.get("/api/v2/dns").status_code == 422
    assert client.get("/api/v2/dns", params={"name": "a.example", "zone": "a.example"}).status_code == 422


def test_on_by_default_and_can_be_turned_off(make_client, monkeypatch):
    off = make_client(
        monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false", dns_history="false"
    )
    assert off.app.state.settings.dns_history is False
    assert off.get("/api/v2/dns", params={"name": "a.example"}).status_code == 404
    assert resolver.installed() is None
    monkeypatch.delenv("ARGUS_DNS_HISTORY")
    on = make_client(
        monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false"
    )  # from 2.0.0
    assert on.app.state.settings.dns_history is True and resolver.installed() is not None


def test_the_server_installs_its_recorder(client):
    assert resolver.installed() is client.app.state.dns_history
    assert dns_history.MAX_ROWS >= 100


def test_brand_watch_triage_records_for_the_watchs_workspace(client):
    watcher = client.app.state.brand_watcher
    seen = []

    class Stop(Exception):
        pass

    async def lookup(name):
        seen.append((name, current_workspace.get(), current_investigation.get(), current_source.get()))
        raise Stop

    watcher.dns_lookup = lookup
    with pytest.raises(Stop):
        client.portal.call(watcher.triage, {"domain": "acmebank.com", "workspace_id": "ws_team"}, {})
    assert seen == [("acmebank.com", "ws_team", "", "brand-watch")]
    assert current_workspace.get() is None and current_source.get() is None  # put back afterwards


def test_shutting_down_writes_what_the_last_scans_saw(make_client, monkeypatch):
    """1.225.0: with name files off, the DNS history's shutdown step was skipped (1.224.0)."""
    from fastapi.testclient import TestClient

    from argus.api import server

    for k, v in {"dns_history": "true", "monitors_enabled": "false", "notifications_enabled": "false",
                 "report_schedules_enabled": "false"}.items():  # fmt: skip
        monkeypatch.setenv(f"ARGUS_{k.upper()}", v)
    make_client(dns_history="true", monitors_enabled="false")  # the database and settings
    flushed = []
    with TestClient(server.app) as c:
        history = c.app.state.dns_history
        original = history.flush

        async def flush():
            flushed.append(True)
            await original()

        monkeypatch.setattr(history, "flush", flush)
    assert flushed and resolver.installed() is not history
