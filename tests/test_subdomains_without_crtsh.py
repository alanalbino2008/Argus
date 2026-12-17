"""Subdomains when crt.sh is down (1.222.0): Cert Spotter as the fallback, asked once per scan, and the
workspace's own DNS history."""

from __future__ import annotations

import json
from typing import Any

import pytest
from multidict import CIMultiDict

from argus.collect import ct_search
from argus.core import costs
from argus.core.models import Entity, EntityType, ScanConfig
from argus.modules.discovery.passive_dns import PassiveDnsModule
from argus.modules.infrastructure.subdomain_finder import SubdomainFinderModule
from tests.test_dns_history import _in, _see
from tests.test_knowledge_access import world  # noqa: F401  (a fixture: three scans, one in a restricted case)

CONFIG = ScanConfig(target="acme.example", target_type=EntityType.DOMAIN, timeout_seconds=5)


class Resp:
    def __init__(self, status: int, body: Any, headers: dict[str, str] | None = None):
        self.status, self._body, self.headers = status, json.dumps(body), CIMultiDict(headers or {})

    async def json(self, content_type: str | None = None) -> Any:
        return json.loads(self._body)

    async def text(self, errors: str = "strict") -> str:
        return self._body

    async def __aenter__(self) -> Resp:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None


class Http:
    """Answers by host; records every request with its headers."""

    def __init__(self, **by_host: Resp):
        self.by_host, self.asked = by_host, []

    def get(self, url: str, **kwargs: Any) -> Resp:
        host = url.split("/")[2]
        self.asked.append((host, kwargs.get("headers") or {}))
        return self.by_host.get(host.replace(".", "_"), Resp(404, {}))


CERTS = [{"id": "1", "dns_names": ["www.acme.example", "*.api.acme.example", "acme.example", "evil.example"]}]


@pytest.fixture(autouse=True)
def fresh():
    ct_search.reset()
    yield
    ct_search.reset()


async def _subdomains(http: Http, domain: str = "acme.example") -> dict[str, list[str]]:
    module = SubdomainFinderModule()
    found = [x async for x in module.run(Entity.create(EntityType.DOMAIN, domain), http, CONFIG)]  # type: ignore[arg-type]
    return {e.value: e.metadata["discovery_sources"] for e in found if isinstance(e, Entity)}


async def test_crtsh_down_cert_spotter_answers_with_the_operators_key(monkeypatch):
    monkeypatch.setattr(ct_search, "_key", lambda: "k-0123456789")
    http = Http(crt_sh=Resp(503, "busy"), api_certspotter_com=Resp(200, CERTS))
    ledger = costs.SearchCost()
    token = costs.current.set(ledger)
    try:
        found = await _subdomains(http)
    finally:
        costs.current.reset(token)
    assert found == {"api.acme.example": ["certspotter"], "www.acme.example": ["certspotter"]}
    [(_, headers)] = [a for a in http.asked if a[0] == "api.certspotter.com"]
    assert headers == {"Authorization": "Bearer k-0123456789"}
    assert all("Mozilla" not in str(h) for _, h in http.asked)  # no browser disguise
    assert ledger.api == {"crtsh": 1, "certspotter": 1}


async def test_crtsh_up_cert_spotter_is_not_asked():
    rows = [{"name_value": "www.acme.example\n*.api.acme.example"}, {"name_value": "acme.example"}]
    http = Http(crt_sh=Resp(200, rows), api_certspotter_com=Resp(200, CERTS))
    assert await _subdomains(http) == {"api.acme.example": ["crt.sh"], "www.acme.example": ["crt.sh"]}
    assert [h for h, _ in http.asked if h == "api.certspotter.com"] == []


async def test_cert_spotter_is_asked_once_per_scan_and_left_alone_after_its_rate_limit():
    http = Http(crt_sh=Resp(502, "down"), api_certspotter_com=Resp(200, CERTS))
    undo, token = _in("ws_default", "inv_1"), costs.current.set(costs.SearchCost())
    try:
        await _subdomains(http)
        passive = [
            x async for x in PassiveDnsModule().run(Entity.create(EntityType.DOMAIN, "acme.example"), http, CONFIG)
        ]  # type: ignore[arg-type]
    finally:
        costs.current.reset(token)
        undo()
    assert [h for h, _ in http.asked].count("api.certspotter.com") == 1  # both modules, one request
    assert {e.value for e in passive if isinstance(e, Entity)} >= {"www.acme.example", "api.acme.example"}
    no_key = [h for host, h in http.asked if host == "api.certspotter.com"]
    assert no_key == [{}]  # without the operator's key, no Authorization header

    limited = Http(crt_sh=Resp(502, "down"), api_certspotter_com=Resp(
        429, {"code": "rate_limited", "message": "slow down"}, {"Retry-After": "120"}))  # fmt: skip
    assert await _subdomains(limited) == {}
    assert await _subdomains(limited) == {}  # paused: not asked again
    assert [h for h, _ in limited.asked].count("api.certspotter.com") == 1


def test_names_the_workspace_saw_before_fill_the_gap(client, world):  # noqa: F811
    _see(client, "inv_open", "intranet.acme.example", "A", "192.0.2.10")
    _see(client, "inv_secret", "vpn.acme.example", "A", "198.51.100.9")  # a restricted case's: left out
    _see(client, "inv_loose", "acme.example", "A", "192.0.2.1")  # the domain itself: not a subdomain
    http = Http(crt_sh=Resp(503, "busy"), api_certspotter_com=Resp(503, "busy"))

    async def scan(scan_id: str) -> tuple[dict[str, list[str]], costs.SearchCost]:
        ledger = costs.SearchCost()
        undo, token = _in("ws_default", scan_id), costs.current.set(ledger)
        try:
            return await _subdomains(http), ledger
        finally:
            costs.current.reset(token)
            undo()

    found, ledger = client.portal.call(scan, "inv_new")
    assert found == {"intranet.acme.example": ["dns_history"]}
    assert ledger.local == {"dns_history": 1}
    found, _ = client.portal.call(scan, "inv_secret")  # the restricted scan sees its own
    assert set(found) == {"intranet.acme.example", "vpn.acme.example"}
    assert client.portal.call(_other_workspace, http) == {}  # another workspace's history: nothing


async def _other_workspace(http: Http) -> dict[str, list[str]]:
    undo = _in("ws_other", "inv_x")
    try:
        return await _subdomains(http)
    finally:
        undo()


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", dns_history="true", monitors_enabled="false",
                       notifications_enabled="false", report_schedules_enabled="false")  # fmt: skip
