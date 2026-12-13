"""1.180.0: wallet addresses as known details, searched with the wallet sources."""

from __future__ import annotations

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Relation, RelationType
from argus.intel import person_wallets as W
from argus.intel import subjects as S
from tests.test_subjects import create, run, wait

BTC = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
SIBLING = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
OTHER = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
EVM = "0x52908400098527886E0F7030069857D2E4169EE7"


def wallet_graph(target: str, *, sanctioned: bool = False) -> IntelligenceGraph:
    g = IntelligenceGraph()
    md = {"chain": "bitcoin", "balance": 0.5, "total_received": 2.0, "total_sent": 1.5, "transactions": 12,
          "first_seen": "2025-01-02T00:00:00Z", "last_seen": "2026-10-01T00:00:00Z", "asset": "BTC",
          "explorer_url": f"https://mempool.space/address/{target}"}  # fmt: skip
    if sanctioned:
        md["sanctioned_counterparties"] = [{"address": OTHER, "name": "Listed Group"}]
    seed = Entity.create(EntityType.CRYPTO_WALLET, target, metadata=md, source_module="bitcoin_wallet")
    g.add_entity(seed, is_seed=True)
    other = Entity.create(
        EntityType.CRYPTO_WALLET, OTHER, metadata={"label": "Example Exchange", "service": True}, depth=1
    )
    sib = Entity.create(EntityType.CRYPTO_WALLET, SIBLING, depth=1)
    g.add_entity(other)
    g.add_entity(sib)
    g.add_relation(Relation.create(seed.id, other.id, RelationType.SENT_FUNDS, metadata={"amount": 1.25}))
    g.add_relation(Relation.create(other.id, seed.id, RelationType.SENT_FUNDS, metadata={"amount": 0.5}))
    g.add_relation(Relation.create(seed.id, sib.id, RelationType.SAME_WALLET))
    return g


def test_wallets_are_checked_and_searched():
    known = S.clean_known({"wallets": [BTC, EVM]})
    assert known["wallets"] == [BTC, EVM.lower()]
    with pytest.raises(S.KnownDetailsError):
        S.clean_known({"wallets": ["1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3"]})  # checksum fails
    kinds = {(s["kind"], s["value"]) for s in S.searches(known, set())}
    assert {("wallet", BTC), ("wallet", EVM.lower())} <= kinds


def test_facts_and_same_wallet_suggestions():
    f = W.facts(wallet_graph(BTC), BTC, "2026-12-13T00:00:00Z")
    assert f["found"] and f["balance"] == 0.5 and f["transactions"] == 12
    top = f["counterparties"][0]
    assert (
        top["address"] == OTHER and top["label"] == "Example Exchange" and (top["sent"], top["received"]) == (1.25, 0.5)
    )
    assert f["same_wallet"] == [SIBLING]
    sug = W.suggestions(f)
    assert sug[0]["field"] == "wallets" and sug[0]["value"] == SIBLING
    assert not W.facts(IntelligenceGraph(), BTC, "x")["found"]


class WalletScans:
    def __init__(self) -> None:
        self.targets: list[str] = []

    async def __call__(self, app, config, *, by, purpose, workspace_id, egress):
        self.targets.append(config.target)
        if config.target_type == EntityType.CRYPTO_WALLET:
            return f"inv-{len(self.targets)}", wallet_graph(config.target, sanctioned=True)
        return f"inv-{len(self.targets)}", IntelligenceGraph()


def test_a_known_wallet_is_searched_in_a_case(make_client):
    c = make_client(monitors_enabled="false")
    scans = WalletScans()
    c.app.state.playbook_scan = scans
    case_id = c.post(
        "/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True}
    ).json()["id"]
    sid = create(c, case_id, known={"names": ["Jane Doe"], "wallets": [BTC]}).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    before = c.get(f"{path}/wallets").json()
    assert before["wallets"] == [{"address": BTC, "found": None}]
    assert run(c, case_id, sid, rounds=1).status_code == 202
    done = wait(c, case_id, sid)
    assert BTC in scans.targets, done["run"]
    w = c.get(f"{path}/wallets").json()["wallets"][0]
    assert w["found"] and w["same_wallet"] == [SIBLING] and w["sanctioned_counterparties"]
    assert any(x["field"] == "wallets" and x["value"] == SIBLING for x in done["suggestions"])
    alerts = c.get("/api/alerts").json()
    items = alerts.get("items", alerts) if isinstance(alerts, dict) else alerts
    assert any("sanctioned" in a.get("headline", "") for a in items)
    cov = c.get(f"{path}/coverage").json()
    assert any(d["kind"] == "wallet" and d["state"] == "current" for d in cov["details"])
