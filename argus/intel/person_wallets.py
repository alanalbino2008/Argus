"""A known wallet address, searched with the Bitcoin and Ethereum-style wallet sources (see doc 34): its balance,
history, largest counterparties (with exchange and service labels where the source gives one), sanctions, and
other addresses spent together with it (most likely the same owner), which are suggested as theirs."""

from __future__ import annotations

import hashlib
from typing import Any

from argus.core.graph import IntelligenceGraph
from argus.core.models import EntityType, RelationType
from argus.intel.crypto import classify

MAX_COUNTERPARTIES = 10
MAX_SIBLINGS = 10


def _norm(value: str) -> str:
    parsed = classify(value)
    return parsed.value if parsed else value


def facts(graph: IntelligenceGraph, address: str, at: str) -> dict[str, Any]:
    """What the wallet sources found about ``address``."""
    parsed = classify(address)
    want = parsed.value if parsed else address
    entities = {e.id: e for e in graph.get_all_entities()}
    seed = next((e for e in entities.values() if e.type == EntityType.CRYPTO_WALLET and _norm(e.value) == want),
                None)  # fmt: skip
    out: dict[str, Any] = {
        "address": want,
        "chain": parsed.label if parsed else "",
        "at": at,
        "found": seed is not None,
    }
    if seed is None:
        return out
    md = seed.metadata or {}
    for key in ("balance", "total_received", "total_sent", "transactions", "first_seen", "last_seen", "asset",
                "explorer_url", "sanctions", "service", "sanctioned_counterparties", "coinjoins"):  # fmt: skip
        if md.get(key) not in (None, "", []):
            out[key] = md[key]
    flows: dict[str, dict[str, Any]] = {}
    siblings: list[str] = []
    for rel in graph.get_all_relations():
        a, b = entities.get(rel.source_id), entities.get(rel.target_id)
        if not a or not b:
            continue
        if rel.type == RelationType.SAME_WALLET and seed.id in (a.id, b.id):
            other = b if a.id == seed.id else a
            if other.value not in siblings:
                siblings.append(other.value)
        if rel.type == RelationType.SENT_FUNDS and seed.id in (a.id, b.id):
            other = b if a.id == seed.id else a
            row = flows.setdefault(other.value, {"address": other.value, "sent": 0.0, "received": 0.0,
                                                 "label": (other.metadata or {}).get("label") or "",
                                                 "service": bool((other.metadata or {}).get("service")),
                                                 "sanctions": (other.metadata or {}).get("sanctions") or []})  # fmt: skip
            amount = float((rel.metadata or {}).get("amount") or 0)
            row["sent" if a.id == seed.id else "received"] += amount
    out["counterparties"] = sorted(flows.values(), key=lambda r: -(r["sent"] + r["received"]))[:MAX_COUNTERPARTIES]
    out["same_wallet"] = siblings[:MAX_SIBLINGS]
    return out


def suggestions(f: dict[str, Any]) -> list[dict[str, Any]]:
    """Addresses spent together with a known wallet: most likely the same owner's."""
    out = []
    for other in f.get("same_wallet") or []:
        sid = "s_" + hashlib.sha256(f"wallet|{f['address']}|{other.casefold()}".encode()).hexdigest()[:12]
        out.append({"id": sid, "field": "wallets", "label": "Wallet", "value": other,
                    "why": "spent together with a known wallet in one transaction: most likely the same owner",
                    "via": "rules", "from": f"the wallet {f['address'][:12]}…", "candidate": None,
                    "status": "pending"})  # fmt: skip
    return out
