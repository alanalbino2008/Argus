"""Records of processing activities (1.242.0): what a workspace does with personal data, for GDPR Article 30.

A controller must keep a record of its processing: why it processes personal data, about whom, which kinds,
who receives it, whether it leaves the country, how long it is kept, and how it is protected. Most of that is
already in Argus, spread across settings; this puts it in one document an organisation can file, check and give
to a regulator. It is generated from the workspace as it is now, so it can't drift from what really happens.

It holds no one's personal data: counts and categories, never names, targets or case titles (a restricted case's
purpose is counted under its lawful basis like any other, never quoted).
"""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from argus.security import keyring, vault
from argus.security.case_access import LAWFUL_BASES
from argus.storage.db import (
    AuditStreamRow,
    CaseRow,
    KnowledgeClaimRow,
    KnowledgeEntityRow,
    NotificationChannelRow,
    SubjectRow,
    WorkspaceAiRow,
    WorkspaceRow,
)

# What each kind of finding is, as a category of personal data (Article 30(1)(c)).
CATEGORIES: dict[str, str] = {
    "person": "Names", "email": "Email addresses", "phone": "Phone numbers", "username": "Usernames and handles",
    "social_profile": "Online accounts", "crypto_wallet": "Cryptocurrency addresses",
    "ip_address": "IP addresses", "location": "Locations", "breach": "Appearances in data breaches",
    "organization": "Employers and organisations", "document": "Documents", "image": "Photographs",
}  # fmt: skip
KNOWN: dict[str, str] = {
    "names": "Names", "emails": "Email addresses", "phones": "Phone numbers", "usernames": "Usernames and handles",
    "profiles": "Online accounts", "websites": "Websites", "wallets": "Cryptocurrency addresses",
    "city": "Locations", "employer": "Employers and organisations", "birth_year": "Year of birth",
    "schools": "Education", "past_employers": "Employment history",
}  # fmt: skip


def _now() -> datetime:
    return datetime.now(UTC)


async def build(app: Any, workspace_id: str) -> dict[str, Any]:
    db = app.state.db
    async with db.session() as s:
        workspace = await s.get(WorkspaceRow, workspace_id)
        cases = (await s.execute(select(CaseRow.id, CaseRow.lawful_basis, CaseRow.status, CaseRow.restricted,
                                        CaseRow.legal_hold).where(CaseRow.workspace_id == workspace_id))).all()  # fmt: skip
        people = Counter[str]()
        categories = Counter[str]()
        for case_id, data in (await s.execute(select(SubjectRow.case_id, SubjectRow.data).where(
                SubjectRow.workspace_id == workspace_id))).all():  # fmt: skip
            people[case_id] += 1
            for key, label in KNOWN.items():
                if ((data or {}).get("known") or {}).get(key):
                    categories[label] += 1
        for etype, n in (await s.execute(select(KnowledgeEntityRow.type, func.count()).where(
                KnowledgeEntityRow.workspace_id == workspace_id).group_by(KnowledgeEntityRow.type))).all():  # fmt: skip
            if etype in CATEGORIES:
                categories[CATEGORIES[etype]] += int(n)
        sources = sorted(m for (m,) in (await s.execute(select(KnowledgeClaimRow.source_module).where(
            KnowledgeClaimRow.workspace_id == workspace_id).distinct())).all() if m)  # fmt: skip
        channels = Counter(t for (t,) in (await s.execute(select(NotificationChannelRow.type).where(
            NotificationChannelRow.workspace_id == workspace_id, NotificationChannelRow.enabled.is_(True)))).all())  # fmt: skip
        streams = Counter(p for (p,) in (await s.execute(select(AuditStreamRow.platform).where(
            AuditStreamRow.workspace_id == workspace_id, AuditStreamRow.enabled.is_(True)))).all())  # fmt: skip
        ai = await s.get(WorkspaceAiRow, workspace_id)

    labels = dict(LAWFUL_BASES)
    by_basis: dict[str, dict[str, int]] = {}
    for c in cases:
        key = c.lawful_basis or "none"
        row = by_basis.setdefault(key, {"cases": 0, "open": 0, "people": 0, "restricted": 0, "legal_hold": 0})
        row["cases"] += 1
        row["open"] += c.status == "open"
        row["people"] += people[c.id]
        row["restricted"] += bool(c.restricted)
        row["legal_hold"] += bool(c.legal_hold)
    activities = [{"lawful_basis": k, "label": labels.get(k, "No lawful basis recorded"), **v}
                  for k, v in sorted(by_basis.items(), key=lambda kv: -kv[1]["cases"])]  # fmt: skip

    catalog: dict[str, Any] = {}
    try:
        from argus.modules import get_module_catalog

        catalog = get_module_catalog()
    except Exception:  # noqa: BLE001 - a broken plugin must not stop the record
        catalog = {}
    source_rows = []
    for name in sources:
        module = catalog.get(name)
        source_rows.append({"source": name, "description": getattr(module, "description", ""),
                            "keyed": bool(getattr(module, "requires_settings", ())),
                            "contacts_target": bool(getattr(module, "direct_connections", False)),
                            "origin": getattr(module, "origin", "builtin")})  # fmt: skip

    retention = await app.state.retention.policy(workspace_id)
    approvals = await app.state.approvals.policy(workspace_id)
    case_policy = await app.state.case_policies.get(workspace_id)
    networks = await app.state.access_policies.get(workspace_id)
    box = getattr(app.state, "secret_box", None)
    recipients = [{"recipient": f"Notification channel: {t}", "count": n} for t, n in sorted(channels.items())]
    recipients += [{"recipient": f"Audit stream (SIEM): {p}", "count": n} for p, n in sorted(streams.items())]
    transfers = [{"to": "Third-party data sources queried by the searches (see sources)",
                  "safeguard": "Each source's own terms; the operator records the transfer mechanism"}]  # fmt: skip
    if ai is not None and ai.enabled:
        transfers.append({"to": "Anthropic (AI analysis of case material)",
                          "safeguard": "The operator's agreement with the provider"})  # fmt: skip
    days = lambda n: f"{n} days" if n else "Kept until deleted"  # noqa: E731
    return {
        "format": "argus-ropa/1",
        "generated_at": _now().isoformat(),
        "controller": {"workspace": workspace.name if workspace else workspace_id, "workspace_id": workspace_id},
        "purposes": "Investigations, as recorded on each case (purpose, authorisation and lawful basis)",
        "activities": activities,
        "data_subjects": {
            "people_researched": sum(people.values()),
            "description": "People researched in cases, and people who appear in what was found",
        },
        "categories": [{"category": k, "records": v} for k, v in categories.most_common()],
        "sources": source_rows,
        "recipients": recipients or [{"recipient": "None configured", "count": 0}],
        "transfers": transfers,
        "retention": {
            "investigations": days(retention.get("investigations_days")),
            "alerts": days(retention.get("alerts_days")),
            "cases": days(retention.get("cases_days")),
            "legal_hold": "Cases on legal hold are kept whatever the period",
        },
        "security": {
            # case data (names, notes, findings) is encrypted at rest while the case vault or field encryption
            # (1.243.0) is on; stored secrets (webhook URLs, signing keys, lookup keys) whenever
            # ARGUS_ENCRYPTION_KEY is set
            "case_data_encrypted": vault.case_data_encrypted(),
            "key_service": (
                getattr(app.state.settings, "kms_provider", "local") if keyring.RING.active is not None else None
            ),
            "secrets_encrypted": bool(box is not None and box.available),
            "audit_log": "Hash-chained; every view of a case and every export recorded",
            "two_person_approval": approvals.get("actions", []),
            "lawful_basis_required": case_policy.get("require_basis", "off"),
            "break_glass": bool(case_policy.get("break_glass")),
            "network_allowlist": bool(networks.get("allowed_networks")),
        },
    }


def _cell(value: Any) -> str:
    """A spreadsheet cell that can't run as a formula (a workspace named "=HYPERLINK(...)", say)."""
    text = str(value)
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


class _Safe:
    def __init__(self, buf: io.StringIO):
        self._out = csv.writer(buf)

    def writerow(self, row: list[Any]) -> None:
        self._out.writerow([_cell(v) for v in row])


def to_csv(record: dict[str, Any]) -> str:
    """The record as one table (section, item, value): what a spreadsheet-kept register expects."""
    buf = io.StringIO()
    out = _Safe(buf)
    out.writerow(["section", "item", "value"])
    out.writerow(["controller", "workspace", record["controller"]["workspace"]])
    out.writerow(["purposes", "purposes", record["purposes"]])
    for a in record["activities"]:
        out.writerow(
            ["activity", a["label"], f"{a['cases']} cases ({a['open']} open), {a['people']} people researched"]
        )
    out.writerow(["data_subjects", "people researched", record["data_subjects"]["people_researched"]])
    for c in record["categories"]:
        out.writerow(["category", c["category"], c["records"]])
    for src in record["sources"]:
        out.writerow(["source", src["source"], src["description"]])
    for r in record["recipients"]:
        out.writerow(["recipient", r["recipient"], r["count"]])
    for t in record["transfers"]:
        out.writerow(["transfer", t["to"], t["safeguard"]])
    for k, v in record["retention"].items():
        out.writerow(["retention", k, v])
    for k, v in record["security"].items():
        out.writerow(["security", k, ", ".join(v) if isinstance(v, list) else v])
    return buf.getvalue()
