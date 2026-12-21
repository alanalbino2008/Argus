"""MISP and OpenCTI, both ways (1.247.0).

A workspace connects its own threat-intelligence platforms (Monitoring → Notifications → Add destination → MISP or
OpenCTI). They take no alerts; a case uses them:

* **Look up** — the case's indicators (domains, host names, IP addresses, URLs, email addresses, AS numbers, CVEs,
  certificate fingerprints) are searched for in each connection. What the platform already knows comes back with
  its event or observable, tags and score, is kept with the case, and tags the entity ``misp`` or ``opencti``
  across the workspace, so queries, hunts and the TAXII feed can use it.
* **Report sightings back** (MISP, opt-in per connection) — a MISP attribute the case also found gets one sighting
  from source ``Argus``, once per case, so the MISP community sees it is still live.
* **Send the case to MISP** — the case's indicators become one unpublished MISP event (TLP:AMBER, the
  connection's distribution, ``to_ids`` off: OSINT findings are context, not detection rules), created under a
  fixed UUID so sending again adds only what is new.

Argus → OpenCTI stays on the TAXII 2.1 feed, which OpenCTI ingests natively.

Nothing a platform returns is trusted beyond what is shown: a hit counts only when its value equals the indicator
Argus asked about, ids must look like ids before they are put in a URL, and every text is cleaned and cut short.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from argus.core.graph import IntelligenceGraph
from argus.core.models import EntityType
from argus.notify.integrations import _body, _clean, _outcome
from argus.notify.transport import Reply, Result, Transport

MAX_INDICATORS = 1000  # per case and connection
MISP_BATCH = 50  # values per restSearch
MISP_PAGE = 200
MISP_PAGES = 5  # per batch
OPENCTI_BATCH = 20  # aliased searches per GraphQL request
MAX_HITS = 5  # per indicator and connection
LOOKUP_BODY = 4 * 1024 * 1024
EVENT_BODY = 8 * 1024 * 1024
TAG_LIMIT = 10
NAMESPACE = uuid.UUID("6b1d3c2e-7f04-4c55-9a0e-2a6a1f6d2b47")  # MISP event UUIDs for Argus cases
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# Argus entity type -> (MISP attribute type, MISP category)
MISP_TYPES: dict[str, tuple[str, str]] = {
    EntityType.DOMAIN.value: ("domain", "Network activity"),
    EntityType.SUBDOMAIN.value: ("hostname", "Network activity"),
    EntityType.IP_ADDRESS.value: ("ip-dst", "Network activity"),
    EntityType.URL.value: ("url", "Network activity"),
    EntityType.EMAIL.value: ("email-src", "Payload delivery"),
    EntityType.ASN.value: ("AS", "Network activity"),
    EntityType.VULNERABILITY.value: ("vulnerability", "External analysis"),
    EntityType.CERTIFICATE.value: ("x509-fingerprint-sha256", "Network activity"),
}
LABELS = {"misp": "MISP", "opencti": "OpenCTI"}


@dataclass(frozen=True)
class Indicator:
    entity_id: str
    entity_type: str
    value: str
    misp_type: str
    category: str


@dataclass(frozen=True)
class Hit:
    ref: str  # MISP attribute UUID, OpenCTI observable id ("" if the platform sent none that looks right)
    title: str
    link: str = ""
    tags: tuple[str, ...] = ()
    score: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "tags": list(self.tags)}


@dataclass
class Lookup:
    """What one connection said about a case's indicators."""

    hits: dict[str, list[Hit]] = field(default_factory=dict)  # by lower-cased indicator value
    error: str = ""


def _normalised(entity_type: str, value: str, metadata: dict[str, Any]) -> str | None:
    if entity_type in (EntityType.DOMAIN.value, EntityType.SUBDOMAIN.value):
        value = value.strip().lower().rstrip(".")
        return value if 3 <= len(value) <= 253 and "." in value and " " not in value else None
    if entity_type == EntityType.IP_ADDRESS.value:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            return None
    if entity_type == EntityType.URL.value:
        value = value.strip()
        return value if value.startswith(("http://", "https://")) and len(value) <= 2048 else None
    if entity_type == EntityType.EMAIL.value:
        value = value.strip().lower()
        return value if value.count("@") == 1 and len(value) <= 254 else None
    if entity_type == EntityType.ASN.value:
        digits = value.strip().upper().removeprefix("AS")
        return f"AS{int(digits)}" if digits.isdigit() else None
    if entity_type == EntityType.VULNERABILITY.value:
        value = value.strip().upper()
        return value if _CVE.match(value) else None
    if entity_type == EntityType.CERTIFICATE.value:
        fingerprint = str(metadata.get("sha256_fingerprint") or "").replace(":", "").lower()
        return fingerprint if _SHA256.match(fingerprint) else None
    return None


def indicators(graph: IntelligenceGraph, limit: int = MAX_INDICATORS) -> list[Indicator]:
    """The case's entities that a threat-intelligence platform can know, normalised, once each."""
    found: dict[tuple[str, str], Indicator] = {}
    for entity in sorted(graph.get_all_entities(), key=lambda e: e.id):
        kind = entity.type.value if hasattr(entity.type, "value") else str(entity.type)
        if kind not in MISP_TYPES:
            continue
        value = _normalised(kind, entity.value, entity.metadata or {})
        if value is None:
            continue
        misp_type, category = MISP_TYPES[kind]
        found.setdefault((misp_type, value.lower()), Indicator(entity.id, kind, value, misp_type, category))
    return list(found.values())[:limit]


def _tags(*groups: Any) -> tuple[str, ...]:
    names: list[str] = []
    for group in groups:
        for tag in group if isinstance(group, list) else []:
            name = _clean((tag.get("name") or tag.get("value") or "") if isinstance(tag, dict) else tag, 60)
            if name and name not in names:
                names.append(name)
    return tuple(names[:TAG_LIMIT])


def _add(lookup: Lookup, key: str, hit: Hit) -> None:
    hits = lookup.hits.setdefault(key, [])
    if len(hits) < MAX_HITS and all(h.ref != hit.ref or not hit.ref for h in hits):
        hits.append(hit)


def _why(result: Result, fallback: str) -> str:
    """A refused lookup is not a refused notification: say what was refused."""
    return (result.error or fallback).replace("refused the notification", "refused the request")


def _unreadable(host: str) -> Result:
    return Result(False, False, error=f"{host} sent an answer Argus couldn't read (too large, or not JSON)")


# ---------------------------------------------------------------------------- MISP
def _misp_headers(secrets: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": secrets["api_key"], "Accept": "application/json"}


MISP_HINTS = {401: "check the API key", 403: "check the API key and that its user may use the API",
              405: "check the MISP address"}  # fmt: skip


async def misp_lookup(transport: Transport, secrets: dict[str, Any], items: list[Indicator]) -> Lookup:
    """Search MISP's attributes for the indicators' exact values."""
    lookup, base, host = Lookup(), secrets["url"], secrets["host"]
    wanted = {i.value.lower(): i for i in items}
    values = list(wanted.values())
    for start in range(0, len(values), MISP_BATCH):
        batch = [i.value for i in values[start : start + MISP_BATCH]]
        for page in range(1, MISP_PAGES + 1):
            query = {"returnFormat": "json", "value": batch, "limit": MISP_PAGE, "page": page,
                     "includeEventUuid": True, "includeEventTags": True, "deleted": False}  # fmt: skip
            reply = await transport.request("POST", f"{base}/attributes/restSearch", body=_body(query),
                                            headers=_misp_headers(secrets), read=True, max_body=LOOKUP_BODY)  # fmt: skip
            result = _outcome(host, reply, MISP_HINTS)
            if not result.ok or not isinstance(reply, Reply):
                lookup.error = _why(result, "MISP search failed")
                return lookup
            if not isinstance(reply.data, dict):
                lookup.error = _unreadable(host).error or ""
                return lookup
            response = reply.data.get("response")
            attributes = response.get("Attribute") if isinstance(response, dict) else None
            rows = [a for a in attributes or [] if isinstance(a, dict)]
            for attribute in rows:
                key = str(attribute.get("value") or "").lower()
                if key not in wanted:  # MISP treats % as a wildcard: only exact values count
                    continue
                raw_event = attribute.get("Event")
                event: dict[str, Any] = raw_event if isinstance(raw_event, dict) else {}
                event_id = str(attribute.get("event_id") or event.get("id") or "")
                ref = str(attribute.get("uuid") or "").lower()
                _add(lookup, key, Hit(
                    ref=ref if _UUID.match(ref) else "",
                    title=_clean(event.get("info") or f"MISP event {event_id}", 200),
                    link=f"{base}/events/view/{event_id}" if event_id.isdigit() else "",
                    tags=_tags(attribute.get("Tag"), event.get("Tag")),
                    detail="for detection (to_ids)" if attribute.get("to_ids") else "context",
                ))  # fmt: skip
            if len(rows) < MISP_PAGE:
                break
    return lookup


async def misp_sighting(transport: Transport, secrets: dict[str, Any], attribute_uuid: str, when: datetime) -> Result:
    """One sighting of a MISP attribute, from source ``Argus``."""
    if not _UUID.match(attribute_uuid):
        return Result(False, False, error="Not a MISP attribute UUID")
    reply = await transport.request(
        "POST", f"{secrets['url']}/sightings/add/{attribute_uuid}", headers=_misp_headers(secrets), read=True,
        body=_body({"type": 0, "source": "Argus", "timestamp": int(when.timestamp())}),
    )  # fmt: skip
    return _outcome(secrets["host"], reply, MISP_HINTS)


def misp_event_uuid(workspace_id: str, investigation_id: str, channel_id: str) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{workspace_id}|{investigation_id}|{channel_id}"))


def _attribute(item: Indicator) -> dict[str, Any]:
    # distribution 5: as the event's own
    return {"type": item.misp_type, "category": item.category, "value": item.value, "to_ids": False,
            "distribution": 5, "comment": f"Argus: {item.entity_type.replace('_', ' ')}"}  # fmt: skip


async def misp_push(transport: Transport, secrets: dict[str, Any], *, event_uuid: str, info: str, date: str,
                    items: list[Indicator]) -> Result:  # fmt: skip
    """Create the case's MISP event, or add to it what it doesn't have yet. Never publishes it."""
    base, host, headers = secrets["url"], secrets["host"], _misp_headers(secrets)
    found = await transport.request(
        "POST", f"{base}/events/restSearch", headers=headers, read=True, max_body=EVENT_BODY,
        body=_body({"returnFormat": "json", "uuid": event_uuid, "limit": 1, "page": 1}),
    )  # fmt: skip
    result = _outcome(host, found, MISP_HINTS)
    if not result.ok or not isinstance(found, Reply):
        return result
    if not isinstance(found.data, dict):
        return _unreadable(host)
    events = [e.get("Event") for e in found.data.get("response") or [] if isinstance(e, dict)]
    event = next((e for e in events if isinstance(e, dict) and str(e.get("uuid") or "").lower() == event_uuid), None)
    if event is None:
        body = {"Event": {
            "uuid": event_uuid, "info": _clean(info, 200), "date": date, "distribution": int(secrets["distribution"]),
            "threat_level_id": 4, "analysis": 1, "published": False, "Tag": [{"name": "tlp:amber"}],
            "Attribute": [_attribute(i) for i in items],
        }}  # fmt: skip
        created = await transport.request("POST", f"{base}/events/add", body=_body(body), headers=headers, read=True)
        result = _outcome(host, created, MISP_HINTS)
        if not result.ok or not isinstance(created, Reply):
            return result
        made = (created.data or {}).get("Event") if isinstance(created.data, dict) else None
        event_id = str((made or {}).get("id") or "")
        return Result(True, status_code=created.status,
                      reference=f"Event {event_id or event_uuid} created with {len(items)} indicators")  # fmt: skip
    have = {(str(a.get("type")), str(a.get("value") or "").lower()) for a in event.get("Attribute") or []
            if isinstance(a, dict)}  # fmt: skip
    new = [i for i in items if (i.misp_type, i.value.lower()) not in have]
    event_id = _clean(event.get("id") or event_uuid, 40)
    added = 0
    for item in new:
        reply = await transport.request("POST", f"{base}/attributes/add/{event_uuid}", headers=headers, read=True,
                                        body=_body({"Attribute": _attribute(item)}))  # fmt: skip
        result = _outcome(host, reply, MISP_HINTS)
        if not result.ok:
            return Result(False, result.retryable, status_code=result.status_code,
                          error=f"Added {added} of {len(new)} new indicators to event {event_id}: {result.error}")  # fmt: skip
        added += 1
    status = found.status
    if not new:
        return Result(True, status_code=status, reference=f"Event {event_id} already has every indicator")
    return Result(True, status_code=status, reference=f"Event {event_id}: {added} new indicators")


# ---------------------------------------------------------------------------- OpenCTI
_OPENCTI_FIELDS = (
    "edges { node { id entity_type observable_value x_opencti_score objectLabel { value } createdBy { name } } }"
)


def _graphql_error(data: Any) -> str:
    errors = data.get("errors") if isinstance(data, dict) else None
    if isinstance(errors, list) and errors:
        first = errors[0]
        return _clean(first.get("message") if isinstance(first, dict) else first, 200) or "GraphQL error"
    return ""


async def opencti_lookup(transport: Transport, secrets: dict[str, Any], items: list[Indicator]) -> Lookup:
    """Search OpenCTI's observables for each indicator; only exact values count."""
    lookup, base, host = Lookup(), secrets["url"], secrets["host"]
    headers = {"Authorization": f"Bearer {secrets['api_token']}", "Accept": "application/json"}
    for start in range(0, len(items), OPENCTI_BATCH):
        batch = items[start : start + OPENCTI_BATCH]
        params = ", ".join(f"$s{n}: String" for n in range(len(batch)))
        fields = " ".join(f"v{n}: stixCyberObservables(search: $s{n}, first: 10) {{ {_OPENCTI_FIELDS} }}"
                          for n in range(len(batch)))  # fmt: skip
        query = {"query": f"query ArgusLookup({params}) {{ {fields} }}",
                 "variables": {f"s{n}": item.value for n, item in enumerate(batch)}}  # fmt: skip
        reply = await transport.request("POST", f"{base}/graphql", body=_body(query), headers=headers, read=True,
                                        max_body=LOOKUP_BODY)  # fmt: skip
        result = _outcome(host, reply, {401: "check the API token", 403: "check the API token"})
        if not result.ok or not isinstance(reply, Reply):
            lookup.error = _why(result, "OpenCTI search failed")
            return lookup
        if not isinstance(reply.data, dict):
            lookup.error = _unreadable(host).error or ""
            return lookup
        if error := _graphql_error(reply.data):
            lookup.error = f"OpenCTI: {error}"
            return lookup
        raw_data = reply.data.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        for n, item in enumerate(batch):
            key = item.value.lower()
            block = data.get(f"v{n}")
            for edge in (block.get("edges") if isinstance(block, dict) else None) or []:
                node = edge.get("node") if isinstance(edge, dict) else None
                if not isinstance(node, dict) or str(node.get("observable_value") or "").lower() != key:
                    continue
                ref = str(node.get("id") or "").lower()
                score = node.get("x_opencti_score")
                creator = _clean((node.get("createdBy") or {}).get("name") or "", 80) if isinstance(
                    node.get("createdBy"), dict) else ""  # fmt: skip
                kind = _clean(node.get("entity_type") or "Observable", 40)
                _add(lookup, key, Hit(
                    ref=ref if _UUID.match(ref) else "",
                    title=f"{kind} known to OpenCTI" + (f" (from {creator})" if creator else ""),
                    link=f"{base}/dashboard/observations/observables/{ref}" if _UUID.match(ref) else "",
                    tags=_tags(node.get("objectLabel") if isinstance(node.get("objectLabel"), list) else []),
                    score=score if isinstance(score, int) and 0 <= score <= 100 else None,
                    detail=f"score {score}" if isinstance(score, int) and 0 <= score <= 100 else "",
                ))  # fmt: skip
    return lookup


LOOKUPS = {"misp": misp_lookup, "opencti": opencti_lookup}
