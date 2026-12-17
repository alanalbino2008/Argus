"""Passive subdomain discovery from Certificate Transparency, passive DNS and the workspace's own DNS history.

Certificate Transparency comes from crt.sh, or from Cert Spotter when crt.sh fails (1.222.0, see
:mod:`argus.collect.ct_search`), so a crt.sh outage no longer leaves the scan without certificate names. Names the
workspace resolved in earlier scans (its DNS history) are added too: they cost nothing and don't depend on anyone
else's service. Each subdomain says which sources reported it.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from collections.abc import AsyncIterator

import aiohttp

from argus.collect import ct_search
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule

logger = logging.getLogger("argus.module.subdomain_finder")
MAX_SUBDOMAINS = 40  # per domain: keeps wildcard-heavy domains from flooding the graph
HOST_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")
METHODS = {"crt.sh": "certificate_transparency", "certspotter": "certificate_transparency",
           "dns_history": "dns_history", "hackertarget": "passive_dns"}  # fmt: skip


def _clean(raw: str, domain: str) -> str | None:
    name = raw.strip().lower().rstrip(".").removeprefix("*.")
    return name if name.endswith(f".{domain}") and name != domain and HOST_RE.match(name) else None


class SubdomainFinderModule(BaseModule):
    """Discovers subdomains passively: Certificate Transparency (crt.sh, then Cert Spotter), HackerTarget, and
    the workspace's DNS history."""

    name = "subdomain_finder"
    description = "Passive subdomain enumeration via Certificate Transparency and public telemetry"
    supported_entity_types = [EntityType.DOMAIN]
    attack_techniques = ("T1596.003", "T1596.001")

    async def run(
        self,
        entity: Entity,
        session: HttpClient,
        config: ScanConfig,
    ) -> AsyncIterator[Entity | Relation]:
        domain = entity.value.strip().lower().rstrip(".")
        found: dict[str, set[str]] = defaultdict(set)

        def add(source: str, names: set[str]) -> None:
            for raw in names:
                name = _clean(raw, domain)
                if name:
                    found[name].add(source)

        # 1. Certificate Transparency: crt.sh, or Cert Spotter when crt.sh fails.
        try:
            add(
                "crt.sh",
                await ct_search.crtsh(session, domain, aiohttp.ClientTimeout(total=config.timeout_seconds * 1.5)),
            )
        except Exception as exc:  # down, slow or refused: try the next source
            self.report_error("crt.sh", exc)
            try:
                add("certspotter", await ct_search.certspotter(session, domain))
            except Exception as exc2:
                self.report_error("certspotter", exc2)

        # 2. What this workspace resolved before (local).
        add("dns_history", await ct_search.seen_before(domain))

        # 3. HackerTarget's free passive DNS.
        try:
            timeout = aiohttp.ClientTimeout(total=config.timeout_seconds)
            async with session.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=timeout) as resp:
                if resp.status == 200:
                    text = await resp.text(errors="ignore")
                    if "error" not in text.lower():
                        add("hackertarget", {line.split(",")[0] for line in text.splitlines()})
        except Exception as exc:
            logger.debug("HackerTarget lookup failed for %s: %s", domain, exc)

        # Most-confirmed first, then by name, so the cap keeps the best-supported names.
        ranked = sorted(found.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:MAX_SUBDOMAINS]
        for sub, sources in ranked:
            ordered = sorted(sources)
            sub_entity = Entity.create(
                entity_type=EntityType.SUBDOMAIN,
                value=sub,
                label=sub,
                metadata={
                    "parent_domain": domain,
                    "discovery_method": METHODS[ordered[0]],
                    "discovery_sources": ordered,
                },
                source_module=self.name,
                confidence=0.95,
                depth=entity.depth + 1,
            )
            yield sub_entity

            yield Relation.create(
                source_id=sub_entity.id,
                target_id=entity.id,
                rel_type=RelationType.SUBDOMAIN_OF,
                label="Subdomain of",
            )
