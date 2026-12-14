"""Apps a person publishes under their own name, on Apple's App Store and Google Play.

Independent developers often publish as themselves: the store lists the developer by their legal name, and
Google Play's "About the developer" section, required for traders under EU law, gives the contact email,
the postal address and sometimes a phone number they gave Google.

* **App Store** (Apple's public search API, free, no key): apps whose developer is this name, with when they
  were first released and the bundle identifiers (``com.example.app`` often names the developer's own domain).
* **Google Play** (the public developer and app pages): the developer page for this exact name, and from up to
  three of its apps the "About the developer" details.

Names are shared, and a developer name can be a company: each developer is a record to check, never an
identification. Only the stores are asked.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.intel.names import similarity
from argus.modules.base import BaseModule

ITUNES = "https://itunes.apple.com/search"
PLAY_DEV = "https://play.google.com/store/apps/developer?id={}&hl=en&gl=US"
PLAY_APP = "https://play.google.com/store/apps/details?id={}&hl=en&gl=US"
MATCH = 0.92
MAX_APPS = 3
GENERIC = {"com", "org", "net", "io", "co", "uk", "de", "app", "apps", "dev", "me", "github", "gitlab"}
US_TOWN = re.compile(r"^(?P<town>[A-Za-z .'-]+),\s*(?P<state>[A-Z]{2})\s+\d{5}")


def _year(value: Any) -> str:
    return str(value or "")[:10]


def _web(value: Any) -> str | None:
    """A web address the store lists, only when it is one (never ``javascript:`` or the like)."""
    url = str(value or "").strip()
    return url if url.lower().startswith(("https://", "http://")) else None


def bundle_domain(bundle: str) -> str:
    """``com.example.app`` names the domain ``example.com``; generic prefixes such as ``com.github`` do not."""
    parts = [p for p in str(bundle or "").lower().split(".") if p]
    if len(parts) < 3 or parts[0] not in {"com", "org", "net", "io", "co", "me", "dev", "app", "de", "uk"}:
        return ""
    if parts[1] in GENERIC or not re.fullmatch(r"[a-z0-9-]{2,63}", parts[1]):
        return ""
    return f"{parts[1]}.{parts[0]}"


def apple_developers(name: str, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """App Store results grouped by developer, keeping developers whose name is this name."""
    devs: dict[str, dict[str, Any]] = {}
    for r in results:
        dev = " ".join(str(r.get("artistName") or r.get("sellerName") or "").split())
        if not dev or similarity(name, dev, kind="person") < MATCH:
            continue
        key = str(r.get("artistId") or dev.lower())
        released = _year(r.get("releaseDate"))
        d = devs.setdefault(key, {
            "register": "App Store developer", "name": dev, "apps": [], "domains": [], "first": released,
            "last": released, "url": str(r.get("artistViewUrl") or "").split("?")[0] or None,
            "website": _web(r.get("sellerUrl")),
        })  # fmt: skip
        title = str(r.get("trackName") or "").strip()
        if title and title not in d["apps"]:
            d["apps"].append(title)
        domain = bundle_domain(str(r.get("bundleId") or ""))
        if domain and domain not in d["domains"]:
            d["domains"].append(domain)
        if released:
            d["first"] = min(d["first"] or released, released)
            d["last"] = max(d["last"], released)
        updated = _year(r.get("currentVersionReleaseDate"))
        if updated:
            d["last"] = max(d["last"], updated)
    return list(devs.values())


def play_app_ids(page: str) -> list[str]:
    seen: list[str] = []
    for app in re.findall(r"/store/apps/details\?id=([A-Za-z0-9._]+)", page):
        if app not in seen:
            seen.append(app)
    return seen


def _text(fragment: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", fragment)).strip()


def play_contact(page: str) -> dict[str, str]:
    """The "About the developer" section of a Google Play app page: name, email, address, phone."""
    start = page.find(">About the developer<")
    if start < 0:
        return {}
    block = page[start : page.find("</section>", start) if "</section>" in page[start:] else start + 4000]
    out: dict[str, str] = {}
    for raw in re.findall(r"<div(?: class=\"[^\"]*\")?>([^<]{1,400})</div>", block):
        value = html.unescape(raw).strip()
        lines = [x.strip() for x in value.splitlines() if x.strip()]
        if not lines or value == "About the developer":
            continue
        if "email" not in out and re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", value):
            out["email"] = value
        elif "phone" not in out and re.fullmatch(r"\+?[\d ()./-]{7,24}", value):
            out["phone"] = value
        elif "address" not in out and len(lines) >= 2:
            out["address"] = ", ".join(lines)
            if m := US_TOWN.match(lines[-2] if len(lines) >= 2 else ""):
                out["town"], out["state"] = m["town"].title(), m["state"]
        elif "name" not in out:
            out["name"] = " ".join(lines)
    if m := re.search(r'href="(https?://[^"]+)"[^>]*aria-label="Website', page):
        out["website"] = html.unescape(m.group(1))
    return out


def as_record(d: dict[str, Any]) -> dict[str, Any]:
    apps = d.get("apps") or []
    about = f"{len(apps)} app{'s' if len(apps) != 1 else ''}: {', '.join(apps[:4])}" if apps else "a developer account"
    extra = [f"contact {d['email']}" if d.get("email") else "", f"address {d['address']}" if d.get("address") else "",
             f"bundle IDs point to {', '.join(d['domains'][:3])}" if d.get("domains") else ""]  # fmt: skip
    about += "".join(f"; {x}" for x in extra if x)
    span = (d.get("first") or "")[:4]
    if d.get("last") and d["last"][:4] != span:
        span = f"{span}-{d['last'][:4]}"
    return {k: v for k, v in {
        "register": d["register"], "name": d["name"], "about": about, "date": d.get("last") or d.get("first"),
        "span": span, "url": d.get("url"), "apps": apps[:10], "domains": d.get("domains") or [],
        "website": d.get("website"), "email": d.get("email"), "phone": d.get("phone"), "address": d.get("address"),
        "town": d.get("town"), "state": d.get("state"),
    }.items() if v not in (None, "", [])}  # fmt: skip


class AppPublishersModule(BaseModule):
    name = "app_publishers"
    description = ("Apps published under the person's name on the App Store and Google Play, with the developer "
                   "contact details Google Play lists")  # fmt: skip
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True
    attack_techniques = ("T1589.002", "T1591.004")
    rate_limits: ClassVar[dict[str, float]] = {"itunes.apple.com": 1.0, "play.google.com": 1.0}

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and 2 <= len(entity.value.split()) <= 6

    async def _apple(self, session: HttpClient, name: str) -> list[dict[str, Any]]:
        params = {"term": name, "entity": "software", "attribute": "softwareDeveloper", "limit": "50"}
        async with session.get(ITUNES, params=params) as resp:
            if resp.status != 200:
                self.report_error("App Store", f"HTTP {resp.status}")
                return []
            return apple_developers(name, (await resp.json(content_type=None)).get("results") or [])

    async def _play(self, session: HttpClient, name: str) -> dict[str, Any] | None:
        async with session.get(PLAY_DEV.format(quote(name))) as resp:
            if resp.status != 200:  # 404: no developer of exactly this name
                if resp.status != 404:
                    self.report_error("Google Play", f"HTTP {resp.status}")
                return None
            apps = play_app_ids(await resp.text())
        if not apps:
            return None
        dev: dict[str, Any] = {"register": "Google Play developer", "name": name, "apps": apps[:10],
                               "url": PLAY_DEV.format(quote(name)).split("&")[0], "domains": []}  # fmt: skip
        for app in apps[:MAX_APPS]:
            domain = bundle_domain(app)
            if domain and domain not in dev["domains"]:
                dev["domains"].append(domain)
            try:
                async with session.get(PLAY_APP.format(app)) as resp:
                    if resp.status != 200:
                        continue
                    contact = play_contact(await resp.text())
            except Exception as exc:  # one app page failing keeps the developer and the other apps
                self.report_error("Google Play", exc)
                continue
            if contact.get("name") and similarity(name, contact["name"], kind="person") < MATCH:
                dev["listed_as"] = contact["name"]  # published by a company of another name: no contact details
                continue
            for k, v in contact.items():
                if k != "name":
                    dev.setdefault(k, v)
            if contact:
                break
        return dev

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.split())
        devs: list[dict[str, Any]] = []
        try:
            devs += await self._apple(session, name)
        except Exception as exc:  # one store failing never loses the other's records
            self.report_error("App Store", exc)
        try:
            if (play := await self._play(session, name)) is not None:
                devs.append(play)
        except Exception as exc:
            self.report_error("Google Play", exc)
        if not devs:
            return
        city = str((config.hints or {}).get("city") or "").lower()
        devs.sort(key=lambda d: bool(city) and city == str(d.get("town") or "").lower(), reverse=True)
        entity.metadata["apps"] = [as_record(d) for d in devs[:10]]
        return
        yield  # pragma: no cover - this module only adds records to the person
