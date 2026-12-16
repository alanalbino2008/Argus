"""Places, the same in any language and any way of writing them (1.219.0).

Two records that give a town only back each other up if it is the same town. Written down, it rarely looks the
same: "Akron, OH" and "Akron, Ohio"; "Munich, Germany" and "München, Bayern"; "Den Haag" and "The Hague, NL".

**Built in** (no files needed):
* every country's name in English and about 20 other languages (from the phonenumbers package Argus already uses), with common
  short forms ("UK", "USA", "England", "Holland");
* the US states and their two-letter codes.

That is enough to read "town, state" and "town, country". It is not enough to know that München is Munich.

**GeoNames** (optional): the operator saves GeoNames' cities file (``cities1000.zip``: every town of 1,000 people
or more, with its names in other languages) and ``admin1CodesASCII.txt`` (region names), and sets ``geonames`` in
``ARGUS_REGISTERS``. Argus imports them as a local register (:mod:`argus.collect.registers`) and resolves a town
to one GeoNames place, choosing among towns of the same name by the region and country given, then by size.
Argus never downloads the files itself: GeoNames' robots.txt asks robots not to. Data © GeoNames, CC BY 4.0.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from argus.collect import local

CREDIT = "GeoNames (geonames.org), CC BY 4.0"

US_STATES = {
    "alabama": "al", "alaska": "ak", "arizona": "az", "arkansas": "ar", "california": "ca", "colorado": "co",
    "connecticut": "ct", "delaware": "de", "district of columbia": "dc", "florida": "fl", "georgia": "ga",
    "hawaii": "hi", "idaho": "id", "illinois": "il", "indiana": "in", "iowa": "ia", "kansas": "ks", "kentucky": "ky",
    "louisiana": "la", "maine": "me", "maryland": "md", "massachusetts": "ma", "michigan": "mi", "minnesota": "mn",
    "mississippi": "ms", "missouri": "mo", "montana": "mt", "nebraska": "ne", "nevada": "nv", "new hampshire": "nh",
    "new jersey": "nj", "new mexico": "nm", "new york": "ny", "north carolina": "nc", "north dakota": "nd",
    "ohio": "oh", "oklahoma": "ok", "oregon": "or", "pennsylvania": "pa", "rhode island": "ri",
    "south carolina": "sc", "south dakota": "sd", "tennessee": "tn", "texas": "tx", "utah": "ut", "vermont": "vt",
    "virginia": "va", "washington": "wa", "west virginia": "wv", "wisconsin": "wi", "wyoming": "wy",
}  # fmt: skip
US_CODES = set(US_STATES.values())
COUNTRY_ALIASES = {
    "uk": "GB", "u k": "GB", "great britain": "GB", "britain": "GB", "england": "GB", "scotland": "GB",
    "wales": "GB", "northern ireland": "GB", "usa": "US", "u s a": "US", "us": "US", "u s": "US", "america": "US",
    "united states of america": "US", "holland": "NL", "the netherlands": "NL", "uae": "AE", "russian federation": "RU",
    "korea": "KR", "republic of korea": "KR", "czechia": "CZ", "ivory coast": "CI", "burma": "MM", "turkiye": "TR",
    "eswatini": "SZ", "north macedonia": "MK", "cabo verde": "CV", "east timor": "TL", "the gambia": "GM",
    "the bahamas": "BS", "vatican city": "VA", "prc": "CN", "mainland china": "CN",
}  # fmt: skip
MAX_TOWNS = 50  # towns of one name looked at (there are about 40 Springfields)
_CACHE_SIZE = 4096


def place_key(name: str) -> str:
    """A place name in any case, without accents or punctuation: "Saint-Étienne" → "saint etienne"."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c))
    return " ".join(re.sub(r"[^\w]+", " ", plain.casefold().replace("ß", "ss")).split())[:200]


@cache
def _countries() -> dict[str, str]:
    """Every country name phonenumbers knows, in every language it has, folded → ISO code."""
    from phonenumbers.geodata.locale import LOCALE_DATA

    out: dict[str, str] = {}
    for code, names in LOCALE_DATA.items():
        if len(code) != 2:
            continue
        for name in names.values():
            if name and not name.startswith("*"):
                out.setdefault(place_key(name), code)
    out.update(COUNTRY_ALIASES)
    for code in LOCALE_DATA:  # "DE", "CA": after the names, and after a US state in readings()
        if len(code) == 2:
            out.setdefault(code.lower(), code)
    return out


@cache
def country_name(code: str) -> str:
    from phonenumbers.geodata.locale import LOCALE_DATA

    names = LOCALE_DATA.get(code.upper()) or {}
    name = names.get("en") or ""
    while name.startswith("*"):
        name = names.get(name[1:]) or ""
    return name or code.upper()


def country_code(text: str) -> str:
    """The ISO code of a country written any way ("Deutschland", "UK", "Royaume-Uni"); "" if not a country."""
    return _countries().get(place_key(text), "")


def us_state(text: str) -> str:
    """A US state's two-letter code (lower case) from its name or code; "" if not one."""
    key = place_key(text)
    return US_STATES.get(key) or (key if key in US_CODES else "")


def legacy_key(location: str) -> str:
    """ "akron, oh" from "Akron, Ohio": the town and its state as written (before 1.219.0, and without GeoNames);
    "" unless both are given (a town alone is too common)."""
    parts = [p.strip().lower() for p in str(location or "").split(",")]
    if len(parts) < 2 or len(parts[0]) < 2 or not parts[1]:
        return ""
    return f"{parts[0]}, {US_STATES.get(parts[1], parts[1])}"


@dataclass
class Place:
    text: str  # as written
    town: str = ""  # the first part, as written ("" when the text is only a region or country)
    region: str = ""  # a region the text gives (a US state's code, or a name)
    country: str = ""  # ISO code, "" when the text doesn't say
    id: str = ""  # "geonames:2867714" when resolved to one place
    name: str = ""  # the place's own name ("Munich")
    region_name: str = ""
    lat: float | None = None
    lon: float | None = None
    population: int = 0
    certain: bool = False  # the region or country given (or the size of the place) left one choice
    others: list[dict[str, Any]] = field(default_factory=list)  # other places of that name, biggest first

    @property
    def label(self) -> str:
        if self.id:
            return ", ".join(p for p in (self.name, self.region_name, self.country) if p)
        if self.town:
            return ", ".join(p for p in (self.town, self.region.upper() if len(self.region) == 2 else self.region,
                                         self.country) if p)  # fmt: skip
        return self.region_name or (country_name(self.country) if self.country else self.text)

    def as_fact(self) -> dict[str, Any]:
        """What a record keeps: enough to compare places and draw them on a map."""
        out: dict[str, Any] = {"id": self.id, "label": self.label, "country": self.country}
        if self.lat is not None:
            out.update(lat=self.lat, lon=self.lon)
        if self.id:
            out["credit"] = CREDIT
        return out

    def public(self) -> dict[str, Any]:
        return {"text": self.text, "town": self.town, "region": self.region, "country": self.country,
                "country_name": country_name(self.country) if self.country else "", "id": self.id,
                "name": self.name, "region_name": self.region_name, "label": self.label, "lat": self.lat,
                "lon": self.lon, "population": self.population, "certain": self.certain, "others": self.others,
                "credit": CREDIT if self.id else ""}  # fmt: skip


def readings(text: str) -> tuple[str, list[tuple[str, str]]]:
    """The town (first part) and the ways to read the rest, most likely first, as (region, country) pairs.

    "Atlanta, Georgia" is the US state before the country; "Berlin, DE" is Delaware before Germany. With GeoNames
    loaded, a reading with no such town is passed over for the next one."""
    parts = [p.strip() for p in str(text or "").split(",") if p.strip()]
    if not parts:
        return "", []
    town, rest = parts[0], parts[1:]
    options: list[tuple[str, str]] = [("", "")]
    for part in reversed(rest):
        key = place_key(part)
        state, code = us_state(part), country_code(part)
        new: list[tuple[str, str]] = []
        for region, country in options:
            took = False
            if state and not region and country in ("", "US"):
                new.append((state, "US"))
                took = True
            if code and not country:
                new.append((region, code))
                took = True
            if not took:
                new.append((region or key, country))
        options = list(dict.fromkeys(new))[:6]
    return town, options


def _matches(place: dict[str, Any], region: str, country: str) -> bool:
    if country and place.get("country") != country:
        return False
    if not region:
        return True
    return region in {place_key(str(place.get("admin1") or "")), place_key(str(place.get("region") or ""))}


_cache: dict[tuple[int, str], Place] = {}


async def resolve(text: str) -> Place:
    """Read ``text`` as a place. With GeoNames loaded, the place it most likely is (``id`` set); otherwise as far
    as the built-in names go (country, US state)."""
    text = str(text or "").strip()[:300]
    town, options = readings(text)
    if not town:
        return Place(text=text)
    region, country = options[0]
    if not region and not country and len(options) == 1 and text.count(",") == 0:
        if code := country_code(town):  # "Germany" alone
            return Place(text=text, country=code, certain=True)
        if state := us_state(town):
            name = next((n for n, c in US_STATES.items() if c == state), state)
            return Place(text=text, region=state, region_name=name.title(), country="US", certain=True)
    base = Place(text=text, town=town, region=region, country=country, certain=bool(region or country))
    store = local.ready("geonames")
    if store is None:
        return base
    cache_key = (id(store), place_key(text))
    if cache_key in _cache:
        return _cache[cache_key]
    pool: dict[str, dict[str, Any]] = {}
    for rec in await store.find("geonames", name=town, limit=MAX_TOWNS):
        pool[rec["record_id"]] = {**rec["data"], "name": rec["name"]}
    if local.ready("geonames_names") is not None:
        for rec in await store.find("geonames_names", name=town, limit=MAX_TOWNS):
            pid = str(rec["data"].get("place") or "")
            if pid and pid not in pool:
                pool[pid] = {**rec["data"], "alias": True}
    if not pool:
        local.answered("geonames", "none")
        return _remember(cache_key, base)
    ranked = sorted(pool.items(), key=lambda kv: -int(kv[1].get("population") or 0))
    chosen, certain = None, False
    for region, country in options:
        hits = [(pid, p) for pid, p in ranked if _matches(p, region, country)]
        if hits:
            chosen, certain = hits[0], bool(region or country)
            base.region, base.country = region, country
            break
    if chosen is None:  # the region given isn't one GeoNames knows ("Bayern"): keep the country, drop the region
        for _, country in options:
            hits = [(pid, p) for pid, p in ranked if _matches(p, "", country)]
            if hits:
                chosen = hits[0]
                base.region, base.country = "", country
                certain = _clear_lead(hits)
                break
    if chosen is None:
        local.answered("geonames", "none")
        return _remember(cache_key, base)
    if not (base.region or base.country):
        certain = _clear_lead(ranked)
    pid, data = chosen
    if data.get("alias"):  # an other-language name: read the place itself
        found = await store.find("geonames", record_id=pid, limit=1)
        data = {**found[0]["data"], "name": found[0]["name"]} if found else data
    local.answered("geonames", "local")
    place = Place(
        text=text, town=town, region=base.region, country=str(data.get("country") or base.country),
        id=f"geonames:{pid}", name=str(data.get("name") or town), region_name=str(data.get("region") or ""),
        lat=data.get("lat"), lon=data.get("lon"), population=int(data.get("population") or 0), certain=certain,
        others=[{"id": f"geonames:{o}", "country": p.get("country", ""), "region": p.get("region", ""),
                 "population": int(p.get("population") or 0)} for o, p in ranked if o != pid][:5],
    )  # fmt: skip
    return _remember(cache_key, place)


def _clear_lead(ranked: list[tuple[str, dict[str, Any]]]) -> bool:
    """One town of the name, or one ten times the size of the next: what people mean by it, without a region."""
    if len(ranked) == 1:
        return True
    first, second = (int(p.get("population") or 0) for _, p in ranked[:2])
    return first >= 10 * max(second, 1)


def _remember(key: tuple[int, str], place: Place) -> Place:
    if len(_cache) >= _CACHE_SIZE:
        _cache.clear()
    _cache[key] = place
    return place


def forget() -> None:
    """Drop resolved places (after an import, and in tests)."""
    _cache.clear()


async def tag(candidates: list[dict[str, Any]], *, limit: int = 100) -> int:
    """Give each found record whose location names a town and its region or country the place it resolves to
    (``facts["place"]``), when GeoNames is loaded. Returns how many were tagged."""
    if local.ready("geonames") is None:
        return 0
    tagged = 0
    for cand in candidates[:limit]:
        facts = cand.get("facts")
        if not isinstance(facts, dict) or "place" in facts:
            continue
        location = str(facts.get("location") or "")
        if "," not in location:
            continue
        place = await resolve(location)
        if place.id and place.certain:
            facts["place"] = place.as_fact()
            tagged += 1
    return tagged


def place_id(facts: dict[str, Any]) -> str:
    place = facts.get("place")
    return str(place.get("id") or "") if isinstance(place, dict) else ""


def same_place(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Two records' facts name the same town: the same GeoNames place when both were resolved, otherwise the same
    town and state as written."""
    first, second = place_id(a), place_id(b)
    if first and second:
        return first == second
    key = legacy_key(str(a.get("location") or ""))
    return bool(key) and key == legacy_key(str(b.get("location") or ""))
