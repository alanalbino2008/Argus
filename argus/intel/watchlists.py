"""Sanctions lists by name: the United States, the United Kingdom and the United Nations.

| List | Publisher | File |
|---|---|---|
| SDN | US Treasury (OFAC) | ``sdn.csv`` and ``alt.csv`` (aliases) |
| UK Sanctions List | UK government (FCDO / OFSI) | CSV, current and previous layouts both read |
| Consolidated List | UN Security Council | XML |

All three are official, free and public. Argus downloads them when first needed, caches them for
a day, and can read saved copies instead (``ARGUS_SANCTIONS_FILE``, a folder holding ``sdn.csv``,
``alt.csv``, ``UK-Sanctions-List.csv`` and ``consolidated.xml``).

Screening compares a name with every listed name and alias (see ``names.py``) and returns the
closest, with a score and the details that let a person rule a match in or out (date of birth,
nationality, programme). A similar name is not the same person.
"""

from __future__ import annotations

import asyncio
import csv
import io
import logging
import re
import time
import weakref
import zipfile
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeXML

from argus.core.settings import get_settings
from argus.intel.names import blocking_keys, commonness, similarity

logger = logging.getLogger("argus.watchlists")
MAX_FILE = 120 * 1024 * 1024  # the Swiss list is about 50 MB
TTL = 24 * 3600
THRESHOLD = 0.88


# Who publishes each list, where, and on what terms: shown with every match (1.217.0).
LISTS: dict[str, dict[str, str]] = {
    "US OFAC SDN": {"publisher": "US Treasury, Office of Foreign Assets Control", "licence": "Public domain",
                    "url": "https://sanctionssearch.ofac.treas.gov/"},
    "UK Sanctions List": {"publisher": "UK Foreign, Commonwealth & Development Office",
                          "licence": "Open Government Licence v3.0",
                          "url": "https://www.gov.uk/government/publications/the-uk-sanctions-list"},
    "UN Consolidated List": {"publisher": "United Nations Security Council", "licence": "Published for public use (see the publisher's terms)",
                             "url": "https://main.un.org/securitycouncil/en/content/un-sc-consolidated-list"},
    "EU Consolidated List": {"publisher": "European Commission (Financial Sanctions Files)",
                             "licence": "Reuse authorised, source acknowledged (Decision 2011/833/EU)",
                             "url": "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions"},
    "Canada Consolidated Autonomous Sanctions List": {
        "publisher": "Global Affairs Canada", "licence": "Open Government Licence - Canada",
        "url": "https://www.international.gc.ca/world-monde/international_relations-relations_internationales/sanctions/consolidated-consolide.aspx"},
    "Swiss Sanctions List (SECO)": {"publisher": "State Secretariat for Economic Affairs (SECO), Switzerland",
                                    "licence": "Published for public use (see the publisher's terms)",
                                    "url": "https://www.sesam.search.admin.ch/"},
    "Australia Consolidated List (DFAT)": {
        "publisher": "Australian Department of Foreign Affairs and Trade", "licence": "CC BY 4.0",
        "url": "https://www.dfat.gov.au/international-relations/security/sanctions/consolidated-list"},
}  # fmt: skip


@dataclass
class Listing:
    source: str  # a key of LISTS
    ref: str
    name: str
    kind: str  # "person" | "company" | "other"
    programs: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    details: dict[str, str] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        about = LISTS.get(self.source, {})
        return {"list": self.source, "ref": self.ref, "name": self.name, "kind": self.kind,
                "programs": self.programs, "aliases": self.aliases[:10], "details": self.details,
                "publisher": about.get("publisher", ""), "licence": about.get("licence", ""),
                "source_url": about.get("url", "")}  # fmt: skip


@dataclass
class _State:
    listings: list[Listing] = field(default_factory=list)
    index: dict[tuple[str, str], set[int]] = field(default_factory=dict)
    loaded_at: float = 0.0
    sources: dict[str, Any] = field(default_factory=dict)


_state = _State()
_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()


def _lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    if loop not in _locks:
        _locks[loop] = asyncio.Lock()
    return _locks[loop]


# ---------------------------------------------------------------------------- parsers
def parse_ofac(sdn_csv: str, alt_csv: str = "") -> list[Listing]:
    found: dict[str, Listing] = {}
    for row in csv.reader(io.StringIO(sdn_csv)):
        if len(row) < 12 or not row[0].strip().isdigit():
            continue
        kind = {"individual": "person", "-0-": "company"}.get(row[2].strip().lower(), "other")
        programs = [p.strip() for p in row[3].replace("]", "").split("[") if p.strip() and p.strip() != "-0-"]
        found[row[0].strip()] = Listing("US OFAC SDN", row[0].strip(), row[1].strip(), kind, programs,
                                        details=_ofac_details(row[11]))  # fmt: skip
    for row in csv.reader(io.StringIO(alt_csv)):
        if len(row) >= 4 and row[0].strip() in found and row[3].strip() not in ("", "-0-"):
            found[row[0].strip()].aliases.append(row[3].strip())
    return list(found.values())


def _ofac_details(remarks: str) -> dict[str, str]:
    details = {}
    for part in remarks.split(";"):
        part = part.strip()
        for key, label in (("DOB ", "Date of birth"), ("POB ", "Place of birth"), ("nationality ", "Nationality"),
                           ("Nationality ", "Nationality")):  # fmt: skip
            if part.startswith(key) and label not in details:
                details[label] = part[len(key) :].strip(" .")[:80]
    return details


def parse_uk(text: str) -> list[Listing]:
    """The UK list, in the FCDO layout ("Unique ID", "Designation Type") or the OFSI one ("Group ID")."""
    rows = list(csv.reader(io.StringIO(text)))
    header_at = next((i for i, r in enumerate(rows[:5]) if "Name 6" in r), None)
    if header_at is None:
        raise ValueError("the UK sanctions file has no recognisable header")
    header = rows[header_at]

    def col(*names: str) -> int | None:
        return next((header.index(n) for n in names if n in header), None)

    c_id = col("Unique ID", "Group ID")
    c_type = col("Designation Type", "Group Type")
    c_regime = col("Regime Name", "Regime")
    c_alias = col("Name type", "Alias Type")
    c_dob = col("D.O.B", "DOB")
    c_nat = col("Nationality(/ies)", "Nationality")
    name_cols = [col(f"Name {i}") for i in (1, 2, 3, 4, 5, 6)]
    groups: dict[str, Listing] = {}
    for row in rows[header_at + 1 :]:
        if c_id is None or len(row) <= c_id or not row[c_id].strip():
            continue

        def get(i: int | None, current: list[str] = row) -> str:
            return current[i].strip() if i is not None and i < len(current) else ""

        given = " ".join(get(i) for i in name_cols[:5] if get(i))
        surname = get(name_cols[5])
        kind_text = get(c_type).lower()
        kind = "person" if "individual" in kind_text else "company" if "entity" in kind_text else "other"
        name = f"{surname}, {given}" if kind == "person" and given and surname else (surname or given)
        if not name:
            continue
        ref = get(c_id)
        primary = get(c_alias).lower() in ("primary name", "") or "primary" in get(c_alias).lower()
        listing = groups.get(ref)
        if listing is None:
            listing = groups[ref] = Listing("UK Sanctions List", ref, name, kind, [p for p in [get(c_regime)] if p])
        elif primary and listing.name != name:
            listing.aliases.append(listing.name)
            listing.name = name
        elif name != listing.name and name not in listing.aliases:
            listing.aliases.append(name)
        for label, idx in (("Date of birth", c_dob), ("Nationality", c_nat)):
            if get(idx) and label not in listing.details:
                listing.details[label] = get(idx)[:80]
    return list(groups.values())


def parse_un(xml: bytes) -> list[Listing]:
    root = SafeXML.fromstring(xml)
    found: list[Listing] = []
    for tag, kind in (("INDIVIDUAL", "person"), ("ENTITY", "company")):
        for node in root.iter(tag):
            parts = [
                (node.findtext(t) or "").strip() for t in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
            ]
            name = " ".join(p for p in parts if p)
            if not name:
                continue
            aliases = [(a.findtext("ALIAS_NAME") or "").strip() for a in node.iter(f"{tag}_ALIAS")]
            details = {}
            dob = node.find(f"{tag}_DATE_OF_BIRTH")
            if dob is not None:
                details["Date of birth"] = (dob.findtext("DATE") or dob.findtext("YEAR") or "").strip()[:20]
            nationality = node.find("NATIONALITY")
            if nationality is not None and nationality.findtext("VALUE"):
                details["Nationality"] = (nationality.findtext("VALUE") or "").strip()[:80]
            found.append(Listing("UN Consolidated List", (node.findtext("REFERENCE_NUMBER") or node.findtext("DATAID") or "").strip(),
                                 name, kind, [p for p in [(node.findtext("UN_LIST_TYPE") or "").strip()] if p],
                                 [a for a in aliases if a], {k: v for k, v in details.items() if v}))  # fmt: skip
    return found


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _elements(data: bytes, wanted: str, depth: int) -> Iterator[Any]:
    """The ``wanted`` elements at ``depth`` below the root, one at a time, each freed once read: the EU and Swiss
    files are tens of megabytes."""
    level = 0
    for event, node in SafeXML.iterparse(io.BytesIO(data), events=("start", "end")):
        if event == "start":
            level += 1
            continue
        level -= 1
        if level == depth and _local(node.tag) == wanted:
            yield node
            node.clear()


def parse_eu(xml: bytes) -> list[Listing]:
    """The EU's consolidated list of financial sanctions (the Financial Sanctions Files, XML 1.1)."""
    found = []
    for node in _elements(xml, "sanctionEntity", 1):
        children = list(node)
        subject = next((c for c in children if _local(c.tag) == "subjectType"), None)
        code = subject.get("code", "") if subject is not None else ""
        kind = "person" if code == "person" else "company" if code == "enterprise" else "other"
        aliases = [n for n in children if _local(n.tag) == "nameAlias" and n.get("wholeName", "").strip()]
        # The main name: one with a first and last name, where the list gives them, before nicknames.
        aliases.sort(key=lambda n: (not (n.get("firstName") or n.get("lastName")),
                                    n.get("nameLanguage", "") not in ("", "EN")))  # fmt: skip
        names = list(dict.fromkeys(n.get("wholeName", "").strip() for n in aliases))
        if not names:
            continue
        programs = list(dict.fromkeys(r.get("programme", "") for r in children if _local(r.tag) == "regulation"))
        details = {}
        birth = next((c for c in children if _local(c.tag) == "birthdate" and (c.get("birthdate") or c.get("year"))),
                     None)  # fmt: skip
        if birth is not None:
            details["Date of birth"] = (birth.get("birthdate") or birth.get("year") or "")[:20]
        nationality = next((c.get("countryDescription", "") for c in children if _local(c.tag) == "citizenship"), "")
        if nationality:
            details["Nationality"] = nationality.title()[:80]
        ref = node.get("euReferenceNumber") or node.get("logicalId") or ""
        found.append(
            Listing("EU Consolidated List", ref, names[0], kind, [p for p in programs if p], names[1:], details)
        )
    return found


def parse_canada(xml: bytes) -> list[Listing]:
    """Canada's Consolidated Autonomous Sanctions List (Special Economic Measures Act and others)."""
    found = []
    for i, node in enumerate(SafeXML.fromstring(xml).iter("record")):

        def text(tag: str, record: Any = node) -> str:
            return (record.findtext(tag) or "").strip()

        entity = text("EntityOrShip-EntiteOuNavire")
        if text("ShipIMONumber-NumeroOMIDuNavire") or text("TitleOrShipType-TitreOuTypeDeNavire").lower().startswith(
            ("cargo", "tanker", "vessel", "ship")
        ):
            continue  # a ship
        given, last = text("GivenName-Prenom"), text("LastName-NomDeFamille")
        if entity:
            kind, name = "company", entity
        elif last or given:
            kind, name = "person", f"{last}, {given}" if last and given else (last or given)
        else:
            continue
        aliases = [a.strip() for a in re.split(r"[;\n]", text("Aliases-Alias")) if a.strip()]
        details = {}
        if kind == "person" and text("DateOfBirthOrShipBuildDate-DateDeNaissanceOuDateDeConstructionDuNavire"):
            details["Date of birth"] = text("DateOfBirthOrShipBuildDate-DateDeNaissanceOuDateDeConstructionDuNavire")[
                :20
            ]
        country = text("Country-Pays").split(" / ")[0]
        ref = f"{country} {text('Schedule-Annexe')} {text('Item-NumeroDarticle')}".strip() or str(i)
        found.append(Listing("Canada Consolidated Autonomous Sanctions List", ref, name, kind,
                             [country] if country else [], aliases, details))  # fmt: skip
    return found


SWISS_ORDER = {"title": 0, "given-name": 1, "further-given-name": 2, "father-name": 3, "grand-father-name": 4,
               "maiden-name": 6, "family-name": 5, "suffix": 7, "other": 8}  # fmt: skip


def _swiss_name(name: Any) -> str:
    parts = sorted(name.iter("name-part"), key=lambda p: (SWISS_ORDER.get(p.get("name-part-type", ""), 8),
                                                         int(p.get("order") or 0)))  # fmt: skip
    if any(p.get("name-part-type") == "whole-name" for p in parts):
        return " ".join((p.findtext("value") or "").strip() for p in parts if p.get("name-part-type") == "whole-name")
    return " ".join((p.findtext("value") or "").strip() for p in parts if p.get("name-part-type") != "title")


def _swiss_latin(name: Any) -> str:
    """The name with each part in its first Latin-letter spelling variant ("" when it has none)."""
    parts = []
    for part in name.iter("name-part"):
        latin = next((v.text for v in part.findall("spelling-variant") if v.get("script") == "LATN" and v.text), None)
        parts.append(
            (
                part.get("name-part-type", ""),
                int(part.get("order") or 0),
                (latin or part.findtext("value") or "").strip(),
                latin,
            )
        )
    if not any(latin for *_rest, latin in parts):
        return ""
    if any(kind == "whole-name" for kind, *_rest in parts):
        return " ".join(text for kind, _o, text, _l in parts if kind == "whole-name")
    parts.sort(key=lambda p: (SWISS_ORDER.get(p[0], 8), p[1]))
    return " ".join(text for kind, _o, text, _l in parts if kind != "title" and text)


def parse_swiss(xml: bytes) -> list[Listing]:
    """Switzerland's sanctions list (SECO), without the people and companies since taken off it."""
    programs: dict[str, str] = {}
    found = []
    level = 0
    for event, node in SafeXML.iterparse(io.BytesIO(xml), events=("start", "end")):
        if event == "start":
            level += 1
            continue
        level -= 1
        if level != 1:
            continue
        if node.tag == "sanctions-program":
            key = next((k.text or "" for k in node.findall("program-key") if k.get("lang") == "eng"), "")
            for s in node.findall("sanctions-set"):
                programs[s.get("ssid", "")] = key.strip()
        elif node.tag == "target":
            listing = _swiss_target(node, programs)
            if listing is not None:
                found.append(listing)
        node.clear()
    return found


def _swiss_target(node: Any, programs: dict[str, str]) -> Listing | None:
    latest = node.find("modification")
    if latest is not None and latest.get("modification-type") == "de-listed":
        return None
    found = next(((node.find(tag), kind) for tag, kind in (("individual", "person"), ("entity", "company"),
                                                           ("object", "other")) if node.find(tag) is not None), None)  # fmt: skip
    if found is None:
        return None
    subject, kind = found
    names: list[str] = []
    details: dict[str, str] = {}
    for identity in subject.findall("identity"):
        for name in identity.findall("name"):
            text = _swiss_name(name)
            if text:
                (names.insert(0, text) if identity.get("main") == "true" and name.get("name-type") == "primary-name"
                 else names.append(text))  # fmt: skip
            latin = _swiss_latin(name)  # the name as another language spells it in Latin letters
            if latin and latin != text:
                names.append(latin)
        born = identity.find("day-month-year")
        if born is not None and "Date of birth" not in details and born.get("year"):
            day, month = born.get("day"), born.get("month")
            details["Date of birth"] = (f"{born.get('year')}-{int(month):02d}-{int(day):02d}" if day and month
                                        else born.get("year", ""))  # fmt: skip
        country = identity.findtext("nationality/country")
        if country and "Nationality" not in details:
            details["Nationality"] = country.strip()[:80]
    names = list(dict.fromkeys(n for n in names if n))
    if not names:
        return None
    program = programs.get((node.findtext("sanctions-set-id") or "").strip(), "")
    return Listing("Swiss Sanctions List (SECO)", node.get("ssid", ""), names[0], kind, [program] if program else [],
                   names[1:], details)  # fmt: skip


def _xlsx_rows(data: bytes) -> list[list[str]]:
    """The first sheet of an Excel workbook, as rows of text (read without a spreadsheet library)."""
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(io.BytesIO(data)) as book:
        names = book.namelist()
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            shared.extend(
                "".join(t.text or "" for t in si.iter(f"{{{ns['m']}}}t"))
                for si in SafeXML.fromstring(book.read("xl/sharedStrings.xml")).findall("m:si", ns)
            )
        sheet = "xl/worksheets/sheet1.xml" if "xl/worksheets/sheet1.xml" in names else sorted(
            n for n in names if n.startswith("xl/worksheets/sheet"))[0]  # fmt: skip
        root = SafeXML.fromstring(book.read(sheet))
    rows = []
    for row in root.iter(f"{{{ns['m']}}}row"):
        cells: dict[int, str] = {}
        for cell in row.findall("m:c", ns):
            ref = re.match(r"([A-Z]+)", cell.get("r", "A"))
            col = 0
            for ch in ref.group(1) if ref else "A":
                col = col * 26 + ord(ch) - 64
            kind = cell.get("t")
            if kind == "inlineStr":
                value = "".join(t.text or "" for t in cell.iter(f"{{{ns['m']}}}t"))
            else:
                value = cell.findtext("m:v", default="", namespaces=ns)
                if kind == "s" and value.isdigit() and int(value) < len(shared):
                    value = shared[int(value)]
            cells[col - 1] = value.strip()
        if cells:
            rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
    return rows


def parse_australia(xlsx: bytes) -> list[Listing]:
    """Australia's Consolidated List (DFAT), an Excel workbook: one row per name, aliases under the same number."""
    rows = _xlsx_rows(xlsx)
    header_at = next((i for i, r in enumerate(rows[:10]) if any("name of individual" in c.lower() for c in r)), None)
    if header_at is None:
        raise ValueError("the Australian list has no recognisable header")
    header = [c.lower().strip() for c in rows[header_at]]

    def col(*starts: str) -> int | None:
        return next((i for i, h in enumerate(header) if h.startswith(starts)), None)

    c_ref, c_name, c_type = col("reference"), col("name of individual"), col("type")
    c_name_type, c_dob, c_cit = col("name type"), col("date of birth"), col("citizenship")
    c_committee = col("committees")  # the regime; some older copies only had "Listing Information"
    if c_committee is None:
        c_committee = col("listing information")
    groups: dict[str, Listing] = {}
    for row in rows[header_at + 1 :]:

        def get(i: int | None, current: list[str] = row) -> str:
            return current[i].strip() if i is not None and i < len(current) else ""

        name = get(c_name)
        ref = re.sub(r"[a-z]+$", "", get(c_ref).strip())  # "12a", "12b": aliases of 12
        if not name or not ref:
            continue
        kind_text = get(c_type).lower()
        kind = "person" if "individual" in kind_text else "company" if "entity" in kind_text else "other"
        listing = groups.get(ref)
        if listing is None:
            groups[ref] = listing = Listing("Australia Consolidated List (DFAT)", ref, name, kind,
                                            [p for p in [get(c_committee)[:80]] if p])  # fmt: skip
        elif "primary" in get(c_name_type).lower() and listing.name != name:
            listing.aliases.append(listing.name)
            listing.name = name
        elif name != listing.name and name not in listing.aliases:
            listing.aliases.append(name)
        for label, idx in (("Date of birth", c_dob), ("Nationality", c_cit)):
            if get(idx) and label not in listing.details:
                listing.details[label] = get(idx)[:80]
    return list(groups.values())


# ---------------------------------------------------------------------------- loading
def _install(listings: list[Listing]) -> None:
    index: dict[tuple[str, str], set[int]] = defaultdict(set)
    for i, listing in enumerate(listings):
        kind = "person" if listing.kind == "person" else "company"
        for name in [listing.name, *listing.aliases]:
            for key in blocking_keys(name, kind=kind):
                index[(kind, key)].add(i)
    _state.listings, _state.index = listings, dict(index)


async def load(http: Any) -> None:
    """Load every configured list (each on its own: one failing never stops the others). Never raises."""
    settings = get_settings()
    async with _lock():
        if _state.loaded_at and time.monotonic() - _state.loaded_at < TTL:
            return
        folder = Path(settings.sanctions_file) if settings.sanctions_file else None
        jobs = {
            "US OFAC SDN": (settings.sanctions_sdn_url, ("sdn.csv", "alt.csv")),
            "UK Sanctions List": (settings.uk_sanctions_url, ("UK-Sanctions-List.csv",)),
            "UN Consolidated List": (settings.un_sanctions_url, ("consolidated.xml",)),
            "EU Consolidated List": (settings.eu_sanctions_url, ("eu-sanctions.xml",)),
            "Canada Consolidated Autonomous Sanctions List": (settings.canada_sanctions_url, ("sema-lmes.xml",)),
            "Swiss Sanctions List (SECO)": (settings.swiss_sanctions_url, ("swiss-sanctions.xml",)),
            "Australia Consolidated List (DFAT)": (
                settings.australia_sanctions_url,
                ("regulation8_consolidated.xlsx",),
            ),
        }
        listings: list[Listing] = []
        status: dict[str, Any] = {}
        for source, (url, files) in jobs.items():
            if not url and not folder:
                status[source] = {"status": "off"}
                continue
            if folder is not None and not (folder / files[0]).exists():
                status[source] = {"status": "off", "note": f"no saved copy ({files[0]}) in the folder"}
                continue
            try:
                raw = await _read(http, folder, files, url, settings.sanctions_alt_url)
                parsed = await asyncio.to_thread(_parse, source, raw)
                listings += parsed
                status[source] = {"status": "ok", "listings": len(parsed)}
            except Exception as exc:  # noqa: BLE001 - reported per list; screening continues with the others
                status[source] = {"status": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:120]}"}
                logger.warning("Sanctions list %s unavailable: %s", source, status[source]["error"])
        _install(listings)
        _state.sources = status
        failed = any(s["status"] == "unavailable" for s in status.values())
        _state.loaded_at = time.monotonic() - (TTL - 900 if failed else 0)  # retry a failed list sooner


def _parse(source: str, raw: list[bytes]) -> list[Listing]:
    if source == "US OFAC SDN":
        return parse_ofac(raw[0].decode("latin-1"), raw[1].decode("latin-1") if len(raw) > 1 else "")
    if source == "UK Sanctions List":
        return parse_uk(raw[0].decode("utf-8-sig", errors="replace"))
    parser = {"EU Consolidated List": parse_eu, "Canada Consolidated Autonomous Sanctions List": parse_canada,
              "Swiss Sanctions List (SECO)": parse_swiss, "Australia Consolidated List (DFAT)": parse_australia}  # fmt: skip
    return parser.get(source, parse_un)(raw[0])


async def _read(http: Any, folder: Path | None, files: tuple[str, ...], url: str, alt_url: str) -> list[bytes]:
    if folder is not None:
        out = []
        for name in files:
            path = folder / name
            if path.exists():
                out.append(await asyncio.to_thread(path.read_bytes))
            elif name == files[0]:
                raise FileNotFoundError(str(path))
        return out
    out = [await _download(http, url)]
    if files[0] == "sdn.csv" and alt_url:
        out.append(await _download(http, alt_url))
    return out


async def _download(http: Any, url: str) -> bytes:
    async with http.get(url, headers={"Accept": "*/*"}) as resp:
        if resp.status != 200:
            raise ValueError(f"HTTP {resp.status}")
        body = await resp.content.read(MAX_FILE + 1)
    if len(body) > MAX_FILE:
        raise ValueError("the file is too large")
    return bytes(body)


# ---------------------------------------------------------------------------- screening
def screen(name: str, *, kind: str, threshold: float = THRESHOLD, limit: int = 5) -> list[dict[str, Any]]:
    """Listed people (or companies) whose name or an alias resembles ``name``, best first."""
    key_kind = "person" if kind == "person" else "company"
    candidates: set[int] = set()
    for key in blocking_keys(name, kind=key_kind):
        candidates |= _state.index.get((key_kind, key), set())
    results = []
    common = commonness(name) if key_kind == "person" else ""
    for i in candidates:
        listing = _state.listings[i]
        if (listing.kind == "person") != (key_kind == "person"):
            continue
        best_name, best = listing.name, 0.0
        for candidate in [listing.name, *listing.aliases]:
            score = similarity(name, candidate, kind=key_kind)
            if score > best:
                best_name, best = candidate, score
        if best >= threshold:
            results.append({**listing.public(), "matched_name": best_name, "score": best, "common_name": common})
    results.sort(key=lambda r: -r["score"])
    return results[:limit]


def status() -> dict[str, Any]:
    sources = {
        name: {**about, **_state.sources.get(name, {"status": "not loaded yet"})} for name, about in LISTS.items()
    }
    return {"listings": len(_state.listings), "sources": sources}


def reset() -> None:
    global _state
    _state = _State()
