"""Local copies of open registers (1.218.0): bulk files imported on a schedule, compared at each refresh.

Company lookups used to go to each register's API one at a time: rate-limited, slow, and gone when the API is
down. The registers also publish everything as free bulk files. Argus imports them into its own database:

* **GLEIF** (``gleif``): every LEI record, and the parent links between them (``gleif_parents``). CC0.
* **Companies House** (``companies_house``): every live UK company. Open Government Licence v3.0.
* **Companies House PSC** (``companies_house_psc``): the people and companies with significant control of
  them. Open Government Licence v3.0. Separate, because it is large (about 15 million records).
* **SEC EDGAR** (``sec``): the list of US-listed companies with their CIK, tickers and exchange. Public domain.
* **GeoNames** (``geonames``, 1.219.0): towns and their names in other languages, for
  :mod:`argus.intel.gazetteer`. CC BY 4.0. Only ever imported from files the operator saved: GeoNames' robots.txt
  asks robots not to fetch its downloads.
* **Name frequencies** (``names``, 1.224.0): how many people share a surname (US Census Bureau, 2010) and a first
  name (US Social Security Administration), for :mod:`argus.intel.name_frequency`. Public domain. The first-name
  file is only ever imported from a saved copy: ssa.gov refuses automated requests.

Each import is compared with the last: records added, changed (with the fields before and after) and removed
are kept as changes, so "when did this company's registered office move?" has an answer. A file with far fewer
records than the last one is refused rather than taken to mean that most companies vanished.

Modules use the copies through :mod:`argus.collect.local` and fall back to the live API.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import logging
import re
import tempfile
import zipfile
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp
from sqlalchemy import delete, func, insert, select, update

from argus import __version__
from argus.intel import gazetteer
from argus.intel.gazetteer import place_key
from argus.intel.names import company_tokens, person_tokens
from argus.storage.db import Database, RegisterChangeRow, RegisterImportRow, RegisterRecordRow

logger = logging.getLogger("argus.registers")

BATCH = 2000
MIN_SHARE = 0.5  # an import with fewer than half the records of the last one is refused, not applied
FAIL_BACKOFF = timedelta(hours=6)
POLL_SECONDS = 3600
READY_TTL = 300.0  # seconds between re-reading which copies are loaded (other processes import them)
CHUNK = 1 << 20

REGISTERS: dict[str, dict[str, str]] = {
    "gleif": {"title": "GLEIF LEI records", "publisher": "Global Legal Entity Identifier Foundation",
              "licence": "CC0 1.0", "url": "https://www.gleif.org/en/lei-data/gleif-golden-copy", "setting": "gleif"},
    "gleif_parents": {"title": "GLEIF parent links", "publisher": "Global Legal Entity Identifier Foundation",
                      "licence": "CC0 1.0", "url": "https://www.gleif.org/en/lei-data/gleif-golden-copy",
                      "setting": "gleif"},
    "companies_house": {"title": "Companies House companies", "publisher": "Companies House",
                        "licence": "Open Government Licence v3.0",
                        "url": "https://download.companieshouse.gov.uk/en_output.html", "setting": "companies_house"},
    "companies_house_psc": {"title": "Companies House people with significant control", "publisher": "Companies House",
                            "licence": "Open Government Licence v3.0",
                            "url": "https://download.companieshouse.gov.uk/en_pscdata.html", "setting": "psc"},
    "sec": {"title": "SEC EDGAR company list", "publisher": "US Securities and Exchange Commission",
            "licence": "Public domain", "url": "https://www.sec.gov/search-filings/edgar-search-assistance/accessing-edgar-data",
            "setting": "sec"},
    "geonames": {"title": "GeoNames places", "publisher": "GeoNames", "licence": "CC BY 4.0",
                 "url": "https://www.geonames.org/", "setting": "geonames"},
    "geonames_names": {"title": "GeoNames place names in other languages", "publisher": "GeoNames",
                       "licence": "CC BY 4.0", "url": "https://www.geonames.org/", "setting": "geonames"},
    "census_surnames": {"title": "US surnames (2010 Census)", "publisher": "US Census Bureau",
                        "licence": "Public domain",
                        "url": "https://www.census.gov/topics/population/genealogy/data/2010_surnames.html",
                        "setting": "names"},
    "ssa_names": {"title": "US first names (Social Security card applications)",
                  "publisher": "US Social Security Administration", "licence": "Public domain",
                  "url": "https://www.ssa.gov/oact/babynames/limits.html", "setting": "names"},
}  # fmt: skip
SETTING_NAMES = {"gleif", "companies_house", "psc", "sec", "geonames", "names"}
PLACES = ("geonames", "geonames_names")
NAMES = ("census_surnames", "ssa_names")  # 1.224.0: how many people share a name, for scoring v2
# Never downloaded: GeoNames' robots.txt asks robots not to fetch its downloads, so the operator saves the files.
FOLDER_ONLY = {
    "geonames": "GeoNames asks robots not to fetch its downloads: save cities1000.zip (or cities500, cities5000, "
                "cities15000) and admin1CodesASCII.txt from https://download.geonames.org/export/dump/ into "
                "the folder in ARGUS_GEONAMES_FILES",
}  # fmt: skip
FOLDER_ONLY["geonames_names"] = FOLDER_ONLY["geonames"]
# ssa.gov refuses automated requests (even for its robots.txt): the operator saves the national file.
FOLDER_ONLY["ssa_names"] = ("ssa.gov refuses automated requests: save the national data file (names.zip) from "
                            "https://www.ssa.gov/oact/babynames/limits.html into the folder in ARGUS_NAME_FILES")  # fmt: skip


@dataclass
class Rec:
    record_id: str
    name: str
    data: dict[str, Any]
    link_id: str = ""
    person: bool = False  # the name is a person's (PSC), keyed as one
    place: bool = False  # the name is a place's: every word counts ("The Hague", "Sankt Gallen")


def name_key(name: str, *, person: bool = False, place: bool = False) -> str:
    if place:
        return place_key(name)
    return " ".join(person_tokens(name) if person else company_tokens(name))[:200]


def _key(rec: Rec) -> str:
    return name_key(rec.name, person=rec.person, place=rec.place) if rec.name else ""


def _digest(rec: Rec) -> str:
    raw = json.dumps([rec.name, rec.link_id, rec.data], sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.md5(raw.encode(), usedforsecurity=False).hexdigest()


def _dmy(text: str) -> str:
    """Companies House writes dates as dd/mm/yyyy."""
    m = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4})", text.strip())
    return f"{m[3]}-{m[2]}-{m[1]}" if m else text.strip()


def _clean(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v not in ("", None, [], {})}


def _members(paths: list[Path], suffixes: tuple[str, ...]) -> Iterator[io.TextIOWrapper]:
    """Each text file inside the zip files (or the files themselves), in name order."""
    for path in sorted(paths):
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as book:
                for info in sorted(book.infolist(), key=lambda i: i.filename):
                    if info.filename.lower().endswith(suffixes):
                        with book.open(info) as raw:
                            yield io.TextIOWrapper(raw, encoding="utf-8-sig", newline="", errors="replace")
        else:
            with path.open("rb") as raw:
                yield io.TextIOWrapper(raw, encoding="utf-8-sig", newline="", errors="replace")


def _csv(paths: list[Path]) -> Iterator[dict[str, str]]:
    csv.field_size_limit(10 * 1024 * 1024)
    for text in _members(paths, (".csv",)):
        reader = csv.reader(text)
        header = [h.strip() for h in next(reader, [])]
        for row in reader:
            yield dict(zip(header, row, strict=False))


# ---------------------------------------------------------------------------- parsers
def parse_companies_house(paths: list[Path]) -> Iterator[Rec]:
    """BasicCompanyDataAsOneFile (or its parts): one row per live company."""
    for row in _csv(paths):
        number = row.get("CompanyNumber", "").strip()
        name = row.get("CompanyName", "").strip()
        if not number or not name:
            continue
        address = ", ".join(p for p in (row.get(f"RegAddress.{k}", "").strip() for k in
                            ("CareOf", "POBox", "AddressLine1", "AddressLine2", "PostTown", "County", "Country",
                             "PostCode")) if p)  # fmt: skip
        previous = [
            {
                "name": row.get(f"PreviousName_{i}.CompanyName", "").strip(),
                "until": _dmy(row.get(f"PreviousName_{i}.CONDATE", "")),
            }
            for i in range(1, 11)
            if row.get(f"PreviousName_{i}.CompanyName", "").strip()
        ]
        yield Rec(number, name, _clean({
            "company_number": number, "company_name": name, "status": row.get("CompanyStatus", "").strip(),
            "category": row.get("CompanyCategory", "").strip(), "address": address,
            "postcode": row.get("RegAddress.PostCode", "").strip(),
            "country_of_origin": row.get("CountryOfOrigin", "").strip(),
            "incorporated": _dmy(row.get("IncorporationDate", "")), "dissolved": _dmy(row.get("DissolutionDate", "")),
            "sic": [s.strip() for s in (row.get(f"SICCode.SicText_{i}", "") for i in range(1, 5)) if s.strip()],
            "accounts": row.get("Accounts.AccountCategory", "").strip(),
            "accounts_made_up_to": _dmy(row.get("Accounts.LastMadeUpDate", "")),
            "confirmation_made_up_to": _dmy(row.get("ConfStmtLastMadeUpDate", "")),
            "previous_names": previous,
        }))  # fmt: skip


PSC_KINDS = ("individual", "corporate-entity", "legal-person")


def _psc_address(a: dict[str, Any]) -> str:
    keys = ("care_of", "premises", "address_line_1", "address_line_2", "locality", "region", "postal_code", "country")
    return ", ".join(str(a[k]).strip() for k in keys if a.get(k))


def parse_psc(paths: list[Path]) -> Iterator[Rec]:
    """The PSC snapshot: one JSON object per line, ``{"company_number": ..., "data": {...}}``."""
    for text in _members(paths, (".txt", ".json", ".jsonl")):
        for line in text:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            company, data = str(item.get("company_number") or ""), item.get("data") or {}
            kind = str(data.get("kind") or "")
            if not company or not kind.startswith(PSC_KINDS) or not data.get("name"):
                continue  # statements ("no PSC"), exemptions, super-secure entries and the totals line
            self_link = str((data.get("links") or {}).get("self") or "")
            record_id = self_link.rsplit("/", 1)[-1] or hashlib.md5(line.encode(), usedforsecurity=False).hexdigest()
            born = data.get("date_of_birth") or {}
            ident = data.get("identification") or {}
            person = kind.startswith("individual")
            yield Rec(f"{company}/{record_id}"[:100], str(data["name"]).strip(), _clean({
                "company_number": company, "kind": kind.replace("-person-with-significant-control", ""),
                "born": f"{born['year']:04d}-{born['month']:02d}" if born.get("year") and born.get("month") else "",
                "nationality": data.get("nationality"), "country_of_residence": data.get("country_of_residence"),
                "address": _psc_address(data.get("address") or {}),
                "natures_of_control": data.get("natures_of_control") or [],
                "notified_on": data.get("notified_on"), "ceased_on": data.get("ceased_on"),
                "registration_number": ident.get("registration_number"), "legal_form": ident.get("legal_form"),
                "country_registered": ident.get("country_registered") or ident.get("place_registered"),
            }), link_id=company, person=person)  # fmt: skip


def _lei_address(row: dict[str, str], which: str) -> str:
    base = f"Entity.{which}Address."
    parts = [row.get(base + "FirstAddressLine", ""), *(row.get(f"{base}AdditionalAddressLine.{i}", "") for i in (1, 2, 3)),
             row.get(base + "City", ""), row.get(base + "PostalCode", ""), row.get(base + "Country", "")]  # fmt: skip
    return ", ".join(p.strip() for p in parts if p and p.strip())


def parse_gleif(paths: list[Path]) -> Iterator[Rec]:
    """The LEI-CDF golden copy (CSV): one row per LEI."""
    for row in _csv(paths):
        lei, name = row.get("LEI", "").strip(), row.get("Entity.LegalName", "").strip()
        if len(lei) != 20 or not name:
            continue
        others = [row.get(f"Entity.OtherEntityNames.OtherEntityName.{i}", "").strip() for i in range(1, 6)]
        yield Rec(lei, name, _clean({
            "lei": lei, "legal_name": name, "other_names": [o for o in others if o],
            "jurisdiction": row.get("Entity.LegalJurisdiction", "").strip(),
            "entity_status": row.get("Entity.EntityStatus", "").strip(),
            "category": row.get("Entity.EntityCategory", "").strip(),
            "legal_form": row.get("Entity.LegalForm.OtherLegalForm", "").strip()
            or row.get("Entity.LegalForm.EntityLegalFormCode", "").strip(),
            "registered_as": row.get("Entity.RegistrationAuthority.RegistrationAuthorityEntityID", "").strip(),
            "registered_address": _lei_address(row, "Legal"), "head_office": _lei_address(row, "Headquarters"),
            "created": row.get("Entity.EntityCreationDate", "")[:10],
            "lei_status": row.get("Registration.RegistrationStatus", "").strip(),
        }))  # fmt: skip


PARENT_TYPES = {"IS_DIRECTLY_CONSOLIDATED_BY": "direct-parent", "IS_ULTIMATELY_CONSOLIDATED_BY": "ultimate-parent",
                "IS_INTERNATIONAL_BRANCH_OF": "branch-of", "IS_FUND-MANAGED_BY": "fund-managed-by",
                "IS_SUBFUND_OF": "subfund-of", "IS_FEEDER_TO": "feeder-to"}  # fmt: skip


def parse_gleif_parents(paths: list[Path]) -> Iterator[Rec]:
    """GLEIF relationship records (CSV): child LEI → parent LEI, and how."""
    for row in _csv(paths):
        child, parent = (
            row.get("Relationship.StartNode.NodeID", "").strip(),
            row.get("Relationship.EndNode.NodeID", "").strip(),
        )
        kind = PARENT_TYPES.get(row.get("Relationship.RelationshipType", "").strip())
        if not kind or len(child) != 20 or len(parent) != 20:
            continue
        yield Rec(f"{child}>{parent}>{kind}", "", _clean({
            "child": child, "parent": parent, "relation": kind,
            "status": row.get("Relationship.RelationshipStatus", "").strip(),
            "since": row.get("Relationship.Period.1.startDate", "")[:10],
        }), link_id=child)  # fmt: skip


def parse_sec(paths: list[Path]) -> Iterator[Rec]:
    """company_tickers_exchange.json (``{"fields": [...], "data": [[cik, name, ticker, exchange]]}``) or
    company_tickers.json (``{"0": {"cik_str": ..., "ticker": ..., "title": ...}}``)."""
    companies: dict[str, dict[str, Any]] = {}
    for path in sorted(paths):
        document = json.loads(path.read_bytes())
        if isinstance(document, dict) and isinstance(document.get("data"), list):
            fields = [str(f) for f in document.get("fields") or []]
            rows = [dict(zip(fields, r, strict=False)) for r in document["data"] if isinstance(r, list)]
        elif isinstance(document, dict):
            rows = [{"cik": v.get("cik_str"), "name": v.get("title"), "ticker": v.get("ticker")}
                    for v in document.values() if isinstance(v, dict)]  # fmt: skip
        else:
            raise ValueError("not an SEC company list")
        for row in rows:
            try:
                cik = f"{int(row.get('cik') or 0):010d}"
            except (TypeError, ValueError):
                continue
            if cik == "0000000000" or not row.get("name"):
                continue
            company = companies.setdefault(
                cik, {"cik": cik, "name": str(row["name"]).strip(), "tickers": [], "exchanges": []}
            )
            for key, value in (("tickers", row.get("ticker")), ("exchanges", row.get("exchange"))):
                if value and value not in company[key]:
                    company[key].append(value)
    for cik, company in companies.items():
        yield Rec(cik, company["name"], _clean(company))


MAX_ALIASES = 40  # other names kept per place (London has hundreds, mostly in scripts nobody searches)


def _geonames_rows(paths: list[Path]) -> tuple[dict[str, str], Iterator[list[str]]]:
    """The region names (admin1CodesASCII.txt) and the rows of the cities files (tab-separated, no header)."""
    regions: dict[str, str] = {}
    for path in paths:
        if path.name.lower().startswith("admin1"):
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                cols = line.split("\t")
                if len(cols) >= 2 and "." in cols[0]:
                    regions[cols[0]] = cols[1].strip()

    def rows() -> Iterator[list[str]]:
        cities = [p for p in paths if not p.name.lower().startswith(("admin1", "readme"))]
        for text in _members(cities, (".txt",)):
            for line in text:
                cols = line.rstrip("\r\n").split("\t")
                if len(cols) >= 15 and cols[0].isdigit() and cols[6] == "P":  # populated places only
                    yield cols

    return regions, rows()


def _place(cols: list[str], regions: dict[str, str]) -> dict[str, Any]:
    country, admin1 = cols[8].strip().upper(), cols[10].strip()
    try:
        population = int(cols[14] or 0)
    except ValueError:
        population = 0
    lat: float | None
    lon: float | None
    try:
        lat, lon = round(float(cols[4]), 4), round(float(cols[5]), 4)
    except ValueError:
        lat = lon = None
    return _clean({"ascii": cols[2].strip(), "country": country, "admin1": admin1,
                   "region": regions.get(f"{country}.{admin1}", ""), "population": population, "lat": lat,
                   "lon": lon, "feature": cols[7].strip(), "timezone": cols[17].strip() if len(cols) > 17 else ""})  # fmt: skip


def parse_geonames(paths: list[Path]) -> Iterator[Rec]:
    """cities1000.txt and friends (the GeoNames table, tab-separated) with admin1CodesASCII.txt for region names."""
    regions, rows = _geonames_rows(paths)
    for cols in rows:
        if cols[1].strip():
            yield Rec(cols[0], cols[1].strip(), _place(cols, regions), place=True)


def parse_geonames_names(paths: list[Path]) -> Iterator[Rec]:
    """Each place's other names ("München", "Monaco di Baviera", "Munich"), linked to the place, with enough of it
    (country, region, population) to choose between towns of the same name without a second lookup."""
    regions, rows = _geonames_rows(paths)
    for cols in rows:
        own = {place_key(cols[1]), place_key(cols[2])}
        place = _place(cols, regions)
        summary: dict[str, Any] = {k: place[k] for k in ("country", "admin1", "region", "population") if k in place}
        seen: set[str] = set()
        for alias in cols[3].split(","):
            alias = alias.strip()
            key = place_key(alias)
            if len(key) < 2 or key in own or key in seen or (alias.isupper() and len(alias) <= 4):
                continue  # its own name, a repeat, or a code (LON, NYC): not a name people write
            seen.add(key)
            digest = hashlib.md5(key.encode(), usedforsecurity=False).hexdigest()[:12]
            yield Rec(f"{cols[0]}/{digest}", alias[:200], {"place": cols[0], **summary}, link_id=cols[0], place=True)
            if len(seen) >= MAX_ALIASES:
                break


def _named_members(paths: list[Path], pattern: str) -> Iterator[tuple[str, io.TextIOWrapper]]:
    """(file name, text) for each file whose name matches ``pattern``, inside zip files or saved loose."""
    wanted = re.compile(pattern, re.IGNORECASE)
    for path in sorted(paths):
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as book:
                for info in sorted(book.infolist(), key=lambda i: i.filename):
                    base = info.filename.rsplit("/", 1)[-1]
                    if wanted.fullmatch(base):
                        with book.open(info) as raw:
                            yield base, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="", errors="replace")
        elif wanted.fullmatch(path.name):
            with path.open("rb") as raw:
                yield path.name, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="", errors="replace")


def parse_census_surnames(paths: list[Path]) -> Iterator[Rec]:
    """Names_2010Census.csv: every surname at least 100 people gave in the 2010 Census, with how many did."""
    for _, text in _named_members(paths, r"names_\d{4}census\.csv"):
        for row in csv.DictReader(text):
            name, count = (row.get("name") or "").strip(), (row.get("count") or "").strip()
            if not name or not count.isdigit() or name.upper() == "ALL OTHER NAMES":
                continue
            per = (row.get("prop100k") or "").strip()
            yield Rec(name.lower(), name.title(), _clean({"count": int(count), "rank": int(row.get("rank") or 0),
                                                         "per_100k": float(per) if per else None}), person=True)  # fmt: skip


def parse_ssa_names(paths: list[Path]) -> Iterator[Rec]:
    """The national file's yobYYYY.txt ("Mary,F,7065"): each first name given to at least 5 babies of one sex in
    a year, summed over every year, with the first and last year it was given."""
    totals: dict[str, dict[str, Any]] = {}
    for base, text in _named_members(paths, r"yob\d{4}\.txt"):
        year = int(base[3:7])
        for row in csv.reader(text):
            if len(row) < 3 or not row[2].strip().isdigit():
                continue
            name, sex, count = row[0].strip(), row[1].strip().upper(), int(row[2])
            if not name:
                continue
            entry = totals.setdefault(name.lower(), {"name": name, "count": 0, "female": 0, "male": 0,
                                                     "from": year, "to": year})  # fmt: skip
            entry["count"] += count
            entry["female" if sex == "F" else "male"] += count
            entry["from"], entry["to"] = min(entry["from"], year), max(entry["to"], year)
    for key in sorted(totals):
        entry = totals[key]
        yield Rec(key, entry.pop("name"), entry, person=True)


PARSERS: dict[str, Callable[[list[Path]], Iterator[Rec]]] = {
    "gleif": parse_gleif, "gleif_parents": parse_gleif_parents, "companies_house": parse_companies_house,
    "companies_house_psc": parse_psc, "sec": parse_sec, "geonames": parse_geonames,
    "geonames_names": parse_geonames_names, "census_surnames": parse_census_surnames, "ssa_names": parse_ssa_names,
}  # fmt: skip
# Saved copies in ARGUS_REGISTER_FILES, by register.
SAVED = {
    "gleif": ("*lei2*.csv.zip", "*lei2*.csv"),
    "gleif_parents": ("*-rr-*.csv.zip", "*-rr-*.csv"),
    "companies_house": ("BasicCompanyData*.zip", "BasicCompanyData*.csv"),
    "companies_house_psc": ("persons-with-significant-control-snapshot-*.zip", "psc-snapshot-*.zip"),
    "sec": ("company_tickers*.json",),
    "geonames": ("cities*.zip", "cities*.txt", "admin1CodesASCII.txt"),
    "geonames_names": ("cities*.zip", "cities*.txt", "admin1CodesASCII.txt"),
    # Both publishers call their file names.zip: each parser reads only its own files inside.
    "census_surnames": ("Names_*Census.csv", "*urnames*.zip", "names.zip"),
    "ssa_names": ("yob*.txt", "names.zip", "*babynames*.zip"),
}


def _take(records: Iterator[Rec], n: int) -> list[Rec]:
    out: list[Rec] = []
    for rec in records:
        out.append(rec)
        if len(out) >= n:
            break
    return out


def _diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    def short(v: Any) -> Any:
        return v[:200] if isinstance(v, str) else v if not isinstance(v, list) else v[:20]

    keys = sorted(set(before) | set(after))
    return {k: [short(before.get(k)), short(after.get(k))] for k in keys if before.get(k) != after.get(k)}


class RefusedImport(Exception):
    """The file was read but not applied (too few records)."""


# ---------------------------------------------------------------------------- the store
class RegisterStore:
    def __init__(self, db: Database, settings: Any, *, http_factory: Callable[[], Any] | None = None,
                 clock: Callable[[], datetime] | None = None):  # fmt: skip
        self.db = db
        self.settings = settings
        self.http_factory = http_factory or self._client
        self.clock = clock or (lambda: datetime.now(UTC))
        wanted = {w.strip().lower() for w in (settings.registers or "").split(",") if w.strip()}
        self.enabled = [r for r, about in REGISTERS.items() if about["setting"] in wanted]
        self._ready: dict[str, dict[str, Any]] = {}
        self._ready_at = 0.0
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ what is loaded
    async def refresh_ready(self) -> None:
        async with self.db.session() as s:
            latest = (
                select(RegisterImportRow.register, func.max(RegisterImportRow.id).label("id"))
                .where(RegisterImportRow.status.in_(("ok", "unchanged")))
                .group_by(RegisterImportRow.register)
                .subquery()
            )
            rows = (
                await s.execute(select(RegisterImportRow).join(latest, RegisterImportRow.id == latest.c.id))
            ).scalars()
            self._ready = {r.register: {"version": r.version, "at": r.finished_at} for r in rows}
        self._ready_at = asyncio.get_running_loop().time()

    def is_ready(self, register: str) -> bool:
        return register in self.enabled and register in self._ready

    async def _fresh(self) -> None:
        if asyncio.get_running_loop().time() - self._ready_at > READY_TTL:
            await self.refresh_ready()

    def _public(self, row: RegisterRecordRow) -> dict[str, Any]:
        about = REGISTERS.get(row.register, {})
        as_of = self._ready.get(row.register, {}).get("version", "")
        return {"register": row.register, "record_id": row.record_id, "name": row.name, "link_id": row.link_id,
                "data": row.data, "first_seen": row.first_seen.isoformat(), "changed_at": row.changed_at.isoformat(),
                "removed_at": row.removed_at.isoformat() if row.removed_at else None,
                "publisher": about.get("publisher", ""), "licence": about.get("licence", ""), "as_of": as_of}  # fmt: skip

    async def find(self, register: str, *, name: str | None = None, record_id: str | None = None,
                   limit: int = 5, removed: bool = False) -> list[dict[str, Any]]:  # fmt: skip
        """Records by id, or by name (any case, accents and legal form: "Acme Ltd" finds "ACME LIMITED")."""
        await self._fresh()
        query = select(RegisterRecordRow).where(RegisterRecordRow.register == register)
        if record_id:
            query = query.where(RegisterRecordRow.record_id == record_id.strip())
        elif name:
            key = name_key(name, person=register == "companies_house_psc", place=register in PLACES)
            if not key:
                return []
            query = query.where(RegisterRecordRow.name_key == key)
        else:
            return []
        if not removed:
            query = query.where(RegisterRecordRow.removed_at.is_(None))
        async with self.db.session() as s:
            rows = (await s.execute(query.limit(max(1, min(limit, 100))))).scalars().all()
        return [self._public(r) for r in rows]

    async def linked(self, register: str, link_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """Records hanging off ``link_id``: a company's PSCs, or an LEI's parent links."""
        await self._fresh()
        async with self.db.session() as s:
            rows = (await s.execute(
                select(RegisterRecordRow).where(RegisterRecordRow.register == register,
                                                RegisterRecordRow.link_id == link_id,
                                                RegisterRecordRow.removed_at.is_(None))
                .order_by(RegisterRecordRow.record_id).limit(max(1, min(limit, 500)))
            )).scalars().all()  # fmt: skip
        return [self._public(r) for r in rows]

    async def changes(self, *, register: str | None = None, record_id: str | None = None,
                      since: datetime | None = None, limit: int = 100) -> list[dict[str, Any]]:  # fmt: skip
        query = select(RegisterChangeRow)
        if register:
            query = query.where(RegisterChangeRow.register == register)
        if record_id:
            query = query.where((RegisterChangeRow.record_id == record_id) | (RegisterChangeRow.link_id == record_id))
        if since:
            query = query.where(RegisterChangeRow.at >= since)
        async with self.db.session() as s:
            rows = (await s.execute(
                query.order_by(RegisterChangeRow.at.desc(), RegisterChangeRow.id.desc()).limit(max(1, min(limit, 1000)))
            )).scalars().all()  # fmt: skip
        return [{"register": r.register, "record_id": r.record_id, "link_id": r.link_id, "kind": r.kind,
                 "fields": r.fields, "at": r.at.isoformat()} for r in rows]  # fmt: skip

    async def status(self) -> list[dict[str, Any]]:
        await self.refresh_ready()
        out = []
        async with self.db.session() as s:
            counts = dict((await s.execute(
                select(RegisterRecordRow.register, func.count()).where(RegisterRecordRow.removed_at.is_(None))
                .group_by(RegisterRecordRow.register)
            )).all())  # fmt: skip
            for register, about in REGISTERS.items():
                last = (await s.execute(
                    select(RegisterImportRow).where(RegisterImportRow.register == register)
                    .order_by(RegisterImportRow.id.desc()).limit(1)
                )).scalar_one_or_none()  # fmt: skip
                out.append({
                    "register": register, "title": about["title"], "publisher": about["publisher"],
                    "licence": about["licence"], "url": about["url"], "enabled": register in self.enabled,
                    "loaded": register in self._ready, "as_of": self._ready.get(register, {}).get("version", ""),
                    "records": int(counts.get(register, 0)),
                    "last_import": None if last is None else {
                        "status": last.status, "version": last.version, "records": last.records, "added": last.added,
                        "changed": last.changed, "removed": last.removed, "error": last.error,
                        "started_at": last.started_at.isoformat(),
                        "finished_at": last.finished_at.isoformat() if last.finished_at else None},
                })  # fmt: skip
        return out

    # ------------------------------------------------------------------ importing
    async def import_records(
        self, register: str, records: Iterator[Rec], *, version: str, source: str
    ) -> dict[str, Any]:
        """Apply one full file: add, change, restore and (if the file is complete enough) remove records."""
        now = self.clock()
        async with self.db.session() as s:
            imp = RegisterImportRow(register=register, version=version[:200], source=source[:500], status="running",
                                    started_at=now)  # fmt: skip
            s.add(imp)
            await s.commit()
            import_id = imp.id
            live = int((await s.execute(select(func.count()).select_from(RegisterRecordRow).where(
                RegisterRecordRow.register == register, RegisterRecordRow.removed_at.is_(None))
            )).scalar_one())  # fmt: skip
        baseline = live == 0  # the first import: everything is new, so nothing is recorded as a change
        counts = {"records": 0, "added": 0, "changed": 0, "removed": 0}
        try:
            while True:
                batch = await asyncio.to_thread(_take, records, BATCH)
                if not batch:
                    break
                await self._apply(register, batch, import_id, baseline, counts)
            if live and counts["records"] < live * MIN_SHARE:
                raise RefusedImport(f"the file had {counts['records']:,} records against {live:,} last time: "
                                    "not applied as removals; the copy keeps the last good import")  # fmt: skip
            counts["removed"] = await self._remove(register, import_id, baseline)
        except Exception as exc:
            await self._finish(import_id, "failed", counts, str(exc) or type(exc).__name__)
            raise
        await self._finish(import_id, "ok", counts, "")
        self._ready[register] = {"version": version, "at": self.clock()}
        if register in PLACES:
            gazetteer.forget()
        logger.info("Register %s imported (%s): %s", register, version, counts)
        return {"import_id": import_id, **counts}

    async def _apply(self, register: str, batch: list[Rec], import_id: int, baseline: bool,
                     counts: dict[str, int]) -> None:  # fmt: skip
        now = self.clock()
        unique = {r.record_id: r for r in batch}
        counts["records"] += len(unique)
        async with self.db.session() as s:
            existing = {
                row.record_id: row
                for row in (await s.execute(
                    select(RegisterRecordRow.record_id, RegisterRecordRow.digest, RegisterRecordRow.removed_at,
                           RegisterRecordRow.import_id)
                    .where(RegisterRecordRow.register == register, RegisterRecordRow.record_id.in_(list(unique)))
                )).all()
            }  # fmt: skip
            fresh, same, changed = [], [], []
            for rid, rec in unique.items():
                digest = _digest(rec)
                old = existing.get(rid)
                if old is None:
                    fresh.append((rec, digest))
                elif old.digest == digest and old.removed_at is None:
                    if old.import_id != import_id:
                        same.append(rid)
                else:
                    changed.append((rec, digest, old.removed_at is not None))
            if fresh:
                await s.execute(insert(RegisterRecordRow), [
                    {"register": register, "record_id": rec.record_id, "name": rec.name[:500],
                     "name_key": _key(rec), "link_id": rec.link_id[:100],
                     "data": rec.data, "digest": digest, "import_id": import_id, "first_seen": now, "changed_at": now,
                     "removed_at": None} for rec, digest in fresh])  # fmt: skip
                counts["added"] += len(fresh)
                if not baseline:
                    s.add_all(RegisterChangeRow(register=register, record_id=rec.record_id, link_id=rec.link_id[:100],
                                                kind="added", fields={"name": [None, rec.name]}, import_id=import_id,
                                                at=now) for rec, _ in fresh)  # fmt: skip
            if same:
                await s.execute(update(RegisterRecordRow).where(
                    RegisterRecordRow.register == register, RegisterRecordRow.record_id.in_(same)
                ).values(import_id=import_id))  # fmt: skip
            if changed:
                before = {
                    r.record_id: r
                    for r in (await s.execute(select(RegisterRecordRow).where(
                        RegisterRecordRow.register == register,
                        RegisterRecordRow.record_id.in_([rec.record_id for rec, _, _ in changed]))
                    )).scalars()
                }  # fmt: skip
                for rec, digest, restored in changed:
                    row = before[rec.record_id]
                    fields = _diff({"name": row.name, **row.data}, {"name": rec.name, **rec.data})
                    row.name, row.name_key = rec.name[:500], _key(rec)
                    row.link_id, row.data, row.digest = rec.link_id[:100], rec.data, digest
                    row.import_id, row.changed_at, row.removed_at = import_id, now, None
                    s.add(RegisterChangeRow(register=register, record_id=rec.record_id, link_id=rec.link_id[:100],
                                            kind="restored" if restored else "changed", fields=fields,
                                            import_id=import_id, at=now))  # fmt: skip
                counts["changed"] += len(changed)
            await s.commit()

    async def _remove(self, register: str, import_id: int, baseline: bool) -> int:
        """Records the file no longer had: marked removed (kept, with their history)."""
        removed = 0
        while True:
            now = self.clock()
            async with self.db.session() as s:
                gone = (await s.execute(
                    select(RegisterRecordRow.record_id, RegisterRecordRow.link_id, RegisterRecordRow.name)
                    .where(RegisterRecordRow.register == register, RegisterRecordRow.import_id != import_id,
                           RegisterRecordRow.removed_at.is_(None)).limit(BATCH)
                )).all()  # fmt: skip
                if not gone:
                    return removed
                await s.execute(update(RegisterRecordRow).where(
                    RegisterRecordRow.register == register, RegisterRecordRow.record_id.in_([g.record_id for g in gone])
                ).values(removed_at=now))  # fmt: skip
                if not baseline:
                    s.add_all(RegisterChangeRow(register=register, record_id=g.record_id, link_id=g.link_id, kind="removed",
                                                fields={"name": [g.name, None]}, import_id=import_id, at=now)
                              for g in gone)  # fmt: skip
                await s.commit()
                removed += len(gone)

    async def _finish(self, import_id: int, status: str, counts: dict[str, int], error: str) -> None:
        async with self.db.session() as s:
            await s.execute(update(RegisterImportRow).where(RegisterImportRow.id == import_id).values(
                status=status, error=error[:500], finished_at=self.clock(), **counts))  # fmt: skip
            await s.commit()

    async def _note(self, register: str, status: str, version: str, source: str, error: str = "") -> None:
        now = self.clock()
        async with self.db.session() as s:
            s.add(RegisterImportRow(register=register, version=version[:200], source=source[:500], status=status,
                                    error=error[:500], started_at=now, finished_at=now))  # fmt: skip
            await s.commit()

    # ------------------------------------------------------------------ finding and fetching the files
    @asynccontextmanager
    async def _client(self) -> Any:
        agent = f"Argus-OSINT/{__version__} register import (+https://github.com/alanalbino2008/Argus)"
        async with aiohttp.ClientSession(headers={"User-Agent": agent}, trust_env=True,
                                         timeout=aiohttp.ClientTimeout(total=None, sock_read=300)) as session:  # fmt: skip
            yield session

    async def _text(self, http: Any, url: str, headers: dict[str, str] | None = None) -> str:
        async with http.get(url, headers=headers or {}) as resp:
            if resp.status != 200:
                raise RuntimeError(f"{url} answered {resp.status}")
            return str(await resp.text())

    async def _download(self, http: Any, url: str, dest: Path, headers: dict[str, str] | None = None) -> None:
        limit = int(self.settings.register_max_download_gb) * 1024**3
        size = 0
        async with http.get(url, headers=headers or {}) as resp:
            if resp.status != 200:
                raise RuntimeError(f"{url} answered {resp.status}")
            with dest.open("wb") as out:
                async for chunk in resp.content.iter_chunked(CHUNK):
                    size += len(chunk)
                    if size > limit:
                        raise RuntimeError(f"{url} is larger than ARGUS_REGISTER_MAX_DOWNLOAD_GB")
                    out.write(chunk)

    async def locate(self, http: Any, register: str) -> list[tuple[str, str]]:
        """The file(s) to import now, as (url, version) pairs."""
        s = self.settings
        if register in ("gleif", "gleif_parents"):
            async with http.get(s.gleif_golden_copy_url) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"GLEIF's golden copy list answered {resp.status}")
                data = (await resp.json(content_type=None)).get("data") or {}
            part = data.get("lei2" if register == "gleif" else "rr") or {}
            url = ((part.get("full_file") or {}).get("csv") or {}).get("url")
            if not url:
                raise RuntimeError("GLEIF's golden copy list has no CSV file")
            return [(url, str(part.get("publish_date") or data.get("publish_date") or url))]
        if register in ("companies_house", "companies_house_psc"):
            base = s.companies_house_download_url.rstrip("/")
            page, prefix = (("en_output.html", "BasicCompanyDataAsOneFile-") if register == "companies_house"
                            else ("en_pscdata.html", "persons-with-significant-control-snapshot-"))  # fmt: skip
            listed = await self._text(http, f"{base}/{page}")
            found = sorted(set(re.findall(re.escape(prefix) + r"(\d{4}-\d{2}-\d{2})\.zip", listed)))
            if not found:
                raise RuntimeError(f"no file listed on {base}/{page}")
            return [(f"{base}/{prefix}{found[-1]}.zip", found[-1])]
        if register == "sec":
            return [(s.sec_tickers_url, "")]
        if register == "census_surnames":
            return [
                (s.census_surnames_url, s.census_surnames_url)
            ]  # published once a decade: its address is its version
        raise ValueError(register)

    def _folder(self, register: str) -> str | None:
        if register in PLACES:
            return getattr(self.settings, "geonames_files", None) or self.settings.register_files
        if register in NAMES:
            folder = getattr(self.settings, "name_files", None) or self.settings.register_files
            if register == "census_surnames" and folder and not self._saved_in(folder, register):
                return None  # not saved there: downloaded (the Census Bureau's site allows it)
            return folder
        return self.settings.register_files

    def _saved_in(self, folder: str, register: str) -> bool:
        files = [p for pattern in SAVED[register] for p in Path(folder).glob(pattern) if p.is_file()]
        if register != "census_surnames":
            return bool(files)
        return any(any(True for _ in _named_members([p], r"names_\d{4}census\.csv")) for p in files)

    def _saved(self, register: str) -> list[Path]:
        folder = Path(self._folder(register) or ".")
        found: set[Path] = set()
        for pattern in SAVED[register]:
            found.update(p for p in folder.glob(pattern) if p.is_file())
        return sorted(found)

    async def refresh(self, register: str, *, force: bool = False) -> dict[str, Any]:
        """Fetch and import ``register`` if the publisher has a newer file (or ``force``)."""
        async with self._lock:
            last = await self._last_good(register)
            parser = PARSERS[register]
            folder = self._folder(register)
            if folder:
                paths = self._saved(register)
                if not [p for p in paths if not p.name.lower().startswith("admin1")]:
                    await self._note(register, "failed", "", folder, "no saved copy in the folder")
                    return {"status": "failed", "error": "no saved copy in the folder"}
                version = ", ".join(f"{p.name} ({p.stat().st_size:,} bytes)" for p in paths)
                if last == version and not force:
                    await self._note(register, "unchanged", version, "folder")
                    return {"status": "unchanged"}
                return await self.import_records(register, parser(paths), version=version, source="folder")
            if register in FOLDER_ONLY:
                await self._note(register, "failed", "", "", FOLDER_ONLY[register])
                return {"status": "failed", "error": FOLDER_ONLY[register]}
            if register == "sec" and not self.settings.sec_user_agent:
                await self._note(register, "failed", "", "", "the SEC asks for ARGUS_SEC_USER_AGENT")
                return {"status": "failed", "error": "the SEC asks for ARGUS_SEC_USER_AGENT"}
            headers = {"User-Agent": self.settings.sec_user_agent} if register == "sec" else {}
            with tempfile.TemporaryDirectory(
                prefix="argus-register-", dir=self.settings.register_download_dir or None
            ) as tmp:
                try:
                    async with self.http_factory() as http:
                        files = await self.locate(http, register)
                        version = ", ".join(v for _, v in files)
                        if version and last == version and not force:
                            await self._note(register, "unchanged", version, files[0][0])
                            return {"status": "unchanged"}
                        paths = []
                        for i, (url, _) in enumerate(files):
                            dest = Path(tmp) / (f"{i}-" + url.rsplit("/", 1)[-1].split("?")[0])[:100]
                            await self._download(http, url, dest, headers)
                            paths.append(dest)
                except (TimeoutError, aiohttp.ClientError, OSError, RuntimeError, ValueError) as exc:
                    await self._note(register, "failed", "", REGISTERS[register]["url"], str(exc) or type(exc).__name__)
                    logger.warning("Register %s could not be fetched: %s", register, exc)
                    return {"status": "failed", "error": str(exc)}
                if not version:  # the SEC list has no date: its own digest is the version
                    version = hashlib.sha256(b"".join(p.read_bytes() for p in paths)).hexdigest()[:16]
                    if last == version and not force:
                        await self._note(register, "unchanged", version, files[0][0])
                        return {"status": "unchanged"}
                return await self.import_records(register, parser(paths), version=version, source=files[0][0])

    async def _last_good(self, register: str) -> str | None:
        async with self.db.session() as s:
            return (await s.execute(
                select(RegisterImportRow.version).where(RegisterImportRow.register == register,
                                                        RegisterImportRow.status.in_(("ok", "unchanged")))
                .order_by(RegisterImportRow.id.desc()).limit(1)
            )).scalar_one_or_none()  # fmt: skip

    async def due(self) -> list[str]:
        """Enabled registers whose last good import is older than the refresh interval (failures wait a while)."""
        now = self.clock()
        every = timedelta(days=max(1, int(self.settings.register_refresh_days)))
        out = []
        async with self.db.session() as s:
            for register in self.enabled:
                rows = (await s.execute(
                    select(RegisterImportRow).where(RegisterImportRow.register == register)
                    .order_by(RegisterImportRow.id.desc()).limit(20)
                )).scalars().all()  # fmt: skip
                if any(r.status == "requested" for r in rows[:1]):
                    out.append(register)
                    continue
                good = next((r for r in rows if r.status in ("ok", "unchanged")), None)
                failed = next((r for r in rows if r.status == "failed"), None)
                recent_failure = failed is not None and (good is None or failed.id > good.id) and \
                    now - _aware(failed.started_at) < FAIL_BACKOFF  # fmt: skip
                if recent_failure:
                    continue
                if good is None or now - _aware(good.finished_at or good.started_at) >= every:
                    out.append(register)
        return out

    async def request(self, register: str) -> None:
        """Ask for an import at the next pass, whatever the interval (run by the scheduler, not the caller)."""
        await self._note(register, "requested", "", "requested")

    async def interrupted(self) -> int:
        """Imports a stopped process left running: marked interrupted (the next pass starts them again)."""
        async with self.db.session() as s:
            result = await s.execute(update(RegisterImportRow).where(RegisterImportRow.status == "running").values(
                status="interrupted", finished_at=self.clock(), error="the process stopped during the import"))  # fmt: skip
            await s.commit()
        return int(getattr(result, "rowcount", 0) or 0)

    async def prune(self) -> int:
        keep = timedelta(days=max(1, int(self.settings.register_changes_keep_days)))
        async with self.db.session() as s:
            result = await s.execute(delete(RegisterChangeRow).where(RegisterChangeRow.at < self.clock() - keep))
            await s.commit()
        return int(getattr(result, "rowcount", 0) or 0)

    async def tick(self) -> dict[str, Any]:
        outcome: dict[str, Any] = {}
        for register in await self.due():
            try:
                outcome[register] = await self.refresh(register, force=await self._requested(register))
            except RefusedImport as exc:
                logger.warning("Register %s: %s", register, exc)
                outcome[register] = {"status": "failed", "error": str(exc)}
            except Exception:
                logger.exception("Register %s import failed", register)
                outcome[register] = {"status": "failed"}
        return outcome

    async def _requested(self, register: str) -> bool:
        async with self.db.session() as s:
            last = (await s.execute(
                select(RegisterImportRow.status).where(RegisterImportRow.register == register)
                .order_by(RegisterImportRow.id.desc()).limit(1)
            )).scalar_one_or_none()  # fmt: skip
        return last == "requested"

    async def run_forever(self) -> None:
        await asyncio.sleep(60)  # let the server finish starting
        await self.interrupted()
        pruned_at = None
        while True:
            try:
                await self.tick()
                if pruned_at is None or self.clock() - pruned_at > timedelta(days=1):
                    await self.prune()
                    pruned_at = self.clock()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Register import pass failed")
            await asyncio.sleep(POLL_SECONDS)


def _aware(when: datetime) -> datetime:
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def health(status: list[dict[str, Any]]) -> dict[str, str]:
    """One line for the owner's health checks: are the copies turned on loaded and current?"""
    on = [r for r in status if r["enabled"]]
    failed = [r for r in on if (r["last_import"] or {}).get("status") == "failed"]
    missing = [r for r in on if not r["loaded"]]
    names = ", ".join(r["title"] for r in (failed or missing))
    if failed and missing:
        return {"name": "Register copies", "status": "error", "detail": f"Not loaded: {names}",
                "fix": "See the last import's error under Data sources; it is tried again every few hours"}  # fmt: skip
    if missing:
        return {"name": "Register copies", "status": "warn", "detail": f"Not loaded yet: {names}",
                "fix": "The first import runs within the hour; until then lookups use the registers' APIs"}  # fmt: skip
    if failed:
        return {"name": "Register copies", "status": "warn",
                "detail": f"The last import failed (the previous copy is used): {names}",
                "fix": "See the error under Data sources; it is tried again every few hours"}  # fmt: skip
    return {"name": "Register copies", "status": "ok",
            "detail": ", ".join(f"{r['title']} ({r['records']:,}, {r['as_of'][:10]})" for r in on)}  # fmt: skip
