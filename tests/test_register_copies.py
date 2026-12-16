"""Local copies of open registers (1.218.0): bulk imports compared at each refresh, read first by the modules.

The files are built here in each publisher's real layout (Companies House's 55 columns with their stray spaces,
GLEIF's CDF column names, the PSC snapshot's JSON lines, the SEC's lists); the companies and people are invented.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update

from argus.collect import local
from argus.collect import registers as reg
from argus.core.models import Entity, EntityType, RelationType
from argus.observability.metrics import REGISTER_LOOKUPS
from argus.storage.db import RegisterImportRow
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_modules_offline import FakeSession, collect
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

CH_HEADER = ["CompanyName", " CompanyNumber", "RegAddress.CareOf", "RegAddress.POBox", "RegAddress.AddressLine1",
             " RegAddress.AddressLine2", "RegAddress.PostTown", "RegAddress.County", "RegAddress.Country",
             "RegAddress.PostCode", "CompanyCategory", "CompanyStatus", "CountryOfOrigin", "DissolutionDate",
             "IncorporationDate", "Accounts.AccountRefDay", "Accounts.AccountRefMonth", "Accounts.NextDueDate",
             "Accounts.LastMadeUpDate", "Accounts.AccountCategory", "Returns.NextDueDate", "Returns.LastMadeUpDate",
             "Mortgages.NumMortCharges", "Mortgages.NumMortOutstanding", "Mortgages.NumMortPartSatisfied",
             "Mortgages.NumMortSatisfied", "SICCode.SicText_1", "SICCode.SicText_2", "SICCode.SicText_3",
             "SICCode.SicText_4", "LimitedPartnerships.NumGenPartners", "LimitedPartnerships.NumLimPartners", "URI",
             *[c for i in range(1, 11)  # as published: " PreviousName_2.CONDATE" alone has a leading space
               for c in (f"{' ' if i == 2 else ''}PreviousName_{i}.CONDATE", f" PreviousName_{i}.CompanyName")],
             "ConfStmtNextDueDate", " ConfStmtLastMadeUpDate"]  # fmt: skip


def _company(
    name: str, number: str, town: str = "LONDON", status: str = "Active", previous: str = ""
) -> dict[str, str]:
    return {"CompanyName": name, " CompanyNumber": number, "RegAddress.AddressLine1": "1 HIGH STREET",
            "RegAddress.PostTown": town, "RegAddress.PostCode": "N1 1AA", "CompanyCategory": "Private Limited Company",
            "CompanyStatus": status, "CountryOfOrigin": "United Kingdom", "IncorporationDate": "01/03/2015",
            "SICCode.SicText_1": "62020 - Information technology consultancy activities",
            " PreviousName_1.CompanyName": previous, "PreviousName_1.CONDATE": "02/02/2020" if previous else ""}  # fmt: skip


def _zip(path: Path, member: str, text: str) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, text.encode("utf-8-sig"))
    return path


def ch_file(path: Path, companies: list[dict[str, str]]) -> Path:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CH_HEADER)
    for c in companies:
        writer.writerow([c.get(h, "") for h in CH_HEADER])
    return _zip(path, path.stem + ".csv", out.getvalue())


ACME = _company("ACME WIDGETS LIMITED", "01234567", previous="ACME GADGETS LIMITED")
NORTH = _company("ACME WIDGETS (NORTH) LTD", "07654321", town="LEEDS")
OLD = _company("BYGONE TRADING LTD", "00000042")


def psc_file(path: Path, company: str = "01234567") -> Path:
    lines = [
        {"company_number": company, "data": {"kind": "individual-person-with-significant-control", "name": "Mrs Jane Mary Roe",
         "name_elements": {"forename": "Jane", "surname": "Roe"}, "date_of_birth": {"year": 1980, "month": 4},
         "nationality": "British", "country_of_residence": "England", "notified_on": "2016-04-06",
         "natures_of_control": ["ownership-of-shares-75-to-100-percent"], "address": {"locality": "London"},
         "links": {"self": f"/company/{company}/persons-with-significant-control/individual/AbC123"}}},
        {"company_number": company, "data": {"kind": "corporate-entity-person-with-significant-control",
         "name": "Offshore Holdings SA", "identification": {"registration_number": "PA-998", "legal_form": "SA"},
         "natures_of_control": ["voting-rights-25-to-50-percent"], "notified_on": "2017-01-01",
         "links": {"self": f"/company/{company}/persons-with-significant-control/corporate-entity/DeF456"}}},
        {"company_number": company, "data": {"kind": "persons-with-significant-control-statement",
         "statement": "no-individual-or-entity-with-signficant-control", "links": {"self": "/x/statement/1"}}},
        {"data": {"kind": "totals#persons-of-significant-control-snapshot", "persons_of_significant_control_count": 2}},
    ]  # fmt: skip
    return _zip(path, "psc-snapshot.txt", "\n".join(json.dumps(x) for x in lines) + "\n")


LEI_COLS = ["LEI", "Entity.LegalName", "Entity.OtherEntityNames.OtherEntityName.1", "Entity.LegalAddress.FirstAddressLine",
            "Entity.LegalAddress.City", "Entity.LegalAddress.Country", "Entity.HeadquartersAddress.FirstAddressLine",
            "Entity.HeadquartersAddress.City", "Entity.HeadquartersAddress.Country", "Entity.LegalJurisdiction",
            "Entity.EntityStatus", "Entity.LegalForm.OtherLegalForm",
            "Entity.RegistrationAuthority.RegistrationAuthorityEntityID", "Registration.RegistrationStatus"]  # fmt: skip
CHILD, PARENT, TOP = "529900ACMEWIDGETS001", "529900ACMEHOLDINGS02", "529900ACMEGLOBAL0003"


def lei_file(path: Path) -> Path:
    rows = [[CHILD, "ACME WIDGETS LIMITED", "", "1 High Street", "London", "GB", "1 High Street", "London", "GB", "GB",
             "ACTIVE", "LIMITED", "01234567", "ISSUED"],
            [PARENT, "Acme Holdings plc", "", "2 Low Road", "London", "GB", "", "", "", "GB", "ACTIVE", "PLC", "", "ISSUED"],
            [TOP, "Acme Global Inc.", "Acme Global", "3 Main St", "Wilmington", "US", "", "", "", "US-DE", "ACTIVE", "", "",
             "LAPSED"]]  # fmt: skip
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(LEI_COLS)
    writer.writerows(rows)
    return _zip(path, "gleif-goldencopy-lei2.csv", out.getvalue())


def rr_file(path: Path) -> Path:
    cols = ["Relationship.StartNode.NodeID", "Relationship.StartNode.NodeIDType", "Relationship.EndNode.NodeID",
            "Relationship.EndNode.NodeIDType", "Relationship.RelationshipType", "Relationship.RelationshipStatus",
            "Relationship.Period.1.startDate"]  # fmt: skip
    rows = [[CHILD, "LEI", PARENT, "LEI", "IS_DIRECTLY_CONSOLIDATED_BY", "ACTIVE", "2019-01-01T00:00:00.000Z"],
            [CHILD, "LEI", TOP, "LEI", "IS_ULTIMATELY_CONSOLIDATED_BY", "ACTIVE", "2019-01-01T00:00:00.000Z"],
            [CHILD, "LEI", "X", "BIC", "IS_DIRECTLY_CONSOLIDATED_BY", "ACTIVE", ""]]  # fmt: skip
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(cols)
    writer.writerows(rows)
    return _zip(path, "gleif-goldencopy-rr.csv", out.getvalue())


SEC_EXCHANGE = {"fields": ["cik", "name", "ticker", "exchange"],
                "data": [[320193, "Example Fruit Inc.", "EXFR", "Nasdaq"], [320193, "Example Fruit Inc.", "EXFR-B", "Nasdaq"],
                         [1018724, "Example Books Corp", "EXBK", "NYSE"]]}  # fmt: skip


# ---------------------------------------------------------------------------- parsers
def test_each_publishers_layout_is_read(tmp_path):
    ch = list(
        reg.parse_companies_house([ch_file(tmp_path / "BasicCompanyDataAsOneFile-2026-12-01.zip", [ACME, NORTH])])
    )
    assert [(r.record_id, r.name) for r in ch] == [
        ("01234567", "ACME WIDGETS LIMITED"),
        ("07654321", "ACME WIDGETS (NORTH) LTD"),
    ]
    d = ch[0].data
    assert (d["incorporated"], d["address"], d["status"]) == ("2015-03-01", "1 HIGH STREET, LONDON, N1 1AA", "Active")
    assert d["previous_names"] == [{"name": "ACME GADGETS LIMITED", "until": "2020-02-02"}]
    assert d["sic"] == ["62020 - Information technology consultancy activities"]

    psc = list(reg.parse_psc([psc_file(tmp_path / "persons-with-significant-control-snapshot-2026-12-01.zip")]))
    assert [(p.name, p.link_id, p.person) for p in psc] == [("Mrs Jane Mary Roe", "01234567", True),
                                                             ("Offshore Holdings SA", "01234567", False)]  # fmt: skip
    assert psc[0].record_id == "01234567/AbC123" and psc[0].data["born"] == "1980-04"
    assert reg.name_key(psc[0].name, person=True) == "jane mary roe"  # the title is not part of the name

    leis = list(reg.parse_gleif([lei_file(tmp_path / "x-lei2-golden-copy.csv.zip")]))
    assert leis[0].data["registered_address"] == "1 High Street, London, GB" and leis[2].data["other_names"] == [
        "Acme Global"
    ]
    links = list(reg.parse_gleif_parents([rr_file(tmp_path / "x-rr-golden-copy.csv.zip")]))
    assert [(r.link_id, r.data["parent"], r.data["relation"]) for r in links] == [
        (CHILD, PARENT, "direct-parent"), (CHILD, TOP, "ultimate-parent")]  # fmt: skip

    (tmp_path / "company_tickers_exchange.json").write_text(json.dumps(SEC_EXCHANGE))
    sec = list(reg.parse_sec([tmp_path / "company_tickers_exchange.json"]))
    assert sec[0].record_id == "0000320193" and sec[0].data["tickers"] == ["EXFR", "EXFR-B"]
    (tmp_path / "company_tickers.json").write_text(json.dumps({"0": {"cik_str": 1018724, "ticker": "EXBK",
                                                                       "title": "Example Books Corp"}}))  # fmt: skip
    assert [r.record_id for r in reg.parse_sec([tmp_path / "company_tickers.json"])] == ["0001018724"]


# ---------------------------------------------------------------------------- the store
@pytest.fixture
def client(make_client):
    return make_client(registers="companies_house,psc,gleif,sec", monitors_enabled="false",
                       notifications_enabled="false", report_schedules_enabled="false")  # fmt: skip


def _import(c, register: str, records, version: str) -> dict[str, Any]:
    return c.portal.call(lambda: c.app.state.registers.import_records(register, iter(records), version=version,
                                                                     source="test"))  # fmt: skip


def _recs(tmp_path: Path, *companies: dict[str, str]) -> list[reg.Rec]:
    return list(reg.parse_companies_house([ch_file(tmp_path / "ch.zip", list(companies))]))


def test_imports_are_compared_and_changes_kept(client, tmp_path):
    store = client.app.state.registers
    first = _import(client, "companies_house", _recs(tmp_path, ACME, NORTH, OLD), "2026-11-01")
    assert (first["records"], first["added"], first["changed"], first["removed"]) == (3, 3, 0, 0)
    assert client.portal.call(lambda: store.changes()) == []  # the first import is the starting point, not a change
    found = client.portal.call(lambda: store.find("companies_house", name="Acme Widgets Ltd"))
    assert [f["record_id"] for f in found] == ["01234567"] and found[0]["licence"] == "Open Government Licence v3.0"
    assert found[0]["as_of"] == "2026-11-01"

    moved = dict(ACME, **{"RegAddress.PostTown": "MANCHESTER"})
    new = _company("NEWCO WIDGETS LTD", "12345678")
    second = _import(client, "companies_house", _recs(tmp_path, moved, NORTH, new), "2026-12-01")
    assert (second["records"], second["added"], second["changed"], second["removed"]) == (3, 1, 1, 1)
    changes = {
        (c["record_id"], c["kind"]): c for c in client.portal.call(lambda: store.changes(register="companies_house"))
    }
    assert set(changes) == {("01234567", "changed"), ("12345678", "added"), ("00000042", "removed")}
    assert changes[("01234567", "changed")]["fields"]["address"] == ["1 HIGH STREET, LONDON, N1 1AA",
                                                                    "1 HIGH STREET, MANCHESTER, N1 1AA"]  # fmt: skip
    assert client.portal.call(lambda: store.find("companies_house", record_id="00000042")) == []
    gone = client.portal.call(lambda: store.find("companies_house", record_id="00000042", removed=True))
    assert gone and gone[0]["removed_at"]

    third = _import(client, "companies_house", _recs(tmp_path, moved, NORTH, new, OLD), "2026-12-08")
    assert (third["added"], third["changed"], third["removed"]) == (0, 1, 0)
    kinds = [c["kind"] for c in client.portal.call(lambda: store.changes(record_id="00000042"))]
    assert kinds == ["restored", "removed"]  # newest first


def test_a_short_file_is_refused_not_taken_as_mass_removal(client, tmp_path):
    store = client.app.state.registers
    many = [_company(f"COMPANY {i} LTD", f"{i:08d}") for i in range(10)]
    _import(client, "companies_house", _recs(tmp_path, *many), "2026-11-01")
    with pytest.raises(reg.RefusedImport):
        _import(client, "companies_house", _recs(tmp_path, *many[:3]), "2026-12-01")
    assert len(client.portal.call(lambda: store.find("companies_house", record_id="00000009"))) == 1  # still there
    status = {s["register"]: s for s in client.portal.call(store.status)}["companies_house"]
    assert status["last_import"]["status"] == "failed" and "not applied" in status["last_import"]["error"]
    assert status["as_of"] == "2026-11-01" and status["records"] == 10


class _Resp:
    def __init__(self, body: bytes | str | dict, status: int = 200):
        self.status = status
        self.body = (
            body.encode() if isinstance(body, str) else json.dumps(body).encode() if isinstance(body, dict) else body
        )
        self.content = self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self) -> str:
        return self.body.decode()

    async def json(self, content_type: str | None = None) -> Any:
        return json.loads(self.body)

    async def iter_chunked(self, n: int):
        for i in range(0, len(self.body), n):
            yield self.body[i : i + n]


class _Web:
    def __init__(self, pages: dict[str, Any]):
        self.pages, self.asked = pages, []

    def get(self, url: str, headers: dict | None = None) -> _Resp:
        self.asked.append((url, dict(headers or {})))
        return self.pages[url] if url in self.pages else _Resp("missing", 404)


def test_files_are_found_on_the_publishers_pages_and_downloaded(client, tmp_path):
    store = client.app.state.registers
    s = store.settings
    ch_zip = ch_file(tmp_path / "BasicCompanyDataAsOneFile-2026-12-01.zip", [ACME, NORTH]).read_bytes()
    golden = {"data": {"publish_date": "2026-12-16 08:00:00",
                       "lei2": {"publish_date": "2026-12-16 08:00:00", "full_file": {"csv": {"url": "https://gleif.test/lei2.zip"}}},
                       "rr": {"publish_date": "2026-12-16 08:00:00", "full_file": {"csv": {"url": "https://gleif.test/rr.zip"}}}}}  # fmt: skip
    web = _Web({
        f"{s.companies_house_download_url}/en_output.html": _Resp(
            '<a href="BasicCompanyDataAsOneFile-2026-11-01.zip">old</a><a href="BasicCompanyDataAsOneFile-2026-12-01.zip">'),
        f"{s.companies_house_download_url}/BasicCompanyDataAsOneFile-2026-12-01.zip": _Resp(ch_zip),
        s.gleif_golden_copy_url: _Resp(golden),
        "https://gleif.test/lei2.zip": _Resp(lei_file(tmp_path / "l.zip").read_bytes()),
        "https://gleif.test/rr.zip": _Resp(rr_file(tmp_path / "r.zip").read_bytes()),
        s.sec_tickers_url: _Resp(SEC_EXCHANGE),
    })  # fmt: skip
    store.http_factory = lambda: contextlib.nullcontext(web)
    assert client.portal.call(lambda: store.refresh("companies_house"))["records"] == 2
    assert client.portal.call(lambda: store.refresh("companies_house")) == {"status": "unchanged"}  # same file
    assert client.portal.call(lambda: store.refresh("gleif"))["records"] == 3
    assert client.portal.call(lambda: store.refresh("gleif_parents"))["records"] == 2
    s.sec_user_agent = ""
    assert client.portal.call(lambda: store.refresh("sec"))["status"] == "failed"  # the SEC asks who is calling
    s.sec_user_agent = "Example Org ops@example.org"
    assert client.portal.call(lambda: store.refresh("sec"))["records"] == 2
    assert web.asked[-1] == (s.sec_tickers_url, {"User-Agent": "Example Org ops@example.org"})
    assert client.portal.call(lambda: store.refresh("sec")) == {"status": "unchanged"}  # same content
    web.pages[s.gleif_golden_copy_url] = _Resp("down", 503)
    assert client.portal.call(lambda: store.refresh("gleif", force=True))["status"] == "failed"
    assert client.portal.call(lambda: store.find("gleif", record_id=CHILD))  # the last copy stays in use


def test_saved_copies_in_a_folder(make_client, tmp_path):
    folder = tmp_path / "registers"
    folder.mkdir()
    ch_file(folder / "BasicCompanyData-2026-12-01-part1_2.zip", [ACME])
    ch_file(folder / "BasicCompanyData-2026-12-01-part2_2.zip", [NORTH])
    psc_file(folder / "persons-with-significant-control-snapshot-2026-12-01.zip")
    c = make_client(registers="companies_house,psc", register_files=str(folder), monitors_enabled="false")
    store = c.app.state.registers
    assert store.enabled == ["companies_house", "companies_house_psc"]
    assert c.portal.call(lambda: store.refresh("companies_house"))["records"] == 2  # both parts, one import
    assert c.portal.call(lambda: store.refresh("companies_house")) == {"status": "unchanged"}
    assert c.portal.call(lambda: store.refresh("companies_house_psc"))["records"] == 2
    owners = c.portal.call(lambda: store.linked("companies_house_psc", "01234567"))
    assert sorted(o["name"] for o in owners) == ["Mrs Jane Mary Roe", "Offshore Holdings SA"]


def test_what_is_due_and_when(client, tmp_path):
    store = client.app.state.registers
    assert client.portal.call(store.due) == ["gleif", "gleif_parents", "companies_house", "companies_house_psc", "sec"]
    _import(client, "companies_house", _recs(tmp_path, ACME), "2026-12-01")
    assert "companies_house" not in client.portal.call(store.due)
    client.portal.call(lambda: store.request("companies_house"))
    assert "companies_house" in client.portal.call(store.due)  # asked for: whatever the interval

    async def age(days: int) -> None:
        async with store.db.session() as s:
            await s.execute(
                update(RegisterImportRow).values(
                    started_at=store.clock() - timedelta(days=days), finished_at=store.clock() - timedelta(days=days)
                )
            )
            await s.commit()

    client.portal.call(lambda: store._note("companies_house", "ok", "2026-12-01", "x"))
    client.portal.call(lambda: age(8))
    assert "companies_house" in client.portal.call(store.due)  # older than the 7-day interval
    client.portal.call(lambda: store._note("companies_house", "failed", "", "x", "down"))
    assert "companies_house" not in client.portal.call(store.due)  # failed just now: wait before trying again


# ---------------------------------------------------------------------------- the modules read the copies
def _ready(client, tmp_path):
    folder = tmp_path / "files"
    folder.mkdir()
    store = client.app.state.registers
    _import(client, "companies_house", _recs(tmp_path, ACME, NORTH), "2026-12-01")
    _import(client, "companies_house_psc", reg.parse_psc([psc_file(folder / "p.zip")]), "2026-12-01")
    _import(client, "gleif", reg.parse_gleif([lei_file(folder / "l.zip")]), "2026-12-16")
    _import(client, "gleif_parents", reg.parse_gleif_parents([rr_file(folder / "r.zip")]), "2026-12-16")
    (folder / "sec.json").write_text(json.dumps(SEC_EXCHANGE))
    _import(client, "sec", reg.parse_sec([folder / "sec.json"]), "abc")
    return store


def _counted(register: str, by: str) -> float:
    return REGISTER_LOOKUPS.labels(register=register, answered_by=by)._value.get()


def test_companies_house_without_a_key_from_the_copy(client, tmp_path, monkeypatch):
    from argus.modules.corporate.companies_house import CompaniesHouseModule

    monkeypatch.delenv("ARGUS_COMPANIES_HOUSE_API_KEY", raising=False)
    assert local.ready("companies_house") is None and not CompaniesHouseModule.is_configured()
    _ready(client, tmp_path)
    assert local.ready("companies_house") is not None and CompaniesHouseModule.is_configured()
    before = (_counted("companies_house", "local"), _counted("companies_house_psc", "local"))
    seed = Entity.create(EntityType.ORGANIZATION, "Acme Widgets Ltd")
    session = FakeSession({})
    entities, relations = client.portal.call(lambda: collect(CompaniesHouseModule(), seed, session))
    md = seed.metadata
    assert (md["company_number"], md["company_status"], md["incorporated"], md["sic_codes"]) == (
        "01234567", "active", "2015-03-01", ["62020"])  # fmt: skip
    assert md["former_names"] == ["ACME GADGETS LIMITED (until 2020-02-02)"]
    assert md["register_copy"] == "Companies House bulk data as of 2026-12-01, Open Government Licence v3.0"
    owners = {e.value: e for e in entities}
    assert (
        owners["Mrs Jane Mary Roe"].metadata["born"] == "1980-04"
        and owners["Offshore Holdings SA"].type == EntityType.ORGANIZATION
    )
    controls = [r for r in relations if r.type == RelationType.CONTROLS]
    assert len(controls) == 2 and not session.requested  # nothing asked of the API
    assert (_counted("companies_house", "local"), _counted("companies_house_psc", "local")) == (
        before[0] + 1,
        before[1] + 1,
    )
    person = Entity.create(EntityType.PERSON, "Jane Roe")
    assert not CompaniesHouseModule().can_handle(person)  # people searches still need the key


def test_gleif_and_sec_from_the_copies(client, tmp_path, monkeypatch):
    from argus.core.settings import get_settings
    from argus.modules.corporate.registers import GleifModule, SecEdgarModule

    _ready(client, tmp_path)
    seed = Entity.create(EntityType.ORGANIZATION, "Acme Widgets Ltd")
    entities, relations = client.portal.call(lambda: collect(GleifModule(), seed, FakeSession({})))
    assert seed.metadata["lei"] == CHILD and seed.metadata["lei_copy"].startswith("Global Legal Entity")
    parents = {r.label: next(e.value for e in entities if e.id == r.target_id) for r in relations}
    assert parents == {"Direct parent": "Acme Holdings plc", "Ultimate parent": "Acme Global Inc."}

    monkeypatch.setenv("ARGUS_SEC_USER_AGENT", "Example Org ops@example.org")
    get_settings.cache_clear()
    sub = {"name": "Example Fruit Inc.", "sicDescription": "Electronic computers", "filings": {"recent": {}}}
    session = FakeSession({r"data\.sec\.gov/submissions/CIK0000320193\.json": __import__(
        "tests.test_modules_offline", fromlist=["FakeResponse"]).FakeResponse(200, sub)})  # fmt: skip
    fruit = Entity.create(EntityType.ORGANIZATION, "Example Fruit")
    client.portal.call(lambda: collect(SecEdgarModule(), fruit, session))
    assert (fruit.metadata["sec_cik"], fruit.metadata["ticker"]) == ("0000320193", "EXFR")
    assert not any("company_tickers" in u for u in session.requested)  # the list came from the copy


# ---------------------------------------------------------------------------- API and owner console
def test_api_lists_finds_and_shows_changes(client, tmp_path):
    _ready(client, tmp_path)
    listed = client.get("/api/v2/registers").json()["items"]
    assert {r["register"] for r in listed} == {
        "gleif",
        "gleif_parents",
        "companies_house",
        "companies_house_psc",
        "sec",
    }
    assert all(r["loaded"] and r["licence"] for r in listed)
    found = client.get("/api/v2/registers/companies_house/records", params={"name": "acme widgets limited"}).json()
    assert found["count"] == 1 and {x["name"] for x in found["items"][0]["linked"]} == {
        "Mrs Jane Mary Roe",
        "Offshore Holdings SA",
    }
    lei = client.get("/api/v2/registers/gleif/records", params={"id": CHILD}).json()["items"][0]
    assert {x["data"]["parent"] for x in lei["linked"]} == {PARENT, TOP}
    assert client.get("/api/v2/registers/companies_house/records").status_code == 422
    assert client.get("/api/v2/registers/nowhere/records", params={"id": "x"}).status_code == 404
    _import(client, "companies_house", _recs(tmp_path, dict(ACME, CompanyStatus="Liquidation"), NORTH), "2026-12-08")
    changes = client.get("/api/v2/registers/changes", params={"id": "01234567"}).json()["items"]
    assert changes[0]["fields"] == {"status": ["Active", "Liquidation"]}


def test_off_by_default(make_client):
    c = make_client(monitors_enabled="false")
    assert c.app.state.registers.enabled == [] and local.ready("companies_house") is None
    assert c.get("/api/v2/registers").json() == {"items": []}
    assert c.get("/api/v2/registers/companies_house/records", params={"id": "1"}).status_code == 404


def test_the_owner_sees_the_copies_and_can_ask_for_a_refresh(console, clock, tmp_path):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    assert c.get("/api/owner/console/registers").json()["enabled"] is False
    store = reg.RegisterStore(c.app.state.db, c.app.state.settings)
    store.enabled = ["companies_house"]
    c.app.state.registers = store
    line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Register copies"]
    assert line["status"] == "warn" and "Not loaded yet" in line["detail"]
    _import(c, "companies_house", _recs(tmp_path, ACME, NORTH), "2026-12-01")
    line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Register copies"]
    assert line["status"] == "ok" and line["detail"] == "Companies House companies (2, 2026-12-01)"
    shown = {r["register"]: r for r in c.get("/api/owner/console/registers").json()["registers"]}
    assert shown["companies_house"]["records"] == 2 and shown["companies_house"]["last_import"]["added"] == 2
    assert c.post("/api/owner/console/registers/companies_house/refresh").status_code == 202
    assert c.portal.call(store.due) == ["companies_house"]
    assert c.post("/api/owner/console/registers/gleif/refresh").status_code == 404
