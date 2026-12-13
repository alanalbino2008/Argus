"""1.184.0: political donations by name (US FEC, UK Electoral Commission)."""

from __future__ import annotations

from pydantic import SecretStr

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.identity.political_donations import PoliticalDonationsModule, as_record, ec_groups, fec_groups
from tests.test_modules_offline import FakeResponse, FakeSession


def fec(name, city, employer, amount, date, committee="FRIENDS OF EXAMPLE"):
    return {"contributor_name": name, "contributor_city": city, "contributor_state": "OH", "contributor_zip": "441130000",
            "contributor_employer": employer, "contributor_occupation": "ENGINEER", "contribution_receipt_amount": amount,
            "contribution_receipt_date": f"{date}T00:00:00", "committee": {"name": committee}}  # fmt: skip


FEC_ROWS = [
    fec("DOE, JANE", "CLEVELAND", "ACME LOGISTICS", 250, "2024-03-01"),
    fec("DOE, JANE", "CLEVELAND", "ACME LOGISTICS", 500, "2020-10-01", "EXAMPLE PAC"),
    fec("DOE, JANE", "AKRON", "INFORMATION REQUESTED", 300, "2018-05-05"),
    fec("DOE, JOHN", "CLEVELAND", "ACME LOGISTICS", 100, "2022-01-01"),
]
EC_ROWS = [
    {"DonorName": "Mrs Jane Doe", "DonorStatus": "Individual", "RegulatedEntityName": "Example Party", "Value": 2000.0,
     "AcceptedDate": "/Date(1687474800000)/", "ECRef": "C0569461"},
    {"DonorName": "Jane Doe Trust", "DonorStatus": "Unincorporated Association", "RegulatedEntityName": "X",
     "Value": 9000.0, "AcceptedDate": "/Date(1687474800000)/", "ECRef": "C1"},
]  # fmt: skip


def test_fec_grouped_by_donor_description():
    groups = fec_groups("Jane Doe", FEC_ROWS)
    assert len(groups) == 2  # Cleveland/Acme, and Akron with no employer; John is someone else
    cle = next(g for g in groups if g["town"] == "Cleveland")
    assert (cle["count"], cle["total"], cle["first"], cle["last"]) == (2, 750.0, "2020-10-01", "2024-03-01")
    assert cle["employer"] == "Acme Logistics" and cle["occupation"] == "Engineer" and cle["zip"] == "44113"
    assert cle["recipients"] == ["FRIENDS OF EXAMPLE", "EXAMPLE PAC"]
    akron = next(g for g in groups if g["town"] == "Akron")
    assert akron["employer"] == ""
    rec = as_record(cle)
    assert rec["span"] == "2020-2024" and "Acme Logistics" in rec["about"] and "$750" in rec["about"]
    assert rec["url"].startswith("https://www.fec.gov/data/receipts/individual-contributions/?")


def test_ec_individuals_only_titles_removed():
    groups = ec_groups("Jane Doe", EC_ROWS)
    assert len(groups) == 1 and groups[0]["name"] == "Jane Doe" and groups[0]["first"] == "2023-06-22"
    assert groups[0]["url"].endswith("/Donations/C0569461") and groups[0]["currency"] == "GBP"


async def test_module_uses_fec_only_with_a_key(monkeypatch):
    routes = {r"api\.open\.fec\.gov": FakeResponse(200, {"results": FEC_ROWS}),
              r"electoralcommission": FakeResponse(200, {"Total": 2, "Result": EC_ROWS})}  # fmt: skip
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={"city": "Cleveland"})
    monkeypatch.setattr(get_settings(), "fec_api_key", None)
    session = FakeSession(routes)
    assert [x async for x in PoliticalDonationsModule().run(person, session, cfg)] == []
    assert not any("fec.gov" in u for u in session.requested)
    assert [d["register"] for d in person.metadata["donations"]] == ["UK political donations (Electoral Commission)"]

    monkeypatch.setattr(get_settings(), "fec_api_key", SecretStr("fec-test-key-123"))
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    [x async for x in PoliticalDonationsModule().run(person, FakeSession(routes), cfg)]
    records = person.metadata["donations"]
    assert len(records) == 3 and records[0]["town"] == "Cleveland"  # the known town first


def test_donations_become_records_with_employer():
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0, source_module="political_donations",
                           metadata={"donations": [as_record(fec_groups("Jane Doe", FEC_ROWS)[0])]})  # fmt: skip
    search = {"kind": "name", "value": "Jane Doe"}
    recs = S._record_candidates(person, search, "inv1")
    assert len(recs) == 1 and recs[0]["facts"]["company"] == "Acme Logistics"
    assert recs[0]["facts"]["location"] == "Cleveland, OH" and recs[0]["label"].startswith("US political donations")
    assert "political_donations" in S.SEARCHES["name"]["modules"]
