"""1.185.0: patents and trademarks in a person's name."""

from __future__ import annotations

from pydantic import SecretStr

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.identity.patents_trademarks import (
    PatentsTrademarksModule,
    as_record,
    lens_groups,
    patentsview_groups,
)
from tests.test_modules_offline import FakeResponse, FakeSession


def inv(first, last, city="Leeds", state=None, country="GB"):
    return {"inventor_name_first": first, "inventor_name_last": last, "inventor_city": city, "inventor_state": state,
            "inventor_country": country}  # fmt: skip


PV = [
    {"patent_id": "11000001", "patent_title": "Battery cooling", "patent_date": "2023-04-04",
     "inventors": [inv("Jane", "Doe"), inv("Raj", "Patel")], "assignees": [{"assignee_organization": "ACME ROBOTICS LTD"}]},
    {"patent_id": "10500002", "patent_title": "Gripper", "patent_date": "2019-01-08",
     "inventors": [inv("Jane", "Doe")], "assignees": [{"assignee_organization": "ACME ROBOTICS LTD"}]},
    {"patent_id": "9000003", "patent_title": "Valve", "patent_date": "2012-06-01",
     "inventors": [inv("Jane", "Doe", city="Austin", state="TX", country="US")], "assignees": []},
    {"patent_id": "9000004", "patent_title": "Other", "patent_date": "2012-06-01",
     "inventors": [inv("John", "Doe")], "assignees": []},
]  # fmt: skip
LENS = [{
    "jurisdiction": "EP", "doc_number": "3000001", "kind": "A1", "date_published": "2021-02-03",
    "biblio": {"invention_title": [{"text": "Robotergreifer", "lang": "de"}, {"text": "Robot gripper", "lang": "en"}],
               "parties": {"inventors": [{"extracted_name": {"value": "DOE JANE"}, "residence": "GB"},
                                         {"extracted_name": {"value": "SMITH ANNA"}, "residence": "DE"}],
                           "applicants": [{"extracted_name": {"value": "ACME ROBOTICS LTD"}}]}},
}]  # fmt: skip


def test_patentsview_grouped_by_town_and_assignee():
    groups = patentsview_groups("Jane Doe", PV)
    assert len(groups) == 2
    leeds = next(g for g in groups if g["town"] == "Leeds")
    assert leeds["count"] == 2 and leeds["employer"].startswith("Acme Robotics")
    assert (leeds["first"], leeds["last"]) == ("2019-01-08", "2023-04-04")
    assert leeds["numbers"] == ["US11000001", "US10500002"] and leeds["coinventors"] == ["Raj Patel"]
    rec = as_record(leeds)
    assert rec["span"] == "2019-2023" and "inventor in Leeds, GB" in rec["about"]
    assert rec["url"].startswith("https://patents.google.com/?inventor=Jane+Doe&assignee=")


def test_lens_names_in_register_order():
    groups = lens_groups("Jane Doe", LENS)
    assert len(groups) == 1 and groups[0]["country"] == "GB" and groups[0]["employer"].startswith("Acme Robotics")
    assert groups[0]["titles"] == ["Robot gripper"] and groups[0]["numbers"] == ["EP3000001A1"]
    assert groups[0]["coinventors"] == ["Smith Anna"]


async def test_module_with_keys(monkeypatch):
    monkeypatch.setattr(get_settings(), "patentsview_api_key", SecretStr("pv-test-key-123"))
    monkeypatch.setattr(get_settings(), "lens_api_key", SecretStr("lens-test-key-123"))
    routes = {r"patentsview": FakeResponse(200, {"patents": PV}), r"api\.lens\.org": FakeResponse(200, {"data": LENS})}
    session = FakeSession(routes)
    session.post = session.get  # the fake answers posts the same way
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={"city": "Leeds"})
    assert PatentsTrademarksModule.is_configured()
    [x async for x in PatentsTrademarksModule().run(person, session, cfg)]
    records = person.metadata["patents"]
    assert len(records) == 3 and records[0]["town"] == "Leeds"
    assert any("patentsview" in u for u in session.requested) and any("lens" in u for u in session.requested)
    recs = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv")
    assert any(r["facts"].get("company", "").startswith("Acme Robotics") for r in recs)
    assert "patents_trademarks" in S.SEARCHES["name"]["modules"]


def test_off_without_keys_or_search(monkeypatch):
    monkeypatch.setattr(get_settings(), "patentsview_api_key", None)
    monkeypatch.setattr(get_settings(), "lens_api_key", None)
    monkeypatch.setattr("argus.modules.identity.patents_trademarks.available", lambda name: False)
    assert not PatentsTrademarksModule.is_configured()
