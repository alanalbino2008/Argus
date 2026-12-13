"""1.182.0: US insider filings by person name, and more company registers in the person search."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.corporate.registers import SecInsidersModule, insider_filings
from tests.test_modules_offline import FakeResponse, FakeSession


def hit(names, date, form="4", states=("CA",)):
    return {"_source": {"display_names": names, "file_date": date, "form": form, "biz_states": list(states)}}


HITS = [
    hit(["Doe Jane  (CIK 0001000001)", "EXAMPLE ROBOTICS INC  (EXR)  (CIK 0002000002)"], "2024-05-01"),
    hit(["EXAMPLE ROBOTICS INC  (EXR)  (CIK 0002000002)", "Doe Jane  (CIK 0001000001)"], "2021-02-10", form="3"),
    hit(["Doe Jane A  (CIK 0001000001)", "SAMPLE BIO CORP  (CIK 0003000003)"], "2019-11-30", states=("MA",)),
    hit(["Roe Richard  (CIK 0001000009)", "OTHER CO  (CIK 0004000004)"], "2023-01-01"),  # someone else
]


def test_filings_grouped_by_company():
    found = insider_filings("Jane Doe", HITS)
    assert found["filers"] == {"0001000001": "Jane Doe"}
    robotics = found["companies"]["0002000002"]
    assert robotics["ticker"] == "EXR" and robotics["filings"] == 2
    assert (robotics["first"], robotics["last"]) == ("2021-02-10", "2024-05-01")
    assert sorted(robotics["forms"]) == ["3", "4"]
    assert "0004000004" not in found["companies"] and "0001000001" not in found["companies"]
    assert found["companies"]["0003000003"]["states"] == ["MA"]


def test_no_match_no_filers():
    assert insider_filings("Nobody Here", HITS) == {"filers": {}, "companies": {}}


async def test_module_yields_companies(monkeypatch):
    monkeypatch.setattr(get_settings(), "sec_user_agent", "Example Ltd security@example.com")
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    assert SecInsidersModule().can_handle(person)
    assert not SecInsidersModule().can_handle(Entity.create(EntityType.PERSON, "Jane", depth=0))
    session = FakeSession({r"efts\.sec\.gov": FakeResponse(200, {"hits": {"hits": HITS}})})
    cfg = ScanConfig(target=person.value, target_type=person.type)
    items = [x async for x in SecInsidersModule().run(person, session, cfg)]
    orgs = [x for x in items if isinstance(x, Entity)]
    rels = [x for x in items if isinstance(x, Relation)]
    assert orgs[0].value.startswith("Example Robotics")  # most recent first
    assert {o.metadata["sec_cik"] for o in orgs} == {"0002000002", "0003000003"}
    assert all(o.confidence == 0.6 and "same name only" in o.metadata["matched_person"]["how"] for o in orgs)
    assert rels[0].label == "SEC insider filer (2021-2024)"
    assert person.metadata["sec_insider"]["filers"][0] == {
        "cik": "0001000001",
        "name": "Jane Doe",
        "url": "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK=0001000001",
    }


async def test_two_filers_of_one_name_are_flagged(monkeypatch):
    monkeypatch.setattr(get_settings(), "sec_user_agent", "Example Ltd security@example.com")
    extra = hit(["Doe Jane  (CIK 0001000077)", "THIRD INC  (CIK 0005000005)"], "2022-03-03")
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    session = FakeSession({r"efts\.sec\.gov": FakeResponse(200, {"hits": {"hits": [*HITS, extra]}})})
    cfg = ScanConfig(target=person.value, target_type=person.type)
    orgs = [x async for x in SecInsidersModule().run(person, session, cfg) if isinstance(x, Entity)]
    assert person.metadata["sec_insider"]["note"]
    assert all("more than one SEC filer" in o.metadata["matched_person"]["how"] for o in orgs)


def test_person_search_uses_more_registers():
    modules = S.SEARCHES["name"]["modules"]
    assert {"opencorporates", "france_registry", "sec_insiders"} <= set(modules)
