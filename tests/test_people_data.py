"""1.191.0: commercial people data (People Data Labs), own key, only with a recorded lawful basis."""

from __future__ import annotations

import pytest
from pydantic import SecretStr

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import grading
from argus.intel import subjects as S
from argus.modules.identity.people_data import PeopleDataModule, as_record
from tests.test_modules_offline import FakeResponse, FakeSession
from tests.test_subjects import create, sj, wait  # noqa: F401  (fixture)

PDL_BODY = {"status": 200, "likelihood": 8, "data": {
    "full_name": "Jane Doe", "job_title": "Logistics Manager", "job_company_name": "Acme Logistics",
    "location_name": "Leeds, West Yorkshire, United Kingdom", "location_locality": "leeds",
    "location_region": "West Yorkshire", "emails": [{"address": "jane.doe@example.org", "type": "personal"}],
    "phone_numbers": ["+447700900123"], "profiles": [{"network": "linkedin", "url": "linkedin.com/in/jane-doe-0"}],
    "experience": [{"title": {"name": "Logistics Manager"}, "company": {"name": "Acme Logistics"}}],
    "education": [{"school": {"name": "University of Leeds"}}], "job_last_updated": "2026-05-01",
}}  # fmt: skip


def test_basis_validated_and_passed_only_when_recorded():
    assert S.clean_known({"names": ["Jane Doe"], "people_data_basis": "fraud"})["people_data_basis"] == "fraud"
    assert S.clean_known({"names": ["Jane Doe"]})["people_data_basis"] is None
    with pytest.raises(S.KnownDetailsError):
        S.clean_known({"names": ["Jane Doe"], "people_data_basis": "curiosity"})
    assert S.hints({"people_data_basis": "fraud"})["people_data_basis"] == "fraud"
    assert "people_data_basis" not in S.hints({"people_data_basis": "curiosity"})
    # Recording a basis later searches the name again; without the source set up it changes nothing.
    base = {"names": ["Jane Doe"]}
    sig = S.search_signature("name", base, {"people_data"})
    assert S.search_signature("name", {**base, "people_data_basis": "fraud"}, {"people_data"}) != sig
    assert S.search_signature("name", {**base, "people_data_basis": "fraud"}, set()) == S.search_signature(
        "name", base, set()
    )


async def test_module_asks_only_with_key_and_basis(monkeypatch):
    routes = {r"api\.peopledatalabs\.com": FakeResponse(200, PDL_BODY)}
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    monkeypatch.setattr(get_settings(), "pdl_api_key", SecretStr("pdl-test-key-0123456789"))
    assert PeopleDataModule.is_configured()

    session = FakeSession(routes)
    no_basis = ScanConfig(target=person.value, target_type=person.type, hints={"city": "Leeds"})
    assert [x async for x in PeopleDataModule().run(person, session, no_basis)] == []
    assert session.requested == [] and "people_data" not in person.metadata  # no basis: the broker is not asked

    cfg = ScanConfig(
        target=person.value, target_type=person.type, hints={"city": "Leeds", "people_data_basis": "fraud"}
    )
    [x async for x in PeopleDataModule().run(person, session, cfg)]
    assert len(session.requested) == 1
    [rec] = person.metadata["people_data"]
    assert rec["basis"] == "fraud" and rec["town"] == "Leeds" and rec["phone"] == "+447700900123"
    assert rec["emails"] == ["jane.doe@example.org"] and rec["profiles"] == ["https://linkedin.com/in/jane-doe-0"]
    assert rec["jobs"] == ["Logistics Manager, Acme Logistics"] and rec["education"] == ["University of Leeds"]
    assert rec["about"].startswith("People Data Labs match (likelihood 8/10): Logistics Manager, Acme Logistics")

    weak = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    routes[r"api\.peopledatalabs\.com"] = FakeResponse(200, {**PDL_BODY, "likelihood": 4})
    [x async for x in PeopleDataModule().run(weak, FakeSession(routes), cfg)]
    assert "people_data" not in weak.metadata  # too likely to be someone else

    monkeypatch.setattr(get_settings(), "pdl_api_key", None)
    assert not PeopleDataModule.is_configured()


def test_broker_record_graded_d():
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0, source_module="people_data",
                           metadata={"people_data": [as_record(PDL_BODY["data"], 8, "fraud")]})  # fmt: skip
    [cand] = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv1")
    assert cand["grade"] == "possible" and cand["facts"]["public_phone"] == "+447700900123"
    assert grading.source_reliability(cand)[0] == "D"
    assert "people_data" in S.SEARCHES["name"]["modules"]


def test_basis_recorded_and_audited(sj):  # noqa: F811
    c, _scans, case_id = sj
    sid = create(c, case_id, known={"names": ["Jane Doe"]}).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    wait(c, case_id, sid)
    assert c.put(path, json={"known": {"names": ["Jane Doe"], "people_data_basis": "nosy"}}).status_code == 422
    r = c.put(path, json={"known": {"names": ["Jane Doe"], "people_data_basis": "legal_claim"}})
    assert r.status_code == 200, r.text
    assert r.json()["known"]["people_data_basis"] == "legal_claim"
    events = [e for e in c.get("/api/audit?limit=200").json() if e["action"] == "subject.update"]
    assert any((e.get("details") or {}).get("people_data_basis") == "legal_claim" for e in events)
