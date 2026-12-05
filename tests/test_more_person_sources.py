"""More about a person (1.154.0): the domains they registered, a deeper phone search, professional registers."""

from __future__ import annotations

import pytest

from argus.accounts.connectors import build
from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.modules.identity import domain_registrations as D
from argus.modules.identity import professional_registers as P
from argus.modules.identity.person_dorks import PersonDorksModule, phone_forms, phone_plan
from argus.modules.identity.phone_recon import describe
from tests.test_web_search_engines import Engines, keys  # noqa: F401  (fixture)


def cfg(entity, **hints):
    return ScanConfig(target=entity.value, target_type=entity.type, hints=hints)


async def collect(module, entity, http, config):
    return [x async for x in module.run(entity, http, config)]


# ---------------------------------------------------------------- the phone number, every way it is written
def test_a_number_is_searched_every_way_people_write_it():
    uk = phone_forms(describe("+447911123456"))
    assert uk[:3] == ["07911 123456", "+44 7911 123456", "07911123456"]
    assert "+44 (0)7911 123456" in uk
    us = phone_forms(describe("+14155552671"))
    assert us[0] == "(415) 555-2671" and "415-555-2671" in us and "415.555.2671" in us
    plan = dict(phone_plan(describe("+447911123456")))
    assert plan["WhatsApp links"] == '"wa.me/447911123456"'
    assert "site:gumtree.com" in plan["classified ads and marketplaces"]
    assert "filetype:pdf" in plan["CVs and documents"]
    assert len(phone_plan(describe("+447911123456"))) <= 11


async def test_a_phone_search_keeps_only_pages_showing_the_number(keys):  # noqa: F811
    keys(web_search_api_key="brave-key-123")
    answer = {"web": {"results": [
        {"url": "https://www.gumtree.com/p/bike/123", "title": "Road bike for sale",
         "description": "Call Jane on 07911 123 456 after 6pm"},
        {"url": "https://other.example/ad", "title": "Bike", "description": "Call 07911 123457"},  # another number
    ]}}  # fmt: skip
    http = Engines({r"brave": answer})
    phone = Entity.create(EntityType.PHONE, "+447911123456")
    found = [x for x in await collect(PersonDorksModule(), phone, http, cfg(phone)) if isinstance(x, Entity)]
    assert [f.value for f in found] == ["https://www.gumtree.com/p/bike/123"]
    assert found[0].metadata["mention_kind"] == "classifieds"
    asked = [c[2]["params"]["q"] for c in http.calls]
    assert '"07911 123456"' in asked and '"wa.me/447911123456"' in asked
    # an invented number is never searched
    fake = Entity.create(EntityType.PHONE, "+447700900123")
    assert await collect(PersonDorksModule(), fake, Engines({}), cfg(fake)) == []


def test_the_person_search_uses_them():
    assert "person_dorks" in S.SEARCHES["phone"]["modules"]
    assert "domain_registrations" in S.SEARCHES["email"]["modules"]
    assert {"domain_registrations", "professional_registers"} <= set(S.SEARCHES["name"]["modules"])


# ---------------------------------------------------------------- domains they registered (WHOIS history)
WHOXY = {"status": 1, "total_results": 4, "search_result": [
    {"domain_name": "janedoe.dev", "create_date": "2014-03-02", "update_date": "2016-01-01",
     "expiry_date": "2017-03-02", "domain_registrar": {"registrar_name": "NameCheap, Inc."},
     "registrant_contact": {"full_name": "Jane Doe", "city_name": "Leeds", "country_name": "United Kingdom",
                            "email_address": "jane@example.org", "phone_number": "+44.7911123456"}},
    {"domain_name": "janedoe.dev", "create_date": "2014-03-02", "update_date": "2019-05-01",
     "expiry_date": "2020-03-02",
     "registrant_contact": {"full_name": "REDACTED FOR PRIVACY", "email_address": "Select Contact Domain Holder"}},
    {"domain_name": "doe-bakery.co.uk", "create_date": "2011-07-15", "expiry_date": "2013-07-15",
     "registrant_contact": {"full_name": "Jane Doe", "company_name": "Doe Bakery", "city_name": "York"}},
    {"domain_name": "acme-holdings.com", "create_date": "2010-01-01",
     "registrant_contact": {"full_name": "Acme Holdings Ltd", "city_name": "Leeds"}},
]}  # fmt: skip


def test_whoxy_is_asked_by_email_or_name_only():
    url, query = build("whoxy", "by_email", {"email": "jane@example.org"})
    assert url == "https://api.whoxy.com/" and query == {"reverse": "whois", "email": "jane@example.org"}
    assert build("whoxy", "by_name", {"name": "Jane Doe"})[1]["name"] == "Jane Doe"
    from argus.accounts.connectors import ConnectError

    for bad in ("x&key=y", "https://evil.example", ""):
        with pytest.raises(ConnectError):
            build("whoxy", "by_email", {"email": bad})


def test_a_domains_records_are_merged_and_privacy_masking_dropped():
    found = D.registrations(WHOXY["search_result"])
    dev = found["janedoe.dev"]
    assert dev["records"] == 2 and dev["created"] == "2014-03-02" and dev["expires"] == "2020-03-02"
    assert dev["registrant"]["email"] == "jane@example.org" and dev["registrant"]["name"] == "Jane Doe"
    assert dev["registrar"] == "NameCheap, Inc."
    assert D.registrant(WHOXY["search_result"][1]) == {}  # "REDACTED FOR PRIVACY" is not a person


async def test_domains_by_name_keep_the_name_and_put_the_known_town_first(monkeypatch):
    monkeypatch.setenv("ARGUS_WHOXY_API_KEY", "whoxy-key-123")
    from argus.core.settings import get_settings

    get_settings.cache_clear()
    try:
        http = Engines({r"whoxy": WHOXY})
        person = Entity.create(EntityType.PERSON, "Jane Doe")
        out = await collect(D.DomainRegistrationsModule(), person, http, cfg(person, city="Leeds"))
        domains = [x for x in out if isinstance(x, Entity)]
        assert [d.value for d in domains] == ["janedoe.dev", "doe-bakery.co.uk"]  # Leeds first; not Acme's
        assert domains[0].metadata["registration"]["found_by"] == "name" and domains[0].confidence == 0.4
        assert http.calls[0][2]["params"]["key"] == "whoxy-key-123"  # Whoxy takes its key only this way
        # Whoxy reports a refusal with status 0, not an HTTP error
        refused = Engines({r"whoxy": {"status": 0, "status_reason": "Invalid API key"}})
        email = Entity.create(EntityType.EMAIL, "jane@example.org")
        module = D.DomainRegistrationsModule()
        assert await collect(module, email, refused, cfg(email)) == []
    finally:
        get_settings.cache_clear()


def test_a_registered_domain_is_a_record_that_offers_its_website():
    graph = IntelligenceGraph("jane@example.org")
    email = Entity.create(EntityType.EMAIL, "jane@example.org")
    reg = {
        **D.registrations(WHOXY["search_result"])["janedoe.dev"],
        "found_by": "email",
        "searched": "jane@example.org",
    }
    graph.add_entity(email)
    graph.add_entity(Entity.create(EntityType.DOMAIN, "janedoe.dev", metadata={"registration": reg}, depth=1))
    cands = S.from_graph(graph, {"kind": "email", "value": "jane@example.org"}, "inv-1")
    cand = next(c for c in cands if c["facts"].get("record") == "Domain registration")
    assert cand["kind"] == "record" and cand["grade"] == "strong" and cand["url"] == "https://janedoe.dev"
    assert "Leeds" in cand["facts"]["bio"] and cand["label"] == "Registered janedoe.dev (2014 to 2020)"
    known = {"names": ["Jane Doe"], "emails": ["jane@example.org"], "city": "Leeds"}
    scored = S.score(cand, known)
    assert any("known town" in r for r in scored["agree"]) and any("same name" in r for r in scored["agree"])
    offered = {(s["field"], s["value"]) for s in S.suggestions(cand, known)}
    assert ("websites", "https://janedoe.dev") in offered and ("phones", "+447911123456") in offered


# ---------------------------------------------------------------- professional registers
NPI_ROW = {"number": "1720209208", "enumeration_type": "NPI-1",
           "basic": {"first_name": "JANE", "last_name": "DOE", "credential": "RN", "enumeration_date": "2007-05-01",
                     "status": "A"},
           "addresses": [{"address_purpose": "MAILING", "city": "ALBANY", "state": "NY"},
                         {"address_purpose": "LOCATION", "city": "NEW YORK", "state": "NY",
                          "telephone_number": "212-305-7674"}],
           "taxonomies": [{"desc": "Registered Nurse, Pediatrics", "primary": True, "state": "NY", "license": "005708"}]}  # fmt: skip


def test_an_npi_entry_is_read_as_a_record():
    record = P.npi_record(NPI_ROW)
    assert record["url"] == "https://npiregistry.cms.hhs.gov/provider-view/1720209208"
    assert record["about"] == "Jane Doe, RN: Registered Nurse, Pediatrics"
    assert record["town"] == "New York" and "NY licence 005708" in record["summary"] and record["date"] == "2007-05-01"
    assert P.npi_record({**NPI_ROW, "enumeration_type": "NPI-2"}) is None  # an organisation


async def test_registers_keep_the_known_town_and_name(keys):  # noqa: F811
    keys(web_search_api_key="brave-key-123")
    other = {**NPI_ROW, "number": "1111111111", "addresses": [{"address_purpose": "LOCATION", "city": "DALLAS"}]}
    uk = {"web": {"results": [
        {"url": "https://solicitors.lawsociety.org.uk/person/123/jane-doe", "title": "Jane Doe | Find a Solicitor",
         "description": "Jane Doe, solicitor at Doe & Co, Leeds"},
        {"url": "https://www.gmc-uk.org/doctors/7000000", "title": "Dr John Smith", "description": "GMC"},
        {"url": "https://example.com/jane-doe", "title": "Jane Doe", "description": "not a register"},
    ]}}  # fmt: skip
    http = Engines({r"npiregistry": {"result_count": 2, "results": [NPI_ROW, other]}, r"brave": uk})
    person = Entity.create(EntityType.PERSON, "Jane Doe")
    out = await collect(P.ProfessionalRegistersModule(), person, http, cfg(person, city="New York"))
    assert [r["npi"] for r in person.metadata["professional_records"]] == ["1720209208"]
    pages = [x for x in out if isinstance(x, Entity)]
    assert [p.value for p in pages] == ["https://solicitors.lawsociety.org.uk/person/123/jane-doe"]
    assert pages[0].metadata["mention_kind"] == "professional register"
    npi = next(c for c in http.calls if "npiregistry" in c[1])[2]["params"]
    assert npi["first_name"] == "Jane" and npi["last_name"] == "Doe" and npi["enumeration_type"] == "NPI-1"
    assert npi["city"] == "new york"  # the registry narrows to the known town itself
    cands = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv-1")
    assert (
        cands[0]["label"].startswith("US NPI Registry: Jane Doe, RN")
        and cands[0]["facts"]["location"] == "New York, NY"
    )


async def test_a_common_name_with_no_known_town_shows_no_us_entries():
    rows = [{**NPI_ROW, "number": f"17202092{i:02d}"} for i in range(8)]
    http = Engines({r"npiregistry": {"result_count": 8, "results": rows}})
    person = Entity.create(EntityType.PERSON, "Jane Doe")
    await collect(P.ProfessionalRegistersModule(), person, http, cfg(person))
    assert "professional_records" not in person.metadata


def test_the_owner_console_has_the_whoxy_key():
    from argus.core.runtime_config import FIELDS

    assert next(f for f in FIELDS if f.name == "whoxy_api_key").kind == "secret"
