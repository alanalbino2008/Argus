"""1.194.0: a record backed up by another, independent register counts for more."""

from __future__ import annotations

from argus.core.models import Entity, EntityType
from argus.intel import subjects as S


def person(**lists) -> Entity:
    return Entity.create(EntityType.PERSON, "Jane Doe", depth=0, source_module="seed", metadata=lists)


def records(entity: Entity) -> dict[str, dict]:
    found = S._record_candidates(entity, {"kind": "name", "value": "Jane Doe"}, "inv")
    return {c["id"]: {**c, "status": "open"} for c in found}


def by_register(cands: dict[str, dict], prefix: str) -> dict:
    return next(c for c in cands.values() if c["facts"]["record"].startswith(prefix))


FAA = {"register": "US aircraft register (FAA)", "about": "N12345: Cessna 172", "town": "Akron", "state": "OH",
       "url": "https://registry.faa.gov/x/12345"}  # fmt: skip
FEC = {"register": "US political donations (FEC)", "about": "2 donations", "town": "Akron", "state": "OH",
       "employer": "Acme Logistics", "url": "https://www.fec.gov/x"}  # fmt: skip
PLAY = {"register": "Google Play developer", "about": "1 app", "town": "Cleveland", "state": "OH",
        "phone": "+1 (216) 555-0142", "url": "https://play.google.com/x"}  # fmt: skip
PDL = {"register": "Commercial people data (People Data Labs)", "about": "match", "town": "Akron", "state": "ohio",
       "employer": "ACME LOGISTICS, INC.", "phone": "2165550142"}  # fmt: skip


def test_each_record_carries_the_module_that_found_it():
    cands = records(person(aircraft=[FAA], donations=[FEC], people_data=[PDL]))
    assert {c["facts"]["record"].split(" (")[0]: c["source"] for c in cands.values()} == {
        "US aircraft register": "aircraft_owners", "US political donations": "political_donations",
        "Commercial people data": "people_data",
    }  # fmt: skip


def test_independent_registers_back_each_other_up():
    cands = records(person(aircraft=[FAA], donations=[FEC], apps=[PLAY], people_data=[PDL]))
    reasons = S.record_reasons(cands)
    faa, fec = by_register(cands, "US aircraft"), by_register(cands, "US political")
    play, pdl = by_register(cands, "Google Play"), by_register(cands, "Commercial")
    assert reasons[faa["id"]] == ["another register gives the same town (Akron, OH: US political donations (FEC))"]
    assert reasons[fec["id"]] == ["another register gives the same town (Akron, OH: US aircraft register (FAA))"]
    # the broker's record is backed up by registers (its "ohio" is Ohio; "ACME LOGISTICS, INC." is Acme Logistics) ...
    assert reasons[pdl["id"]] == [
        "another register gives the same town (Akron, OH: US political donations (FEC))",
        "another register gives the same employer (Acme Logistics: US political donations (FEC))",
        "another register gives the same phone number (+1 (216) 555-0142: Google Play developer)",
    ]
    # ... but never backs anything up: the Play record's phone is only on the broker's record
    assert play["id"] not in reasons


def test_the_same_source_never_backs_itself_up_and_a_town_needs_its_state():
    twin = {**FEC, "about": "1 donation", "url": "https://www.fec.gov/y"}
    no_state = {**FAA, "state": ""}
    cands = records(person(donations=[FEC, twin], aircraft=[no_state]))
    assert S.record_reasons(cands) == {}


def test_a_confirmed_record_is_named_and_rejected_ones_count_for_nothing():
    cands = records(person(aircraft=[FAA], donations=[FEC]))
    faa, fec = by_register(cands, "US aircraft"), by_register(cands, "US political")
    fec["status"] = "confirmed"
    assert S.record_reasons(cands)[faa["id"]][0].startswith("a confirmed record gives the same town")
    fec["status"] = "rejected"
    assert S.record_reasons(cands) == {}


def test_backing_up_raises_the_score():
    alone = records(person(aircraft=[FAA]))
    S.rescore(alone, {"names": ["Jane Doe"]})
    together = records(person(aircraft=[FAA], donations=[FEC]))
    S.rescore(together, {"names": ["Jane Doe"]})
    before = next(iter(alone.values()))
    after = by_register(together, "US aircraft")
    assert after["score"] == before["score"] + 20
    assert any(a.startswith("another register gives the same town") for a in after["agree"])
