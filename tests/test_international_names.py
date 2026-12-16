"""International names (1.220.0): nicknames, name particles and common names."""

from __future__ import annotations

import pytest

from argus.intel import transliterate as T
from argus.intel import watchlists
from argus.intel.names import blocking_keys, commonness, similarity, without_particles


def test_nicknames_match_their_full_name_but_not_each_other():
    assert similarity("Bob Smith", "Robert Smith") >= 0.9
    assert similarity("Pepe García", "José Garcia") >= 0.9
    assert similarity("Sasha Petrov", "Aleksandr Petrov") >= 0.9
    assert similarity("Hans Müller", "Johannes Mueller") >= 0.88
    assert similarity("Bill Smith", "Will Smith") == 0.0  # both William, and often two different people
    assert similarity("Bob Smith", "Robert Smith") < similarity("Robert Smith", "Robert Smith")  # still a step down
    assert similarity("John Smith", "Johnson Smithers") == 0.0  # unchanged: every word must match


def test_particles_are_optional():
    assert similarity("Mohammed Al-Saud", "Mohammed Saud") == 1.0
    assert similarity("Maria de la Cruz", "Maria Cruz") == 1.0
    assert similarity("Ludwig van Beethoven", "Ludwig Beethoven") == 1.0
    assert similarity("Abdullah bin Ahmed Al Thani", "Abdullah Al-Thani") >= 0.9
    # A particle that is the name itself stays: "Le" is a Vietnamese family name.
    assert without_particles(["le", "thanh"]) == ["le", "thanh"]
    assert similarity("Le Thanh", "Tran Thanh") == 0.0


def test_blocking_keys_follow_nicknames_and_skip_particles():
    keys = blocking_keys("Bob van der Berg", kind="person")
    assert keys == {"bob", "rob", "ber"}  # Robert's key too; not "van" or "der"
    assert blocking_keys("Acme van Holdings", kind="company") >= {"acm", "van"}  # companies keep every word


def test_how_common_a_name_is():
    assert commonness("John Smith") == "very common"
    assert commonness("SMITH, John") == "very common"
    assert commonness("Maria García") == "very common"
    assert commonness("Wang Wei") == commonness("Nguyen Van Anh") == commonness("Kim Min-jun") == "very common"
    assert commonness("Xavier Smith") == "common"
    assert commonness("Zbigniew Brzezinski") == ""
    assert commonness("Smith") == ""  # one word: not a person's whole name


def test_nicknames_are_offered_as_name_variants():
    found = {v["value"]: v for v in T.variants("Robert Smith") if v["kind"] == "nickname"}
    assert set(found) == {"Bob Smith", "Bobby Smith", "Rob Smith", "Robbie Smith"}
    assert (
        found["Bob Smith"]["how"] == "Bob is a nickname for Robert" and found["Bob Smith"]["confidence"] == "possible"
    )
    back = [v for v in T.variants("Pepe García") if v["kind"] == "nickname"]
    assert [(v["value"], v["how"]) for v in back] == [("Jose García", "Pepe is short for Jose")]
    assert [v for v in T.variants("Robert") if v["kind"] == "nickname"] == []  # a first name alone: nothing to search


@pytest.fixture
def lists():
    watchlists.reset()
    watchlists._install([
        watchlists.Listing("OFAC SDN List", "1", "SMITH, Robert", "person", ["SDGT"]),
        watchlists.Listing("OFAC SDN List", "2", "AL-SAUD, Mohammed bin Fahd", "person", ["SDGT"]),
        watchlists.Listing("OFAC SDN List", "3", "BRZEZINSKI, Zbigniew Kazimierz", "person", ["SDGT"]),
    ])  # fmt: skip
    yield
    watchlists.reset()


def test_screening_finds_nicknames_and_flags_common_names(lists):
    bob = watchlists.screen("Bob Smith", kind="person")
    assert [m["ref"] for m in bob] == ["1"] and bob[0]["common_name"] == "common"
    assert watchlists.screen("Robert Smith", kind="person")[0]["common_name"] == "very common"
    saud = watchlists.screen("Mohammed Al Saud", kind="person")
    assert [m["ref"] for m in saud] == ["2"]
    rare = watchlists.screen("Zbigniew Brzezinski", kind="person")
    assert rare and rare[0]["common_name"] == ""


def test_the_names_api(make_client):
    client = make_client(monitors_enabled="false")
    r = client.get("/api/v2/names", params={"q": "Robert Smith", "compare": "Bob Smith"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["commonness"] == "very common" and body["compare"]["score"] >= 0.9
    assert "Bob Smith" in [v["value"] for v in body["variants"]]
    assert client.get("/api/v2").json()["resources"]["names"] == "/api/v2/names"
