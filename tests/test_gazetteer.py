"""Places, the same in any language (1.219.0): built-in country and state names, and a GeoNames copy the operator
saved (never downloaded: GeoNames' robots.txt asks robots not to)."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from argus.collect import local
from argus.collect import registers as reg
from argus.intel import gazetteer as G
from argus.intel import subjects as S


def _row(gid, name, alt, lat, lon, cc, admin1, pop, feature="P", code="PPL"):
    cols = [str(gid), name, name, alt, str(lat), str(lon), feature, code, cc, "", admin1, "", "", "", str(pop), "",
            "", "Europe/Berlin", "2026-01-01"]  # fmt: skip
    return "\t".join(cols)


ROWS = [
    _row(2867714, "Munich", "München,Monaco di Baviera,Munich,Мюнхен,MUC", 48.13743, 11.57549, "DE", "02", 1260391),
    _row(5145476, "Akron", "Akron Ohio", 41.08144, -81.51901, "US", "OH", 190469),
    _row(5411470, "Akron", "", 40.16054, -103.21438, "US", "CO", 1702),
    _row(4250542, "Springfield", "", 39.80172, -89.64371, "US", "IL", 116250),
    _row(4409896, "Springfield", "", 37.21533, -93.29824, "US", "MO", 166810),
    _row(4951788, "Springfield", "", 42.10148, -72.58981, "US", "MA", 155929),
    _row(4180439, "Atlanta", "ATL,Atlanta", 33.749, -84.38798, "US", "GA", 498044),
    _row(611717, "Tbilisi", "Tiflis,თბილისი,TBS", 41.69411, 44.83368, "GE", "TB", 1049498),
    _row(2643743, "London", "Londres,Londra,Лондон,LON", 51.50853, -0.12574, "GB", "ENG", 8961989),
    _row(6058560, "London", "", 42.98339, -81.23304, "CA", "08", 346765),
    _row(2747373, "The Hague", "Den Haag,'s-Gravenhage,La Haye", 52.07667, 4.29861, "NL", "11", 474292),
    _row(9999999, "Munich Airport", "", 48.35, 11.78, "DE", "02", 0, feature="S", code="AIRP"),  # not a town
]
ADMIN1_ROWS = [
    "DE.02\tBavaria\tBavaria\t2951839", "US.OH\tOhio\tOhio\t5165418", "US.CO\tColorado\tColorado\t5417618",
    "US.IL\tIllinois\tIllinois\t4896861", "US.MO\tMissouri\tMissouri\t4398678",
    "US.MA\tMassachusetts\tMassachusetts\t6254926", "US.GA\tGeorgia\tGeorgia\t4197000",
    "GE.TB\tTbilisi\tTbilisi\t611716", "GB.ENG\tEngland\tEngland\t6269131", "CA.08\tOntario\tOntario\t6093943",
    "NL.11\tSouth Holland\tSouth Holland\t2743698",
]  # fmt: skip
ADMIN1 = "\n".join(ADMIN1_ROWS)


def saved(folder: Path) -> Path:
    folder.mkdir(exist_ok=True)
    with zipfile.ZipFile(folder / "cities1000.zip", "w") as book:
        book.writestr("cities1000.txt", "\n".join(ROWS) + "\n")
    (folder / "admin1CodesASCII.txt").write_text(ADMIN1 + "\n")
    return folder


@pytest.fixture(autouse=True)
def _fresh():
    G.forget()
    yield
    G.forget()


def test_built_in_names_without_geonames():
    import anyio

    assert G.place_key("Saint-Étienne") == "saint etienne" and G.place_key("Straße") == "strasse"
    for written, code in (("Germany", "DE"), ("Deutschland", "DE"), ("Allemagne", "DE"), ("Royaume-Uni", "GB"),
                          ("UK", "GB"), ("England", "GB"), ("USA", "US"), ("Estados Unidos", "US")):  # fmt: skip
        assert G.country_code(written) == code, written
    assert G.us_state("Ohio") == "oh" and G.us_state("OH") == "oh" and G.us_state("Bavaria") == ""
    # The state before the country, then the country: GeoNames, when loaded, says which has the town.
    assert G.readings("Atlanta, Georgia") == ("Atlanta", [("ga", "US"), ("", "GE")])
    assert G.readings("Berlin, DE") == ("Berlin", [("de", "US"), ("", "DE")])
    assert G.readings("Springfield, Sangamon County, Illinois, USA")[1][0] == ("il", "US")

    async def go():
        akron = await G.resolve("Akron, Ohio")
        assert (akron.town, akron.region, akron.country, akron.id) == ("Akron", "oh", "US", "")
        assert akron.label == "Akron, OH, US"
        germany = await G.resolve("Deutschland")
        assert (germany.country, germany.certain, germany.label) == ("DE", True, "Germany")

    anyio.run(go)
    # Without GeoNames, towns compare as written (as before 1.219.0).
    assert G.same_place({"location": "Akron, OH"}, {"location": "akron, ohio"})
    assert not G.same_place({"location": "München, Bayern"}, {"location": "Munich, Germany"})
    assert not G.same_place({"location": "Akron"}, {"location": "Akron"})  # a town alone is too common


def test_the_geonames_files_are_read(tmp_path):
    folder = saved(tmp_path / "geo")
    paths = sorted(folder.iterdir())
    places = {r.record_id: r for r in reg.parse_geonames(paths)}
    assert "9999999" not in places and len(places) == 11  # populated places only
    munich = places["2867714"]
    assert munich.place and munich.data["region"] == "Bavaria" and munich.data["population"] == 1260391
    assert (munich.data["lat"], munich.data["lon"], munich.data["country"]) == (48.1374, 11.5755, "DE")
    names = [r for r in reg.parse_geonames_names(paths) if r.link_id == "2867714"]
    assert sorted(r.name for r in names) == ["Monaco di Baviera", "München", "Мюнхен"]  # not "Munich" or "MUC"
    assert names[0].data["country"] == "DE" and names[0].data["place"] == "2867714"
    assert len({r.record_id for r in reg.parse_geonames_names(paths)}) == len(list(reg.parse_geonames_names(paths)))
    assert reg.name_key("\u2019s-Gravenhage", place=True) == "s gravenhage"
    assert reg.name_key("The Hague", place=True) == "the hague"  # every word counts in a place name


@pytest.fixture
def geo(make_client, tmp_path):
    c = make_client(registers="geonames", geonames_files=str(saved(tmp_path / "geo")), monitors_enabled="false", geocoder_url="",
                    notifications_enabled="false", report_schedules_enabled="false")  # fmt: skip
    store = c.app.state.registers
    assert store.enabled == ["geonames", "geonames_names"]
    assert c.portal.call(lambda: store.refresh("geonames"))["records"] == 11
    assert c.portal.call(lambda: store.refresh("geonames_names"))["records"] > 10
    assert local.ready("geonames") is store
    return c


def test_towns_resolve_whatever_the_language(geo):
    def where(text):
        return geo.portal.call(lambda: G.resolve(text))

    munich = where("München, Bayern")  # "Bayern" isn't GeoNames' region name: the only München is enough
    assert (munich.id, munich.certain, munich.label) == ("geonames:2867714", True, "Munich, Bavaria, DE")
    assert where("Munich, Germany").id == where("Monaco di Baviera").id == "geonames:2867714"
    assert where("Akron, OH").id == "geonames:5145476" and where("Akron, Colorado").id == "geonames:5411470"
    akron = where("Akron")  # alone: the one 100 times the size of the other
    assert akron.id == "geonames:5145476" and akron.certain and akron.others[0]["id"] == "geonames:5411470"
    springfield = where("Springfield")
    assert springfield.id and not springfield.certain  # three of a size: which one isn't known
    assert where("Springfield, MA").id == "geonames:4951788"
    assert where("Atlanta, Georgia").id == "geonames:4180439"
    assert where("Tbilisi, Georgia").id == "geonames:611717"  # no Tbilisi in the US state: the country
    assert where("Londres, Royaume-Uni").id == "geonames:2643743"
    assert where("London, Ontario").id == "geonames:6058560" and where("London, UK").id == "geonames:2643743"
    assert where("Den Haag, Netherlands").label == "The Hague, South Holland, NL"
    assert where("Atlantis, Greece").id == ""


def test_records_giving_the_same_town_in_two_languages_back_each_other_up(geo):
    def record(cid, source, location):
        return {"id": cid, "kind": "record", "status": "open", "source": source,
                "facts": {"location": location, "record": f"{source} entry"}}  # fmt: skip

    found = [record("r1", "register_a", "München, Bayern"), record("r2", "register_b", "Munich, Germany"),
             record("r3", "register_c", "Springfield, Illinois"), record("r4", "register_d", "Springfield, Missouri")]  # fmt: skip
    candidates = {c["id"]: c for c in found}
    assert S.record_reasons(candidates) == {}  # as written they differ
    assert geo.portal.call(lambda: G.tag(found)) == 4
    assert found[0]["facts"]["place"] == {"id": "geonames:2867714", "label": "Munich, Bavaria, DE", "country": "DE",
                                          "lat": 48.1374, "lon": 11.5755, "credit": G.CREDIT}  # fmt: skip
    reasons = S.record_reasons(candidates)
    assert set(reasons) == {"r1", "r2"} and "same town (Munich, Germany" in reasons["r1"][0]
    # A record from before the copy was loaded (no place) still compares as written.
    candidates["r5"] = record("r5", "register_e", "Springfield, IL")
    assert "r5" in S.record_reasons(candidates) and "r3" in S.record_reasons(candidates)


def test_the_places_api_and_the_map(geo):
    r = geo.get("/api/v2/places", params={"q": "Den Haag, NL"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["gazetteer"] and body["place"]["id"] == "geonames:2747373" and body["place"]["credit"] == G.CREDIT
    assert body["place"]["country_name"] == "Netherlands"
    assert geo.get("/api/v2").json()["resources"]["places"] == "/api/v2/places"

    geo.post("/api/demo")
    case = geo.post("/api/cases", json={"title": "Places", "confirmed": True,
                                        "purpose": "Checking where a fundraiser says they are"}).json()  # fmt: skip
    town = geo.post(f"/api/cases/{case['id']}/items",
                    json={"kind": "entity", "data": {"type": "location", "value": "Akron, Ohio"}}).json()  # fmt: skip
    street = geo.post(f"/api/cases/{case['id']}/items",
                      json={"kind": "entity", "data": {"type": "address", "value": "12 High St, Akron"}}).json()  # fmt: skip
    assert geo.get(f"/api/cases/{case['id']}/places").json()["geocoding"]  # the gazetteer alone is enough
    placed = geo.post(f"/api/cases/{case['id']}/items/{town['id']}/geocode")
    assert placed.status_code == 200, placed.text
    attrs = placed.json()["data"]["attributes"]
    assert (attrs["lat"], attrs["lon"], attrs["geocoded_by"]) == ("41.0814", "-81.519", "gazetteer")
    # A street address isn't a town: it needs the geocoder, which is off here.
    assert geo.post(f"/api/cases/{case['id']}/items/{street['id']}/geocode").status_code == 409
    audit = [e for e in geo.get("/api/audit").json() if e["action"] == "case.geocode"]
    assert audit and audit[0]["details"]["route"] == "none (local gazetteer)"


def test_geonames_is_never_downloaded(make_client):
    def no_web():
        raise AssertionError("GeoNames must not be fetched")

    c = make_client(registers="geonames", monitors_enabled="false")
    store = c.app.state.registers
    store.http_factory = no_web
    result = c.portal.call(lambda: store.refresh("geonames"))
    assert result["status"] == "failed" and "robots" in result["error"] and "cities1000.zip" in result["error"]
    status = {s["register"]: s for s in c.portal.call(store.status)}["geonames"]
    assert status["licence"] == "CC BY 4.0" and status["last_import"]["status"] == "failed"
    assert local.ready("geonames") is None
