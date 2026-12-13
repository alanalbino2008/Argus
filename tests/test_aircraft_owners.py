"""1.188.0: aircraft registered to a person, from the FAA register (a saved copy, or a configured download)."""

from __future__ import annotations

import zipfile

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import aircraft_register as faa
from argus.intel import subjects as S
from argus.modules.identity.aircraft_owners import AircraftOwnersModule

HEADER = ("N-NUMBER,SERIAL NUMBER,MFR MDL CODE,ENG MFR MDL,YEAR MFR,TYPE REGISTRANT,NAME,STREET,STREET2,CITY,STATE,"
          "ZIP CODE,REGION,COUNTY,COUNTRY,LAST ACTION DATE,CERT ISSUE DATE,CERTIFICATION,TYPE AIRCRAFT,TYPE ENGINE,"
          "STATUS CODE,MODE S CODE,FRACT OWNER,AIR WORTH DATE,OTHER NAMES(1),OTHER NAMES(2),OTHER NAMES(3),"
          "OTHER NAMES(4),OTHER NAMES(5),EXPIRATION DATE,UNIQUE ID,KIT MFR, KIT MODEL,MODE S CODE HEX,")  # fmt: skip


def row(n, model, year, kind, name, street, city, state, issued, *others):
    names = [*others, "", "", "", "", ""][:5]
    cells = [n, "123", model, "41514", year, kind, name, street, "", city, state, "441130000", "2", "035", "US",
             "20240101", issued, "1N", "4", "1", "V", "51", "", "20000101", *names, "20300131", "1", "", "", "A1"]  # fmt: skip
    return ",".join(f"{c:<10}" if i in (0, 6) else c for i, c in enumerate(cells))


ROWS = [
    row("12345", "2072738", "1978", "1", "DOE JANE M", "1 HANGAR RD", "CLEVELAND", "OH", "20190312"),
    row("678JD", "2072738", "2004", "4", "SMITH ALEX", "9 RUNWAY LN", "AKRON", "OH", "20210601", "DOE JANE"),
    row("555AC", "2072738", "2010", "3", "DOE JANE AVIATION LLC", "2 FIELD", "DAYTON", "OH", "20200101"),
    row("999XY", "2072738", "1999", "1", "DOE JOHN", "3 APRON", "CLEVELAND", "OH", "20150101"),
]
MODELS = "CODE,MFR,MODEL,TYPE-ACFT\n2072738,CESSNA,172N,4\n"


def write_register(folder):
    (folder / "MASTER.txt").write_text(HEADER + "\n" + "\n".join(ROWS) + "\n", encoding="latin-1")
    (folder / "ACFTREF.txt").write_text(MODELS, encoding="latin-1")


def test_search_matches_owner_and_co_owner_not_companies(tmp_path):
    write_register(tmp_path)
    faa._models.clear()
    records = faa.search_file(tmp_path / "MASTER.txt", "Jane Doe")
    assert [r["n_number"] for r in records] == ["N12345", "N678JD"]  # the LLC and John are not her
    first, second = records
    assert first["name"] == "Jane M Doe" and first["registrant"] == "Individual"
    assert first["aircraft"] == "CESSNA 172N" and first["year"] == "1978" and first["town"] == "Cleveland"
    assert first["certificate_issued"] == "2019-03-12" and first["expires"] == "2030-01-31" and first["zip"] == "44113"
    assert first["url"].endswith("nNumberTxt=12345") and "since 2019-03-12" in first["about"]
    assert second["registrant"] == "Co-owner" and second["town"] == "Akron"
    assert faa.search_file(tmp_path / "MASTER.txt", "Doe") == []  # one word is not a name


async def test_module_reads_a_saved_zip_and_puts_known_town_first(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    write_register(src)
    archive = tmp_path / "ReleasableAircraft.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.write(src / "MASTER.txt", "MASTER.txt")
        z.write(src / "ACFTREF.txt", "ACFTREF.txt")
    monkeypatch.setattr(faa, "_folder", lambda: tmp_path / "out")
    monkeypatch.setattr(get_settings(), "faa_registry_url", "")
    monkeypatch.setattr(get_settings(), "faa_registry_file", str(archive))
    faa._models.clear()
    assert AircraftOwnersModule.is_configured()
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={"city": "Akron"})
    assert [x async for x in AircraftOwnersModule().run(person, None, cfg)] == []  # type: ignore[arg-type]
    assert [r["n_number"] for r in person.metadata["aircraft"]] == ["N678JD", "N12345"]


async def test_off_without_settings_and_records_become_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "faa_registry_url", "")
    monkeypatch.setattr(get_settings(), "faa_registry_file", None)
    assert not AircraftOwnersModule.is_configured()
    assert await faa.ensure(None) is None
    write_register(tmp_path)
    faa._models.clear()
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0, source_module="aircraft_owners",
                           metadata={"aircraft": faa.search_file(tmp_path / "MASTER.txt", "Jane Doe")})  # fmt: skip
    recs = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv1")
    assert len(recs) == 2 and recs[0]["label"].startswith("US aircraft register (FAA): N12345")
    assert recs[0]["facts"]["location"] == "Cleveland, OH" and recs[0]["grade"] == "possible"
    assert "aircraft_owners" in S.SEARCHES["name"]["modules"]
