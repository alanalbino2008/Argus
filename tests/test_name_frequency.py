"""Name rarity (1.224.0): how many people share a name, from the Census surname and Social Security first-name
files, weighs "the same name" in scoring v2."""

from __future__ import annotations

import contextlib
import zipfile
from pathlib import Path

import pytest

from argus.collect import registers as reg
from argus.intel import name_frequency as nf
from argus.intel import scoring
from tests.test_register_copies import _Resp, _Web

CENSUS = """name,rank,count,prop100k,cum_prop100k,pctwhite,pctblack,pctapi,pctaian,pct2prace,pcthispanic
SMITH,1,2442977,828.19,828.19,70.9,23.11,0.5,0.89,2.19,2.4
GARCIA,6,1166120,395.32,3077.89,5.38,0.45,1.41,0.47,0.26,92.03
OBRIEN,700,73990,25.08,40000.00,95,2,0.4,0.6,1.5,0.5
QUARRINGTON,150000,104,0.04,89000.00,95,0,0,0,0,5
ALL OTHER NAMES,0,29312001,9936.97,9936.97,66.65,8.53,7.97,0.86,2.32,13.67
"""
YOB = {
    "yob1960.txt": "John,M,80000\nMaria,F,20000\nZebulon,M,9\n",
    "yob1990.txt": "John,M,40000\nMaria,F,15000\nJohn,F,300\nSiobhan,F,500\n",
}


@pytest.fixture(autouse=True)
def _forget_tables():
    yield
    nf.install("surname", None)
    nf.install("given", None)


def _zip(path: Path, members: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, text in members.items():
            z.writestr(name, text)
    return path


def test_both_files_are_read_even_though_both_are_called_names_zip(tmp_path):
    (tmp_path / "census").mkdir()
    census = _zip(tmp_path / "census" / "names.zip", {"Names_2010Census.csv": CENSUS, "Names_2010Census.xlsx": "x"})
    ssa = _zip(tmp_path / "names.zip", {**YOB, "NationalReadMe.pdf": "about"})
    surnames = {r.record_id: r for r in reg.parse_census_surnames([census, ssa])}
    assert set(surnames) == {"smith", "garcia", "obrien", "quarrington"}  # not "all other names", nothing from SSA
    assert surnames["smith"].name == "Smith" and surnames["smith"].data == {"count": 2442977, "rank": 1,
                                                                            "per_100k": 828.19}  # fmt: skip
    given = {r.record_id: r for r in reg.parse_ssa_names([census, ssa])}
    assert set(given) == {"john", "maria", "zebulon", "siobhan"}
    assert given["john"].data == {"count": 120300, "female": 300, "male": 120000, "from": 1960, "to": 1990}
    assert given["zebulon"].data["count"] == 9


@pytest.fixture
def client(make_client, tmp_path):
    folder = tmp_path / "names"
    folder.mkdir()
    return make_client(registers="names", name_files=str(folder), monitors_enabled="false",
                       notifications_enabled="false", report_schedules_enabled="false"), folder  # fmt: skip


def test_census_is_downloaded_and_the_ssa_file_only_ever_read_from_the_folder(client, tmp_path):
    c, folder = client
    store = c.app.state.registers
    assert store.enabled == ["census_surnames", "ssa_names"]
    web = _Web({store.settings.census_surnames_url: _Resp(_zip(tmp_path / "dl.zip", {"Names_2010Census.csv": CENSUS})
                                                          .read_bytes())})  # fmt: skip
    store.http_factory = lambda: contextlib.nullcontext(web)
    assert c.portal.call(lambda: store.refresh("census_surnames"))["records"] == 4
    assert web.asked == [(store.settings.census_surnames_url, {})]
    assert c.portal.call(lambda: store.refresh("census_surnames")) == {"status": "unchanged"}  # once a decade

    missing = c.portal.call(lambda: store.refresh("ssa_names"))
    assert missing["status"] == "failed" and missing["error"] == "no saved copy in the folder"
    assert len(web.asked) == 1  # ssa.gov never asked
    _zip(folder / "names.zip", YOB)
    assert c.portal.call(lambda: store.refresh("ssa_names"))["records"] == 4
    status = {s["register"]: s for s in c.portal.call(store.status)}
    assert status["ssa_names"]["licence"] == "Public domain"
    assert status["census_surnames"]["publisher"] == "US Census Bureau"

    assert c.portal.call(lambda: nf.refresh(c.app.state.db)) is True
    assert nf.loaded() == {"surname": 4, "given": 4}
    assert c.portal.call(lambda: nf.refresh(c.app.state.db)) is False  # nothing newer
    john_smith = nf.namesakes("John Smith")
    assert john_smith is not None and john_smith > 10_000
    assert nf.namesakes("SMITH, John") == john_smith  # written surname first
    assert nf.namesakes("Zebulon Quarrington") == 1
    assert nf.namesakes("Siobhan O'Brien") == nf.namesakes("Siobhan OBrien") > 1  # OBRIEN in the Census file
    assert nf.namesakes("Maria") is None and nf.namesakes("Ngozi Smith") is None  # one word; a name not in the file


def test_the_ssa_file_is_never_downloaded_without_a_folder(make_client):
    c = make_client(registers="names", monitors_enabled="false")
    out = c.portal.call(lambda: c.app.state.registers.refresh("ssa_names"))
    assert out["status"] == "failed" and "ssa.gov refuses automated requests" in out["error"]


def test_namesakes_weigh_the_same_name():
    nf.install("surname", nf.build([("smith", 2442977), ("quarrington", 104), ("garcia", 1166120)],
                                   total=nf.CENSUS_PEOPLE))  # fmt: skip
    nf.install("given", nf.build([("john", 5_200_000), ("maria", 600_000), ("zebulon", 900)], total=360_000_000))
    common = scoring.evaluate(["the same name (John Smith)"], [], grade="probable")
    rare = scoring.evaluate(["the same name (Zebulon Quarrington)"], [], grade="probable")
    middling = scoring.evaluate(["the same name (Maria Garcia)"], [], grade="probable")
    assert common["score"] < middling["score"] < rare["score"]
    note = rare["explain"]["drivers"][0]["note"]
    assert note.startswith("fewer than 10 people in the US") and "US Census Bureau" in note
    assert common["explain"]["drivers"][0]["note"].startswith("about ")
    assert rare["explain"]["drivers"][0]["factor"] == 6.0 and common["explain"]["drivers"][0]["factor"] == 1.3
    # A name the files don't know falls back to the built-in list, as before.
    other = scoring.evaluate(["the same name (Ngozi Okonjo)"], [], grade="probable")
    assert other["explain"]["drivers"][0]["factor"] == 4.0 and "note" not in other["explain"]["drivers"][0]
    nf.install("given", None)
    assert scoring.evaluate(["the same name (John Smith)"], [], grade="probable")["explain"]["drivers"][0][
        "note"] == "a very common name"  # fmt: skip


def test_the_tables_are_small():
    table = nf.build([(f"name{i}", i) for i in range(160_000)])
    size = table.hashes.itemsize * len(table.hashes) + table.counts.itemsize * len(table.counts)
    assert size < 3 * 1024 * 1024 and table.count("name12345") == 12345 and table.count("nobody") is None
