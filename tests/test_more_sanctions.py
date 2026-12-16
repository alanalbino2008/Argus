"""More sanctions lists (1.217.0): the EU, Canada, Switzerland and Australia, beside the US, UK and UN.

The EU, Canadian and Swiss samples are entries cut from the official files (December 2026). Australia's site
doesn't answer automated downloads from everywhere, so its workbook is built here in DFAT's layout.
"""

from __future__ import annotations

import io
import shutil
import zipfile
from pathlib import Path

import pytest

from argus.core.settings import get_settings
from argus.intel import watchlists
from tests.test_companies import FakeSession

DATA = Path(__file__).parent / "data" / "sanctions"
AU_HEADER = ["Reference", "Name of Individual or Entity", "Type", "Name Type", "Date of Birth", "Place of Birth",
             "Citizenship", "Address", "Additional Information", "Listing Information", "Committees", "Control Date"]  # fmt: skip
AU_ROWS = [
    ["1", "Ivan Petrovich SIDOROV", "Individual", "Primary Name", "12/03/1961", "Moscow", "Russian", "", "", "", "Russia", ""],
    ["1a", "Ivan SIDOROFF", "Individual", "Alias", "", "", "", "", "", "", "Russia", ""],
    ["2", "Example Shipping Holdings Ltd", "Entity", "Primary Name", "", "", "", "Dubai", "", "", "Iran", ""],
    ["2a", "ESH Ltd", "Entity", "Alias", "", "", "", "", "", "", "Iran", ""],
]  # fmt: skip


def _xlsx(rows: list[list[str]]) -> bytes:
    """A workbook as Excel writes it: some text in the shared table, some inline."""
    shared = sorted({v for row in rows for v in row if v} - {v for row in rows[1:] for v in row[1:2]})
    index = {v: i for i, v in enumerate(shared)}

    def col(i: int) -> str:
        return chr(65 + i) if i < 26 else "A" + chr(65 + i - 26)

    def cell(r: int, c: int, v: str) -> str:
        if v in index:
            return f'<c r="{col(c)}{r}" t="s"><v>{index[v]}</v></c>'
        return f'<c r="{col(c)}{r}" t="inlineStr"><is><t>{v}</t></is></c>'

    sheet_rows = "".join(f'<row r="{r}">' + "".join(cell(r, c, v) for c, v in enumerate(row) if v) + "</row>"
                         for r, row in enumerate([["Consolidated List"], *rows], start=1))  # fmt: skip
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as book:
        book.writestr(
            "xl/sharedStrings.xml", f"<sst {ns}>" + "".join(f"<si><t>{v}</t></si>" for v in shared) + "</sst>"
        )
        book.writestr("xl/worksheets/sheet1.xml", f"<worksheet {ns}><sheetData>{sheet_rows}</sheetData></worksheet>")
    return out.getvalue()


def test_the_eu_list():
    found = watchlists.parse_eu((DATA / "eu-sanctions.xml").read_bytes())
    saddam, lukashenka, firm = found
    assert saddam.name == "Saddam Hussein Al-Tikriti" and "Abu Ali" in saddam.aliases  # the full name before nicknames
    assert saddam.details == {"Date of birth": "1937-04-28", "Nationality": "Iraq"} and saddam.programs == ["IRQ"]
    assert lukashenka.name == "Aliaksandr Ryhoravich LUKASHENKA"  # the English spelling first
    assert "Александр Григорьевич ЛУКАШЕНКО" in lukashenka.aliases and lukashenka.kind == "person"
    assert firm.kind == "company" and firm.ref.startswith("EU.")
    assert saddam.public()["publisher"].startswith("European Commission") and saddam.public()["source_url"]


def test_the_canadian_list():
    found = watchlists.parse_canada((DATA / "sema-lmes.xml").read_bytes())
    assert len(found) == 4  # the ship is left out
    first = found[0]
    assert first.name == "Atabekov, Khazalbek Bakhtibekovich" and first.kind == "person"
    assert first.programs == ["Belarus"] and first.ref == "Belarus 1, Part 1 1"
    assert found[1].details == {"Date of birth": "1972"}
    assert found[2].kind == "company"
    assert found[3].aliases  # names it is also known by


def test_the_swiss_list_without_those_taken_off_it():
    found = watchlists.parse_swiss((DATA / "swiss-sanctions.xml").read_bytes())
    assert [x.kind for x in found] == ["person", "company"]  # the de-listed person is left out
    person, firm = found
    assert person.name == "Viktar Aliaksandravich Lukashenka" and "Viktor Aleksandrovich Lukashenko" in person.aliases
    assert person.programs == ["Belarus"] and person.details["Date of birth"] == "1975-11-28"
    assert firm.name == "MZKT" and "VOLAT" in firm.aliases


def test_the_australian_list():
    found = watchlists.parse_australia(_xlsx([AU_HEADER, *AU_ROWS]))
    person, firm = found
    assert (person.ref, person.name, person.kind, person.aliases) == (
        "1",
        "Ivan Petrovich SIDOROV",
        "person",
        ["Ivan SIDOROFF"],
    )
    assert person.details == {"Date of birth": "12/03/1961", "Nationality": "Russian"} and person.programs == ["Russia"]
    assert (firm.kind, firm.aliases) == ("company", ["ESH Ltd"])
    with pytest.raises(ValueError, match="no recognisable header"):
        watchlists.parse_australia(_xlsx([["Something else"], ["x"]]))


@pytest.fixture
def folder(tmp_path, monkeypatch):
    for name in ("eu-sanctions.xml", "sema-lmes.xml", "swiss-sanctions.xml"):
        shutil.copy(DATA / name, tmp_path / name)
    (tmp_path / "regulation8_consolidated.xlsx").write_bytes(_xlsx([AU_HEADER, *AU_ROWS]))
    monkeypatch.setenv("ARGUS_SANCTIONS_FILE", str(tmp_path))
    get_settings.cache_clear()
    watchlists.reset()
    return tmp_path


async def test_screening_across_all_lists(folder):
    await watchlists.load(FakeSession({}))
    sources = watchlists.status()["sources"]
    assert {k: v["status"] for k, v in sources.items()} == {
        "US OFAC SDN": "off", "UK Sanctions List": "off", "UN Consolidated List": "off",  # no saved copy here
        "EU Consolidated List": "ok", "Canada Consolidated Autonomous Sanctions List": "ok",
        "Swiss Sanctions List (SECO)": "ok", "Australia Consolidated List (DFAT)": "ok"}  # fmt: skip
    assert all(v["licence"] and v["url"].startswith("https://") for v in sources.values())
    found = watchlists.screen("Alexander Lukashenko", kind="person")
    assert found[0]["list"] == "EU Consolidated List" and found[0]["details"]["Date of birth"] == "1954-08-30"
    assert found[0]["licence"] and found[0]["publisher"]
    assert watchlists.screen("Ivan Sidoroff", kind="person")[0]["list"] == "Australia Consolidated List (DFAT)"
    assert watchlists.screen("MZKT", kind="company")[0]["list"] == "Swiss Sanctions List (SECO)"
    assert watchlists.screen("Dzmitry Aliaksandravich Lukashenka", kind="person") == []  # taken off the list


async def test_a_list_that_cannot_be_read_does_not_stop_the_others(folder):
    (folder / "regulation8_consolidated.xlsx").write_bytes(b"not a workbook")
    await watchlists.load(FakeSession({}))
    sources = watchlists.status()["sources"]
    assert sources["Australia Consolidated List (DFAT)"]["status"] == "unavailable"
    assert sources["EU Consolidated List"]["status"] == "ok"
