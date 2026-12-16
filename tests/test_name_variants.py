"""Names in other scripts and spellings (1.162.0)."""
# ruff: noqa: RUF003 - Cyrillic, Greek and Arabic letters are what is tested

from __future__ import annotations

from argus.intel import subjects as S
from argus.intel import transliterate as T
from argus.intel.names import similarity
from tests.test_subjects import create


def values(name: str, confidence: str | None = None) -> list[str]:
    """Variants other than nicknames (1.220.0, tested in tests/test_international_names.py)."""
    return [v["value"] for v in T.variants(name) if confidence in (None, v["confidence"]) and v["kind"] != "nickname"]


# ---------------------------------------------------------------- the variants
def test_cyrillic_and_greek_in_latin_letters_by_every_system():
    assert T.script_of("Дмитрий Иванов") == "cyrillic" and T.script_of("Dmitry") == "latin"
    assert T.to_latin("Дмитрий Иванов") == {
        "english": "Dmitry Ivanov",
        "bgn": "Dmitriy Ivanov",
        "passport": "Dmitrii Ivanov",
    }
    assert T.to_latin("Евгений Ерёмин")["bgn"] == "Yevgeniy Yeryomin"  # е at the start: "ye"; ё: "yo"
    assert T.to_latin("Пётр Достоевский")["english"] == "Petr Dostoevsky"
    # Ukrainian letters: the official Ukrainian system (Г is "h")
    assert T.to_latin("Олег Гнатюк")["english"] == "Oleg Gnatyuk"
    assert T.to_latin("Олексій Гнатів") == {"ukrainian": "Oleksii Hnativ", "passport": "Oleksii Gnativ"}
    assert T.to_latin("Γιώργος Παπαδόπουλος") == {"elot": "Giorgos Papadopoulos"}
    assert values("Дмитрий Иванов", "standard") == ["Dmitry Ivanov", "Dmitriy Ivanov", "Dmitrii Ivanov"]


def test_latin_names_in_their_own_script_only_where_it_can_be_worked_out():
    assert values("Dmitry Ivanov", "likely") == ["Дмитрий Иванов"]
    assert values("Ekaterina Smirnova", "likely") == ["Екатерина Смирнова"]
    assert values("Andrey Dostoevsky", "likely") == ["Андрей Достоевский"]
    assert values("Mohammed Al-Rashid", "likely") == ["محمد الرشيد"]
    assert values("Andrei Kowalski", "likely") == []  # Polish -ski: not Cyrillic
    assert values("Mohammed Smith", "likely") == []  # no guessing the Arabic letters of a surname
    assert values("Giorgos Papadopoulos", "likely") == []  # Greek vowels and accents can't be worked out
    assert values("John Smith") == []


def test_other_latin_spellings():
    assert set(values("Mohammed Ali")) >= {"Muhammad Ali", "Mohamed Ali", "Mohammad Ali"}
    assert "Sergey Lebedeff" in values("Sergey Lebedev") and "Serhiy Lebedev" in values("Sergey Lebedev")
    assert values("José Martínez") == ["Jose Martinez"]
    assert values("Jürgen Müller") == ["Jurgen Muller", "Juergen Mueller"]
    assert values("Wang Wei") == ["Wei Wang"] and values("Nguyen An") == ["An Nguyen"]
    assert all(v["confidence"] == "possible" for v in T.variants("Mohammed Ali") if v["kind"] == "spelling")


# ---------------------------------------------------------------- matching across scripts
def test_names_match_across_scripts_and_spellings():
    assert similarity("Дмитрий Иванов", "Dmitry Ivanov") == 1.0
    assert similarity("Dmitrii Ivanov", "Dmitry Ivanov") >= 0.9 and similarity("Mohammed Ali", "Muhammad Ali") >= 0.9
    assert similarity("Γιώργος Παπαδόπουλος", "Giorgos Papadopoulos") == 1.0
    assert similarity("Иван Петров", "Dmitry Ivanov") == 0.0


def test_a_profile_in_the_persons_own_script_counts_as_the_same_name():
    known = S.clean_known({"names": ["Dmitry Ivanov", "Дмитрий Иванов"]})
    cand = {"kind": "profile", "value": "https://vk.com/divanov", "grade": "probable",
            "facts": {"display_name": "Дмитрий Иванов"}}  # fmt: skip
    assert "the same name (Дмитрий Иванов)" in S.score(cand, known)["agree"]
    # even with only the Latin name known: matched in Latin letters, and not called a different name
    latin = S.score(cand, S.clean_known({"names": ["Dmitry Ivanov"]}))
    assert "the same name (Dmitry Ivanov)" in latin["agree"] and not latin["conflict"]
    record = {"kind": "record", "value": "IVANOV, Dmitrii", "grade": "probable", "facts": {"born": "1980"}}
    assert any(
        a.startswith("the same name") for a in S.score(record, S.clean_known({"names": ["Dmitry Ivanov"]}))["agree"]
    )


# ---------------------------------------------------------------- from a case
def test_name_variants_are_offered_as_suggestions(make_client):
    c = make_client(monitors_enabled="false")
    case_id = c.post(
        "/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True}
    ).json()["id"]
    sid = create(c, case_id, known={"names": ["Dmitry Ivanov"]}).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    r = c.post(f"{path}/name-variants")
    assert r.status_code == 200, r.text
    out = r.json()
    offered = {x["value"]: x for x in out["suggestions"] if x["via"] == "variants"}
    assert out["variants_added"] == len(offered) and "Дмитрий Иванов" in offered and "Dmitri Ivanov" in offered
    assert (
        offered["Дмитрий Иванов"]["confidence"] == "likely"
        and offered["Dmitri Ivanov"]["from"] == "the known name Dmitry Ivanov"
    )
    assert c.post(f"{path}/name-variants").json()["variants_added"] == 0  # not offered twice
    pick = offered["Дмитрий Иванов"]["id"]
    accepted = c.post(f"{path}/suggestions/accept", json={"ids": [pick], "search": False})
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["known"]["names"] == ["Dmitry Ivanov", "Дмитрий Иванов"]
    learned = next(x for x in accepted.json()["learned"] if x["value"] == "Дмитрий Иванов")
    assert learned["via"] == "variants" and learned["candidate"] is None
    dismiss = [x["id"] for x in accepted.json()["suggestions"] if x["value"] == "Dmitri Ivanov"]
    c.post(f"{path}/suggestions/dismiss", json={"ids": dismiss})
    again = c.post(f"{path}/name-variants").json()
    assert "Dmitri Ivanov" not in [x["value"] for x in again["suggestions"]]  # dismissed: never offered again
    assert "subject.name_variants" in [e["action"] for e in c.get("/api/audit?limit=20").json()]
