"""1.239.0: the interface in the analyst's language, and right-to-left for Arabic.

Every sentence the interface wraps for translation (t("…") and tn(n, "…", "…") in the code, the navigation and
top bar of index.html, the activity feed's fixed words, the report templates) must be in every catalogue, with the
same {places}; a catalogue keeps nothing the code no longer says. The server says report templates in the
language asked, and the activity feed sends its sentences as phrases the browser can translate.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from argus import i18n
from argus.api.collab_routes import _KIND_PHRASES, _say, _words
from argus.reports import studio
from argus.storage.collab_repo import ACTIVITY
from tests.test_collaboration import _case, client, team  # noqa: F401 - shared fixtures

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "argus" / "web"
STR = r'"((?:[^"\\\n]|\\.)*)"'
PLACE = re.compile(r"\{(\w+)\}")


def _code_files() -> list[Path]:
    legacy = [p for p in sorted((WEB / "js").rglob("*.js")) if "app" not in p.parts]
    return [*sorted((ROOT / "frontend" / "src").glob("*.ts*")), *legacy]


def _literal(raw: str) -> str:
    return json.loads(f'"{raw}"')


def _wrapped() -> tuple[set[str], dict[str, str]]:
    """The sentences the code wraps: t("…"), and tn(n, "one", "other") keyed by the plural."""
    singles: set[str] = set()
    plurals: dict[str, str] = {}
    for path in _code_files():
        src = path.read_text(encoding="utf-8")
        singles.update(_literal(m.group(1)) for m in re.finditer(r"(?<![\w.])t\(\s*" + STR, src))
        for m in re.finditer(r"(?<![\w.])tn\([^,]+,\s*" + STR + r"\s*,\s*" + STR, src):
            plurals[_literal(m.group(2))] = _literal(m.group(1))
    return singles, plurals


def _shell() -> set[str]:
    """The fixed words of the page's frame (navigation and top bar), which translateTree() translates."""
    page = (WEB / "index.html").read_text(encoding="utf-8")
    frame = page[page.index('<nav class="nav"') : page.index("</header>")]
    found: set[str] = set()

    class Words(HTMLParser):
        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            found.update(v for k, v in attrs if k in ("title", "aria-label", "placeholder") and v)

        def handle_data(self, data: str) -> None:
            if re.search("[A-Za-z]", data.strip()):
                found.add(data.strip())

    Words().feed(frame)
    return found - {"Argus", "Ctrl K"}


def _server() -> set[str]:
    words = set(ACTIVITY.values())
    for bare, titled in _KIND_PHRASES.values():
        words.update((bare, titled))
    words.update(("an item", "an item “{title}”"))  # the fallback in _item_words
    src = (ROOT / "argus" / "api" / "collab_routes.py").read_text(encoding="utf-8")
    words.update(_literal(m.group(1)) for m in re.finditer(r"_say\(\s*" + STR, src))
    for title, sections in studio.TEMPLATES.values():
        words.add(title)
        for heading, hint in sections:
            words.update((heading, hint))
    return words


@pytest.fixture(scope="module")
def wanted() -> tuple[set[str], dict[str, str]]:
    singles, plurals = _wrapped()
    return singles | _shell() | _server(), plurals


@pytest.mark.parametrize("code", [c for c in i18n.LANGUAGES if c != "en"])
def test_every_wrapped_sentence_is_translated(code: str, wanted: tuple[set[str], dict[str, str]]) -> None:
    singles, plurals = wanted
    catalogue = json.loads((WEB / "locales" / f"{code}.json").read_text(encoding="utf-8"))
    assert len(singles) > 300  # the extraction found the interface's words
    missing = sorted((singles | set(plurals)) - set(catalogue))
    assert not missing, f"{code}: not translated: {missing[:10]}"
    stale = sorted(set(catalogue) - singles - set(plurals))
    assert not stale, f"{code}: no longer in the code: {stale[:10]}"
    for key, value in catalogue.items():
        places = set(PLACE.findall(key))
        if key in plurals:
            assert isinstance(value, dict) and value.get("other"), key
            assert set(value) <= {"zero", "one", "two", "few", "many", "other"}, key
            for form in value.values():
                assert set(PLACE.findall(form)) <= places, (code, key, form)
        else:
            assert isinstance(value, str) and value.strip(), (code, key)
            assert set(PLACE.findall(value)) == places, (code, key, value)


def test_wrapping_uses_plain_literals() -> None:
    """t() takes the English sentence as a plain string literal, so the catalogue test above can see every one."""
    for path in _code_files():
        src = path.read_text(encoding="utf-8")
        assert not re.search(r"(?<![\w.])t\(\s*`", src), f"{path.name}: t() with a template literal"
        assert not re.search(r"(?<![\w.])tn\([^,]+,\s*`", src), f"{path.name}: tn() with a template literal"


def test_one_list_of_languages_everywhere() -> None:
    ts = (ROOT / "frontend" / "src" / "i18n.ts").read_text(encoding="utf-8")
    in_ts = dict(re.findall(r'\{ code: "(\w+)", name: "[^"]+", dir: "(\w+)" \}', ts))
    js = (WEB / "js" / "lang.js").read_text(encoding="utf-8")
    in_js = dict(re.findall(r'(\w+): "(ltr|rtl)"', js))
    in_py = {code: d for code, (_, d) in i18n.LANGUAGES.items()}
    assert in_ts == in_js == in_py
    assert in_py["ar"] == "rtl"
    for code in in_py:
        assert code == "en" or (WEB / "locales" / f"{code}.json").exists()


def test_the_language_is_set_before_the_page_is_drawn() -> None:
    page = (WEB / "index.html").read_text(encoding="utf-8")
    head = page[: page.index("</head>")]
    assert '<script src="/static/js/lang.js"></script>' in head  # a classic script: no inline JS under the CSP
    assert page.index("/static/js/lang.js") < page.index("/static/js/main.js")


def test_the_stylesheet_mirrors_for_right_to_left() -> None:
    """Sides are logical (start and end), not left and right, except where something must not mirror."""
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    physical = re.findall(r"(?<![-\w])(?:margin|padding)-(?:left|right)\s*:|text-align:\s*(?:left|right)\b", css)
    assert not physical, physical[:5]
    assert '[dir="rtl"]' in css
    for path in _code_files():
        inline = re.findall(r"(?:margin|padding)-(?:left|right):|text-align:\s*(?:left|right)\b", path.read_text())
        assert not inline, (path.name, inline[:3])


def test_server_translation() -> None:
    assert i18n.translate("Purpose", "fr") == "Objet"
    assert i18n.translate("Purpose", "ar") == "الغرض"
    assert i18n.translate("Purpose", "en") == "Purpose"
    assert i18n.translate("Purpose", "xx") == "Purpose"  # a language Argus doesn't have: English
    assert i18n.translate("Not a sentence Argus says", "es") == "Not a sentence Argus says"
    blocks = studio.from_template("brief", "es")
    assert [b["text"] for b in blocks if b["type"] == "heading"] == ["Juicio clave", "Las pruebas", "Lagunas"]
    assert blocks[1]["hint"] == "Una o dos frases: el juicio y su grado de certeza."
    assert studio.from_template("brief")[0]["text"] == "Key judgement"


def test_activity_phrases() -> None:
    said = _say("commented on {what}", what=_say("an entity “{title}”", title="Jane Roe"))
    assert _words(said) == "commented on an entity “Jane Roe”"
    assert _words(_say("a link between {a} and {b}", a=_say("a protected person"), b=_say("something removed"))) == (
        "a link between a protected person and something removed"
    )
    assert _words(_say("{x} stays", y="z")) == "{x} stays"  # a place with no value is left as it is


def test_templates_and_reports_in_the_language_asked(client, team) -> None:  # noqa: F811
    ana = team["ana"]
    ar = client.get("/api/report-templates", params={"language": "ar"}, headers=ana["h"]).json()["templates"]
    assert ar[0]["title"] == "ملخص التحقيق" and ar[0]["sections"][0] == "الغرض"
    en = client.get("/api/report-templates", headers=ana["h"]).json()["templates"]
    assert en[0]["title"] == "Investigation summary"
    assert client.get("/api/report-templates", params={"language": "x" * 9}, headers=ana["h"]).status_code == 422

    case = _case(client, ana)
    url = f"/api/cases/{case['id']}/reports"
    fr = client.post(url, json={"template": "due_diligence", "language": "fr"}, headers=ana["h"]).json()
    assert fr["title"] == "Due diligence"  # the same in French
    assert fr["blocks"][0]["text"] == "Le sujet"
    assert fr["blocks"][1]["hint"].startswith("Qui ou quoi a été vérifié")
    es = client.post(url, json={"template": "summary", "language": "es"}, headers=ana["h"]).json()
    assert es["title"] == "Resumen de la investigación"
    xx = client.post(url, json={"template": "brief", "language": "xx"}, headers=ana["h"]).json()
    assert xx["title"] == "Brief" and xx["blocks"][0]["text"] == "Key judgement"

    item = client.post(
        f"/api/cases/{case['id']}/items",
        headers=ana["h"],
        json={"kind": "entity", "title": "Jane Roe", "data": {"type": "person", "value": "Jane Roe"}},
    )
    assert item.status_code == 201, item.text
    feed = client.get(f"/api/cases/{case['id']}/activity", headers=ana["h"]).json()["activity"]
    assert feed and all(e["phrase"]["phrase"] for e in feed)
    for entry in feed:
        assert _words(entry["phrase"]) == entry["text"]  # the phrase says what the English text says
    started = [e for e in feed if e["text"] == "started a report in the report studio"]
    assert started and started[0]["phrase"] == {"phrase": "started a report in the report studio", "values": {}}
    added = next(e for e in feed if e["kind"] == "item")
    assert added["phrase"] == {
        "phrase": "added {what}",
        "values": {"what": {"phrase": "an entity “{title}”", "values": {"title": "Jane Roe"}}},
    }

    for code in ("ar", "es", "fr"):
        served = client.get(f"/static/locales/{code}.json")
        assert served.status_code == 200 and served.json()["Cancel"]
    assert client.get("/static/js/lang.js").status_code == 200
