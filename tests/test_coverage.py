"""Coverage: what a check searched, the accounts its results repeat, and the gap it leaves (1.163.0)."""

from __future__ import annotations

import json
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from argus.accounts import connectors
from argus.intel import coverage as C
from tests.test_cases import new_case
from tests.test_legal_sources import set_key

TODAY = date(2026, 12, 8)
SAID = "Dr Jane Doe has been appointed chair of Northfield Health Board, the board said on 3 March 2021."


def q(**kw):
    args = {"role": "Chair", "organisation": "Northfield Health Board", "when": "2019", "person": "Jane Doe",
            "site": "https://northfield.example/", "today": TODAY} | kw  # fmt: skip
    return C.question(**args)


def row(url, text, when=None, engines=("brave",)):
    return {"url": url, "title": text[:40], "description": text, "age": when, "engines": list(engines)}


# ---------------------------------------------------------------- the question
def test_the_question():
    asked = q()
    assert (asked.role, asked.start, asked.end, asked.period, asked.site) == (
        "chair",
        date(2019, 1, 1),
        date(2019, 12, 31),
        "2019",
        "northfield.example",
    )
    assert q(when="12/06/2019").period == "12/06/2019" and q(when="12/06/2019").start == date(2019, 6, 12)
    assert C.queries(asked) == {"current": '"Northfield Health Board" chair "Jane Doe"',
                                "news": '"Northfield Health Board" chair "Jane Doe"',
                                "period": '"Northfield Health Board" chair'}  # fmt: skip
    for kw, why in (({"when": "2030"}, "future"), ({"when": "June 2019"}, "DD/MM/YYYY"), ({"role": ""}, "Role"),
                    ({"organisation": " "}, "Organisation"), ({"site": "javascript:alert(1)"}, "Site")):  # fmt: skip
        with pytest.raises(C.QuestionError, match=why):
            q(**kw)


# ---------------------------------------------------------------- the pieces
def test_results_that_repeat_one_account_count_once():
    asked = q()
    found = {
        "current": [row("https://news.example/a", SAID, "2021-03-03"),
                    row("https://janedoe.example/about", "Jane Doe is chair of Northfield Health Board and a nurse."),
                    row("https://paper.example/b", f"Northfield: {SAID[:70]}", "Mar 4, 2021", ("google",))],
        "news": [row("https://www.news.example/a/", SAID, "2021-03-03", ("brave news",)),
                 row("https://local.example/c", "Jane Doe, the new chair, started on 3 March 2021.", "Mar 10, 2021")],
        "period": [],
    }  # fmt: skip
    results = C.combine(found, asked, TODAY)
    assert len(results) == 4 and results[0]["searches"] == ["current", "news"]  # the same page once
    assert results[0]["period"] == "after" and results[1]["period"] == "undated" and results[0]["years"] == [2021]
    groups = C.accounts(results, asked)
    assert [(a["id"], a["size"], a["date"], a["first"]) for a in groups] == [
        ("A1", 3, "2021-03-03", "https://news.example/a"), ("A2", 1, None, "https://janedoe.example/about")]  # fmt: skip
    assert results[3]["account"] == "A1"  # the same dated event, in other words
    the_gap = C.gap(asked, results, {"site": "northfield.example", "first": "2020-03-15T00:00:00Z", "pages": 0})
    assert the_gap["until"] == "2020-03-15" and the_gap["years"] == 1
    assert the_gap["summary"] == ("Nothing searched covers 2019: the earliest dated result is from 03/03/2021; "
                                  "the Internet Archive's first copy of northfield.example is from 15/03/2020.")  # fmt: skip
    said = C.findings(asked, results, groups, [], None, the_gap)
    assert said[1] == "4 results name Jane Doe, repeating 2 accounts."
    assert said[2].startswith("Every dated account naming Jane Doe is from after 2019 (the earliest 03/03/2021)")
    assert C.gap(asked, [{**results[0], "period": "inside"}], None) is None


def test_which_sources_were_not_asked_and_why():
    assert C.not_asked({"web_search": "b"}, "google,bing", news=False) == {
        "google": "no Serper or SerpApi key", "bing": "no SerpApi key", "duckduckgo": "no SerpApi key",
        "yandex": "no SerpApi key"}  # fmt: skip
    assert C.not_asked({"serpapi": "p"}, "google,bing", news=False) == {
        "brave": "no Brave Search key", "duckduckgo": "not switched on (SerpApi engines setting)",
        "yandex": "not switched on (SerpApi engines setting)"}  # fmt: skip
    rows = C.answered("period", {"engines": {"brave": 0}, "errors": {"google": "no credits"}}, "",
                      {"bing": "cannot limit to dates"}, {})  # fmt: skip
    assert [(s["name"], s["status"], s["detail"]) for s in rows] == [
        ("brave", "no_results", ""),
        ("google", "failed", "no credits"),
        ("bing", "not_asked", "cannot limit to dates"),
    ]
    assert rows[0]["records"] == "web pages online now" and rows[0]["searching"] == "the web, dated in the period"


def test_the_archive_shows_the_bodys_own_records():
    base = "https://web.archive.org"
    header = ["timestamp", "original", "statuscode", "mimetype", "digest"]
    period = [header, ["20190115000000", "https://northfield.example/news/fun-run", "200", "text/html", "A"],
              ["20190301000000", "https://northfield.example/about-us/board", "200", "text/html", "B"],
              ["20190612000000", "https://northfield.example/files/2019-06.pdf", "200", "application/pdf", "C"]]  # fmt: skip
    held = C.archive(
        [header, ["20090101000000", "https://northfield.example/", "200", "text/html", "D"]], period, base, q()
    )
    assert held["first"].startswith("2009-01-01") and held["pages"] == 3
    assert [(p["url"], p["document"]) for p in held["records"]] == [
        ("https://northfield.example/files/2019-06.pdf", True),
        ("https://northfield.example/about-us/board", False),
    ]
    assert held["browse"] == "https://web.archive.org/web/2019*/northfield.example*"
    nxt = C.next_checks(q(), held, news_in_period=False)
    assert [n["kind"] for n in nxt] == ["read", "read", "archive", "search", "search", "search"]
    assert nxt[0]["url"] == "https://web.archive.org/web/20190612000000id_/https://northfield.example/files/2019-06.pdf"
    assert nxt[3]["query"] == 'site:northfield.example "annual report" 2019'
    assert (nxt[4]["since"], nxt[4]["until"], nxt[5]["news"]) == ("2019-01-01", "2019-12-31", True)


def test_whether_a_passage_names_the_role_holder():
    asked = q()
    said = {t: C.identifies(t, asked) for t in (
        "Present: Mr John Smith (Chair), Dr Jane Doe, Ms Ann Lee. 12 June 2019.",
        "Board meeting, 12 June 2019. Chair: Dr Jane Doe.",
        "The meeting was chaired by Professor Alan Grey.",
        "The Chair welcomed members.",
        "Jane Doe attended.", SAID, "Present: Ms Ann Lee. The Chair welcomed members. Dr. J. Doe, Chair.")}  # fmt: skip
    assert [v["verdict"] for v in said.values()] == ["names_other", "names_person", "names_other", "role_only",
                                                     "person_only", "names_person", "names_initials"]  # fmt: skip
    last = list(said.values())[-1]
    assert last["names"] == ["J. Doe"]  # not Ann Lee, in the sentence before
    assert last["summary"].startswith(
        "Names J. Doe as chair: the same initial and surname as Jane Doe, so check it is them"
    )
    first = next(iter(said.values()))
    assert first["summary"] == "Names John Smith as chair, not Jane Doe; gives a year in 2019."
    assert said[SAID]["summary"] == "Names Jane Doe as chair; gives 2021, not 2019."
    assert said["The Chair welcomed members."]["summary"].endswith(
        "gives no date in 2019: check the document's own date."
    )


# ---------------------------------------------------------------- from a case
class Sources(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.seen: list[tuple[str, dict]] = []
        self.archive_2019 = False
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


MINUTES = ("<html><head><title>Board minutes</title></head><body><h1>Board meeting, 12 June 2019</h1>"
           "<p>Present: Mr John Smith (Chair), Dr Jane Doe, Ms Ann Lee.</p><p>The Chair welcomed members.</p>"
           "</body></html>")  # fmt: skip


class Handler(BaseHTTPRequestHandler):
    def _answer(self, path: str, query: dict) -> dict | list:
        self.server.seen.append((path, query))
        dated = "freshness" in query or "tbs" in query
        if path == "/brave/web/search":
            return {"web": {"results": [] if dated else [
                {"url": "https://news.example/a", "title": "Jane Doe named chair", "description": SAID,
                 "page_age": "2021-03-03T09:00:00"},
                {"url": "https://janedoe.example/about", "title": "About Jane Doe",
                 "description": "Jane Doe is chair of Northfield Health Board."}]}}  # fmt: skip
        if path == "/serper/search":
            return {"organic": [] if dated else [
                {"link": "https://paper.example/b", "title": "New chair", "snippet": f"Northfield: {SAID[:70]}",
                 "date": "Mar 4, 2021"}]}  # fmt: skip
        if path == "/brave/news/search":
            return {"results": [{"url": "https://local.example/c", "title": "Chair starts",
                                 "description": "Jane Doe, the new chair, started on 3 March 2021.", "age": "March 10, 2021"}]}  # fmt: skip
        if path == "/serper/news":
            return {"error": "Not enough credits"}
        if path == "/cdx/search/cdx":
            header = ["timestamp", "original", "statuscode", "mimetype", "digest"]
            if query.get("limit") == "1":
                return [header, ["20200315000000", "https://northfield.example/", "200", "text/html", "A"]]
            if not self.server.archive_2019:
                return []
            return [
                header,
                ["20190612000000", "https://northfield.example/board/minutes-june-2019", "200", "text/html", "B"],
            ]
        return {"error": "unexpected"}

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/minutes":
            raw = MINUTES.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        query = {k: v if len(v) > 1 else v[0] for k, v in parse_qs(parts.query).items()}
        self._send(self._answer(parts.path, query))

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self._send(self._answer(urlsplit(self.path).path, body))

    def _send(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def sources(monkeypatch):
    server = Sources()
    for provider in ("web_search", "serper", "serpapi"):
        monkeypatch.setitem(connectors.BASES, provider, f"{server.url}/{provider.replace('web_search', 'brave')}")
    yield server
    server.shutdown()


def test_a_coverage_check_from_a_case(make_client, sources, monkeypatch):
    c = make_client(wayback_url=sources.url, allow_private_targets="true", monitors_enabled="false")
    case = new_case(c).json()
    path = f"/api/cases/{case['id']}/coverage"
    body = {"role": "chair", "organisation": "Northfield Health Board", "when": "2019", "person": "Jane Doe"}
    assert c.post(path, json=body).status_code == 409  # no search engine key, and no site
    for field in ("web_search_api_key", "serper_api_key"):
        set_key(monkeypatch, field, f"{field}-123456")
    assert c.post(path, json={**body, "when": "2019-13"}).status_code == 422
    r = c.post(path, json={**body, "site": "northfield.example"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["gap"]["until"] == "2020-03-15" and out["findings"][0].startswith("Nothing searched covers 2019")
    assert "4 results name Jane Doe, repeating 2 accounts." in out["findings"]
    assert "Did not answer: google news. A missing result there is not a negative finding." in out["findings"]
    status = {(s["search"], s["name"]): (s["status"], s["results"], s["years"]) for s in out["sources"]}
    assert status[("current", "brave")] == ("answered", 2, [2021, 2021])
    assert status[("period", "brave")] == ("no_results", 0, None) and status[("news", "google news")][0] == "failed"
    assert status[("current", "bing")][0] == "not_asked" and status[("archive", "internet archive")] == ("no_results", 0, [2020, 2026])  # fmt: skip
    brave = [q.get("freshness") for path, q in sources.seen if path == "/brave/web/search"]
    assert "2019-01-01to2019-12-31" in brave  # the period search (the searches run at once, in any order)
    note = next(i for i in c.get(f"/api/cases/{case['id']}").json()["items"] if i["id"] == out["item_id"])
    assert note["title"] == "Coverage: chair of Northfield Health Board in 2019"
    assert "- Brave Search (the current web; web pages online now): answered, 2 result(s), results dated 2021-2021." in note["body"]  # fmt: skip
    assert note["data"]["coverage"]["gap"]["until"] == "2020-03-15"
    # the archive holds the body's minutes from 2019: no gap, and the minutes come first in what to do next
    sources.archive_2019 = True
    out = c.post(path, json={**body, "site": "northfield.example", "save": False}).json()
    assert out["gap"] is None and "item_id" not in out
    assert out["next"][0]["kind"] == "read" and "minutes-june-2019" in out["next"][0]["url"]
    # reading a document against the question
    read = c.post(f"/api/cases/{case['id']}/documents/read",
                  json={"url": f"{sources.url}/minutes", "question": {**body, "site": "northfield.example"}})  # fmt: skip
    assert read.status_code == 200, read.text
    # preserved as a PDF (one passage) where a browser prints it, else as the page (one passage a paragraph)
    answers = [p["answer"] for p in read.json()["passages"]]
    assert answers[0]["names"] == ["John Smith"] and answers[0]["verdict"] == "names_other"
    assert [a["verdict"] for a in answers[1:]] in ([], ["role_only"]) and read.json()["terms"] == ["Jane Doe", "chair"]
    assert "case.coverage" in [e["action"] for e in c.get("/api/audit?limit=20").json()]
