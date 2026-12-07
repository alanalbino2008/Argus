"""A time-window search, and dates read and shown DD/MM/YYYY (1.160.0)."""

from __future__ import annotations

import json
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from argus.accounts import connectors
from argus.accounts import web_search as W
from argus.core.dates import dmy, parse_day
from argus.intel import time_window as T
from tests.test_cases import new_case
from tests.test_legal_sources import set_key

TODAY = date(2026, 12, 7)


# ---------------------------------------------------------------- DD/MM/YYYY
def test_dates_are_typed_and_shown_day_first():
    assert parse_day("01/03/2019") == parse_day("1/3/2019") == parse_day("01.03.2019") == date(2019, 3, 1)
    assert parse_day("1-3-2019") == parse_day("2019-03-01") == date(2019, 3, 1)  # the API's ISO form too
    assert parse_day("03/01/2019") == date(2019, 1, 3)  # never month first
    for wrong in ("31/02/2019", "2019/03/01", "March 2019", "", "13/13/2019"):
        with pytest.raises(ValueError, match="DD/MM/YYYY"):
            parse_day(wrong)
    assert dmy("2019-03-01") == dmy(date(2019, 3, 1)) == "01/03/2019"
    assert dmy("2019-03") == "03/2019" and dmy("2019") == "2019" and dmy(None) == "" and dmy("soon") == "soon"
    assert dmy("2020-01-01T09:30:00Z", time=True) == "01/01/2020 09:30" and dmy("2020-01-01T09:30:00Z") == "01/01/2020"


# ---------------------------------------------------------------- the pieces
def test_the_window():
    assert T.window("01/01/2019", "31/12/2019", TODAY) == (date(2019, 1, 1), date(2019, 12, 31))
    assert T.window("2019-01-01", "", TODAY) == (date(2019, 1, 1), TODAY)  # to today
    assert T.window("01/12/2026", "31/12/2027", TODAY)[1] == TODAY  # nothing is dated tomorrow yet
    for since, until, why in (("31/12/2019", "01/01/2019", "starts .* after it ends"),
                              ("01/01/2027", "", "starts in the future"), ("01/01/1980", "", "nothing dated before"),
                              ("1 March", "", "From: Give the date as DD/MM/YYYY"),
                              ("01/01/2019", "31/02/2019", "To: .*not a date")):  # fmt: skip
        with pytest.raises(ValueError, match=why):
            T.window(since, until, TODAY)


def test_each_result_is_dated_again():
    rows = [
        {"url": "https://a.example/1", "page_age": "2019-03-01T10:00:00", "age": "March 1, 2019"},
        {"url": "https://a.example/2", "date": "Mar 1, 2020"},
        {"url": "https://a.example/3"},
        {"url": "https://a.example/4", "age": "3 days ago"},
        {"url": "https://a.example/5", "date": "1 Jun 2019"},
    ]
    out = T.dated(rows, date(2019, 1, 1), date(2019, 12, 31), TODAY)
    assert [(r["url"][-1], r["window"], r["date"]) for r in out] == [
        ("1", "inside", "2019-03-01"), ("5", "inside", "2019-06-01"), ("3", "undated", None),
        ("2", "outside", "2020-03-01"), ("4", "outside", "2026-12-04")]  # fmt: skip
    assert T.counts(out) == {"inside": 2, "undated": 1, "outside": 2}


def test_which_engines_can_keep_to_a_window():
    keys = {"web_search": "b", "serper": "s", "serpapi": "p"}
    asked, skipped = W.window_engines(keys, "google,bing,duckduckgo,yandex")
    assert [(e.name, e.lookup) for e in asked] == [("brave", "web_window"), ("google", "web_window"),
                                                   ("duckduckgo", "duckduckgo_window")]  # fmt: skip
    assert set(skipped) == {"bing", "yandex"}
    news, _ = W.window_engines({"serpapi": "p"}, news=True)
    assert [(e.name, e.lookup) for e in news] == [("google news", "google_news_window")]
    since, until = date(2019, 1, 1), date(2019, 12, 31)
    assert W.window_params(asked[0], since, until) == {"freshness": "2019-01-01to2019-12-31"}
    assert W.window_params(asked[1], since, until) == {"tbs": "cdr:1,cd_min:1/1/2019,cd_max:12/31/2019"}
    assert W.window_params(asked[2], since, until) == {"df": "2019-01-01..2019-12-31"}
    with pytest.raises(connectors.ConnectError):  # a window in any other form is refused
        connectors.build("serper", "web_window", {"q": "x", "tbs": "qdr:y;x"})
    assert connectors.build("serpapi", "google_news_window", {"q": "x", "tbs": "cdr:1,cd_min:1/1/2019,cd_max:1/2/2019"})[1]["tbm"] == "nws"  # fmt: skip


# ---------------------------------------------------------------- from a case
class Engines(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.seen: list[tuple[str, dict]] = []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    def _answer(self, path: str, query: dict) -> dict | list:
        self.server.seen.append((path, query))
        if path == "/brave/web/search":
            return {"web": {"results": [
                {"url": "https://news.example/acme-award", "title": "Acme wins council deal", "description": "John Smith…",
                 "page_age": "2019-03-01T10:00:00", "age": "March 1, 2019"},
                {"url": "https://blog.example/today", "title": "Recent post", "age": "2 days ago"}]}}  # fmt: skip
        if path == "/serper/search":
            return {"organic": [
                {"link": "https://www.news.example/acme-award", "title": "Acme wins council deal", "snippet": "Longer: John Smith of Acme…",
                 "date": "Mar 1, 2019"},
                {"link": "https://register.example/acme", "title": "Acme Widgets Ltd", "snippet": "Company"}]}  # fmt: skip
        if path == "/serpapi/search.json" and query.get("engine") == "duckduckgo":
            return {"organic_results": [{"link": "https://old.example/x", "title": "Old", "date": "2018-12-01"}]}
        if path == "/cdx/search/cdx":
            return [["timestamp", "original", "statuscode", "mimetype", "digest"],
                    ["20190405120000", "https://acme.example/about", "200", "text/html", "A"],
                    ["20190601090000", "https://acme.example/team", "200", "text/html", "B"]]  # fmt: skip
        return {"error": "unexpected"}

    def do_GET(self):
        parts = urlsplit(self.path)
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
def engines(monkeypatch):
    server = Engines()
    for provider in ("web_search", "serper", "serpapi"):
        monkeypatch.setitem(connectors.BASES, provider, f"{server.url}/{provider.replace('web_search', 'brave')}")
    yield server
    server.shutdown()


def test_a_time_window_search_from_a_case(make_client, engines, monkeypatch):
    c = make_client(wayback_url=engines.url, allow_private_targets="true", monitors_enabled="false",
                    serpapi_engines="google,duckduckgo,bing")  # fmt: skip
    case = new_case(c).json()
    path = f"/api/cases/{case['id']}/search/window"
    body = {"query": '"John Smith" Acme', "since": "01/01/2019", "until": "31/12/2019"}
    assert c.post(path, json=body).status_code == 409  # no search engine key
    for field in ("web_search_api_key", "serper_api_key", "serpapi_api_key"):
        set_key(monkeypatch, field, f"{field}-123456")
    assert c.post(path, json={**body, "since": "31/12/2019", "until": "01/01/2019"}).status_code == 422
    assert c.post(path, json={**body, "query": ""}).status_code == 422  # nothing to search for
    r = c.post(path, json={**body, "site": "https://acme.example/", "save": True})
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["since"], out["until"]) == ("2019-01-01", "2019-12-31")  # the API stays ISO
    assert set(out["engines"]) == {"brave", "google", "duckduckgo"} and set(out["skipped"]) == {"bing"}
    assert [(x["url"], x["window"]) for x in out["results"]] == [
        ("https://news.example/acme-award", "inside"), ("https://register.example/acme", "undated"),
        ("https://old.example/x", "outside"), ("https://blog.example/today", "outside")]  # fmt: skip
    assert out["results"][0]["engines"] == ["brave", "google"] and out["counts"] == {
        "inside": 1,
        "undated": 1,
        "outside": 2,
    }
    sent = dict(engines.seen)
    assert sent["/brave/web/search"]["freshness"] == "2019-01-01to2019-12-31"
    assert sent["/serper/search"]["tbs"] == "cdr:1,cd_min:1/1/2019,cd_max:12/31/2019"
    assert sent["/serpapi/search.json"]["df"] == "2019-01-01..2019-12-31"
    cdx = sent["/cdx/search/cdx"]
    assert (cdx["url"], cdx["from"], cdx["to"], cdx["collapse"]) == ("acme.example/*", "20190101", "20191231", "urlkey")
    assert [p["url"] for p in out["archive"]["pages"]] == ["https://acme.example/about", "https://acme.example/team"]
    note = next(i for i in c.get(f"/api/cases/{case['id']}").json()["items"] if i["id"] == out["item_id"])
    assert note["title"] == 'Time-window search: “"John Smith" Acme”, 01/01/2019 to 31/12/2019'
    assert "- [inside, 01/03/2019] Acme wins council deal: https://news.example/acme-award" in note["body"]
    assert "05/04/2019 12:00 https://acme.example/about" in note["body"] and "Not asked: bing" in note["body"]
    assert note["data"]["window_search"]["since"] == "2019-01-01"
    assert "case.window_search" in [e["action"] for e in c.get("/api/audit?limit=20").json()]


def test_only_a_sites_archived_pages(make_client, engines):
    c = make_client(wayback_url=engines.url, allow_private_targets="true", monitors_enabled="false")
    case = new_case(c).json()
    r = c.post(f"/api/cases/{case['id']}/search/window", json={"site": "acme.example", "since": "2019-01-01"})
    assert r.status_code == 200, r.text  # no search engine key needed for the archive alone
    assert r.json()["results"] == [] and len(r.json()["archive"]["pages"]) == 2
    assert r.json()["until"] == r.json()["until"][:10]  # to today
    bad = c.post(f"/api/cases/{case['id']}/search/window", json={"site": "javascript:alert(1)", "since": "01/01/2019"})
    assert bad.status_code == 422 and bad.json()["detail"].startswith("Site:")
    off = make_client(wayback_url="", monitors_enabled="false")
    other = new_case(off).json()
    assert off.post(f"/api/cases/{other['id']}/search/window", json={"site": "acme.example", "since": "01/01/2019"}).status_code == 409  # fmt: skip


def test_the_director_check_takes_a_typed_date():
    from argus.intel import director_check as D

    assert D.date_in_question("30/06/2024", None, None) == ("2024-06-30", "given")
    assert D.date_in_question("2024-06-30", None, None) == ("2024-06-30", "given")
    with pytest.raises(ValueError, match="DD/MM/YYYY"):
        D.date_in_question("June 2024", None, None)
