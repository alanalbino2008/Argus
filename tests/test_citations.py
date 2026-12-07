"""Citation tracing: following a claim back to the original record (1.159.0)."""

from __future__ import annotations

import json
import threading
import time
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from argus.intel import citations as C
from argus.intel import documents as D
from tests.test_cases import new_case

CLAIM = "John Smith was appointed a director of Acme Widgets Ltd (company 01234567) on 1 March 2019."


# ---------------------------------------------------------------- the pieces
def test_dates_are_the_same_whatever_their_format():
    want = {date(2019, 3, 1)}
    for text in (
        "on 1 March 2019",
        "on 1st of March, 2019",
        "March 1, 2019",
        "2019-03-01",
        "01/03/2019",
        "Mar. 1 2019",
    ):
        assert C.dates_in(text) == want, text
    assert C.dates_in("31 February 2019") == set()


def test_the_facts_of_a_claim():
    facts = C.facts(CLAIM + " It paid £1,200,000.", ["John Smith", "Jane Doe"])
    assert [(f["kind"], f["text"]) for f in facts] == [
        ("name", "John Smith"), ("date", "01/03/2019"), ("number", "01234567"), ("number", "£1,200,000")]  # fmt: skip
    assert [f["kind"] for f in C.facts("Founded in 2019 by John Smith.", ["John Smith"])] == ["name", "year"]


def test_what_supports_a_claim_and_what_does_not():
    facts = C.facts(CLAIM, ["John Smith"])
    full = D.read_html(
        "<h1>Officers</h1><p>SMITH, John. Appointed on 01/03/2019. Company number 01234567.</p>", "https://x/"
    )
    assert C.support(full, facts)["level"] == "silent"  # "SMITH, John" is not "John Smith" written out
    full = D.read_html("<p>John Smith, appointed 2019-03-01 to company 01234567.</p>", "https://x/")
    s = C.support(full, facts)
    assert s["level"] == "states" and s["missing"] == [] and s["passage"]["where"] == "paragraph 1"
    part = D.read_html("<p>John Smith joined Acme in 2019.</p>", "https://x/")
    assert C.support(part, facts)["level"] == "partly"
    other = D.read_html("<p>On 1 March 2019 company 01234567 changed its name.</p>", "https://x/")
    assert C.support(other, facts)["level"] == "silent"  # the dates and numbers, but not about this person


def test_original_records():
    assert (
        C.is_original("https://find-and-update.company-information.service.gov.uk/company/01234567")
        == "Companies House register"
    )
    assert C.is_original("https://www.thegazette.co.uk/notice/123") == "The Gazette (official public record)"
    assert C.is_original("https://www.legislation.gov.uk/ukpga/2006/46") == "UK legislation"
    assert C.is_original("https://www.gov.uk/government/news/x") == "official government source"
    assert C.is_original("https://doi.org/10.1000/xyz") == "scholarly publication (DOI)"
    assert C.is_original("https://www.cityam.com/story") is None
    assert C.is_original("https://notgov.uk.example.com/") is None


def test_what_a_passage_cites():
    article = D.read_html(
        f"""<p>{CLAIM}<sup><a href="#cite_note-1">[1]</a></sup> See also
        <a href="https://other.example/post">this post</a> and https://written.example/a.pdf.
        <a href="https://twitter.com/intent/tweet?u=x">Share</a> doi:10.1000/abc123.</p>
        <ol><li id="cite_note-1"><a href="#cite_ref-1">^</a> Jones, A. (2020).
        <a href="https://blog.example/acme">Acme's board</a>. Retrieved 2021.</li></ol>""",
        "https://news.example/story",
    )
    cited = C.citations(article, 0)
    assert [(c["url"], c["via"]) for c in cited] == [
        ("https://blog.example/acme", "footnote"), ("https://written.example/a.pdf", "written in the text"),
        ("https://doi.org/10.1000/abc123", "written in the text"), ("https://other.example/post", "link")]  # fmt: skip
    assert cited[0]["text"].startswith("[1] ^ Jones, A. (2020)")
    # an encyclopedia's links to its own articles are topics: after the sources. An archived link is the
    # original source, with its archived copy kept for when the original is gone.
    wiki = D.read_html("""<p>Acme is in <a href="/wiki/Cardiff">Cardiff</a>.<a href="#cite_note-4">[4]</a></p>
        <ol><li id="cite_note-4"><a href="https://www.gov.uk/acme">Acme</a>
        <a href="https://web.archive.org/web/20081012111500/https://www.gov.uk/acme">Archived</a></li></ol>""",
                       "https://en.wikipedia.org/wiki/Acme")  # fmt: skip
    cited = C.citations(wiki, 0)
    assert [c["url"] for c in cited] == ["https://www.gov.uk/acme", "https://en.wikipedia.org/wiki/Cardiff"]
    assert cited[0]["archive"] == "https://web.archive.org/web/20081012111500id_/https://www.gov.uk/acme"
    assert C.unwrap("https://example.org/x") == ("https://example.org/x", None)
    # a PDF-style reference list: "[2]" in the text, "[2] ..." further down
    paper = D.read_html("<p>As shown before [2].</p><p>[1] A. B. Other.</p><p>[2] C. D. Source. https://source.example/x</p>",
                        "https://paper.example/")  # fmt: skip
    assert [c["url"] for c in C.citations(paper, 0)] == ["https://source.example/x"]


def test_the_answer():
    states = {"url": "https://find-and-update.company-information.service.gov.uk/c", "original": "Companies House register",
              "support": {"level": "states", "found": [1], "missing": []}}  # fmt: skip
    blog = {
        "url": "https://blog.example",
        "original": None,
        "support": {"level": "states", "found": [1], "missing": []},
    }
    assert C.verdict([], 0)[0] == "no_citations"
    assert C.verdict([{"depth": 1, "checked": [blog]}, {"depth": 2, "checked": [states]}], 1)[0] == "original_states"
    assert C.verdict([{"depth": 1, "checked": [blog]}], 1)[0] == "secondary_only"
    silent = {**states, "support": {"level": "silent", "found": [], "missing": [1]}}
    assert C.verdict([{"depth": 1, "checked": [silent]}], 1)[0] == "original_silent"
    assert C.verdict([{"depth": 1, "checked": [{"url": "x", "detail": "gone"}]}], 1)[0] == "unreachable"
    assert C.best([blog, states]) is states


# ---------------------------------------------------------------- following them, from a case
class Web(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Pages)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def other(self) -> str:  # the "official register", on another host name
        return f"http://localhost:{self.port}"


class Pages(BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.port
        path = urlsplit(self.path).path
        pages = {
            "/story": f"""<html><title>Council contract row</title><body><h2 id="award">The award</h2>
                <p>{CLAIM}<sup><a href="#cite_note-1">[1]</a></sup> An earlier report is
                <a href="http://127.0.0.1:{port}/gone">here</a>.</p>
                <ol><li id="cite_note-1"><a href="#cite_ref-1">^</a> <a href="http://127.0.0.1:{port}/blog">Acme's board</a></li></ol>
                </body></html>""",
            "/blog": f"""<title>Acme's board</title><p>On March 1, 2019 John Smith joined the board of company 01234567,
                according to <a href="http://localhost:{port}/company/01234567/officers">the register</a>.</p>""",
            "/company/01234567/officers": """<title>Officers</title><h1>ACME WIDGETS LTD 01234567</h1>
                <p>John Smith. Role: Director. Appointed on 1 March 2019.</p>""",
            "/web/20200101000000id_/http://127.0.0.1:{port}/gone".replace("{port}", str(port)):
                "<title>Old report</title><p>John Smith became a director in 2019.</p>",
        }  # fmt: skip
        if path == "/cdx/search/cdx":
            target = parse_qs(urlsplit(self.path).query)["url"][0]
            rows = [["timestamp", "original", "statuscode", "mimetype", "digest"]]
            if target.endswith("/gone"):
                rows.append(["20200101000000", target, "200", "text/html", "AAA"])
            body = json.dumps(rows).encode()
        elif path in pages:
            body = pages[path].encode()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if path.startswith("/cdx") else "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def web(monkeypatch):
    server = Web()
    monkeypatch.setitem(C.ORIGINAL_HOSTS, "localhost", "Companies House register")
    yield server
    server.shutdown()


def start(c, web, case, wait=True):
    docs = f"/api/cases/{case['id']}/documents"
    read = c.post(f"{docs}/read", json={"url": f"{web.url}/story", "terms": ["John Smith"]}).json()
    [p] = read["passages"]
    body = {
        "capture_id": read["capture"]["id"],
        "index": p["index"],
        "quote": p["quote"],
        "terms": ["John Smith"],
        "wait": wait,
    }
    return c.post(f"/api/cases/{case['id']}/citations/trace", json=body), body


def test_a_claim_traced_through_a_blog_to_the_register(make_client, web):
    c = make_client(allow_private_targets="true", capture_browser="off", monitors_enabled="false", wayback_url=web.url)
    case = new_case(c).json()
    r, body = start(c, web, case)
    assert r.status_code == 202, r.text
    trace = r.json()["data"]["trace"]
    assert trace["status"] == "done" and trace["verdict"] == "original_states", trace["verdict_text"]
    assert [f["text"] for f in trace["facts"]] == ["John Smith", "01/03/2019", "01234567"]
    first, second = trace["steps"]
    by_url = {x["url"].split(str(web.port))[-1]: x for x in first["checked"]}
    assert by_url["/blog"]["via"] == "footnote" and by_url["/blog"]["support"]["level"] == "states"
    gone = by_url["/gone"]
    assert gone["archived"].startswith("2020-01-01") and gone["support"]["level"] == "partly"  # the archive's copy
    [register] = second["checked"]
    assert register["original"] == "Companies House register" and register["support"]["level"] == "states"
    assert register["support"]["passage"]["where"] == "under “ACME WIDGETS LTD 01234567”, paragraph 1"
    note = r.json()
    assert note["title"].startswith("Citation trace: Traced to an original record") and "Step 2:" in note["body"]
    captures = c.get(f"/api/cases/{case['id']}").json()["captures"]
    assert sum("citation tracing" in (x["note"] or "") for x in captures) == 3  # every source read is evidence
    assert any("Internet Archive copy of 01/01/2020 00:00" in (x["note"] or "") for x in captures)
    assert c.get(f"/api/cases/{case['id']}/citations/{note['id']}").json()["id"] == note["id"]
    forged = c.post(f"/api/cases/{case['id']}/citations/trace", json={**body, "quote": "John Smith was never there"})
    assert forged.status_code == 409
    assert "case.citation_trace" in [e["action"] for e in c.get("/api/audit?limit=30").json()]


def test_a_trace_runs_on_and_is_read_back(make_client, web):
    c = make_client(allow_private_targets="true", capture_browser="off", monitors_enabled="false", wayback_url="")
    case = new_case(c).json()
    r, _ = start(c, web, case, wait=False)
    assert r.status_code == 202 and r.json()["data"]["trace"]["status"] == "running"
    path = f"/api/cases/{case['id']}/citations/{r.json()['id']}"
    for _ in range(100):
        trace = c.get(path).json()["data"]["trace"]
        if trace["status"] != "running":
            break
        time.sleep(0.1)
    assert trace["status"] == "done" and trace["verdict"] == "original_states"
    gone = next(x for x in trace["steps"][0]["checked"] if x["url"].endswith("/gone"))
    assert "page history is switched off" in gone["detail"] and "support" not in gone
