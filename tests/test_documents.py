"""Reading a document: passages with their page, section and paragraph (1.158.0)."""

from __future__ import annotations

import io
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from argus.evidence.capture import capture_upload
from argus.intel import documents as D
from tests.test_cases import new_case

ARTICLE = """<html><head><title>Council contract row</title>
<meta property="article:published_time" content="2024-07-01T10:00:00Z"><meta name="author" content="A Reporter"></head>
<body><nav>Home | John Smith's column</nav>
<h1>Council contract row</h1><p>Intro text about the council.</p>
<h2 id="award">The award</h2>
<p>The contract went to Acme Widgets, where <a href="/people/js">John Smith</a> was a director, according to
<a href="https://www.find-tender.service.gov.uk/Notice/012345-2024">the award notice</a>.</p>
<p>Smith declined to comment.</p>
<h2>Background</h2><ul><li>Acme was founded in 2019 by Jane Doe and John M. Smith.</li></ul>
<footer>Contact john.smith@example.org</footer></body></html>"""


def report_pdf() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setTitle("Annual report 2024")
    c.setAuthor("Acme Widgets Ltd")
    c.bookmarkPage("p1")
    c.addOutlineEntry("Introduction", "p1", 0)
    c.drawString(72, 800, "This annual report covers the year to 31 March 2024.")
    c.showPage()
    c.bookmarkPage("p2")
    c.addOutlineEntry("Directors", "p2", 0)
    c.drawString(72, 800, "The directors during the year were John Michael Smith and Jane Doe.")
    c.drawString(72, 780, "Mr Smith resigned on 30 June 2024, see find-and-update.company-information.service.gov.uk.")
    c.linkURL("https://find-and-update.company-information.service.gov.uk/company/01234567", (72, 775, 500, 790))
    c.showPage()
    c.save()
    return buf.getvalue()


def blank_pdf() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.rect(100, 100, 200, 200)  # a drawing, no text: what a scan looks like to a text reader
    c.showPage()
    c.save()
    return buf.getvalue()


# ---------------------------------------------------------------- reading
def test_a_web_page_passage_has_its_section_paragraph_and_link():
    doc = D.read_html(ARTICLE, "https://news.example/story?id=1")
    assert (
        doc.title == "Council contract row" and doc.dates == {"published": "2024-07-01"} and doc.author == "A Reporter"
    )
    found = D.passages(doc, ["John Smith"])
    assert [p["where"] for p in found] == ["under “Council contract row > The award”, paragraph 1",
                                           "under “Council contract row > Background”, paragraph 1"]  # fmt: skip
    first = found[0]
    assert first["link"].startswith("https://news.example/story?id=1#award:~:text=The%20contract")  # section, words
    assert [x["url"] for x in first["links"]] == ["https://news.example/people/js",
                                                  "https://www.find-tender.service.gov.uk/Notice/012345-2024"]  # fmt: skip
    assert "#:~:text=" in found[1]["link"]  # a section without an id: the words alone
    # the menu and the footer are not the document; "Smith declined" alone is not the name
    assert not any("column" in p["quote"] or "Contact" in p["quote"] for p in found) and len(found) == 2
    assert [p["quote"] for p in D.passages(doc, ["john.smith@example.org"])] == []


def test_a_pdf_passage_has_its_page_and_outline_section():
    doc = D.read_pdf(report_pdf(), "https://acme.example/report.pdf")
    summary = D.summary(doc)
    assert (
        summary["pages"] == 2 and summary["title"] == "Annual report 2024" and summary["author"] == "Acme Widgets Ltd"
    )
    assert [o["headings"] for o in summary["outline"]] == [["Introduction"], ["Directors"]]
    assert set(summary["dates"]) == {"created", "modified"}
    [p] = D.passages(doc, ["John Smith", "Jane Doe"])
    assert p["page"] == 2 and p["headings"] == ["Directors"] and p["terms"] == ["Jane Doe", "John Smith"]
    assert p["where"].startswith("page 2, under “Directors”") and p["link"] == "https://acme.example/report.pdf#page=2"
    assert p["links"][0]["url"].endswith("/company/01234567")


def test_long_paragraphs_are_clipped_round_the_match_and_quotes_are_verified():
    long = "Filler words here. " * 80 + "Then John Smith appears. " + "More filler text. " * 80
    doc = D.read_html(f"<p>{long}</p>", "https://x.example/")
    [p] = D.passages(doc, ["John Smith"])
    assert p["clipped"] and "John Smith" in p["quote"] and len(p["quote"]) < 800 and p["quote"].startswith("… ")
    assert D.verify(doc, p["index"], p["quote"])["where"] == "paragraph 1"
    assert D.verify(doc, p["index"], p["quote"].replace("John", "Joan")) is None  # not what the document says
    assert D.verify(doc, 5, p["quote"]) is None


def test_unreadable_documents_say_why():
    with pytest.raises(D.DocumentError, match="could not be read"):
        D.read_pdf(b"%PDF-1.4 broken", "https://x.example/a.pdf")
    scan = D.read_pdf(blank_pdf(), "https://x.example/scan.pdf")
    assert scan.notes == ["The PDF has no text layer (a scan?): there is nothing to search without OCR"]
    with pytest.raises(D.DocumentError, match="not a web page or a PDF"):
        D.read({"photo.jpg": ("image/jpeg", b"\xff\xd8")}, "x")
    assert D.term_pattern("ab") is None


# ---------------------------------------------------------------- from a case
class Site(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/report.pdf"):
            body, media = report_pdf(), "application/pdf"
        elif self.path.startswith("/story"):
            body, media = ARTICLE.encode(), "text/html; charset=utf-8"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    server = Site()
    yield server
    server.shutdown()


def test_reading_a_document_from_a_case_and_keeping_a_passage(make_client, site):
    c = make_client(allow_private_targets="true", capture_browser="off", monitors_enabled="false")
    case = new_case(c).json()
    base = f"/api/cases/{case['id']}/documents"
    r = c.post(f"{base}/read", json={"url": f"{site.url}/report.pdf", "terms": ["John Smith"]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["document"]["kind"] == "pdf" and out["document"]["pages"] == 2
    [p] = out["passages"]
    capture_id = out["capture"]["id"]
    assert p["link"] == f"{site.url}/report.pdf#page=2"
    assert any(e["id"] == capture_id for e in c.get(f"/api/cases/{case['id']}").json()["captures"])  # preserved
    # keeping it: checked against the preserved copy first
    forged = c.post(
        f"{base}/{capture_id}/passages", json={"index": p["index"], "quote": "John Smith was never a director"}
    )
    assert forged.status_code == 409
    kept = c.post(f"{base}/{capture_id}/passages", json={"index": p["index"], "quote": p["quote"], "note": "Key line"})
    assert kept.status_code == 201, kept.text
    item = kept.json()
    assert (
        item["kind"] == "note"
        and item["title"] == "Passage: Annual report 2024, page 2, under “Directors”, paragraph 1"
    )
    assert item["data"]["passage"]["digest"] == out["capture"]["digest"] and "Key line" in item["body"]
    custody = [e["action"] for e in c.get(f"/api/evidence/{capture_id}").json()["custody"]]
    assert custody[:1] == ["captured"] and "read" in custody and "quoted" in custody
    # reading it again from the evidence, for other terms
    again = c.post(f"{base}/read", json={"capture_id": capture_id, "terms": ["Jane Doe"]}).json()
    assert again["capture"]["id"] == capture_id and again["passages"][0]["terms"] == ["Jane Doe"]
    page = c.post(f"{base}/read", json={"url": f"{site.url}/story", "terms": ["John Smith"]}).json()
    assert page["document"]["kind"] == "html" and "/story#award:~:text=" in page["passages"][0]["link"]
    assert c.post(f"{base}/read", json={"url": f"{site.url}/story", "terms": []}).status_code == 422
    assert c.post(f"{base}/read", json={"capture_id": "ev_nope", "terms": ["John Smith"]}).status_code == 404
    actions = [e["action"] for e in c.get("/api/audit?limit=30").json()]
    assert "case.document_read" in actions and "case.passage_kept" in actions


def test_an_uploaded_pdf_can_be_read(make_client):
    c = make_client(capture_browser="off", monitors_enabled="false")
    case = new_case(c).json()

    async def upload():
        cap = await capture_upload("minutes.pdf", "application/pdf", report_pdf(), c.app.state.settings)
        return await c.app.state.cases.add_capture(case["id"], "ws_default", cap, by="admin")

    saved = c.portal.call(upload)
    r = c.post(f"/api/cases/{case['id']}/documents/read", json={"capture_id": saved["id"], "terms": ["Jane Doe"]})
    assert r.status_code == 200 and r.json()["passages"][0]["page"] == 2
    assert r.json()["passages"][0]["link"].startswith("evidence:")
