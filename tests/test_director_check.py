"""Was this person a director of this company on this date? (1.157.0)"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from argus.accounts import connectors
from argus.intel import director_check as D
from tests.test_cases import new_case
from tests.test_legal_sources import set_key

COMPANY = {"company_name": "ACME WIDGETS LTD", "company_number": "01234567", "company_status": "active"}
OFFICERS = {
    "total_results": 4,
    "items": [
        {"name": "SMITH, John Michael", "officer_role": "director", "appointed_on": "2019-03-01",
         "resigned_on": "2024-06-30", "date_of_birth": {"month": 4, "year": 1975}, "nationality": "British",
         "links": {"officer": {"appointments": "/officers/abc123/appointments"}}},
        {"name": "SMITH, Jane", "officer_role": "director", "appointed_on": "2010-01-01",
         "date_of_birth": {"month": 1, "year": 1960}},
        {"name": "JONES, Alan", "officer_role": "secretary", "appointed_on": "2012-01-01"},
        {"name": "BROWN, Paul", "officer_role": "director", "appointed_on": "2015-01-01"},
    ],
}  # fmt: skip
FILINGS = {
    "items": [
        {"type": "AP01", "date": "2019-04-20", "category": "officers",
         "description_values": {"officer_name": "Mr John Michael Smith", "appointment_date": "2019-03-01"},
         "links": {"self": "/company/01234567/filing-history/AAA"}},
        {"type": "TM01", "date": "2024-07-05", "category": "officers",
         "description_values": {"officer_name": "John Michael Smith", "termination_date": "2024-06-30"},
         "links": {"self": "/company/01234567/filing-history/BBB"}},
        {"type": "AP01", "date": "2015-01-05", "category": "officers",
         "description_values": {"officer_name": "Mr Paul Brown", "appointment_date": "2015-01-01"}},
    ]
}  # fmt: skip
NOTICE = {
    "releases": [
        {"id": "012345-2024", "date": "2024-07-10T09:00:00Z", "tag": ["award", "contract"],
         "tender": {"title": "Widgets for the council"},
         "parties": [{"roles": ["buyer"], "name": "Example Council", "identifier": {"legalName": "Example Council"}},
                     {"roles": ["supplier"], "name": "Acme Widgets Ltd",
                      "identifier": {"legalName": "Acme Widgets Ltd", "id": "01234567", "scheme": "GB-COH"}}],
         "awards": [{"id": "012345-2024-1", "date": "2024-06-20T00:00:00Z", "suppliers": [{"name": "Acme Widgets Ltd"}]}],
         "contracts": [{"dateSigned": "2024-07-02T00:00:00Z"}]}
    ]
}  # fmt: skip


# ---------------------------------------------------------------- the logic
def test_names_match_on_surname_and_first_name_only():
    assert D.same_name("SMITH, John Michael", "John Smith")
    assert D.same_name("Mr John Michael Smith", "J Smith")
    assert not D.same_name("SMITH, Jane", "John Smith")
    assert not D.same_name("SMITHSON, John", "John Smith")
    assert D.notice_id("https://www.find-tender.service.gov.uk/Notice/012345-2024?origin=x") == "012345-2024"
    assert D.notice_id("not a notice") is None


def test_in_post_on_the_day_with_when_it_was_filed():
    r = D.check("John Smith", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2020-05-01", "given")
    assert r["verdict"] == "director" and "was a director of ACME WIDGETS LTD (01234567) on 2020-05-01" in r["summary"]
    assert [m["name"] for m in r["officers"]] == ["SMITH, John Michael"]  # Jane Smith is someone else
    appointed = next(f for f in r["filings"] if f["type"] == "AP01")
    assert (
        appointed["effective"] == "2019-03-01" and appointed["filed"] == "2019-04-20" and appointed["days_late"] == 50
    )
    assert appointed["document"].endswith("/filing-history/AAA/document?format=pdf")
    assert any("filed 50 days after it took effect" in x for x in r["overturn"])
    assert any("shadow or de facto" in x for x in r["overturn"])
    # between the appointment and its filing: it had happened, but the register did not show it yet
    early = D.check("John Smith", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2019-03-15", "given")
    assert early["verdict"] == "director"
    assert any("had happened but was not yet on the public register" in x for x in early["overturn"])
    assert any("14 days after the appointment" in x for x in early["overturn"])


def test_not_in_post_and_not_on_the_register():
    after = D.check("John Smith", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2024-06-30", "given")
    assert after["verdict"] == "not_director" and "in post 2019-03-01 to 2024-06-30" in after["summary"]
    assert any("0 days after the resignation" in x for x in after["overturn"])  # the day they left
    nobody = D.check("Alan Jones", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2020-01-01", "given")
    assert nobody["verdict"] == "not_found"  # a secretary, not a director


def test_namesakes_with_different_birth_dates_make_it_ambiguous():
    twin = {**OFFICERS["items"][0], "date_of_birth": {"month": 9, "year": 1990}, "resigned_on": None}
    r = D.check("John Smith", "01234567", COMPANY, [*OFFICERS["items"], twin], [], "2020-05-01", "given")
    assert r["verdict"] == "ambiguous" and "2 directors of this name" in r["summary"]
    assert any("different people" in x for x in r["overturn"])
    assert any("filings could not be read" in x for x in r["overturn"])


def test_the_award_notice_gives_the_date_and_the_supplier():
    n = D.notice_facts(NOTICE, "012345-2024")
    assert n["dates"] == {"award": "2024-06-20", "signed": "2024-07-02", "published": "2024-07-10"}
    assert (
        n["suppliers"] == [{"name": "Acme Widgets Ltd", "company_number": "01234567"}]
        and n["buyer"] == "Example Council"
    )
    assert D.date_in_question(None, n, None) == ("2024-06-20", "award")
    assert D.date_in_question(None, n, "signed") == ("2024-07-02", "signed")
    assert D.date_in_question("2024-01-01", n, None) == ("2024-01-01", "given")
    with pytest.raises(ValueError, match="Give the date"):
        D.date_in_question(None, None, None)
    # awarded while they were a director, signed and published after they left: the answer depends on the date
    award = D.check("John Smith", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2024-06-20", "award", n)
    signed = D.check("John Smith", "01234567", COMPANY, OFFICERS["items"], FILINGS["items"], "2024-07-02", "signed", n)
    assert award["verdict"] == "director" and signed["verdict"] == "not_director"
    assert any("other dates too" in x and "2024-07-02" in x for x in award["overturn"])
    other = D.check("John Smith", "07654321", COMPANY, OFFICERS["items"], [], "2024-06-20", "award", n)
    assert any("supplier is company 01234567, not 07654321" in x for x in other["overturn"])
    title, body = D.as_note(award)
    assert title.startswith("Director check: John Smith, ACME WIDGETS LTD") and "find-tender" in body


# ---------------------------------------------------------------- from a case
class Fake(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.seen: list[str] = []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    ROUTES = {"/company/01234567": COMPANY, "/company/01234567/officers": OFFICERS,
              "/company/01234567/filing-history": FILINGS, "/api/1.0/ocdsReleasePackages/012345-2024": NOTICE}  # fmt: skip

    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.seen.append(self.path)
        if path not in self.ROUTES:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(self.ROUTES[path]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake():
    server = Fake()
    yield server
    server.shutdown()


def test_the_director_check_from_a_case(make_client, fake, monkeypatch):
    monkeypatch.setitem(connectors.BASES, "companies_house", fake.url)
    monkeypatch.setattr(D, "FIND_A_TENDER", fake.url)
    c = make_client(allow_private_targets="true", monitors_enabled="false")
    case = new_case(c).json()
    path = f"/api/cases/{case['id']}/checks/director"
    body = {"name": "John Smith", "notice": f"{fake.url}/Notice/012345-2024"}
    assert c.post(path, json=body).status_code == 409  # no Companies House key
    set_key(monkeypatch, "companies_house_api_key", "ch-key-123456")
    r = c.post(path, json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert (
        out["verdict"] == "director" and out["question"]["date"] == "2024-06-20" and out["question"]["basis"] == "award"
    )
    assert out["question"]["company_number"] == "01234567"  # the notice's supplier
    assert any("category=officers" in s for s in fake.seen) and any("items_per_page=100" in s for s in fake.seen)
    note = next(i for i in c.get(f"/api/cases/{case['id']}").json()["items"] if i["id"] == out["item_id"])
    assert (
        note["kind"] == "note" and note["data"]["check"] == "director" and "Checks that could overturn" in note["body"]
    )
    signed = c.post(path, json={**body, "basis": "signed", "save": False}).json()
    assert signed["verdict"] == "not_director" and "item_id" not in signed
    given = c.post(path, json={"name": "Jane Smith", "company_number": "1234567", "date": "2011-02-03"}).json()
    assert given["verdict"] == "director" and given["question"]["basis"] == "given"
    assert c.post(path, json={"name": "John Smith"}).status_code == 422  # no company, no notice
    assert c.post(path, json={**body, "notice": "nonsense"}).status_code == 422
    assert c.post(path, json={**body, "notice": "999999-2024"}).status_code == 404
    assert "case.director_check" in [e["action"] for e in c.get("/api/audit?limit=20").json()]
