"""Legal: the documents as public pages, their health in the owner console, and cases due for review."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from argus.accounts import legal
from argus.core.settings import Settings


@pytest.fixture
def service(make_client):
    return make_client(hosted_plans="true", public_url="http://testserver", monitors_enabled="false")


def publish(c, version="2026-11-20", **details):
    s = c.app.state.settings
    s.legal_terms_version = version
    for key, value in details.items():
        setattr(s, key, value)


# ---------------------------------------------------------------------------- the documents
def test_the_documents(service):
    c = service
    page = c.get("/legal/terms")
    assert page.status_code == 200 and "Draft: these documents have not been published" in page.text
    assert "[your business&#x27;s legal name]" in page.text  # a visible gap until the owner fills it in
    publish(c, legal_company_name="Acme <script>alert(1)</script> Ltd", legal_contact_email="hello@acme.example",
            legal_company_address="1 High Street, London", legal_hosting_provider="Hetzner | Germany (EU)")  # fmt: skip
    page = c.get("/legal/privacy").text
    assert "Acme &lt;script&gt;" in page and "<script>alert" not in page  # the owner's details are text
    assert "Version 2026-11-20" in page and "Draft" not in page and "hello@acme.example" in page
    assert "Germany (EU)" in c.get("/legal/subprocessors").text
    for doc in legal.DOCS:
        assert c.get(f"/legal/{doc}").status_code == 200
    assert c.get("/legal/../../etc/passwd").status_code == 404 and c.get("/legal/nonsense").status_code == 404
    index = c.get("/api/legal").json()
    assert index["version"] == "2026-11-20" and index["documents"]["terms"] == "http://testserver/legal/terms"


def test_not_on_other_servers(make_client):
    c = make_client(monitors_enabled="false")
    assert c.get("/legal/terms").status_code == 404 and c.get("/api/legal").status_code == 404
    c.app.state.settings.public_signup = True  # sign-up open: the public home page links to them
    assert c.get("/legal/terms").status_code == 200


def test_markdown_rendering():
    out = legal.to_html(
        "# T\n\nA **b** [x](/legal/terms) [y](javascript:alert(1))\n\n- one\n- two\n\n| a | b |\n|---|---|\n| 1 | 2 |"
    )
    assert "<h1>T</h1>" in out and "<strong>b</strong>" in out and '<a href="/legal/terms">x</a>' in out
    assert "javascript" not in out.split("[y]")[0] and 'href="javascript' not in out
    assert "<ul><li>one</li><li>two</li></ul>" in out and "<th>a</th>" in out and "<td>2</td>" in out


def test_console_health():
    s = Settings()
    assert legal.health(s)[0] == "warn" and "Missing" in legal.health(s)[1]
    s = Settings(legal_company_name="A", legal_company_address="B", legal_contact_email="c@d.example")
    assert "Not published" in legal.health(s)[1]
    s.legal_terms_version = "2026-11-20"
    assert "not yet reviewed by a lawyer" in legal.health(s)[1]
    s.legal_reviewed = True
    assert legal.health(s)[0] == "ok"


# ---------------------------------------------------------------------------- accepting them


# ---------------------------------------------------------------------------- data rights


# ---------------------------------------------------------------------------- in Argus Personal


def test_cases_due_for_review(make_client):
    c = make_client(monitors_enabled="false")
    case = c.post("/api/cases", json={"title": "Old", "purpose": "An old investigation", "confirmed": True}).json()
    assert c.get("/api/cases").json()[0]["review_due"] is False
    c.app.state.settings.case_review_months = 1
    from argus.storage.db import CaseRow

    async def age():
        async with c.app.state.db.session() as s, s.begin():
            row = await s.get(CaseRow, case["id"])
            row.updated_at = datetime.now(timezone.utc) - timedelta(days=45)

    c.portal.call(age)
    assert c.get("/api/cases").json()[0]["review_due"] is True
    c.app.state.settings.case_review_months = 0
    assert "review_due" not in c.get("/api/cases").json()[0]
