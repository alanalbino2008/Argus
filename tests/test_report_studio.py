"""The report studio (1.238.0): reports written from a case, findings with their citations, redaction for sharing,
and export to signed HTML, PDF and Word."""

from __future__ import annotations

import io
import zipfile

from argus.reports import signing, studio
from tests.test_collaboration import _case, client, team  # noqa: F401 - shared fixtures


def _material(api, who, case_id):
    items = f"/api/cases/{case_id}/items"
    mara = api.post(items, headers=who["h"], json={"kind": "entity", "data": {"type": "person", "value": "Mara Quist",
                                                                              "attributes": {"born": "1980"}}}).json()  # fmt: skip
    kid = api.post(items, headers=who["h"], json={"kind": "entity", "data": {"type": "person", "value": "Tom Quist",
                                                                             "protected": True}}).json()  # fmt: skip
    ev = api.post(f"/api/cases/{case_id}/uploads", headers=who["h"],
                  files={"file": ("register.txt", b"Mara Quist, director of Quist Shipping.", "text/plain")}).json()  # fmt: skip
    return mara, kid, ev


def test_a_report_is_written_cited_redacted_and_exported(client, team):  # noqa: F811
    ana, ben, vic = team["ana"], team["ben"], team["vic"]
    case = _case(client, ana)
    mara, kid, ev = _material(client, ana, case["id"])
    base = f"/api/cases/{case['id']}/reports"
    templates = client.get("/api/report-templates", headers=vic["h"]).json()["templates"]
    assert [t["id"] for t in templates] == ["summary", "due_diligence", "brief", "blank"]

    made = client.post(base, headers=ana["h"], json={"template": "brief"})
    assert made.status_code == 201, made.text
    draft = made.json()
    assert draft["title"] == "Brief" and [b["type"] for b in draft["blocks"]] == ["heading", "text"] * 3
    assert client.post(base, headers=vic["h"], json={}).status_code == 403
    url = f"{base}/{draft['id']}"

    q = client.post(f"/api/cases/{case['id']}/questions", headers=ana["h"], json={
        "question": "Who controls Quist Shipping?", "hypotheses": [{"id": "h1", "text": "Mara"}, {"id": "h2", "text": "A nominee"}],
        "evidence": [{"id": "e1", "text": "The register", "ref": {"type": "capture", "id": ev["id"]}}]}).json()  # fmt: skip
    client.patch(
        f"/api/cases/{case['id']}/questions/{q['id']}", headers=ana["h"], json={"cells": {"e1:h1": "C", "e1:h2": "I"}}
    )

    blocks = [*draft["blocks"][:2],
              {"id": "f1", "type": "finding", "ref": {"type": "item", "id": mara["id"]}, "text": "She signs everything."},
              {"id": "f2", "type": "finding", "ref": {"type": "item", "id": kid["id"]}},
              {"id": "t9", "type": "text", "text": "The register names Mara Quist.", "cites": [
                  {"type": "capture", "id": ev["id"]}, {"type": "capture", "id": ev["id"]}]},
              {"id": "f3", "type": "finding", "ref": {"type": "question", "id": q["id"]}},
              *draft["blocks"][2:]]  # fmt: skip
    blocks[1] = {**blocks[1], "text": "Mara Quist controls it, probably."}
    saved = client.patch(
        url, headers=ben["h"], json={"version": 1, "blocks": blocks, "redactions": ["Mara Quist", "  ", "Quist"]}
    )
    assert saved.status_code == 200, saved.text
    out = saved.json()
    assert out["version"] == 2 and out["redactions"] == ["Mara Quist", "Quist"]
    assert next(b for b in out["blocks"] if b["id"] == "t9")["cites"] == [{"type": "capture", "id": ev["id"]}]

    doc = out["document"]
    findings = [b for b in doc["blocks"] if b["type"] == "finding"]
    assert findings[0]["title"] == "Person: Mara Quist" and "born: 1980" in findings[0]["detail"]
    assert findings[1]["title"] == "A protected person" and findings[1]["detail"] == ""
    assert (
        findings[2]["title"] == "Question: Who controls Quist Shipping?"
        and "Least evidence against: Mara" in findings[2]["detail"]
    )
    kinds = [s["kind"] for s in doc["sources"]]
    assert kinds.count("evidence") == 1  # the register, cited three ways, is listed once
    evidence = next(s for s in doc["sources"] if s["kind"] == "evidence")
    assert evidence["sha256"] == ev["digest"] and findings[2]["marks"][-1] == evidence["n"]
    assert "ana@example.org" in next(s for s in doc["sources"] if s["kind"] == "record")["detail"]
    # empty template text blocks (with hints only) are left out of the document
    assert all(b.get("text") or b["type"] != "text" for b in doc["blocks"])

    # redacted for sharing: the terms are gone everywhere, and so is who recorded what
    red = client.get(f"{url}?redact=true", headers=vic["h"]).json()["document"]
    flat = str(red)
    assert "Mara Quist" not in flat
    assert "Quist" not in flat and "[redacted]" in flat and "ana@example.org" not in flat and red["redacted"] is True
    assert red["sources"][0]["kind"] == "record" and red["blocks"][0]["type"] == "heading"

    # a save made to an old version is refused with the current one
    stale = client.patch(url, headers=ana["h"], json={"version": 1, "title": "Mine"})
    assert stale.status_code == 409 and stale.json()["detail"]["current"]["version"] == 2
    assert (
        client.patch(url, headers=ana["h"], json={"version": 2, "title": "  Quist  brief "}).json()["title"]
        == "Quist brief"
    )
    # pointing at something not in the case
    other = _case(client, ana)
    elsewhere = client.post(
        f"/api/cases/{other['id']}/items", headers=ana["h"], json={"kind": "note", "title": "x", "body": "y"}
    ).json()
    bad = [*blocks, {"id": "zz", "type": "finding", "ref": {"type": "item", "id": elsewhere["id"]}}]
    assert client.patch(url, headers=ana["h"], json={"version": 3, "blocks": bad}).status_code == 404
    assert (
        client.patch(url, headers=ana["h"], json={"version": 3, "blocks": [{"id": "a", "type": "nope"}]}).status_code
        == 422
    )
    assert (
        client.patch(
            url,
            headers=ana["h"],
            json={"version": 3, "blocks": [{"id": "a", "type": "text"}, {"id": "a", "type": "text"}]},
        ).status_code
        == 422
    )

    # exports: signed HTML, PDF, Word; each audited with its hash
    html = client.get(f"{url}/export?format=html", headers=vic["h"])
    assert html.status_code == 200 and html.headers["content-type"].startswith("text/html")
    assert "attachment" in html.headers["content-disposition"] and "<script" not in html.text
    assert "Mara Quist" in html.text and "Tom Quist" not in html.text
    assert signing.verify(html.content, trusted_key=None)["valid"] is True
    shared = client.get(f"{url}/export?format=html&redact=true", headers=vic["h"])
    assert (
        "Quist" not in shared.text
        and "REDACTED FOR SHARING" in shared.text
        and "-redacted-" in shared.headers["content-disposition"]
    )
    pdf = client.get(f"{url}/export?format=pdf", headers=vic["h"])
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    word = client.get(f"{url}/export?format=docx&redact=true", headers=vic["h"])
    assert word.status_code == 200 and word.headers["content-type"].endswith("wordprocessingml.document")
    with zipfile.ZipFile(io.BytesIO(word.content)) as z:
        body = z.read("word/document.xml").decode()
        assert "[redacted]" in body and "Quist" not in body and "Sources" in body
    assert client.get(f"{url}/export?format=odt", headers=vic["h"]).status_code == 422
    log = client.get(f"/api/cases/{case['id']}/activity", headers=ana["h"]).json()["activity"]
    texts = [e["text"] for e in log]
    assert (
        texts.count("exported a report from the report studio") == 4
        and "started a report in the report studio" in texts
    )
    assert not any("edited" in t and "report" in t for t in texts)  # saves stay out of the feed

    # a removed item is still pointed at, and the report says so
    assert client.delete(f"/api/cases/{case['id']}/items/{mara['id']}", headers=ana["h"]).status_code == 204
    again = client.get(url, headers=ana["h"]).json()["document"]
    assert again["removed"] == 1 and again["blocks"][2]["title"] == "Something since removed from the case"

    assert client.delete(url, headers=vic["h"]).status_code == 403
    assert client.delete(url, headers=ana["h"]).status_code == 204
    assert client.get(url, headers=ana["h"]).status_code == 404


def test_a_report_citing_an_ungrounded_ai_note_is_not_exported(client, team):  # noqa: F811
    ana = team["ana"]
    case = _case(client, ana)
    _mara, _kid, ev = _material(client, ana, case["id"])
    sources = {"D1": {"kind": "document", "id": ev["id"], "title": "register.txt"}}
    note = client.post(f"/api/cases/{case['id']}/analyst/notes", headers=ana["h"], json={
        "markdown": "Mara is a director [D1]. A guess.", "sources": sources, "task": "report"}).json()  # fmt: skip
    base = f"/api/cases/{case['id']}/reports"
    draft = client.post(base, headers=ana["h"], json={"template": "blank"}).json()
    url = f"{base}/{draft['id']}"
    assert client.get(f"{url}/export", headers=ana["h"]).status_code == 200  # cites nothing yet
    blocks = [{"id": "f1", "type": "finding", "ref": {"type": "item", "id": note["id"]}}]
    saved = client.patch(url, headers=ana["h"], json={"version": 1, "blocks": blocks}).json()
    # the note cites the register, so the register is a source too
    assert [s["kind"] for s in saved["document"]["sources"]] == ["record", "evidence"]
    refused = client.get(f"{url}/export?format=pdf", headers=ana["h"])
    assert refused.status_code == 409, refused.text
    fixed = client.patch(f"/api/cases/{case['id']}/items/{note['id']}", headers=ana["h"],
                         json={"body": "Mara is a director [D1]."})  # fmt: skip
    assert fixed.status_code == 200, fixed.text
    assert client.get(f"{url}/export?format=pdf", headers=ana["h"]).status_code == 200


def test_reports_of_private_cases_stay_private(client, team):  # noqa: F811
    ana, out = team["ana"], team["out"]
    case = _case(client, ana, restricted=True)
    draft = client.post(
        f"/api/cases/{case['id']}/reports", headers=ana["h"], json={"template": "blank", "title": "Mine"}
    ).json()
    assert draft["title"] == "Mine" and draft["blocks"] == []
    for path in ("", f"/{draft['id']}", f"/{draft['id']}/export"):
        assert client.get(f"/api/cases/{case['id']}/reports{path}", headers=out["h"]).status_code == 404
    other = _case(client, ana)
    assert client.get(f"/api/cases/{other['id']}/reports/{draft['id']}", headers=ana["h"]).status_code == 404


def test_blocks_are_cleaned_and_the_redactor_takes_the_longest_term_first():
    blocks = studio.clean_blocks([
        {"id": "h", "type": "heading", "text": "  A\n heading ", "cites": [{"type": "item", "id": "x"}]},
        {"id": "t", "type": "text", "text": "a\r\nb\x00", "cites": [{"type": "item", "id": "x"}, {"type": "bad", "id": "y"}, "z"]},
    ])  # fmt: skip
    assert blocks == [{"id": "h", "type": "heading", "text": "A heading"},
                      {"id": "t", "type": "text", "text": "a\nb", "cites": [{"type": "item", "id": "x"}]}]  # fmt: skip
    try:
        studio.clean_blocks([{"id": "f", "type": "finding"}])
        raise AssertionError("a finding must point at something")
    except studio.DraftError:
        pass
    fn = studio.redactor(["Quist", "Mara Quist"])
    assert fn("mara quist and QUIST") == "[redacted] and [redacted]"
    assert studio.redactor([])("Mara") == "Mara"
    assert studio.clean_terms(["a", "ab", "ab", " x  y "]) == ["ab", "x y"]
    word = studio.to_docx({"title": "T\x01", "case_title": "C", "generated_at": "now", "by": "", "redacted": False,
                           "blocks": [{"type": "text", "text": "<b>&", "marks": [1]}], "sources": [], "readiness": None})  # fmt: skip
    with zipfile.ZipFile(io.BytesIO(word)) as z:
        assert "&lt;b&gt;&amp;" in z.read("word/document.xml").decode()
        assert set(z.namelist()) >= {"[Content_Types].xml", "word/document.xml", "word/styles.xml"}
