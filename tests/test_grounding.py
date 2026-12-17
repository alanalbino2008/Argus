"""Grounded writing (1.227.0): every sentence the AI analyst writes cites the case, and AI-written text leaves
Argus only when it does."""

from __future__ import annotations

import io
import zipfile

from argus.intel import grounding
from tests.test_analyst import analyst_client, claude  # noqa: F401 (fixtures)
from tests.test_cases import new_case

SOURCES = {"D1": {"kind": "document", "id": "ev-1", "title": "minutes.txt"},
           "N1": {"kind": "note", "id": "note-1", "title": "Tip"}}  # fmt: skip


# ---------------------------------------------------------------------------- sentences
def texts(markdown: str) -> list[str]:
    return [s["text"] for s in grounding.sentences(markdown)]


def test_sentences_split_at_full_stops_but_not_abbreviations_or_initials():
    assert texts("J. Smith met e.g. Dr. Roe in St. Albans [D1]. Then he left [N1]! Did he? Yes.") == [
        "J. Smith met e.g. Dr. Roe in St. Albans [D1].", "Then he left [N1]!", "Did he?", "Yes."]  # fmt: skip
    # A company ending a sentence still ends it
    assert texts("He works for Acme Ltd. Filed late [D1].") == ["He works for Acme Ltd.", "Filed late [D1]."]
    assert texts("He said \u201cYes.\u201d Then left [D1].") == ["He said \u201cYes.\u201d", "Then left [D1]."]


def test_citations_after_a_full_stop_belong_to_the_sentence_before():
    assert texts("Jane is treasurer. [D1] She signs cheques [N1].") == ["Jane is treasurer. [D1]",
                                                                         "She signs cheques [N1]."]  # fmt: skip
    assert texts("Jane is treasurer.\n[D1][N1]") == ["Jane is treasurer. [D1][N1]"]


def test_headings_lists_quotes_and_tables():
    md = """# Report

## Who

- Jane Doe is treasurer [D1].
- Tom Roe is a donor [N1]. He gave twice.

> A quote [D1].

| Name | Role |
|------|------|
| Jane | Treasurer [D1] |

---

```
code is not prose.
```
"""
    rows = grounding.sentences(md)
    assert [r["text"] for r in rows] == ["Jane Doe is treasurer [D1].", "Tom Roe is a donor [N1].", "He gave twice.",
                                         "A quote [D1].", "Jane | Treasurer [D1]"]  # fmt: skip
    assert {r["section"] for r in rows} == {"Who"}  # headings aren't sentences; the table header isn't either
    assert rows[0]["line"] == 5 and rows[-1]["line"] == 12


def test_each_sentence_gets_a_status():
    md = "Cited [D1]. Not cited. Made up [Z9]. Deleted since [N1]."
    result = grounding.check(md, SOURCES, present={"ev-1"})
    assert [s["status"] for s in result["sentences"]] == ["cited", "uncited", "unknown", "removed"]
    assert result["counts"] == {"cited": 1, "uncited": 1, "unknown": 1, "removed": 1, "contradicted": 0}
    assert result["exportable"] is False and result["total"] == 4
    assert result["sentences"][2]["unknown"] == ["Z9"] and result["sentences"][3]["removed"] == ["N1"]
    # Without the case to compare against, a known reference is enough
    assert grounding.check("Cited [N1].", SOURCES)["exportable"] is True
    assert grounding.check("", SOURCES)["exportable"] is True  # nothing written, nothing ungrounded

    problems = grounding.problems(result)
    assert [p["text"] for p in problems] == ["Not cited.", "Made up [Z9].", "Deleted since [N1]."]
    detail = grounding.refusal([{"note": "x", "title": "Draft", "counts": result["counts"], "sentences": problems}])
    assert detail["message"].startswith("3 sentences written by the AI analyst cite nothing")
    one = grounding.refusal([{"note": "x", "title": "Draft", "counts": {"uncited": 1, "unknown": 0, "removed": 0},
                              "sentences": []}])  # fmt: skip
    assert one["message"].startswith("1 sentence written by the AI analyst cites nothing")


def test_the_sources_list_names_only_what_is_cited():
    appendix = grounding.sources_appendix("Jane [D1]. Again [D1]. Made up [Z1].", SOURCES)
    assert "## Sources" in appendix and "- [D1] Evidence: minutes.txt (id ev-1)" in appendix
    assert "N1" not in appendix and "Z1" not in appendix
    assert grounding.sources_appendix("Nothing cited.", SOURCES) == ""


# ---------------------------------------------------------------------------- the API
def _case_with_material(c):
    case = new_case(c).json()
    note = c.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    ev = c.post(
        f"/api/cases/{case['id']}/uploads", files={"file": ("minutes.txt", b"Jane is treasurer.", "text/plain")}
    )
    return case, note.json(), ev.json()


def test_a_report_comes_back_with_its_sources_and_each_sentence_checked(analyst_client, claude):  # noqa: F811
    c = analyst_client
    case, _note, ev = _case_with_material(c)
    report = c.post(f"/api/cases/{case['id']}/analyst", json={"task": "report", "acknowledged": True}).json()
    assert report["sources"]["D1"] == {"kind": "document", "id": ev["id"], "title": report["sources"]["D1"]["title"]}
    grounded = report["grounding"]
    assert [s["status"] for s in grounded["sentences"]] == ["cited", "unknown"]  # "Also [Z3]." is made up
    assert grounded["exportable"] is False
    brief = c.post(f"/api/cases/{case['id']}/analyst", json={"task": "brief", "acknowledged": True}).json()
    assert "grounding" not in brief and brief["sources"]  # a briefing's findings are checked one by one already
    prompt = claude.requests[0]["messages"][0]["content"][1]["text"]
    assert "every sentence" in prompt.lower()


def test_drafts_are_checked_exported_with_their_sources_or_refused(analyst_client):  # noqa: F811
    c = analyst_client
    case, note, ev = _case_with_material(c)
    sources = {"D1": {"kind": "document", "id": ev["id"], "title": "minutes.txt"},
               "N1": {"kind": "note", "id": note["id"], "title": "Tip"}}  # fmt: skip
    base = f"/api/cases/{case['id']}/analyst"

    checked = c.post(f"{base}/check", json={"markdown": "Jane is treasurer [D1]. A guess.", "sources": sources}).json()
    assert checked["counts"] == {"cited": 1, "uncited": 1, "unknown": 0, "removed": 0, "contradicted": 0}

    refused = c.post(f"{base}/export", json={"markdown": "Jane is treasurer [D1]. A guess.", "sources": sources})
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert (
        detail["message"].startswith("1 sentence")
        and detail["ungrounded_notes"][0]["sentences"][0]["text"] == "A guess."
    )

    done = c.post(f"{base}/export", json={"markdown": "# Report\n\nJane is treasurer [D1]. A donor rang [N1].",
                                          "sources": sources})  # fmt: skip
    assert done.status_code == 200
    out = done.json()["markdown"]
    assert (
        out.startswith("# Report")
        and f"- [D1] Evidence: minutes.txt (id {ev['id']})" in out
        and "[N1] Note: Tip" in out
    )

    # A reference must look like one; nothing is sent anywhere
    bad = c.post(f"{base}/check", json={"markdown": "x", "sources": {"../etc": sources["D1"]}})
    assert bad.status_code == 422
    audit = c.get("/api/audit?action=case.analyst_export").json()
    entries = audit if isinstance(audit, list) else audit.get("entries", audit.get("items", []))
    assert sorted(e["outcome"] for e in entries if e.get("action") == "case.analyst_export") == ["failure", "success"]


def test_a_saved_draft_is_marked_and_blocks_exports_until_every_sentence_cites_the_case(analyst_client):  # noqa: F811
    c = analyst_client
    case, note, ev = _case_with_material(c)
    sources = {"D1": {"kind": "document", "id": ev["id"], "title": "minutes.txt"},
               "N1": {"kind": "note", "id": note["id"], "title": "Tip"}}  # fmt: skip
    items = f"/api/cases/{case['id']}/items"

    elsewhere = {"D1": {"kind": "document", "id": "not-in-this-case", "title": "x"}}
    r = c.post(f"/api/cases/{case['id']}/analyst/notes", json={"markdown": "Jane [D1].", "sources": elsewhere})
    assert r.status_code == 422 and "aren't in this case" in r.json()["detail"]

    saved = c.post(f"/api/cases/{case['id']}/analyst/notes", json={
        "markdown": "Jane is treasurer [D1]. A donor rang [N1]. A guess.", "sources": sources, "task": "report",
        "model": "claude-test", "generated_at": "2026-12-17T10:00:00+00:00"})  # fmt: skip
    assert saved.status_code == 201
    draft = saved.json()
    assert draft["kind"] == "note" and draft["title"] == "Report draft (AI analyst)"
    assert draft["data"]["ai"]["sources"] == sources and draft["data"]["ai"]["model"] == "claude-test"
    assert draft["grounding"]["counts"]["uncited"] == 1

    # Exports are refused while the draft has an uncited sentence
    report = c.get(f"/api/cases/{case['id']}/report.html")
    assert report.status_code == 409 and report.json()["detail"]["ungrounded_notes"][0]["note"] == draft["id"]
    assert c.get(f"/api/cases/{case['id']}/export").status_code == 409

    # The mark can't be added, changed or removed through the ordinary notes API
    fake = c.post(items, json={"kind": "note", "title": "Mine", "body": "No refs.", "data": {"ai": {"sources": {}}}})
    assert "ai" not in (fake.json().get("data") or {})
    c.patch(f"{items}/{draft['id']}", json={"data": {"tag": "x"}})
    kept = next(i for i in c.get(f"/api/cases/{case['id']}").json()["items"] if i["id"] == draft["id"])
    assert kept["data"]["ai"]["sources"] == sources and kept["data"]["tag"] == "x"

    # Fix the sentence: exports work again, and the report says what the AI wrote and what it cites
    fixed = c.patch(f"{items}/{draft['id']}", json={"body": "Jane is treasurer [D1]. A donor rang [N1]."})
    assert fixed.status_code == 200
    page = c.get(f"/api/cases/{case['id']}/report.html")
    assert page.status_code == 200 and "Drafted by the AI analyst (claude-test)" in page.text
    assert f"<td class='mono'>{ev['id']}</td>" in page.text
    bundle = c.get(f"/api/cases/{case['id']}/export")
    assert bundle.status_code == 200 and zipfile.ZipFile(io.BytesIO(bundle.content)).testzip() is None

    # Deleting a cited source makes the sentence that cites it ungrounded again
    assert c.delete(f"{items}/{note['id']}").status_code in (200, 204)
    again = c.get(f"/api/cases/{case['id']}/report.html")
    assert again.status_code == 409 and again.json()["detail"]["ungrounded_notes"][0]["counts"]["removed"] == 1


def test_drafts_cannot_be_saved_to_a_closed_case(analyst_client):  # noqa: F811
    c = analyst_client
    case, _note, ev = _case_with_material(c)
    reason = "The client withdrew the instruction, so the work stopped here."
    closed = c.patch(f"/api/cases/{case['id']}", json={"status": "closed", "close_reason": reason})
    assert closed.status_code == 200 and closed.json()["status"] == "closed"
    r = c.post(f"/api/cases/{case['id']}/analyst/notes",
               json={"markdown": "Jane [D1].", "sources": {"D1": {"kind": "document", "id": ev["id"]}}})  # fmt: skip
    assert r.status_code == 409
