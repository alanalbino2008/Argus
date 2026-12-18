"""Translating evidence (1.231.0): paragraph by paragraph, with every paragraph and number checked."""

from __future__ import annotations

import json

from argus.intel import analyst, grounding, translation
from tests.test_ai_policy import ai_client  # noqa: F401 (fixture)
from tests.test_analyst import FakeClaude, analyst_client, claude  # noqa: F401 (fixtures)
from tests.test_cases import new_case

DOC = ("Le conseil s'est réuni le 4 mars 2024.\n\n"
       "Le trésorier a versé 1 500,00 EUR à Hope Relief.\n\n"
       "Contact : +33 1 23 45 67 89.")  # fmt: skip
GOOD = {"language": "French", "paragraphs": [
    {"n": 1, "text": "The board met on 4 March 2024."},
    {"n": 2, "text": "The treasurer paid EUR 1,500.00 to Hope Relief."},
    {"n": 3, "text": "Contact: +33 1 23 45 67 89."},
], "notes": ["'trésorier' is a role in the charity."]}  # fmt: skip


# ---------------------------------------------------------------------------- the checks
def test_documents_are_split_into_numbered_paragraphs():
    paras, cut = translation.paragraphs(DOC)
    assert len(paras) == 3 and not cut
    assert translation.material("lettre.txt", paras).startswith("DOCUMENT: lettre.txt\n\n[1] Le conseil")
    lines, _ = translation.paragraphs("a\nb\nc\nd\ne")  # no blank lines: one paragraph a line
    assert lines == ["a", "b", "c", "d", "e"]
    long, _ = translation.paragraphs("Une phrase. " * 600)  # long paragraphs are split at sentence ends
    assert all(len(p) <= translation.MAX_PARAGRAPH for p in long) and long[0].endswith(".")
    kept, cut = translation.paragraphs("x" * 2000 + "\n\n" + "y" * 2000, max_chars=3000)
    assert kept == ["x" * 2000] and cut


def test_numbers_are_compared_whatever_the_separators():
    assert translation.numbers("1 500,00 EUR le 4/3/2024") == translation.numbers("EUR 1,500.00 on 4.3.2024")
    paras, _ = translation.paragraphs(DOC)
    assert not translation.check(GOOD, paras)["numbers_differ"]

    wrong = json.loads(json.dumps(GOOD))
    wrong["paragraphs"][1]["text"] = "The treasurer paid EUR 15,000.00 to Hope Relief."
    del wrong["paragraphs"][2]
    wrong["paragraphs"].append({"n": 9, "text": "An added paragraph."})  # not in the document: ignored
    result = translation.check(wrong, paras)
    assert result["numbers_differ"] == [2] and result["paragraphs"][1]["lost_numbers"] == ["150000"]
    assert (
        result["missing"] == [3]
        and result["paragraphs"][2]["missing"]
        and not result["paragraphs"][2]["numbers_differ"]
    )
    assert len(result["paragraphs"]) == 3 and result["language"] == "French"


def test_an_unchanged_translation_is_grounded_in_its_document():
    text = translation.body(["The board met.", "", "It paid."])
    ai = {"task": "translate", "sources": {"D1": {"kind": "document", "id": "ev-1"}},
          "body_sha256": translation.digest(text)}  # fmt: skip
    note = {"id": "n1", "kind": "note", "title": "Translation", "body": text, "data": {"ai": ai}}
    assert translation.intact(ai, text) and not translation.intact(ai, text + " More.")
    assert grounding.blocking([note], [{"id": "ev-1"}]) == []
    gone = grounding.blocking([note], [])  # the document it translates is no longer in the case
    assert gone[0]["counts"]["removed"] == 1 and "deleted" in gone[0]["sentences"][0]["text"]
    edited = {**note, "body": text + " A sentence of my own."}  # edited: ordinary AI text, every sentence cited
    assert grounding.blocking([edited], [{"id": "ev-1"}])[0]["counts"]["uncited"] == 3


def test_the_translation_request_names_the_target_language(monkeypatch):
    fake = FakeClaude(lambda r: ("end_turn", json.dumps(GOOD)))
    monkeypatch.setattr(analyst, "_client", lambda key: fake)
    import asyncio

    from argus.core.settings import get_settings

    settings = get_settings().model_copy(update={"analyst_model": "claude-opus-5-5"})
    out = asyncio.run(analyst.run_task("translate", translation.material("l.txt", ["Bonjour."]), key="k",
                                       settings=settings, extra=translation.instruction("German")))  # fmt: skip
    content = fake.requests[-1]["messages"][0]["content"]
    assert content[1]["text"] == "TARGET LANGUAGE: German" and content[-1]["text"] == analyst.TASK_PROMPTS["translate"]
    assert fake.requests[-1]["output_config"]["format"]["schema"] == analyst.SCHEMAS["translate"]
    assert fake.requests[-1]["max_tokens"] == analyst.MAX_TOKENS["translate"]
    assert out["output"]["paragraphs"][0]["n"] == 1


# ---------------------------------------------------------------------------- the API
def _case_with_letter(c):
    case = new_case(c).json()
    ev = c.post(f"/api/cases/{case['id']}/uploads", files={"file": ("lettre.txt", DOC.encode(), "text/plain")}).json()
    return case, ev


def test_a_document_is_translated_checked_and_saved_as_a_grounded_note(analyst_client, claude):  # noqa: F811
    c = analyst_client
    claude.reply = lambda r: ("end_turn", json.dumps(GOOD))
    case, ev = _case_with_letter(c)
    base = f"/api/cases/{case['id']}/evidence/{ev['id']}/translation"

    preview = c.get(f"{base}/preview").json()
    assert preview["title"] == "lettre.txt" and preview["paragraphs"] == 3 and preview["price"] == 0
    assert c.post(base, json={"to": "English"}).status_code == 428  # not confirmed: nothing sent
    assert c.post(base, json={"to": "Klingon", "acknowledged": True}).status_code == 422
    assert c.get(f"/api/cases/{case['id']}/evidence/nope/translation/preview").status_code == 404
    assert not claude.requests

    out = c.post(base, json={"to": "English", "acknowledged": True})
    assert out.status_code == 200, out.text
    t = out.json()
    assert t["language"] == "French" and t["missing"] == [] and t["numbers_differ"] == []
    assert t["paragraphs"][0]["text"] == "The board met on 4 March 2024."
    sent = claude.requests[-1]["messages"][0]["content"]
    assert "[2] Le trésorier a versé 1 500,00 EUR" in sent[0]["text"] and sent[1]["text"] == "TARGET LANGUAGE: English"
    custody = [e["action"] for e in c.get(f"/api/evidence/{ev['id']}").json()["custody"]]
    assert "sent for AI translation" in custody

    saved = c.post(f"{base}/note", json={"to": "English", "language": t["language"], "model": t["model"],
                                        "generated_at": t["generated_at"],
                                        "paragraphs": [r["text"] for r in t["paragraphs"]]})  # fmt: skip
    assert saved.status_code == 201, saved.text
    note = saved.json()
    assert note["title"] == "Translation of lettre.txt from French into English (AI analyst)"
    assert note["data"]["ai"]["sources"]["D1"]["id"] == ev["id"] and note["data"]["ai"]["task"] == "translate"
    assert c.get(f"/api/cases/{case['id']}/report.html").status_code == 200  # unchanged: grounded in its document

    items = f"/api/cases/{case['id']}/items"
    c.patch(f"{items}/{note['id']}", json={"body": note["body"] + "\n\nThe treasurer is lying."})
    refused = c.get(f"/api/cases/{case['id']}/report.html")
    assert refused.status_code == 409 and refused.json()["detail"]["ungrounded_notes"][0]["note"] == note["id"]
    c.patch(f"{items}/{note['id']}", json={"body": note["body"]})  # back as the AI wrote it
    assert c.get(f"/api/cases/{case['id']}/report.html").status_code == 200

    other = new_case(c).json()  # a document from another case can't be saved against this one
    assert c.post(f"/api/cases/{other['id']}/evidence/{ev['id']}/translation/note",
                  json={"paragraphs": ["x"]}).status_code == 404  # fmt: skip


def test_a_translation_that_changes_a_number_is_flagged(analyst_client, claude):  # noqa: F811
    c = analyst_client
    wrong = json.loads(json.dumps(GOOD))
    wrong["paragraphs"][0]["text"] = "The board met on 14 March 2024."
    claude.reply = lambda r: ("end_turn", json.dumps(wrong))
    case, ev = _case_with_letter(c)
    t = c.post(f"/api/cases/{case['id']}/evidence/{ev['id']}/translation",
               json={"to": "English", "acknowledged": True}).json()  # fmt: skip
    assert t["numbers_differ"] == [1] and t["paragraphs"][0]["lost_numbers"] == ["4"]


def test_photos_have_nothing_to_translate(analyst_client, claude):  # noqa: F811
    c = analyst_client
    case = new_case(c).json()
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    ev = c.post(f"/api/cases/{case['id']}/uploads", files={"file": ("photo.png", png, "image/png")}).json()
    r = c.get(f"/api/cases/{case['id']}/evidence/{ev['id']}/translation/preview")
    assert r.status_code == 422 and "no text" in r.json()["detail"]


def test_nothing_is_translated_where_ai_is_off(ai_client, claude):  # noqa: F811
    c = ai_client
    case, ev = _case_with_letter(c)
    r = c.post(f"/api/cases/{case['id']}/evidence/{ev['id']}/translation", json={"to": "English", "acknowledged": True})
    assert r.status_code == 403 and not claude.requests


def test_protected_people_are_blanked_before_a_document_is_sent(analyst_client, claude):  # noqa: F811
    c = analyst_client
    claude.reply = lambda r: ("end_turn", json.dumps({"language": "French", "paragraphs": [], "notes": []}))
    case = new_case(c).json()
    c.post(f"/api/cases/{case['id']}/items",
           json={"kind": "entity", "title": "Lily Roe", "data": {"type": "person", "value": "Lily Roe", "protected": True}})  # fmt: skip
    ev = c.post(f"/api/cases/{case['id']}/uploads",
                files={"file": ("note.txt", "Lily Roe était là le 3 mai.".encode(), "text/plain")}).json()  # fmt: skip
    r = c.post(f"/api/cases/{case['id']}/evidence/{ev['id']}/translation", json={"to": "English", "acknowledged": True})
    assert r.status_code == 200 and r.json()["missing"] == [1]
    sent = claude.requests[-1]["messages"][0]["content"][0]["text"]
    assert "Lily" not in sent and "[protected person] était là" in sent
