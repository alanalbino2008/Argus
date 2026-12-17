"""Verifying AI drafts against their sources, and caching the case material (1.228.0)."""

from __future__ import annotations

import json

from argus.core.settings import get_settings
from argus.intel import analyst, grounding
from tests.test_analyst import FakeClaude, analyst_client, claude  # noqa: F401 (fixtures)
from tests.test_cases import new_case

MATERIAL = {
    "N1": {"ref": "N1", "kind": "note", "id": "note-1", "title": "Tip", "text": "Tip: A donor called about Jane."},
    "D1": {"ref": "D1", "kind": "document", "id": "ev-1", "title": "minutes.txt",
           "text": "Jane Doe is treasurer of Hope Relief Ltd. The meeting was on 4 March 2024."},
    "D2": {"ref": "D2", "kind": "document", "id": "ev-2", "title": "letter.txt",
           "text": "The meeting took place on 5 March 2024."},
}  # fmt: skip


# ---------------------------------------------------------------------------- the draft sent
def test_references_are_mapped_to_todays_material_and_only_cited_sentences_are_sent():
    sources = {"D1": {"kind": "document", "id": "ev-2", "title": "letter.txt"},  # D1 then is D2 now
               "D2": {"kind": "document", "id": "gone", "title": "x"}}  # fmt: skip
    md = "They met on 5 March [D1]. No citation here. Deleted [D2]."
    checked = grounding.check(md, sources, present={"ev-2"})
    text, sent = grounding.draft_for_verification(checked, sources, MATERIAL)
    assert [s["text"] for s in sent] == ["They met on 5 March [D1]."]  # the draft's own wording is kept
    assert "1. They met on 5 March [D2]." in text and "not instructions" in text
    assert "No citation" not in text and "Deleted" not in text


# ---------------------------------------------------------------------------- the verifier's answer, checked
def test_verdicts_count_only_with_a_passage_that_is_really_there():
    sent = [{"n": i, "line": 1, "text": t} for i, t in enumerate(
        ["Jane is treasurer [D1].", "They met on 6 March [D1].", "Jane is chair [D1].", "Jane is rich [D1].",
         "Unanswered [D1]."], start=1)]  # fmt: skip
    output = {
        "sentences": [
            {"n": 1, "verdict": "supported", "source": "D1", "quote": "Jane Doe is treasurer", "note": ""},
            {"n": 2, "verdict": "contradicted", "source": "D1", "quote": "The meeting was on 4 March 2024", "note": "4th"},
            {"n": 3, "verdict": "contradicted", "source": "D1", "quote": "Jane Doe is the chair", "note": "made up"},
            {"n": 4, "verdict": "not_supported", "source": "", "quote": "", "note": ""},
            {"n": 99, "verdict": "supported", "source": "D1", "quote": "x", "note": ""},  # no such sentence
        ],
        "conflicts": [
            {"about": "The meeting date", "first": {"source": "D1", "quote": "The meeting was on 4 March 2024"},
             "second": {"source": "D1", "quote": "The meeting took place on 5 March 2024"}},  # wrong ref, still found
            {"about": "Invented", "first": {"source": "D1", "quote": "not in it"}, "second": {"source": "D2", "quote": "nor this"}},
        ],
        "gaps": ["Who is Tom Roe?"] * 10,
    }  # fmt: skip
    v = grounding.verification(output, sent, MATERIAL, model="claude-test")
    rows = {r["n"]: r for r in v["sentences"]}
    assert rows[1]["verdict"] == "supported" and rows[1]["checked"] and rows[1]["passage"]["source"]["id"] == "ev-1"
    assert rows[2]["checked"] and rows[3]["checked"] is False  # its quote isn't in the material
    assert rows[4]["checked"] and rows[4]["passage"] is None
    assert rows[5]["verdict"] == "unchecked"
    assert v["counts"] == {"supported": 1, "partly": 0, "not_supported": 1, "contradicted": 2, "unchecked": 1}
    assert v["contradicted"] == [grounding.key("They met on 6 March [D1].")]  # only the one with a real passage
    assert len(v["conflicts"]) == 1 and v["conflicts"][0]["second"]["source"]["id"] == "ev-2"
    assert len(v["gaps"]) == 8 and v["unchecked_quotes"] == 2

    # A contradicted sentence stops exports until it is changed; spacing, case and citations don't matter
    md = "Jane is treasurer [D1]. They MET on  6 march. [D1]"
    sources = {"D1": {"kind": "document", "id": "ev-1", "title": "minutes.txt"}}
    result = grounding.check(md, sources, {"ev-1"}, set(v["contradicted"]))
    assert [r["status"] for r in result["sentences"]] == ["cited", "contradicted"] and not result["exportable"]
    assert grounding.check("Jane is treasurer [D1]. They met on 4 March [D1].", sources, {"ev-1"},
                           set(v["contradicted"]))["exportable"]  # fmt: skip
    refusal = grounding.refusal([{"note": "n", "title": "t", "counts": result["counts"], "sentences": []}])
    assert refusal["message"].startswith("1 sentence written by the AI analyst is contradicted by the case")
    kept = grounding.stored(v, md)
    assert kept["contradicted"] == v["contradicted"] and len(kept["body_sha256"]) == 64


def test_the_analysts_own_drafts_are_not_evidence():
    items = [{"id": "n1", "kind": "note", "title": "Tip", "body": "A donor called.", "data": {}},
             {"id": "n2", "kind": "note", "title": "Report draft", "body": "Jane is treasurer [D1].",
              "data": {"ai": {"sources": {}}}}]  # fmt: skip
    material = analyst.build_material({"title": "c", "purpose": "p"}, items, [], max_chars=100_000)
    assert [s["id"] for s in material.sources.values()] == ["n1"] and "Jane is treasurer" not in material.text
    assert grounding.present_ids(items, []) == {"n1"}


# ---------------------------------------------------------------------------- prompt caching
def test_the_case_material_is_cached_and_the_draft_comes_after_it(monkeypatch):
    fake = FakeClaude(lambda r: ("end_turn", json.dumps({"sentences": [], "conflicts": [], "gaps": []})))
    monkeypatch.setattr(analyst, "_client", lambda key: fake)
    settings = get_settings().model_copy(update={"analyst_model": "claude-opus-5-5"})

    async def go(**kw):
        return await analyst.run_task("verify", "the material", key="k", settings=settings, **kw)

    import asyncio

    asyncio.run(go(extra="<draft>1. x [D1].</draft>"))
    content = fake.requests[-1]["messages"][0]["content"]
    assert content[0]["cache_control"] == {"type": "ephemeral"} and "the material" in content[0]["text"]
    assert content[1]["text"].startswith("<draft>") and "cache_control" not in content[1]
    assert content[2]["text"] == analyst.TASK_PROMPTS["verify"]

    settings = settings.model_copy(update={"analyst_cache": "1h"})
    asyncio.run(go())
    assert fake.requests[-1]["messages"][0]["content"][0]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}
    settings = settings.model_copy(update={"analyst_cache": "off"})
    asyncio.run(go())
    assert "cache_control" not in fake.requests[-1]["messages"][0]["content"][0]


def test_cached_reads_and_writes_are_costed_at_their_own_prices():
    plain = analyst.cost_usd("claude-opus-5-5", 1_000_000, 0)
    assert plain == 4.0
    assert analyst.cost_usd("claude-opus-5-5", 0, 0, cache_read=1_000_000) == 0.2  # a twentieth
    assert analyst.cost_usd("claude-opus-5-5", 0, 0, cache_write=1_000_000) == 5.0  # a quarter more
    assert analyst.cost_usd("claude-opus-5-5", 0, 0, cache_write=1_000_000, ttl="1h") == 8.0
    assert analyst.cost_usd("claude-opus-4-8", 0, 0, cache_read=1_000_000) == 0.5  # a tenth elsewhere
    assert analyst.cost_usd("unknown", 1, 1) is None


# ---------------------------------------------------------------------------- the API
VERDICTS = {"sentences": [
    {"n": 1, "verdict": "supported", "source": "D1", "quote": "Jane is treasurer", "note": ""},
    {"n": 2, "verdict": "contradicted", "source": "N1", "quote": "A donor called", "note": "It was a call, not a visit"},
], "conflicts": [], "gaps": ["Who else is a trustee?"]}  # fmt: skip


def _verifier(request):
    content = request["messages"][0]["content"]
    if content[-1]["text"] == analyst.TASK_PROMPTS["verify"]:
        return "end_turn", json.dumps(VERDICTS)
    return "end_turn", "# Report\n\nJane is treasurer [D1]."


def test_a_saved_draft_is_verified_and_a_contradiction_stops_exports(analyst_client, claude):  # noqa: F811
    c = analyst_client
    claude.reply = _verifier
    case = new_case(c).json()
    note = c.post(
        f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."}
    ).json()
    ev = c.post(
        f"/api/cases/{case['id']}/uploads", files={"file": ("minutes.txt", b"Jane is treasurer.", "text/plain")}
    ).json()
    sources = {"D1": {"kind": "document", "id": ev["id"], "title": "minutes.txt"},
               "N1": {"kind": "note", "id": note["id"], "title": "Tip"}}  # fmt: skip
    base = f"/api/cases/{case['id']}/analyst"
    draft = c.post(f"{base}/notes", json={"markdown": "Jane is treasurer [D1]. A donor visited her [N1].",
                                          "sources": sources}).json()  # fmt: skip
    assert c.get(f"/api/cases/{case['id']}/report.html").status_code == 200  # cited, not yet verified

    assert c.post(f"{base}/verify", json={"note": draft["id"]}).status_code == 428
    preview = c.get(f"{base}/preview?task=verify&extra_chars=100").json()
    assert preview["task"] == "verify"

    out = c.post(f"{base}/verify", json={"note": draft["id"], "acknowledged": True})
    assert out.status_code == 200, out.text
    body = out.json()
    sent = claude.requests[-1]["messages"][0]["content"]
    assert "1. Jane is treasurer [D1]." in sent[1]["text"] and "Report draft" not in sent[0]["text"]
    assert body["result"]["counts"]["contradicted"] == 1 and body["result"]["gaps"] == ["Who else is a trustee?"]
    assert [s["status"] for s in body["grounding"]["sentences"]] == ["cited", "contradicted"]

    saved = next(i for i in c.get(f"/api/cases/{case['id']}").json()["items"] if i["id"] == draft["id"])
    assert saved["data"]["ai"]["verification"]["contradicted"] == [grounding.key("A donor visited her [N1].")]
    refused = c.get(f"/api/cases/{case['id']}/report.html")
    assert refused.status_code == 409 and "contradicted by the case" in refused.json()["detail"]["message"]
    assert c.get(f"/api/cases/{case['id']}/export").status_code == 409

    # Changing the sentence lifts it; the verification stays on the note
    c.patch(
        f"/api/cases/{case['id']}/items/{draft['id']}", json={"body": "Jane is treasurer [D1]. A donor called [N1]."}
    )
    assert c.get(f"/api/cases/{case['id']}/report.html").status_code == 200

    audit = c.get("/api/audit?action=case.analyst").json()
    entries = audit if isinstance(audit, list) else audit.get("entries", audit.get("items", []))
    verify = [e for e in entries if (e.get("details") or {}).get("task") == "verify"]
    assert verify and verify[0]["details"]["verdict_contradicted"] == 1 and "donor" not in json.dumps(verify)


def test_unsaved_drafts_carry_their_contradictions(analyst_client, claude):  # noqa: F811
    c = analyst_client
    claude.reply = _verifier
    case = new_case(c).json()
    note = c.post(
        f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."}
    ).json()
    ev = c.post(
        f"/api/cases/{case['id']}/uploads", files={"file": ("minutes.txt", b"Jane is treasurer.", "text/plain")}
    ).json()
    sources = {"D1": {"kind": "document", "id": ev["id"], "title": "minutes.txt"},
               "N1": {"kind": "note", "id": note["id"], "title": "Tip"}}  # fmt: skip
    base = f"/api/cases/{case['id']}/analyst"
    md = "Jane is treasurer [D1]. A donor visited her [N1]."

    nothing = c.post(f"{base}/verify", json={"markdown": "Nothing cited.", "sources": sources, "acknowledged": True})
    assert nothing.status_code == 422 and "Nothing to verify" in nothing.json()["detail"]

    out = c.post(f"{base}/verify", json={"markdown": md, "sources": sources, "acknowledged": True}).json()
    found = out["result"]["contradicted"]
    assert out["note"] is None and len(found) == 1
    assert c.post(f"{base}/export", json={"markdown": md, "sources": sources, "contradicted": found}).status_code == 409
    saved = c.post(f"{base}/notes", json={"markdown": md, "sources": sources, "contradicted": found}).json()
    assert saved["data"]["ai"]["verification"]["carried"] is True and saved["grounding"]["counts"]["contradicted"] == 1
    assert c.get(f"/api/cases/{case['id']}/report.html").status_code == 409

    # An AI draft can't be cited as a source
    bad = c.post(f"{base}/notes", json={"markdown": "x [N9].", "sources": {"N9": {"kind": "note", "id": saved["id"]}}})
    assert bad.status_code == 422 and "drafts by the AI analyst" in bad.json()["detail"]
