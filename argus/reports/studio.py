"""The report studio (1.238.0): a report written from a case, block by block, with what it says tied to the case.

A draft is a list of blocks:

* ``heading``: a section title;
* ``text``: the analyst's own words, which can **cite** things in the case (``cites``: items, evidence, questions);
* ``finding``: something from the case itself (``ref``): an entity, a link, an event, a note, a piece of evidence,
  or a question weighed on the board. It is shown as the case has it now, never as a copy that can drift.

:func:`compose` turns a draft into a document: each block with its citation marks, and one numbered list of the
sources they point at, so a reader can follow every statement back to what it rests on. Evidence cites its address,
when it was preserved and its SHA-256; a note the AI analyst wrote cites what it was written from.

**Redaction for sharing** (``redact=True``) replaces each of the draft's redaction terms, wherever it appears (the
text, the findings, the sources, the addresses), with ``[redacted]``, and leaves out who in the team recorded what.
Protected people are never named in either version.

The document is rendered as one self-contained HTML file (signed, like the case report), a PDF, or a Word file.
"""

from __future__ import annotations

import io
import re
import unicodedata
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from html import escape
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from argus.i18n import translate

BLOCK_TYPES = ("heading", "text", "finding")
REF_TYPES = ("item", "capture", "question")
MAX_BLOCKS = 300
MAX_TEXT = 20000
MAX_HEADING = 300
MAX_CITES = 50
MAX_TERMS = 100
MAX_TERM = 200
REDACTED = "[redacted]"
PROTECTED = "A protected person"

# name -> (title, sections as (heading, the hint shown in an empty section))
TEMPLATES: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "summary": ("Investigation summary", [
        ("Purpose", "Why the case was opened, for whom, and the question asked."),
        ("What we found", "The answer, in a few sentences. Cite what each statement rests on."),
        ("How we know", "The findings and evidence that support it. Drag them in from the case."),
        ("What remains open", "What couldn't be established, and what would settle it."),
    ]),
    "due_diligence": ("Due diligence", [
        ("The subject", "Who or what was checked, and what was known at the start."),
        ("Companies and roles", "Directorships, ownership and other roles, with their dates."),
        ("Adverse findings", "Anything of concern, with its source. Say plainly where a match is on a name alone."),
        ("Sanctions, registers and courts", "What was searched, and what was found or not found."),
        ("Conclusion", "The overall view, and how confident it is."),
    ]),
    "brief": ("Brief", [
        ("Key judgement", "One or two sentences: the judgement and how sure it is."),
        ("The evidence", "The findings it rests on."),
        ("Gaps", "What is not known."),
    ]),
    "blank": ("Report", []),
}  # fmt: skip

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class DraftError(ValueError):
    pass


def from_template(name: str, language: str = "en") -> list[dict[str, Any]]:
    """The template's sections as blocks, their headings and hints in ``language`` (1.239.0)."""
    if name not in TEMPLATES:
        raise DraftError("Unknown template")
    blocks: list[dict[str, Any]] = []
    for n, (heading, hint) in enumerate(TEMPLATES[name][1], start=1):
        blocks.append({"id": f"b{2 * n - 1}", "type": "heading", "text": translate(heading, language)})
        blocks.append({"id": f"b{2 * n}", "type": "text", "text": "", "hint": translate(hint, language), "cites": []})
    return blocks


def _ref(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict) or value.get("type") not in REF_TYPES or not value.get("id"):
        return None
    return {"type": str(value["type"]), "id": str(value["id"])[:64]}


def clean_blocks(blocks: Any) -> list[dict[str, Any]]:
    """The blocks as stored: known fields only, text trimmed to its limit. Raises :class:`DraftError`."""
    if not isinstance(blocks, list):
        raise DraftError("Blocks must be a list")
    if len(blocks) > MAX_BLOCKS:
        raise DraftError(f"A report holds at most {MAX_BLOCKS} blocks")
    out, seen = [], set()
    for b in blocks:
        if not isinstance(b, dict) or b.get("type") not in BLOCK_TYPES:
            raise DraftError("Each block is a heading, a text or a finding")
        bid = str(b.get("id") or "")[:16]
        if not bid or bid in seen:
            raise DraftError("Each block needs its own id")
        seen.add(bid)
        kind = b["type"]
        text = _CONTROL.sub("", str(b.get("text") or "")).replace("\r\n", "\n")
        block: dict[str, Any] = {"id": bid, "type": kind}
        if kind == "heading":
            block["text"] = " ".join(text.split())[:MAX_HEADING]
        elif kind == "text":
            block["text"] = text[:MAX_TEXT]
            if b.get("hint"):
                block["hint"] = " ".join(str(b["hint"]).split())[:300]
            cites = [r for r in (_ref(c) for c in (b.get("cites") or [])) if r]
            block["cites"] = list({(r["type"], r["id"]): r for r in cites}.values())[:MAX_CITES]
        else:
            ref = _ref(b.get("ref"))
            if ref is None:
                raise DraftError("A finding must point at something in the case")
            block["ref"] = ref
            block["text"] = text[:MAX_TEXT]  # the analyst's comment under it, optional
        out.append(block)
    return out


def clean_terms(terms: Any) -> list[str]:
    if not isinstance(terms, list):
        raise DraftError("Redactions must be a list")
    clean = list(dict.fromkeys(t for t in (" ".join(str(x).split())[:MAX_TERM] for x in terms) if len(t) >= 2))
    if len(clean) > MAX_TERMS:
        raise DraftError(f"At most {MAX_TERMS} things to redact")
    return clean


def refs_of(blocks: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Everything the draft points at, in order."""
    out: dict[tuple[str, str], dict[str, str]] = {}
    for b in blocks:
        for r in [b["ref"]] if b.get("ref") else b.get("cites") or []:
            out.setdefault((r["type"], r["id"]), r)
    return list(out.values())


# ------------------------------------------------------------------------------------------------ composing
def redactor(terms: list[str]) -> Callable[[str], str]:
    if not terms:
        return lambda s: s
    pattern = re.compile("|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)), re.IGNORECASE)
    return lambda s: pattern.sub(REDACTED, s)


def _scrub(
    value: Any, fn: Callable[[str], str], keep: frozenset[str] = frozenset({"sha256", "n", "kind", "type", "marks"})
) -> Any:
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [_scrub(v, fn, keep) for v in value]
    if isinstance(value, dict):
        return {k: v if k in keep else _scrub(v, fn, keep) for k, v in value.items()}
    return value


def _day(value: str | None) -> str:
    if not value:
        return ""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d/%m/%Y")
    except ValueError:
        return value[:10]


class _Sources:
    """The numbered list of sources, each once."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.index: dict[tuple[str, str], int] = {}

    def add(self, key: tuple[str, str], row: dict[str, Any]) -> int:
        if key not in self.index:
            self.index[key] = len(self.rows) + 1
            self.rows.append({"n": len(self.rows) + 1, **row})
        return self.index[key]


class _Case:
    def __init__(self, items: list[dict[str, Any]], captures: list[dict[str, Any]], questions: list[dict[str, Any]],
                 people: bool) -> None:  # fmt: skip
        self.items = {i["id"]: i for i in items}
        self.captures = {c["id"]: c for c in captures}
        self.questions = {q["id"]: q for q in questions}
        self.people = people  # name who recorded what
        self.names = {i["id"]: self.entity_name(i) for i in items if i["kind"] == "entity"}

    @staticmethod
    def protected(item: dict[str, Any]) -> bool:
        return bool((item.get("data") or {}).get("protected"))

    def entity_name(self, item: dict[str, Any]) -> str:
        if self.protected(item):
            return PROTECTED.lower()
        return str((item.get("data") or {}).get("value") or item.get("title") or "")

    def by(self, who: str | None, when: str | None) -> str:
        parts = [f"recorded by {who}" if self.people and who else "recorded", _day(when)]
        return " ".join(p for p in parts if p)

    def describe_item(self, item: dict[str, Any]) -> tuple[str, str]:
        """(title, detail) for an item, as a reader should see it."""
        d = item.get("data") or {}
        kind = item["kind"]
        if kind == "entity":
            if self.protected(item):
                return PROTECTED, ""
            attrs = "; ".join(f"{k}: {v}" for k, v in (d.get("attributes") or {}).items())
            label = str(d.get("type") or "entity").capitalize()
            return f"{label}: {self.entity_name(item)}", " · ".join(x for x in (attrs, item.get("body") or "") if x)
        if kind == "link":
            ends = f"{self.names.get(str(d.get('from')), '?')} → {self.names.get(str(d.get('to')), '?')}"
            span = " \u2013 ".join(x for x in (d.get("since"), d.get("until")) if x)
            detail = " · ".join(str(x) for x in (d.get("relation"), d.get("confidence"), d.get("label"), span) if x)
            return f"Link: {ends}", detail
        if kind == "event":
            return f"Event: {item.get('title') or ''}", " · ".join(
                x for x in (_day(item.get("occurred_at")), item.get("body") or "") if x)  # fmt: skip
        if kind == "scan":
            return f"Scan: {d.get('target') or item.get('title') or ''}", "A search run from the case"
        return f"Note: {item.get('title') or ''}", item.get("body") or ""

    def source_of(self, ref: dict[str, str], sources: _Sources) -> list[int]:
        """The source numbers for something cited: itself, and for an AI-written note or a question, what it
        rests on."""
        kind, rid = ref["type"], ref["id"]
        if kind == "capture":
            cap = self.captures.get(rid)
            if cap is None:
                return [
                    sources.add(
                        ("gone", f"capture:{rid}"),
                        {"kind": "removed", "title": "Evidence since removed from the case", "detail": ""},
                    )
                ]
            return [sources.add(("capture", rid), {
                "kind": "evidence", "title": cap.get("title") or cap.get("url") or "A file",
                "url": cap.get("final_url") or cap.get("url") or "", "sha256": cap.get("digest") or "",
                "detail": " · ".join(x for x in ("preserved " + _day(cap.get("captured_at")) if cap.get("captured_at") else "",
                                                 "trusted timestamp" if cap.get("timestamped") else "") if x)})]  # fmt: skip
        if kind == "item":
            item = self.items.get(rid)
            if item is None:
                return [
                    sources.add(
                        ("gone", f"item:{rid}"),
                        {"kind": "removed", "title": "Something since removed from the case", "detail": ""},
                    )
                ]
            title, _ = self.describe_item(item)
            own = sources.add(("item", rid), {"kind": "record", "title": title,
                                              "detail": f"Case record, {self.by(item.get('created_by'), item.get('created_at'))}"})  # fmt: skip
            out = [own]
            ai = (item.get("data") or {}).get("ai") or {}
            for src in (ai.get("sources") or {}).values():
                sid = str(src.get("id") or "")
                if sid in self.captures:
                    out += self.source_of({"type": "capture", "id": sid}, sources)
                elif sid in self.items and sid != rid:
                    out += self.source_of({"type": "item", "id": sid}, sources)
            return list(dict.fromkeys(out))
        q = self.questions.get(rid)
        if q is None:
            return [
                sources.add(
                    ("gone", f"question:{rid}"),
                    {"kind": "removed", "title": "A question since removed from the case", "detail": ""},
                )
            ]
        out = [sources.add(("question", rid), {"kind": "analysis", "title": f"Question weighed: {q['question']}",
                                               "detail": "Analysis of competing hypotheses on the case board"})]  # fmt: skip
        for e in q.get("evidence") or []:
            if e.get("ref"):
                out += self.source_of(e["ref"], sources)
        return list(dict.fromkeys(out))

    def finding(self, ref: dict[str, str]) -> dict[str, Any]:
        kind, rid = ref["type"], ref["id"]
        if kind == "item" and rid in self.items:
            title, detail = self.describe_item(self.items[rid])
            return {"title": title, "detail": detail, "lines": []}
        if kind == "capture" and rid in self.captures:
            cap = self.captures[rid]
            return {"title": f"Evidence: {cap.get('title') or cap.get('url') or 'a file'}",
                    "detail": cap.get("note") or "", "lines": []}  # fmt: skip
        if kind == "question" and rid in self.questions:
            return question_finding(self.questions[rid])
        return {"title": "Something since removed from the case", "detail": "", "lines": [], "removed": True}


def question_finding(q: dict[str, Any]) -> dict[str, Any]:
    names = {h["id"]: h["text"] for h in q.get("hypotheses") or []}
    analysis = q.get("analysis") or {}
    lines = [f"{names.get(r['hypothesis'], '?')}: evidence against {r['inconsistency']:g}"
             for r in analysis.get("ranking") or []]  # fmt: skip
    lead = [names.get(h, "?") for h in analysis.get("leading") or []]
    detail = f"Least evidence against: {' and '.join(lead)}." if lead else "Not rated yet."
    if q.get("status") == "concluded" and q.get("conclusion"):
        detail += f" Conclusion: {q['conclusion']}"
    return {"title": f"Question: {q['question']}", "detail": detail, "lines": lines}


def compose(draft: dict[str, Any], *, case: dict[str, Any], items: list[dict[str, Any]],
            captures: list[dict[str, Any]], questions: list[dict[str, Any]], redact: bool = False,
            readiness: dict[str, Any] | None = None, by: str = "", generated_at: datetime | None = None,
            ) -> dict[str, Any]:  # fmt: skip
    """The draft as a document: blocks with their citation marks, and the numbered sources."""
    ctx = _Case(items, captures, questions, people=not redact)
    sources = _Sources()
    blocks: list[dict[str, Any]] = []
    for b in draft.get("blocks") or []:
        if b["type"] == "heading":
            if b.get("text"):
                blocks.append({"type": "heading", "text": b["text"]})
            continue
        if b["type"] == "text":
            marks: list[int] = []
            for r in b.get("cites") or []:
                marks += ctx.source_of(r, sources)
            if b.get("text", "").strip() or marks:
                blocks.append({"type": "text", "text": b.get("text", "").strip(), "marks": list(dict.fromkeys(marks))})
            continue
        found = ctx.finding(b["ref"])
        blocks.append({"type": "finding", **found, "comment": (b.get("text") or "").strip(),
                       "marks": ctx.source_of(b["ref"], sources)})  # fmt: skip
    doc = {"title": draft.get("title") or case.get("title") or "Report", "case_title": case.get("title") or "",
           "purpose": case.get("purpose") or "", "blocks": blocks, "sources": sources.rows,
           "redacted": redact, "by": "" if redact else by,
           "generated_at": (generated_at or datetime.now(UTC)).strftime("%d/%m/%Y %H:%M UTC"),
           "readiness": {"ready": readiness.get("ready"), "summary": readiness.get("summary"),
                         "blocking": readiness.get("blocking", 0)} if readiness else None,
           "removed": sum(1 for s in sources.rows if s["kind"] == "removed")}  # fmt: skip
    if redact:
        doc = _scrub(doc, redactor(list(draft.get("redactions") or [])))
    return doc


# ------------------------------------------------------------------------------------------------ rendering
def _marks(marks: list[int]) -> str:
    return "".join(f"[{n}]" for n in marks)


_CSS = """body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2328;max-width:820px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin:4px 0}h2{font-size:19px;margin:28px 0 8px;border-bottom:1px solid #e5e7eb;padding-bottom:4px}
.kicker{color:#b91c1c;font-weight:700;font-size:12px;letter-spacing:.04em}.muted{color:#59636e}.small{font-size:13px}
.finding{border:1px solid #d0d7de;border-left:4px solid #4f5bd5;border-radius:6px;padding:10px 14px;margin:12px 0;background:#f6f8fa}
.finding h3{font-size:15px;margin:0 0 4px}.finding ul{margin:6px 0 0;padding-left:20px}.marks{color:#4f5bd5;font-weight:600;font-size:12px;white-space:nowrap}
.notice{border:1px solid #f0b72f;background:#fff8e5;border-radius:6px;padding:8px 12px}ol.sources li{margin:4px 0;overflow-wrap:anywhere}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;overflow-wrap:anywhere}p{white-space:pre-wrap}"""


def to_html(doc: dict[str, Any], *, tags: str = "") -> str:
    """One self-contained page: no scripts, nothing loaded. ``tags`` are the signing tags for its head."""
    e = escape
    parts = [f"<p class='kicker'>CONFIDENTIAL{': REDACTED FOR SHARING' if doc['redacted'] else ': contains personal data'}</p>",
             f"<h1 dir='auto'>{e(doc['title'])}</h1>",
             f"<p class='muted small'>Case: {e(doc['case_title'])} · {e(doc['generated_at'])}"
             f"{' · by ' + e(doc['by']) if doc['by'] else ''}</p>"]  # fmt: skip
    r = doc.get("readiness")
    if r and not r.get("ready"):
        parts.append(f"<p class='notice'><b>Not yet ready to rely on.</b> {e(str(r.get('summary') or ''))}</p>")
    if doc.get("removed"):
        parts.append(
            f"<p class='notice'>{doc['removed']} of the things this report cites have since been removed from the case.</p>"
        )
    for b in doc["blocks"]:
        marks = f" <span class='marks'>{_marks(b.get('marks') or [])}</span>" if b.get("marks") else ""
        if b["type"] == "heading":
            parts.append(f"<h2 dir='auto'>{e(b['text'])}</h2>")  # Arabic or Hebrew text reads right to left
        elif b["type"] == "text":
            parts.append(f"<p dir='auto'>{e(b['text'])}{marks}</p>")
        else:
            lines = "".join(f"<li>{e(x)}</li>" for x in b.get("lines") or [])
            parts.append(f"<div class='finding'><h3 dir='auto'>{e(b['title'])}{marks}</h3>"
                         + (f"<p class='small'>{e(b['detail'])}</p>" if b.get("detail") else "")
                         + (f"<ul class='small'>{lines}</ul>" if lines else "")
                         + (f"<p dir='auto'>{e(b['comment'])}</p>" if b.get("comment") else "") + "</div>")  # fmt: skip
    if doc["sources"]:
        rows = []
        for s in doc["sources"]:
            extra = "".join(
                f"<div class='mono'>{e(x)}</div>"
                for x in (s.get("url"), f"SHA-256 {s['sha256']}" if s.get("sha256") else "")
                if x
            )
            rows.append(
                f"<li><b>{e(s['title'])}</b> <span class='muted small'>{e(s.get('detail') or '')}</span>{extra}</li>"
            )
        parts.append(f"<h2>Sources</h2><ol class='sources'>{''.join(rows)}</ol>")
    title = e(doc["title"])
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
            f"<meta name='robots' content='noindex'><title>{title}</title>{tags}<style>{_CSS}</style></head>"
            f"<body>{''.join(parts)}</body></html>")  # fmt: skip


def to_pdf(doc: dict[str, Any]) -> bytes:
    from reportlab.platypus import KeepTogether, Paragraph, Spacer, Table, TableStyle

    from argus.reports.case_pdf import ACCENT, _doc, _frame
    from argus.reports.pdf import RULE, SOFT, _register_fonts, _styles, esc

    _register_fonts()
    s = _styles(ACCENT)
    buffer = io.BytesIO()
    pdf = _doc(buffer, doc["title"])
    width = pdf.width

    def para(text: str, style: str = "body") -> Any:
        return Paragraph(esc(text, 20000).replace("\n", "<br/>"), s[style])

    def marked(text: str, marks: list[int], style: str = "body") -> Any:
        tail = f' <font color="#4f5bd5"><b>{_marks(marks)}</b></font>' if marks else ""
        return Paragraph(esc(text, 20000).replace("\n", "<br/>") + tail, s[style])

    story: list[Any] = [para("REDACTED FOR SHARING" if doc["redacted"] else "REPORT", "kicker"), para(doc["title"], "H1"),
                        para(f"Case: {doc['case_title']} · {doc['generated_at']}" + (f" · by {doc['by']}" if doc["by"] else ""), "muted"),
                        Spacer(1, 3)]  # fmt: skip
    r = doc.get("readiness")
    if r and not r.get("ready"):
        story.append(para(f"Not yet ready to rely on. {r.get('summary') or ''}"))
    if doc.get("removed"):
        story.append(para(f"{doc['removed']} of the things this report cites have since been removed from the case."))
    for b in doc["blocks"]:
        if b["type"] == "heading":
            story.append(para(b["text"], "H2"))
        elif b["type"] == "text":
            story.append(marked(b["text"], b.get("marks") or []))
        else:
            inner = [marked(b["title"], b.get("marks") or [], "cellb")]
            if b.get("detail"):
                inner.append(para(b["detail"], "cell"))
            inner += [para(f"• {x}", "cell") for x in b.get("lines") or []]
            if b.get("comment"):
                inner.append(para(b["comment"], "cell"))
            box = Table([[inner]], colWidths=[width])
            box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                                     ("LINEBEFORE", (0, 0), (0, -1), 3, ACCENT), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                                     ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))  # fmt: skip
            story += [Spacer(1, 3), KeepTogether([box]), Spacer(1, 3)]
    if doc["sources"]:
        story.append(para("Sources", "H2"))
        for src in doc["sources"]:
            extra = " · ".join(
                x
                for x in (src.get("detail"), src.get("url"), f"SHA-256 {src['sha256']}" if src.get("sha256") else "")
                if x
            )
            story.append(para(f"[{src['n']}] {src['title']}" + (f" — {extra}" if extra else ""), "small"))
    frame = _frame(doc["case_title"], "Report")
    pdf.build(story, onFirstPage=frame, onLaterPages=frame)
    return buffer.getvalue()


# A Word file is a zip of a few XML parts; this writes the smallest set Word, LibreOffice and Google Docs open.
_DOCX_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>"""
_DOCX_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>"""
_DOCX_DOC_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"""
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_DOCX_STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{_W}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="80"/></w:pPr><w:rPr><w:b/><w:sz w:val="44"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Finding"><w:name w:val="Finding"/><w:basedOn w:val="Normal"/><w:pPr><w:pBdr><w:left w:val="single" w:sz="18" w:space="8" w:color="4F5BD5"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F6F8FA"/><w:ind w:left="240"/><w:spacing w:after="40"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Small"><w:name w:val="Small"/><w:basedOn w:val="Normal"/><w:rPr><w:color w:val="59636E"/><w:sz w:val="18"/></w:rPr></w:style>
</w:styles>"""


def _xml(text: str) -> str:
    clean = "".join(
        ch for ch in text if ch in "\t\n" or (unicodedata.category(ch) != "Cc" and ch not in "\ufffe\uffff")
    )
    return xml_escape(clean)


def _run(text: str, *, bold: bool = False, colour: str = "") -> str:
    props = ("<w:b/>" if bold else "") + (f'<w:color w:val="{colour}"/>' if colour else "")
    pieces = text.split("\n")
    body = "<w:br/>".join(f'<w:t xml:space="preserve">{_xml(p)}</w:t>' for p in pieces)
    return f"<w:r>{f'<w:rPr>{props}</w:rPr>' if props else ''}{body}</w:r>"


def _p(runs: str, style: str = "") -> str:
    props = '<w:pPr><w:pStyle w:val="' + style + '"/></w:pPr>' if style else ""
    return f"<w:p>{props}{runs}</w:p>"


def to_docx(doc: dict[str, Any]) -> bytes:
    body = [_p(_run("CONFIDENTIAL: " + ("REDACTED FOR SHARING" if doc["redacted"] else "contains personal data"),
                    bold=True, colour="B91C1C"), "Small"),
            _p(_run(doc["title"]), "Title"),
            _p(_run(f"Case: {doc['case_title']} · {doc['generated_at']}" + (f" · by {doc['by']}" if doc["by"] else "")), "Small")]  # fmt: skip
    r = doc.get("readiness")
    if r and not r.get("ready"):
        body.append(_p(_run("Not yet ready to rely on. ", bold=True) + _run(str(r.get("summary") or ""))))
    if doc.get("removed"):
        body.append(
            _p(_run(f"{doc['removed']} of the things this report cites have since been removed from the case."))
        )
    for b in doc["blocks"]:
        marks = _run(" " + _marks(b["marks"]), bold=True, colour="4F5BD5") if b.get("marks") else ""
        if b["type"] == "heading":
            body.append(_p(_run(b["text"]), "Heading1"))
        elif b["type"] == "text":
            body.append(_p(_run(b["text"]) + marks))
        else:
            body.append(_p(_run(b["title"], bold=True) + marks, "Finding"))
            if b.get("detail"):
                body.append(_p(_run(b["detail"]), "Finding"))
            body += [_p(_run(f"• {x}"), "Finding") for x in b.get("lines") or []]
            if b.get("comment"):
                body.append(_p(_run(b["comment"]), "Finding"))
            body.append(_p(""))
    if doc["sources"]:
        body.append(_p(_run("Sources"), "Heading1"))
        for s in doc["sources"]:
            extra = " · ".join(
                x for x in (s.get("detail"), s.get("url"), f"SHA-256 {s['sha256']}" if s.get("sha256") else "") if x
            )
            body.append(
                _p(
                    _run(f"[{s['n']}] ", bold=True)
                    + _run(s["title"])
                    + (_run(f" — {extra}", colour="59636E") if extra else ""),
                    "Small",
                )
            )
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document xmlns:w="{_W}"><w:body>'
                + "".join(body)
                + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>'
                "</w:body></w:document>")  # fmt: skip
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{_xml(doc['title'])}</dc:title><dc:creator>Argus</dc:creator>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created></cp:coreProperties>')  # fmt: skip
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", _DOCX_TYPES), ("_rels/.rels", _DOCX_RELS),
                           ("word/_rels/document.xml.rels", _DOCX_DOC_RELS), ("word/document.xml", document),
                           ("word/styles.xml", _DOCX_STYLES), ("docProps/core.xml", core)):  # fmt: skip
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buffer.getvalue()
