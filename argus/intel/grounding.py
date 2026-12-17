"""Grounded writing (1.227.0): every sentence the AI analyst writes cites the case material it rests on.

The analyst cites with references: ``[N1]`` a note, ``[D2]`` an evidence document, ``[P3]`` a person or other
entity, ``[L1]`` a link, ``[T4]`` an event, ``[S1]`` a search (:func:`argus.intel.analyst.build_material`).
A draft saved to the case keeps the map from those references to what they are (``data.ai.sources`` on the note),
so the text can be checked again after any edit.

:func:`check` splits the text into sentences and gives each a status:

* ``cited``: it cites at least one reference, and every one it cites is in the material and still in the case;
* ``uncited``: it cites nothing;
* ``unknown``: it cites a reference that isn't in the material (the analyst made it up, or it was mistyped);
* ``removed``: it cites something deleted from the case since the draft was written.

Headings, rules and table borders aren't sentences. A table row is one sentence; so is a list item, unless it
holds several. A citation placed just after a sentence's full stop ("... in 2019. [D2]") belongs to that sentence.

**Export is refused while any sentence isn't cited** (:func:`blocking`): the case report, the evidence bundle and
the Markdown download all check every AI-written note first.
"""

from __future__ import annotations

import re
from typing import Any

REF = re.compile(r"\[([A-Z]\d{1,4})\]")
_LEADING_REFS = re.compile(r"^(\s*\[[A-Z]\d{1,4}\])+[\s.,;:]*")
# A sentence ends at . ! or ? (and any closing quote, bracket or citations) followed by a space and a capital,
# digit, quote or bracket; not after common abbreviations or initials.
_ABBREV = {"e.g", "i.e", "etc", "mr", "mrs", "ms", "dr", "prof", "st", "no", "nos", "vs",
           "jr", "sr", "fig", "approx", "c", "ca", "cf", "al", "u.s", "u.k", "jan", "feb", "mar", "apr", "jun",
           "jul", "aug", "sep", "sept", "oct", "nov", "dec"}  # fmt: skip
_QUOTES = "\u201c\u201d\u2018\u2019"  # curly quotes
_END = re.compile(r"([.!?][\"')\]" + _QUOTES + r"]*)(\s+)(?=[\"'(\[" + _QUOTES + r"]?[A-Z0-9])")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
_RULE = re.compile(r"^\s{0,3}([-*_]\s*){3,}$")
_TABLE_BORDER = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
_LIST = re.compile(r"^\s*(?:[-*+]|\d{1,3}[.)])\s+")
STATUSES = ("cited", "uncited", "unknown", "removed")


def _split(text: str) -> list[str]:
    """A paragraph or list item as sentences."""
    out: list[str] = []
    start = 0
    for m in _END.finditer(text):
        before = text[start : m.start() + 1]
        word = re.findall(r"([A-Za-z.]+)\.$", before.rstrip("\"')]" + _QUOTES))
        if word and (word[0].lower().rstrip(".") in _ABBREV or re.fullmatch(r"[A-Z]", word[0].rstrip("."))):
            continue  # "e.g. Acme", "J. Smith"
        out.append(text[start : m.end(1)])
        start = m.end()
    out.append(text[start:])
    return [s.strip() for s in out if s.strip()]


def sentences(markdown: str) -> list[dict[str, Any]]:
    """The sentences of a Markdown text: ``{"n", "line", "text", "section"}``, in order."""
    blocks: list[tuple[int, str, str]] = []  # (line, text, section)
    section = ""
    para: list[str] = []
    para_line = 0
    fenced = False

    def flush() -> None:
        nonlocal para
        if para:
            blocks.append((para_line, " ".join(p.strip() for p in para), section))
            para = []

    for i, raw in enumerate(markdown.splitlines(), start=1):
        line = raw.rstrip()
        if line.lstrip().startswith("```"):
            flush()
            fenced = not fenced
            continue
        if fenced:
            continue
        if _TABLE_BORDER.match(line) and "-" in line:
            flush()
            if blocks and blocks[-1][0] == i - 1:
                blocks.pop()  # the row above a table's border is its header
            continue
        if not line.strip() or _RULE.match(line):
            flush()
            continue
        if _HEADING.match(line):
            flush()
            section = _HEADING.sub("", line).strip(" #")
            continue
        if line.lstrip().startswith("|"):
            flush()
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            blocks.append((i, " | ".join(c for c in cells if c), section))
            continue
        if _LIST.match(line) or line.lstrip().startswith(">"):
            flush()
            para_line = i
            para = [_LIST.sub("", line.lstrip("> ").rstrip()) if _LIST.match(line) else line.lstrip("> ")]
            continue
        if not para:
            para_line = i
        para.append(line)
    flush()

    out: list[dict[str, Any]] = []
    for line_no, text, sec in blocks:
        parts = _split(text) if not text.count(" | ") else [text]
        for part in parts:
            lead = _LEADING_REFS.match(part)
            if lead and out and out[-1]["line"] == line_no:  # "... in 2019. [D2] Next" : [D2] is the last sentence's
                out[-1]["text"] += " " + lead.group(0).strip(" .,;:")
                part = part[lead.end() :].strip()
                if not part:
                    continue
            if not re.search(r"\w", REF.sub("", part)):
                if out:
                    out[-1]["text"] += " " + part  # citations alone on a line
                continue
            out.append({"n": len(out) + 1, "line": line_no, "text": part, "section": sec})
    return out


def check(markdown: str, sources: dict[str, dict[str, Any]], present: set[str] | None = None) -> dict[str, Any]:
    """Every sentence with its status and the sources it cites.

    ``sources``: reference -> ``{"kind", "id", "title"}`` as the draft was written; ``present``: the ids still in
    the case (None: don't check). Returns ``sentences``, ``counts`` (per status), ``total`` and ``exportable``.
    """
    rows = []
    counts = dict.fromkeys(STATUSES, 0)
    for s in sentences(markdown):
        refs = list(dict.fromkeys(REF.findall(s["text"])))
        unknown = [r for r in refs if r not in sources]
        gone = [r for r in refs if r in sources and present is not None and sources[r].get("id") not in present]
        if not refs:
            status = "uncited"
        elif unknown:
            status = "unknown"
        elif gone:
            status = "removed"
        else:
            status = "cited"
        counts[status] += 1
        rows.append({**s, "status": status, "refs": refs, "unknown": unknown, "removed": gone})
    return {"sentences": rows, "counts": counts, "total": len(rows),
            "exportable": all(r["status"] == "cited" for r in rows)}  # fmt: skip


def problems(result: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    """The sentences that stop an export, the first few."""
    return [{k: r[k] for k in ("n", "line", "text", "status", "unknown", "removed")}
            for r in result["sentences"] if r["status"] != "cited"][:limit]  # fmt: skip


def ai_notes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in items if i.get("kind") == "note" and isinstance((i.get("data") or {}).get("ai"), dict)]


def present_ids(items: list[dict[str, Any]], captures: list[dict[str, Any]]) -> set[str]:
    return {str(i["id"]) for i in items} | {str(c["id"]) for c in captures}


def blocking(items: list[dict[str, Any]], captures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The AI-written notes of a case that can't be exported yet, each with its first problem sentences."""
    present = present_ids(items, captures)
    out = []
    for note in ai_notes(items):
        result = check(note.get("body") or "", (note["data"]["ai"].get("sources") or {}), present)
        if not result["exportable"]:
            out.append({"note": note["id"], "title": note["title"], "counts": result["counts"],
                        "sentences": problems(result)})  # fmt: skip
    return out


def refusal(blocked: list[dict[str, Any]]) -> dict[str, Any]:
    """The 409 detail for an export refused because of ungrounded AI text."""
    n = sum(b["counts"]["uncited"] + b["counts"]["unknown"] + b["counts"]["removed"] for b in blocked)
    return {"message": f"{n} sentence{'s' if n != 1 else ''} written by the AI analyst cite{'s' if n == 1 else ''} "
                       "nothing in the case, or something that isn't there. Add the citations, rewrite or remove "
                       "those sentences, or delete the note, then export again.",
            "ungrounded_notes": blocked}  # fmt: skip


def sources_appendix(markdown: str, sources: dict[str, dict[str, Any]]) -> str:
    """A "Sources" list of the references the text cites, for a reader outside Argus."""
    kinds = {"document": "Evidence", "note": "Note", "entity": "Entity", "link": "Link", "event": "Event",
             "scan": "Search"}  # fmt: skip
    cited = [r for r in dict.fromkeys(REF.findall(markdown)) if r in sources]
    if not cited:
        return ""
    lines = ["", "## Sources", ""]
    lines += [f"- [{r}] {kinds.get(sources[r].get('kind', ''), 'Source')}: {sources[r].get('title') or sources[r].get('id')}"
              f" (id {sources[r].get('id')})" for r in cited]  # fmt: skip
    return "\n".join(lines) + "\n"
