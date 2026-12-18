"""Translating evidence (1.231.0): the AI translates one document, paragraph by paragraph; Argus checks it.

The original stays the evidence: a translation is a reading aid, saved (if the investigator wants) as a case note
marked as the AI's, tied to the document it translates. Argus checks what it can without knowing the language:

* **every paragraph is translated**, none added: the document is sent as numbered paragraphs and each translation
  must say which one it is;
* **the numbers are the same**: dates, amounts, phone numbers and reference numbers in a paragraph must all appear
  in its translation (digits compared, whatever the separators), so a translation that changes "1 500" into "15 000"
  or drops a date is flagged.

A saved translation counts as grounded in its document while its text is unchanged (its hash is kept). Edited, it
becomes ordinary AI text and every sentence must cite the case, like any other (1.227.0).
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any

LANGUAGES = ("English", "French", "German", "Spanish", "Portuguese", "Italian", "Dutch", "Polish", "Romanian",
             "Russian", "Ukrainian", "Turkish", "Arabic", "Persian", "Hindi", "Chinese", "Japanese", "Korean")  # fmt: skip
MAX_CHARS = 60_000  # the most text translated in one request
MAX_PARAGRAPH = 3_000
_NUMBER = re.compile(r"\d+(?:[.,:/\- \u00a0\u202f]\d+)*")


def paragraphs(text: str, max_chars: int = MAX_CHARS) -> tuple[list[str], bool]:
    """The document's paragraphs (blank-line separated, or lines when it has none), long ones split at sentence
    ends; and whether it was cut to ``max_chars``."""
    text = text.replace("\r\n", "\n").strip()
    blocks = [b.strip() for b in re.split(r"\n\s*\n", text) if b.strip()]
    if len(blocks) <= 1 and text.count("\n") > 3:
        blocks = [line.strip() for line in text.split("\n") if line.strip()]
    out: list[str] = []
    for block in blocks:
        while len(block) > MAX_PARAGRAPH:
            cut = max(block.rfind(". ", 0, MAX_PARAGRAPH), block.rfind("\n", 0, MAX_PARAGRAPH))
            cut = cut + 1 if cut > MAX_PARAGRAPH // 3 else MAX_PARAGRAPH
            out.append(block[:cut].strip())
            block = block[cut:].strip()
        if block:
            out.append(block)
    kept: list[str] = []
    total = 0
    for p in out:
        if total + len(p) > max_chars:
            return kept, True
        kept.append(p)
        total += len(p)
    return kept, False


def material(title: str, paras: list[str]) -> str:
    body = "\n\n".join(f"[{i}] {p}" for i, p in enumerate(paras, 1))
    return f"DOCUMENT: {title[:300]}\n\n{body}"


def instruction(to: str) -> str:
    return f"TARGET LANGUAGE: {to}"


def numbers(text: str) -> Counter[str]:
    """The numbers in a text as digit strings: "1,500.00", "1.500,00" and "1 500" are all "150000"/"1500"."""
    return Counter(re.sub(r"\D", "", n) for n in _NUMBER.findall(text))


def check(output: dict[str, Any], paras: list[str]) -> dict[str, Any]:
    """Each original paragraph with its translation, the ones missing, and the ones whose numbers differ."""
    got: dict[int, str] = {}
    for p in output.get("paragraphs", []):
        n = int(p.get("n") or 0)
        if 1 <= n <= len(paras) and n not in got:
            got[n] = str(p.get("text") or "").strip()
    rows = []
    for n, original in enumerate(paras, 1):
        text = got.get(n, "")
        lost = numbers(original) - numbers(text)
        rows.append({"n": n, "original": original, "text": text, "missing": not text,
                     "numbers_differ": bool(text) and bool(lost), "lost_numbers": sorted(lost)[:10]})  # fmt: skip
    return {
        "language": str(output.get("language") or "")[:60], "paragraphs": rows,
        "missing": [r["n"] for r in rows if r["missing"]],
        "numbers_differ": [r["n"] for r in rows if r["numbers_differ"]],
        "notes": [str(x)[:300] for x in output.get("notes", [])[:5]],
    }  # fmt: skip


def body(texts: list[str]) -> str:
    return "\n\n".join(t.strip() for t in texts if t.strip())


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def intact(ai: dict[str, Any], text: str) -> bool:
    """A saved translation whose text is as the AI wrote it: grounded in its document as a whole."""
    return ai.get("task") == "translate" and bool(ai.get("body_sha256")) and ai["body_sha256"] == digest(text)
