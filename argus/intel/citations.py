"""Citation tracing: following a claim back through what it cites, to the original record.

An article says a person was a director of a company; it links a blog post; the blog post links the
Companies House record. Only the record is evidence of the fact: everything in between repeats it, and
sometimes changes it on the way. This follows a passage's citations step by step and says, for each source,
whether it states the same facts:

* **what a passage cites** (:func:`citations`): the links in it; its footnotes (``[43]`` resolved to the
  reference-list entry it points to, in web pages and PDFs); web addresses written out in the text; DOIs;
* **the facts of the claim** (:func:`facts`): the names, dates and numbers in the passage. Dates are compared
  whatever their format ("30 June 2024", "June 30, 2024", "2024-06-30", "30/06/2024");
* **whether a source supports it** (:func:`support`): which facts it states, which it does not, and the
  passage that states the most of them;
* **original records** (:func:`is_original`): official registers, courts, gazettes, legislation, government
  sites and scholarly DOIs. Tracing stops on reaching one;
* **the answer** (:func:`verdict`): whether the claim was traced to an original record that states it.

The walk itself (fetching and preserving each source) is in the API, so that every source read is kept as
evidence; this module only decides.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from argus.core.dates import dmy
from argus.intel.documents import Document, Segment, _clip, link_to, term_pattern, where

MAX_CITATIONS = 8
MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"]  # fmt: skip
_MON = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
DMY = re.compile(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?{_MON}\.?,?\s+(\d{{4}})\b", re.I)
MDY = re.compile(rf"\b{_MON}\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+(\d{{4}})\b", re.I)
ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
NUMERIC = re.compile(r"\b(\d{1,2})[/.](\d{1,2})[/.](\d{4})\b")  # day first (the UK and most of the world)
NUMBER = re.compile(
    r"(?<![\w.])(?:[£$€]\s?)?\d{1,3}(?:,\d{3})+(?:\.\d+)?(?!\w|[.,]\d)"  # 1,200,000 (a full stop after is fine)
    r"|(?<![\w.])(?:[£$€]\s?)?\d{4,}(?:\.\d+)?(?!\w|[.,]\d)"
)
COMPANY_NO = re.compile(r"\b(?:SC|NI|OC|SO|NC|R0|IP|SP|RC|LP|SL|SA|FC|GE|GN|GS|IC|NF|NL|NO|NP|NR|NZ|OE)\d{6}\b")
URL_IN_TEXT = re.compile(r"https?://[^\s<>\"'()\[\]]+", re.I)
DOI = re.compile(r"\b(10\.\d{4,9}/[^\s\"<>]+)", re.I)
FOOTNOTE = re.compile(r"\[(\d{1,3})\]")
NOT_SOURCES = ("twitter.com/intent", "x.com/intent", "facebook.com/sharer", "linkedin.com/sharing", "mailto:",
               "/share?", "whatsapp.com/send", "reddit.com/submit", "web.archive.org/save")  # fmt: skip
ORIGINAL_SUFFIXES = (
    ".gov.uk", ".gov", ".mil", ".gov.au", ".gov.ie", ".gov.scot", ".gov.wales", ".gc.ca", ".gouv.fr", ".bund.de",
    ".europa.eu", ".judiciary.uk", ".nhs.uk", ".police.uk", ".parliament.uk", ".legislation.gov.uk",
)  # fmt: skip
ORIGINAL_HOSTS = {
    "find-and-update.company-information.service.gov.uk": "Companies House register",
    "find-tender.service.gov.uk": "Find a Tender notice", "contractsfinder.service.gov.uk": "Contracts Finder notice",
    "thegazette.co.uk": "The Gazette (official public record)", "legislation.gov.uk": "UK legislation",
    "bailii.org": "BAILII court judgment", "caselaw.nationalarchives.gov.uk": "Find Case Law judgment",
    "judiciary.uk": "Courts and Tribunals Judiciary", "register.fca.org.uk": "FCA register",
    "sec.gov": "SEC filing", "courtlistener.com": "US court record (CourtListener)", "pacer.uscourts.gov": "PACER",
    "opencorporates.com": "company register record (OpenCorporates)", "doi.org": "scholarly publication (DOI)",
    "register-of-charities.charitycommission.gov.uk": "Charity Commission register",
    "beta.charitycommission.gov.uk": "Charity Commission register", "gleif.org": "LEI register (GLEIF)",
    "search.gleif.org": "LEI register (GLEIF)", "eur-lex.europa.eu": "EU law (EUR-Lex)",
}  # fmt: skip


def _base(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path, parts.query, ""))


def is_original(url: str) -> str | None:
    """What kind of original record a web address is (an official register, court, gazette...), or None."""
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    for known, label in ORIGINAL_HOSTS.items():
        if host == known or host.endswith("." + known):
            return label
    if host.endswith(ORIGINAL_SUFFIXES) or host in {s.lstrip(".") for s in ORIGINAL_SUFFIXES}:
        return "official government source"
    return None


# ------------------------------------------------------------------ what a passage cites
def citations(doc: Document, index: int) -> list[dict[str, str]]:
    """The sources a paragraph cites, most direct first: its links, its footnotes, addresses and DOIs in it."""
    seg = doc.segments[index]
    here = _base(doc.url)
    site = (urlsplit(doc.url).hostname or "").lower()
    out: list[dict[str, str]] = []

    def add(url: str, text: str, via: str) -> None:
        url = url.rstrip(".,;:")
        if not url.lower().startswith(("http://", "https://")) or any(x in url.lower() for x in NOT_SOURCES):
            return
        original, archive = unwrap(url)
        if _base(original) == here:
            return
        same = next((c for c in out if _base(c["url"]) == _base(original)), None)
        if same is not None:  # the same source again: perhaps now with its archived copy
            if archive and not same.get("archive"):
                same["archive"] = archive
            return
        entry = {"url": original[:2000], "text": " ".join(text.split())[:300], "via": via}
        if archive:
            entry["archive"] = archive[:2000]
        out.append(entry)

    for link in seg.links:
        fragment = urlsplit(link["url"]).fragment
        if _base(link["url"]) == here and fragment:  # a footnote on the same page: the reference it points to
            note = _note(doc, fragment)
            if note is not None:
                for ref in doc.segments[note].links:
                    add(ref["url"], f"{link['text']} {doc.segments[note].text}", "footnote")
                _written(doc.segments[note], add, f"{link['text']} {doc.segments[note].text}", "footnote")
            continue
        add(link["url"], link["text"], "link")
    _written(seg, add, "", "written in the text")
    for number in FOOTNOTE.findall(seg.text):  # [15] with no link (PDFs): the reference list entry "[15] ..."
        for other in doc.segments:
            if other is not seg and other.text.startswith(f"[{number}]"):
                for ref in other.links:
                    add(ref["url"], other.text, "footnote")
                _written(other, add, other.text, "footnote")
                break

    # Footnotes and written-out sources first; a link to another page of the same site (an encyclopedia's
    # link to another article) is a topic, rarely a source, so it comes last.
    def order(c: dict[str, str]) -> tuple[int, int]:
        own_site = (urlsplit(c["url"]).hostname or "").lower() == site
        return (own_site, {"footnote": 0, "written in the text": 1}.get(c["via"], 2))

    return sorted(out, key=order)[:MAX_CITATIONS]


ARCHIVED = re.compile(r"^https?://(?:web\.)?archive\.org/web/(\d{4,14})(?:[a-z]{2}_)?/(https?://.+)$", re.I)


def unwrap(url: str) -> tuple[str, str | None]:
    """(the original address, the Internet Archive copy as archived, without its banner) for an archive link;
    (url, None) for any other."""
    match = ARCHIVED.match(url)
    if not match:
        return url, None
    stamp, original = match.groups()
    return original, f"https://web.archive.org/web/{stamp}id_/{original}"


def _note(doc: Document, fragment: str) -> int | None:
    note = doc.ids.get(fragment)
    if note is None and fragment.startswith("cite_ref"):  # a back-link: not a source
        return None
    return note


def _written(seg: Segment, add: Any, text: str, via: str) -> None:
    for url in URL_IN_TEXT.findall(seg.text):
        add(url, text or url, via)
    for doi in DOI.findall(seg.text):
        add(f"https://doi.org/{doi.rstrip('.,;)')}", text or doi, via)


# ------------------------------------------------------------------ the facts of a claim
def _day(y: str, m: int, d: str) -> date | None:
    try:
        return date(int(y), m, int(d))
    except ValueError:
        return None


def dates_in(text: str) -> set[date]:
    candidates = [
        *((y, _month(mon), d) for d, mon, y in DMY.findall(text)),
        *((y, _month(mon), d) for mon, d, y in MDY.findall(text)),
        *((y, int(m), d) for y, m, d in ISO.findall(text)),
        *((y, int(m), d) for d, m, y in NUMERIC.findall(text)),
    ]
    return {day for y, m, d in candidates if (day := _day(y, m, d))}


def _month(name: str) -> int:
    return next(i for i, m in enumerate(MONTHS, start=1) if m.startswith(name.lower()[:3]))


def _digits(value: str) -> str:
    return re.sub(r"[^\d.]", "", value).rstrip(".")


def facts(quote: str, terms: list[str]) -> list[dict[str, Any]]:
    """The checkable facts of a passage: the names it names, its dates and its numbers."""
    out: list[dict[str, Any]] = []
    for term in terms:
        pattern = term_pattern(term)
        if pattern and pattern.search(quote):
            out.append({"kind": "name", "text": term})
    out += [{"kind": "date", "text": dmy(d), "value": d.isoformat()} for d in sorted(dates_in(quote))]
    years_in_dates = {str(d.year) for d in dates_in(quote)}
    seen: set[str] = set()
    for raw in [*COMPANY_NO.findall(quote), *NUMBER.findall(quote)]:
        digits = raw if COMPANY_NO.fullmatch(raw) else _digits(raw)
        if not digits or digits in seen or digits in years_in_dates:
            continue
        if re.fullmatch(r"(19|20)\d\d", digits):  # a year on its own
            out.append({"kind": "year", "text": digits})
        else:
            out.append({"kind": "number", "text": raw.strip()})
        seen.add(digits)
    return out[:10]


def _states(fact: dict[str, Any], text: str, its_dates: set[date], numbers: set[str]) -> bool:
    kind, value = fact["kind"], fact["text"]
    if kind == "name":
        pattern = term_pattern(value)
        return bool(pattern and pattern.search(text))
    if kind == "date":
        return date.fromisoformat(fact.get("value") or value) in its_dates  # traces before 1.160.0: ISO text
    if kind == "year":
        return bool(re.search(rf"(?<!\d){value}(?!\d)", text))
    if COMPANY_NO.fullmatch(value):
        return value.upper() in text.upper()
    return _digits(value) in numbers


def _numbers(text: str) -> set[str]:
    return {_digits(x) for x in NUMBER.findall(text)} | set(re.findall(r"\d{4,}", text))


def support(doc: Document, claim: list[dict[str, Any]]) -> dict[str, Any]:
    """Which facts a source states, and the paragraph that states the most of them."""
    if not claim:
        return {"level": "nothing_to_check", "found": [], "missing": [], "passage": None}
    texts = [" ".join([*s.headings, s.text]) for s in doc.segments]  # a heading's facts count for what is under it
    whole = " ".join(dict.fromkeys(texts))
    all_dates, all_numbers = dates_in(whole), _numbers(whole)
    found = [f for f in claim if _states(f, whole, all_dates, all_numbers)]
    missing = [f for f in claim if f not in found]
    best, best_count = None, 0
    for i, text in enumerate(texts):
        count = sum(_states(f, text, dates_in(text), _numbers(text)) for f in found)
        if count > best_count:
            best, best_count = i, count
            if count == len(found):
                break
    passage = None
    if best is not None:
        seg = doc.segments[best]
        quote, _ = _clip(seg.text, 0, min(len(seg.text), 200))
        passage = {"index": best, "quote": quote, "where": where(doc, seg), "link": link_to(doc, seg, quote)}
    names = [f for f in claim if f["kind"] == "name"]
    if not found:
        level = "silent"
    elif not missing:
        level = "states"
    elif names and not any(f in found for f in names):
        level = "silent"  # its dates or numbers, but not about this person
    else:
        level = "partly"
    return {"level": level, "found": found, "missing": missing, "passage": passage}


# ------------------------------------------------------------------ choosing the next step, and the answer
RANK = {"states": 3, "partly": 2, "silent": 0, "nothing_to_check": 1}


def best(checked: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The source to follow next: an original record that states it, then any source stating the most."""
    usable = [c for c in checked if c.get("support") and c["support"]["level"] in ("states", "partly")]
    if not usable:
        return None
    return max(usable, key=lambda c: (RANK[c["support"]["level"]], bool(c.get("original")), len(c["support"]["found"])))


def verdict(steps: list[dict[str, Any]], cited: int) -> tuple[str, str]:
    """(code, sentence) for a finished trace."""
    checked = [c for s in steps for c in s["checked"]]
    if not cited:
        return "no_citations", "The passage cites nothing that can be followed: look for the source another way."
    reached = [c for c in checked if c.get("original") and c.get("support")]
    if any(c["support"]["level"] == "states" for c in reached):
        c = next(c for c in reached if c["support"]["level"] == "states")
        return "original_states", f"Traced to an original record ({c['original']}) that states it: {c['url']}"
    if any(c["support"]["level"] == "partly" for c in reached):
        c = next(c for c in reached if c["support"]["level"] == "partly")
        missing = ", ".join(f["text"] for f in c["support"]["missing"])
        return "original_partly", (f"Traced to an original record ({c['original']}) that states only part of it; "
                                   f"it does not state: {missing}.")  # fmt: skip
    if reached:
        return "original_silent", ("An original record is cited, but it does not state the claim. The claim "
                                   "may be wrong, or the record may have changed: check its history.")  # fmt: skip
    if not any(c.get("support") for c in checked):
        return "unreachable", "None of the cited sources could be read, even from the Internet Archive."
    if any(c["support"]["level"] in ("states", "partly") for c in checked if c.get("support")):
        return "secondary_only", ("Other sources repeat it, but the trail does not reach an original record: "
                                  "look for the record itself.")  # fmt: skip
    return "not_supported", "The cited sources do not state it."


def as_note(trace: dict[str, Any]) -> tuple[str, str]:
    """A finished trace as a case note: the claim, the answer, and every source checked with its evidence."""
    title = f"Citation trace: {trace['verdict_text'][:200]}"
    lines = [f"Claim: “{trace['claim']['quote']}”", f"From: {trace['claim']['title'] or trace['claim']['url']}, "
             f"{trace['claim']['where']} ({trace['claim']['link']}).", "",
             "Facts checked: " + (", ".join(f"{f['text']} ({f['kind']})" for f in trace["facts"]) or "none"), "",
             trace["verdict_text"], ""]  # fmt: skip
    for step in trace["steps"]:
        lines.append(f"Step {step['depth']}:")
        for c in step["checked"]:
            if not c.get("support"):
                lines.append(f"- {c['url']}: could not be read ({c.get('detail') or 'error'})")
                continue
            s = c["support"]
            kind = c.get("original") or "secondary source"
            archived = f", archived copy of {dmy(c['archived'], time=True)}" if c.get("archived") else ""
            lines.append(f"- {c['url']} ({kind}{archived}): {s['level'].replace('_', ' ')}"
                         f"{'; missing ' + ', '.join(f['text'] for f in s['missing']) if s['missing'] else ''}"
                         f"; evidence {c.get('capture_id')}"
                         f"{'; ' + s['passage']['where'] if s.get('passage') else ''}")  # fmt: skip
    return title[:300], "\n".join(lines)[:5000]
