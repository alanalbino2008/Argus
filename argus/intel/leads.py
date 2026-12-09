"""Leads from a profile: use what a supplied profile says as a starting document, and look for the work, not the name.

A search for a person's name returns namesakes. What a profile says they did is more distinctive: a
publication, an ORCID iD, their own site and the organisations it links to. Each of those can be looked up
where it was published, and the person looked for inside that record. The result is a short chain an analyst can
inspect:

    supplied profile → the exact clue on it → the original public record → what the record supports

Clues are only ever taken word for word from the profile (or from an excerpt the analyst pasted): nothing is
inferred or guessed, and every clue keeps the text it came from.

What each kind of clue is checked against:

* **a DOI** (a publication): the publisher's record at Crossref. It lists the authors as the publisher
  deposited them, so a credit there is **independent** of the profile;
* **an ORCID iD**: the ORCID record. It is kept by its owner, so it is **self-reported**; its works' DOIs become
  new clues, each checked at Crossref;
* **a title** in quotation marks (a project, a talk, an exhibition), or one the analyst gives: a web search for
  the exact title with the organisation the profile names, then the pages found are read for the person. A
  page naming them is a supported finding; a page naming only the organisation shows its part, not theirs;
* **a website** the profile links to: their own site, so what it says is **self-reported**. Its links to other
  organisations become new clues: a page on another organisation's site that names them is independent, unless
  its text mostly repeats the profile's.

Each outcome says what it can and can't establish. A record that doesn't credit them isn't proof they weren't
involved (a maiden name, a credit under a group), and is reported as "not credited", not as evidence against.

Nothing is fetched until the analyst chooses a clue. Each result counts the requests it took.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from argus.intel import documents as D

MAX_CLUES = 30
MAX_NEXT = 8  # new clues from one record
MAX_EXCERPT = 5000
COPIED = 0.5  # a page this much made of the profile's own wording repeats it
SHINGLE = 5
SOCIAL = ("linkedin.com", "instagram.com", "facebook.com", "x.com", "twitter.com", "tiktok.com", "threads.net",
          "youtube.com", "pinterest.com", "snapchat.com", "linktr.ee", "wa.me", "t.me")  # self-published  # fmt: skip
NOT_SITES = (*SOCIAL, "google.com", "bing.com", "doi.org", "orcid.org", "bit.ly")  # not anyone's own website
FIELDS = ("headline", "bio", "about", "description", "website", "links", "positions", "education", "external_url")
OUTCOMES = {
    "credited": "Credits them",
    "not_credited": "Doesn't credit them",
    "named": "Names them",
    "not_named": "Doesn't name them",
    "org_only": "Names the organisation, not them",
    "unreadable": "Couldn't be read",
    "not_found": "Not found",
}
QUESTION = ("Do you know a project, publication or event they were involved in? Its title (or a DOI, an ORCID iD, "
            "a website) gives Argus a record to check, instead of more accounts under the same name.")  # fmt: skip
MAX_PAGES = 3  # pages read from one search
OWN_FIELDS = ("website", "links", "external_url")  # where a profile gives the owner's own site
SIGN_IN = re.compile(r"\b(sign in|log in|login|join now|create an account)\b", re.I)

DOI = re.compile(r"\b(10\.\d{4,9}/[^\s\"<>]+)", re.I)
ORCID = re.compile(r"\b(\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b")
URL = re.compile(r"https?://[^\s\"<>()]+", re.I)
QUOTED = re.compile(r"[\u201c\"]([^\u201d\"\n]{3,120})[\u201d\"]")  # a title in quotation marks
AT_ORG = re.compile(r"\bat\s+([A-Z][\w&.'-]*(?:\s+[A-Z][\w&.'-]*){0,4})")  # "Designer at Northline"
PROGRAMME = re.compile(r"\b(programme|program|schedule|agenda|line-?up|speakers)\b", re.I)

MAX_PAGE_TEXT = 20000  # characters of a saved page kept (for clues and the copy check)
MAX_PAGE_SEGMENTS = 300
REDIRECT_PARAMS = ("url", "u", "q", "target", "dest", "destination", "redirect", "to")
SAVED_FROM = (
    re.compile(r"<!--\s*saved from url=\(\d+\)(\S+?)\s*-->", re.I),
    re.compile(r"<link[^>]+rel=[\"']canonical[\"'][^>]+href=[\"']([^\"']+)", re.I),
    re.compile(r"<link[^>]+href=[\"']([^\"']+)[\"'][^>]+rel=[\"']canonical", re.I),
    re.compile(r"<meta[^>]+property=[\"']og:url[\"'][^>]+content=[\"']([^\"']+)", re.I),
)

Fetch = Callable[[str, dict[str, str]], Awaitable[tuple[int, str]]]
Search = Callable[[str], Awaitable[list[dict[str, Any]]]]  # a web search: [{url, title, description}]


# ---------------------------------------------------------------------------------------------- clues
def clue_id(kind: str, value: str) -> str:
    return "cl_" + hashlib.sha256(f"{kind}:{value.casefold()}".encode()).hexdigest()[:12]


def _host(url: str) -> str:
    host = (urlsplit(url).hostname or "").casefold()
    return host[4:] if host.startswith("www.") else host


def _on(url: str, hosts: tuple[str, ...]) -> bool:
    host = _host(url)
    return any(host == s or host.endswith("." + s) for s in hosts)


def social(url: str) -> bool:
    """A social account: whatever is on it was published by its owner."""
    return _on(url, SOCIAL)


def orcid_ok(value: str) -> bool:
    """The ORCID check digit (ISO 7064 11,2)."""
    digits = value.replace("-", "")
    if not re.fullmatch(r"\d{15}[\dX]", digits):
        return False
    total = 0
    for d in digits[:-1]:
        total = (total + int(d)) * 2
    check = (12 - total % 11) % 11
    return digits[-1] == ("X" if check == 10 else str(check))


def _strip(value: str) -> str:
    return value.rstrip(".,;:)]}'\u2019\u201d")


def _texts(facts: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key in FIELDS:
        value = facts.get(key)
        out.extend((key, v.strip()) for v in (value if isinstance(value, list) else [value])
                   if isinstance(v, str) and v.strip())  # fmt: skip
    return out


def organisations(cand: dict[str, Any]) -> list[str]:
    """The organisations a profile says they work or worked at ("Designer at Northline"), current first."""
    facts = cand.get("facts") or {}
    out: list[str] = []
    for key in ("headline", "positions", "company", "employer"):
        value = facts.get(key)
        for v in value if isinstance(value, list) else [value]:
            if not isinstance(v, str):
                continue
            found = [m.group(1) for m in AT_ORG.finditer(v)] if key in ("headline", "positions") else [v.strip()]
            out += [o for o in found if o and o not in out]
    return out[:5]


def clues(cand: dict[str, Any], excerpt: str = "", answers: list[str] | None = None,
          page: dict[str, Any] | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Every clue on a profile, each with the exact text it came from (and, on a saved page, where on it)."""
    sources: list[tuple[str, str, str]] = [(f, t, "") for f, t in _texts(cand.get("facts") or {})]
    if excerpt:
        sources.append(("excerpt", excerpt[:MAX_EXCERPT], ""))
    sources += [("answer", a[:MAX_EXCERPT], "") for a in answers or [] if a.strip()]
    for seg in (page or {}).get("segments") or []:
        links = " ".join(str(x) for x in seg.get("links") or [])
        sources.append(("saved page", f"{seg.get('text') or ''} {links}".strip(), str(seg.get("where") or "")))
    orgs = organisations(cand)
    out: dict[str, dict[str, Any]] = {}

    def add(kind: str, value: str, field: str, text: str, where: str) -> None:
        cid = clue_id(kind, value)
        if cid not in out and len(out) < MAX_CLUES:
            out[cid] = {"id": cid, "kind": kind, "value": value, "field": field, "quote": text[:300]}
            if where:
                out[cid]["where"] = where

    for field, text, where in sources:
        for m in DOI.finditer(text):
            add("doi", _strip(m.group(1)).casefold(), field, text, where)
        for m in ORCID.finditer(text):
            if orcid_ok(m.group(1)):
                add("orcid", m.group(1), field, text, where)
        for m in URL.finditer(text):
            url = _strip(m.group(0))
            host = _host(url)
            if host.endswith("doi.org") or host.endswith("orcid.org") or not host:
                continue  # already taken as a DOI or ORCID iD above
            if not _on(url, NOT_SITES):
                add("site", url, field, text, where)
        titles = [m.group(1).strip() for m in QUOTED.finditer(text)]
        if field == "answer" and not titles and not DOI.search(text) and not URL.search(text) and len(text) <= 120:
            titles = [text.strip()]  # the analyst's answer is the title
        for title in titles:
            if len(title.split()) >= 2 or field == "answer":
                add("work", title, field, text, where)
                out[clue_id("work", title)].setdefault("org", orgs[0] if orgs else "")
    return list(out.values())


# ---------------------------------------------------------------------------------------------- independence
def _shingles(text: str) -> set[str]:
    words = re.findall(r"\w+", text.casefold())
    return {" ".join(words[i : i + SHINGLE]) for i in range(max(0, len(words) - SHINGLE + 1))}


def copied(text: str, profile_text: str) -> bool:
    """Whether ``text`` is mostly the profile's own wording: then it repeats the claim, it doesn't support it."""
    mine = _shingles(text)
    return bool(mine) and len(mine & _shingles(profile_text)) / len(mine) >= COPIED


def own_hosts(data: dict[str, Any]) -> set[str]:
    """The person's own sites and accounts: what is published there is self-reported."""
    known = data.get("known") or {}
    urls = list(known.get("websites") or []) + list(known.get("profiles") or [])
    for c in (data.get("candidates") or {}).values():
        if c.get("status") == "confirmed" and c.get("url") and not social(str(c["url"])):
            urls.append(str(c["url"]))
        website = (c.get("facts") or {}).get("website") if c.get("status") == "confirmed" else None
        if isinstance(website, str):
            urls.append(website)
    return {_host(u if "://" in u else "https://" + u) for u in urls if u} - {""}


def independent_of(url: str, data: dict[str, Any]) -> bool:
    host = _host(url)
    return bool(host) and host not in own_hosts(data) and not social(url)


def profile_text(cand: dict[str, Any], excerpt: str = "", page: dict[str, Any] | None = None) -> str:
    return (
        " ".join(t for _, t in _texts(cand.get("facts") or {}))
        + " "
        + excerpt
        + " "
        + str((page or {}).get("text") or "")
    )


# ---------------------------------------------------------------------------------------------- a saved copy
def unwrap(url: str) -> str:
    """The real address behind a site's outbound redirect (``linkedin.com/redir/redirect?url=...``,
    ``l.instagram.com/?u=...``); other addresses unchanged."""
    if not social(url) and not _on(url, ("google.com", "bing.com")):
        return url
    query = parse_qs(urlsplit(url).query)
    for key in REDIRECT_PARAMS:
        for value in query.get(key) or []:
            if value.startswith(("http://", "https://")):
                return value
    return url


def _same_page(a: str, b: str) -> bool:
    def norm(u: str) -> tuple[str, str]:
        parts = urlsplit(u if "://" in u else "https://" + u)
        return _host(u if "://" in u else "https://" + u), parts.path.rstrip("/").casefold()

    return norm(a) == norm(b)


def saved_page(doc: D.Document, profile_url: str, markup: str = "") -> dict[str, Any]:
    """What a copy of a profile the analyst saved says, kept compactly for clues: its paragraphs with where each
    is and the outbound links in it, plus warnings when it may not be the profile, or holds nothing of it."""
    segments: list[dict[str, Any]] = []
    total = 0
    for seg in doc.segments:
        text = " ".join(seg.text.split())
        links = []
        for link in seg.links:
            url = unwrap(str(link.get("url") or ""))
            if url.startswith(("http://", "https://")) and url not in links:
                links.append(url)
        if not text and not links:
            continue
        if len(segments) >= MAX_PAGE_SEGMENTS or total >= MAX_PAGE_TEXT:
            break
        text = text[: MAX_PAGE_TEXT - total]
        total += len(text)
        segments.append({"text": text, "where": D.where(doc, seg), "links": links[:10]})
    text = " ".join(s["text"] for s in segments)
    warnings = []
    saved_from = ""
    for pattern in SAVED_FROM:
        m = pattern.search(markup[:200_000])
        if m:
            saved_from = m.group(1).strip()
            break
    if saved_from and profile_url and not _same_page(saved_from, profile_url):
        warnings.append(f"This copy was saved from {saved_from[:300]}, not from the profile ({profile_url[:300]}). "
                        "Check it is the right page before relying on what it says.")  # fmt: skip
    if len(text) < 1500 and SIGN_IN.search(text):
        warnings.append(
            "This copy looks like a sign-in page, not the profile: save it again while it shows the profile."
        )
    if not segments:
        warnings.append("Nothing could be read from this copy (no text: an image or a scan?).")
    warnings += doc.notes[:3]
    return {"kind": doc.kind, "title": doc.title[:300], "saved_from": saved_from[:500], "text": text,
            "segments": segments, "links": sum(len(s["links"]) for s in segments), "warnings": warnings,
            "dates": doc.dates}  # fmt: skip


# ---------------------------------------------------------------------------------------------- following
def _passage(quote_text: str, where: str, link: str) -> dict[str, Any]:
    return {"quote": quote_text[:700], "where": where, "link": link,
            "sha256": hashlib.sha256(quote_text.encode()).hexdigest()}  # fmt: skip


def _named(text: str, names: list[str]) -> str | None:
    for n in names:
        p = D.term_pattern(n)
        if p and p.search(text):
            return n
    return None


def _initials(names: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    """Each name as publishers often print it: the first name's initial (and any others), then the surname."""
    out = []
    for n in names:
        words = n.split()
        if len(words) >= 2 and words[0][:1].isalpha():
            first, last = re.escape(words[0][0]), re.escape(words[-1])
            out.append((f"{words[0][0]}. {words[-1]}",
                        re.compile(rf"(?<!\w){first}\.?(?:\s*[A-Z]\.?)*\s+{last}(?!\w)", re.I)))  # fmt: skip
    return out


def _result(clue: dict[str, Any], outcome: str, *, at: str, requests: int, detail: str, record: dict[str, Any] | None = None,
            independent: bool = False, why: str = "", reliability: str = "F", passage: dict[str, Any] | None = None,
            nxt: list[dict[str, Any]] | None = None) -> dict[str, Any]:  # fmt: skip
    return {
        "clue": clue["id"], "kind": clue["kind"], "at": at, "outcome": outcome, "outcome_label": OUTCOMES[outcome],
        "record": record or {}, "independent": independent, "independence": why, "reliability": reliability,
        "passage": passage, "detail": detail, "requests": requests, "next": nxt or [],
        "supported": outcome in ("credited", "named"),
    }  # fmt: skip


async def _json(fetch: Fetch, url: str) -> tuple[int, Any]:
    import json

    status, body = await fetch(url, {"Accept": "application/json"})
    if status != 200:
        return status, None
    try:
        return status, json.loads(body)
    except ValueError:
        return 0, None


async def _doi(fetch: Fetch, clue: dict[str, Any], names: list[str], at: str) -> dict[str, Any]:
    doi = clue["value"]
    status, body = await _json(fetch, f"https://api.crossref.org/works/{quote(doi, safe='/')}")
    if status == 404:
        return _result(clue, "not_found", at=at, requests=1, detail=f"Crossref has no record of {doi}.")
    if not isinstance(body, dict) or not isinstance(body.get("message"), dict):
        return _result(clue, "unreadable", at=at, requests=1, detail=f"Crossref didn't answer ({status or 'error'}).")
    m = body["message"]
    title = " ".join(str((m.get("title") or [""])[0]).split())[:300]
    authors = [a for a in m.get("author") or [] if isinstance(a, dict)]
    credits = [" ".join(x for x in (str(a.get("given") or ""), str(a.get("family") or a.get("name") or "")) if x)
               for a in authors]  # fmt: skip
    issued = ((m.get("issued") or {}).get("date-parts") or [[None]])[0]
    year = str(issued[0]) if issued and issued[0] else ""
    venue = " ".join(str((m.get("container-title") or [""])[0]).split())[:200]
    record = {"url": f"https://doi.org/{doi}", "title": title, "publisher": str(m.get("publisher") or "")[:200],
              "venue": venue, "date": year, "source": "Crossref"}  # fmt: skip
    line = "Authors: " + "; ".join(credits[:40]) if credits else "No authors listed"
    who = _named("; ".join(credits), names)
    initials = (
        None
        if who
        else next((form for form, p in _initials(names) if any(p.fullmatch(c.strip()) for c in credits)), None)
    )
    where = f"Crossref record of {doi}"
    if initials:  # "J. Doe": the same initial and surname, a weaker match than the full name
        found = _result(clue, "credited", at=at, requests=1, record=record, independent=True, reliability="B",
                       why="The publisher deposited the author list; the profile doesn't write it.",
                       passage=_passage(line, where, record["url"]),
                       detail=f"Credits {initials} (initials only, so a namesake is likelier) as an author of “{title}”"
                              f"{f' ({venue}, {year})' if venue or year else ''}.")  # fmt: skip
        found["initials"] = True
        return found
    if who:
        role = next((a.get("sequence") for a, c in zip(authors, credits, strict=False) if _named(c, [who])), "")
        return _result(clue, "credited", at=at, requests=1, record=record, independent=True, reliability="B",
                       why="The publisher deposited the author list; the profile doesn't write it.",
                       passage=_passage(line, where, record["url"]),
                       detail=f"Credits {who} as {'first ' if role == 'first' else ''}author of “{title}”"
                              f"{f' ({venue}, {year})' if venue or year else ''}.")  # fmt: skip
    return _result(clue, "not_credited", at=at, requests=1, record=record, independent=True, reliability="B",
                   why="The publisher deposited the author list.", passage=_passage(line, where, record["url"]),
                   detail=f"“{title}” lists {len(credits)} author{'s' if len(credits) != 1 else ''}, none named "
                          f"{names[0] if names else 'them'}. They may be credited under another name, or not at all.")  # fmt: skip


def _orcid_value(d: Any, *path: str) -> str:
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return str(d or "")


async def _orcid(fetch: Fetch, clue: dict[str, Any], names: list[str], at: str) -> dict[str, Any]:
    oid = clue["value"]
    status, body = await _json(fetch, f"https://pub.orcid.org/v3.0/{oid}/record")
    if status == 404:
        return _result(clue, "not_found", at=at, requests=1, detail=f"ORCID has no record {oid}.")
    if not isinstance(body, dict):
        return _result(clue, "unreadable", at=at, requests=1, detail=f"ORCID didn't answer ({status or 'error'}).")
    name = " ".join(x for x in (_orcid_value(body, "person", "name", "given-names", "value"),
                                _orcid_value(body, "person", "name", "family-name", "value")) if x)  # fmt: skip
    jobs = []
    for group in _orcid_value_list(body, "activities-summary", "employments", "affiliation-group"):
        for s in group.get("summaries") or []:
            e = s.get("employment-summary") or {}
            org, role = _orcid_value(e, "organization", "name"), str(e.get("role-title") or "")
            if org:
                jobs.append(f"{role} at {org}" if role else org)
    nxt: list[dict[str, Any]] = []
    for group in _orcid_value_list(body, "activities-summary", "works", "group"):
        for ext in (group.get("external-ids") or {}).get("external-id") or []:
            if str(ext.get("external-id-type")).lower() == "doi" and ext.get("external-id-value"):
                doi = _strip(str(ext["external-id-value"])).casefold()
                title = _orcid_value((group.get("work-summary") or [{}])[0], "title", "title", "value")
                nxt.append({"id": clue_id("doi", doi), "kind": "doi", "value": doi, "field": "orcid",
                            "quote": f"Listed on ORCID record {oid}: {title}"[:300], "parent": clue["id"]})  # fmt: skip
                break
        if len(nxt) >= MAX_NEXT:
            break
    record = {"url": f"https://orcid.org/{oid}", "title": name, "publisher": "ORCID", "source": "ORCID"}
    line = f"{name}" + (f". Employment: {'; '.join(jobs[:6])}" if jobs else "")
    who = _named(name, names)
    why = "An ORCID record is kept by its owner: what it lists is self-reported. Its works are checked at Crossref."
    return _result(clue, "named" if who else "not_named", at=at, requests=1, record=record, independent=False,
                   why=why, reliability="C", passage=_passage(line, f"ORCID record {oid}", record["url"]), nxt=nxt,
                   detail=(f"The ORCID record is in the name {name}" if name else "The ORCID record shows no name")
                          + (f", with {len(nxt)} work{'s' if len(nxt) != 1 else ''} to check at Crossref." if nxt else "."))  # fmt: skip


def _orcid_value_list(d: Any, *path: str) -> list[dict[str, Any]]:
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return [x for x in d or [] if isinstance(x, dict)] if isinstance(d, list) else []


async def _site(fetch: Fetch, clue: dict[str, Any], names: list[str], at: str, data: dict[str, Any],
                profile: str) -> dict[str, Any]:  # fmt: skip
    url = clue["value"]
    status, body = await fetch(url, {})
    if status in (401, 403, 999) or (status == 200 and len(body) < 4000 and SIGN_IN.search(body)
                                     and not _named(body, names)):  # fmt: skip
        return _result(clue, "unreadable", at=at, requests=1,
                       detail="The page asks visitors to sign in. Paste an excerpt you are allowed to use instead.")  # fmt: skip
    if status != 200:
        return _result(clue, "not_found" if status == 404 else "unreadable", at=at, requests=1,
                       detail=f"The page didn't load ({status or 'error'}).")  # fmt: skip
    try:
        doc = D.read_html(body, url)
    except D.DocumentError:
        return _result(clue, "unreadable", at=at, requests=1, detail="The page couldn't be read.")
    found = D.passages(doc, names)
    host = _host(url)
    is_own = clue.get("field") in OWN_FIELDS or host in own_hosts(data)  # the site their profile gives as theirs
    text = " ".join(s.text for s in doc.segments)
    repeats = bool(found) and copied(found[0]["quote"], profile)
    if is_own:
        why = "Their own site, given on their profile: what it says is self-reported."
    elif repeats:
        why = "Its wording mostly repeats their profile: it repeats the claim, it doesn't support it."
    else:
        why = "Published by another organisation, in its own words."
    nxt: list[dict[str, Any]] = []
    if is_own:  # the organisations their site links to are where the claims can be checked
        for seg in doc.segments:
            for link in seg.links:
                target = _strip(link["url"])
                th = _host(target)
                if th and th != host and th not in own_hosts(data) and not _on(target, NOT_SITES):
                    cid = clue_id("site", target)
                    if all(n["id"] != cid for n in nxt):
                        nxt.append({"id": cid, "kind": "site", "value": target, "field": "portfolio",
                                    "quote": f"Linked from {host}: {link.get('text') or seg.text}"[:300],
                                    "parent": clue["id"]})  # fmt: skip
            if len(nxt) >= MAX_NEXT:
                break
    record = {"url": url, "title": doc.title[:300], "publisher": host, "date": doc.dates.get("published", ""),
              "source": "web page"}  # fmt: skip
    independent = not is_own and not repeats
    if found:
        p = found[0]
        return _result(clue, "named", at=at, requests=1, record=record, independent=independent, why=why,
                       reliability="C" if independent else "D" if repeats else "C",
                       passage=_passage(p["quote"], p["where"], p["link"]), nxt=nxt,
                       detail=f"Names {p['terms'][0]}" + (" on their own site." if is_own else f" on {host}."))  # fmt: skip
    return _result(clue, "not_named", at=at, requests=1, record=record, independent=independent, why=why,
                   reliability="C", nxt=nxt,
                   passage=_passage(text[:300], doc.title or host, url) if text else None,
                   detail=(f"The page doesn't name {names[0] if names else 'them'}"
                           + ("" if is_own else ": the organisation's page is real, their part in it isn't shown")
                           + (f". {len(nxt)} linked organisation{'s' if len(nxt) != 1 else ''} to check." if nxt else ".")))  # fmt: skip


def work_query(clue: dict[str, Any], with_org: bool = True) -> str:
    title = clue["value"].replace('"', "")
    org = str(clue.get("org") or "").replace('"', "")
    return f'"{title}" "{org}"' if with_org and org else f'"{title}"'


async def _work(fetch: Fetch, search: Search | None, clue: dict[str, Any], names: list[str], at: str,
                data: dict[str, Any], profile: str) -> dict[str, Any]:  # fmt: skip
    """Search for the work before the person: the exact title, with the organisation, then read the pages
    found for the person."""
    if search is None:
        return _result(clue, "unreadable", at=at, requests=0,
                       detail="A title is looked up with a web search: add a Brave, Serper or SerpApi key "
                              "(owner console → Data sources).")  # fmt: skip
    title, org = clue["value"], str(clue.get("org") or "")
    requests, queries = 0, [work_query(clue)] + ([work_query(clue, False)] if org else [])
    results: list[dict[str, Any]] = []
    used = queries[0]
    for q in queries:
        requests, used = requests + 1, q
        results = [r for r in await search(q) if str(r.get("url") or "").startswith(("http://", "https://"))
                   and not _on(str(r["url"]), NOT_SITES) and _host(str(r["url"])) not in own_hosts(data)]  # fmt: skip
        if results:
            break
    title_p, org_p = D.term_pattern(title), D.term_pattern(org) if org else None
    org_only: dict[str, Any] | None = None
    for r in results[:MAX_PAGES]:
        url = str(r["url"])
        requests += 1
        status, body = await fetch(url, {})
        if status != 200:
            continue
        try:
            doc = D.read_html(body, url)
        except D.DocumentError:
            continue
        text = " ".join([doc.title] + [s.text for s in doc.segments])
        if not (title_p and title_p.search(text)):
            continue  # the search matched something else
        host = _host(url)
        record = {"url": url, "title": doc.title[:300], "publisher": host, "date": doc.dates.get("published", ""),
                  "source": "web page", "query": used}  # fmt: skip
        note = " A programme shows it was scheduled, not that it happened." if PROGRAMME.search(text) else ""
        found = D.passages(doc, names)
        if found:
            p = found[0]
            repeats = copied(p["quote"], profile)
            independent = not repeats
            why = ("Its wording mostly repeats their profile: it repeats the claim, it doesn't support it." if repeats
                   else f"Published by {host}, which names them in its own words.")  # fmt: skip
            return _result(clue, "named", at=at, requests=requests, record=record, independent=independent, why=why,
                           reliability="C" if independent else "D", passage=_passage(p["quote"], p["where"], p["link"]),
                           detail=f"{host} names {p['terms'][0]} in connection with “{title}”.{note}")  # fmt: skip
        if org_only is None and org_p and org_p.search(text):
            segs = [s for s in doc.segments if org_p.search(s.text)]
            org_only = _result(clue, "org_only", at=at, requests=0, record=record, independent=True, reliability="C",
                               why=f"Published by {host}.",
                               passage=_passage(segs[0].text[:700], D.where(doc, segs[0]), D.link_to(doc, segs[0], segs[0].text[:200])) if segs else None,
                               detail=f"{host} credits {org} with “{title}”, but doesn't name "
                                      f"{names[0] if names else 'them'}: the organisation's part is shown, theirs "
                                      f"isn't.{note}")  # fmt: skip
    if org_only is not None:
        org_only["requests"] = requests
        return org_only
    return _result(clue, "not_found", at=at, requests=requests,
                   detail=f"No page found with the exact title “{title}”"
                          + (f" (searched with {org}, then alone)" if org else "") + ".")  # fmt: skip


async def follow(fetch: Fetch, clue: dict[str, Any], *, names: list[str], data: dict[str, Any], profile: str,
                 at: str, search: Search | None = None) -> dict[str, Any]:  # fmt: skip
    """Look one clue up where it was published, and look for the person in it."""
    if clue["kind"] == "work":
        return await _work(fetch, search, clue, names, at, data, profile)
    if clue["kind"] == "doi":
        return await _doi(fetch, clue, names, at)
    if clue["kind"] == "orcid":
        return await _orcid(fetch, clue, names, at)
    return await _site(fetch, clue, names, at, data, profile)


# ---------------------------------------------------------------------------------------------- keeping it
def evidence_text(clue: dict[str, Any], result: dict[str, Any], profile_label: str) -> str:
    rec = result["record"]
    return (f"{result['detail']} Found from {profile_label} ({clue['quote'][:120]}) → {rec.get('source')}: "
            f"{rec.get('url')}")[:500]  # fmt: skip


def strength(result: dict[str, Any]) -> str:
    """How strongly a supported lead ties the profile to the person: the work it claims, credited to them by
    someone else, is strong; repeated by their own pages, it is weak."""
    if not result["independent"]:
        return "weak"
    return "moderate" if result.get("initials") else "strong"


def as_note(person: str, profile_label: str, clue: dict[str, Any], result: dict[str, Any],
            page: dict[str, Any] | None = None) -> tuple[str, str]:  # fmt: skip
    rec, p = result["record"], result.get("passage") or {}
    title = f"Lead: {result['detail'][:120]}"
    place = str(clue.get("field") or "") + (f", {clue['where']}" if clue.get("where") else "")
    lines = [
        f"Person: {person}",
        f"1. Supplied profile: {profile_label}",
    ]
    if page and clue.get("field") == "saved page":
        lines.append(f"   Read from a copy saved by {page.get('by')}" + (f" on {page['saved_on']}" if page.get("saved_on") else "")
                     + f", kept as evidence {page.get('capture')} (SHA-256 {page.get('digest')})")  # fmt: skip
    lines += [
        f"2. The clue, as it appears there ({place}): “{clue['quote']}”",
        f"3. The record: {rec.get('source')}, {rec.get('url')}" + (f" — {rec['title']}" if rec.get("title") else ""),
        f"4. What it supports: {result['detail']}",
        f"Independent: {'yes' if result['independent'] else 'no'}. {result['independence']}",
        f"Source reliability (suggested): {result['reliability']}",
    ]
    if p:
        lines.append(f"The passage ({p.get('where')}), as read {result['at'][:16]}: “{p.get('quote')}”")
        lines.append(f"Passage SHA-256: {p.get('sha256')}")
    return title, "\n".join(lines)
