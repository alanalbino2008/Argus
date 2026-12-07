"""Was this person a director of this company on this date? From the Companies House register, with sources.

The question behind many investigations: was the person who signed, or won, or approved something a director
of the company at the time? For example, when a public contract was awarded to it. This answers it from
the official record and shows the working:

* **the date in question**: given by the investigator, or read from a UK award notice on Find a Tender.
  A notice carries several dates: when the award was decided, when the contract was signed and when the
  notice was published. Which one matters is the investigator's call, so the one used is stated, with the
  others beside it;
* **the company's officers** (current and resigned) from Companies House, with the dates each was appointed
  and resigned. People with the same surname and first name are matched; others are left out. Two officers
  with the same name and different dates of birth are two people, and are shown as such;
* **when it happened and when it was filed**: an appointment takes effect on its date, but the public
  register only shows it once the form (AP01, TM01...) is filed, sometimes weeks later. Both dates are shown,
  so "was a director" is never confused with "was shown as a director";
* **checks that could overturn the answer**: a date near the start or end of the appointment, late or
  corrected filings, namesakes, a company number that is not the notice's supplier, and the people the
  register does not list (shadow and de facto directors).

The answer is a reading of the public record, with its sources; it is not legal advice.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from argus.core.dates import dmy, parse_day

CH_SITE = "https://find-and-update.company-information.service.gov.uk"
FIND_A_TENDER = "https://www.find-tender.service.gov.uk"
NOTICE_ID = re.compile(r"^\d{6}-\d{4}$")
NOTICE_IN_URL = re.compile(r"(?:Notice/|ocdsReleasePackages/)?(\d{6}-\d{4})\b")
NEAR_DAYS = 30  # a date this close to the start or end of an appointment is checked twice
LATE_DAYS = 14  # Companies House expects changes to officers within 14 days
TITLES = {"mr", "mrs", "ms", "miss", "mx", "dr", "sir", "dame", "lord", "lady", "prof", "professor", "rev", "hon"}
APPOINT = {"AP01", "AP02", "AP03", "AP04"}
TERMINATE = {"TM01", "TM02"}
BASES = {
    "award": "the date the contract was awarded",
    "signed": "the date the contract was signed",
    "published": "the date the award notice was published",
    "given": "the date given by the investigator",
}


def notice_id(text: str) -> str | None:
    """A Find a Tender notice id (e.g. 012345-2026) from the id itself or a notice's web address."""
    match = NOTICE_IN_URL.search(str(text or "").strip())
    return match.group(1) if match else None


def _day(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value or "")[:10])
    except ValueError:
        return None


def _words(name: str) -> list[str]:
    return [w for w in re.split(r"[^\w']+", str(name or "").lower()) if w and w not in TITLES]


def name_parts(name: str) -> tuple[str, list[str]]:
    """(surname, forenames) of a name: "SMITH, John Michael" (the register's order) or "Mr John Michael Smith"."""
    if "," in name:
        surname, _, rest = name.partition(",")
        return " ".join(_words(surname)), _words(rest)
    words = _words(name)
    return (words[-1], words[:-1]) if words else ("", [])


def same_name(a: str, b: str) -> bool:
    """The same surname and the same first forename (an initial matches a full first name)."""
    sa, fa = name_parts(a)
    sb, fb = name_parts(b)
    if not sa or sa != sb or not fa or not fb:
        return False
    x, y = fa[0], fb[0]
    return x == y or (min(len(x), len(y)) == 1 and x[0] == y[0])


# ------------------------------------------------------------------ the award notice
def notice_facts(package: dict[str, Any], wanted: str) -> dict[str, Any] | None:
    """The dates, buyer and suppliers of a Find a Tender notice (an OCDS release package)."""
    releases = [r for r in package.get("releases") or [] if isinstance(r, dict)]
    release = next((r for r in releases if str(r.get("id")) == wanted), releases[0] if releases else None)
    if not release:
        return None
    parties = [p for p in release.get("parties") or [] if isinstance(p, dict)]

    def who(role: str) -> list[dict[str, Any]]:
        out = []
        for p in parties:
            if role not in (p.get("roles") or []):
                continue
            ident = p.get("identifier") or {}
            ids = [ident, *(p.get("additionalIdentifiers") or [])]
            number = next((str(i.get("id")) for i in ids if i.get("scheme") == "GB-COH" and i.get("id")), "")
            out.append({"name": str(p.get("name") or ident.get("legalName") or ""), "company_number": number.upper()})
        return out

    awards = [a for a in release.get("awards") or [] if isinstance(a, dict)]
    contracts = [c for c in release.get("contracts") or [] if isinstance(c, dict)]
    award_dates = sorted({str(a["date"])[:10] for a in awards if _day(a.get("date"))})
    signed = sorted({str(c["dateSigned"])[:10] for c in contracts if _day(c.get("dateSigned"))})
    tender = release.get("tender") or {}
    return {
        "id": wanted,
        "url": f"{FIND_A_TENDER}/Notice/{wanted}",
        "title": str(tender.get("title") or "")[:300],
        "buyer": (who("buyer") or [{}])[0].get("name", ""),
        "suppliers": who("supplier"),
        "dates": {
            "award": award_dates[0] if award_dates else None,
            "signed": signed[0] if signed else None,
            "published": str(release.get("date") or "")[:10] or None,
        },
    }


def date_in_question(given: str | None, notice: dict[str, Any] | None, basis: str | None) -> tuple[str, str]:
    """The date to check and what it is (a key of BASES). Raises ValueError when there is none."""
    if given:
        return parse_day(given).isoformat(), "given"
    dates = (notice or {}).get("dates") or {}
    for key in [basis] if basis else ["award", "signed", "published"]:
        if key in BASES and dates.get(key):
            return str(dates[key]), key
    raise ValueError(
        "The notice has no such date: give the date to check" if basis else "Give the date to check, or an award notice"
    )


# ------------------------------------------------------------------ the register
def _filings(filings: list[dict[str, Any]], name: str, number: str) -> list[dict[str, Any]]:
    """The appointment, resignation and correction filings that name this person."""
    out = []
    for f in filings:
        values = f.get("description_values") or {}
        kind = str(f.get("type") or "")
        officer = str(values.get("officer_name") or "")
        correction = kind.startswith("RP") or "second-filing" in str(f.get("description") or "")
        if not correction and (not officer or not same_name(officer, name)):
            continue
        effective = values.get("appointment_date") or values.get("termination_date") or f.get("action_date")
        filed = _day(f.get("date"))
        took = _day(effective)
        link = str((f.get("links") or {}).get("self") or "")
        out.append(
            {
                "type": kind,
                "what": "appointed"
                if kind in APPOINT
                else "resigned"
                if kind in TERMINATE
                else "correction"
                if correction
                else "details changed",
                "officer": officer,
                "effective": took.isoformat() if took else None,
                "filed": filed.isoformat() if filed else None,
                "days_late": (filed - took).days if filed and took else None,
                "url": f"{CH_SITE}{link}"
                if link.startswith("/company/")
                else f"{CH_SITE}/company/{number}/filing-history",
                "document": f"{CH_SITE}{link}/document?format=pdf" if link.startswith("/company/") else None,
            }
        )
    return out


def _officer(o: dict[str, Any], on: date, number: str) -> dict[str, Any]:
    start, end = _day(o.get("appointed_on")), _day(o.get("resigned_on"))
    born = o.get("date_of_birth") or {}
    in_post = bool(start and start <= on and (end is None or on < end))
    near = [
        f"{abs((on - d).days)} days {'after' if on >= d else 'before'} the {label}"
        for d, label in ((start, "appointment"), (end, "resignation"))
        if d and abs((on - d).days) <= NEAR_DAYS
    ]
    link = str(((o.get("links") or {}).get("officer") or {}).get("appointments") or "")
    return {
        "name": str(o.get("name") or ""),
        "role": str(o.get("officer_role") or ""),
        "appointed_on": start.isoformat() if start else None,
        "resigned_on": end.isoformat() if end else None,
        "born": f"{born['year']}-{int(born.get('month') or 0):02d}" if born.get("year") else None,
        "nationality": o.get("nationality"),
        "occupation": o.get("occupation"),
        "in_post": in_post,
        "near": near,
        "url": f"{CH_SITE}{link}" if link.startswith("/officers/") else f"{CH_SITE}/company/{number}/officers",
    }


def check(
    name: str,
    number: str,
    company: dict[str, Any] | None,
    officers: list[dict[str, Any]],
    filings: list[dict[str, Any]],
    on: str,
    basis: str,
    notice: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The answer, its sources and what could overturn it."""
    day = _day(on)
    if not day:
        raise ValueError("Give the date as DD/MM/YYYY")
    matched = [_officer(o, day, number) for o in officers if same_name(str(o.get("name") or ""), name)]
    directors = [m for m in matched if "director" in m["role"]]
    people = {m["born"] or m["name"].lower() for m in directors}
    in_post = [m for m in directors if m["in_post"]]
    if not directors:
        verdict = "not_found"
        summary = f"No director named {name} is on the register of {company_name(company, number)}, past or present."
    elif in_post:
        verdict = "director"
        m = in_post[0]
        summary = (
            f"{m['name']} was a director of {company_name(company, number)} on {dmy(on)}: appointed "
            f"{dmy(m['appointed_on'])}, {'resigned ' + dmy(m['resigned_on']) if m['resigned_on'] else 'still in post'}."
        )
    else:
        verdict = "not_director"
        spans = "; ".join(f"{dmy(m['appointed_on']) or '?'} to {dmy(m['resigned_on']) or 'now'}" for m in directors)
        summary = f"{name} was a director of {company_name(company, number)}, but not on {dmy(on)} (in post {spans})."
    if len(people) > 1:
        verdict = "ambiguous" if verdict != "not_found" else verdict
        summary += f" The register has {len(people)} directors of this name with different dates of birth."
    own_filings = _filings(filings, name, number)
    return {
        "question": {
            "name": name,
            "company_number": number,
            "company": company_name(company, number),
            "date": on,
            "basis": basis,
            "basis_text": BASES.get(basis, basis),
        },
        "verdict": verdict,
        "summary": summary,
        "officers": matched,
        "filings": own_filings,
        "notice": notice,
        "overturn": overturn(name, number, day, directors, own_filings, filings, notice, basis, company),
        "sources": sources(number, notice),
    }


def company_name(company: dict[str, Any] | None, number: str) -> str:
    title = str((company or {}).get("company_name") or "").strip()
    return f"{title} ({number})" if title else f"company {number}"


def overturn(
    name: str,
    number: str,
    on: date,
    directors: list[dict[str, Any]],
    own: list[dict[str, Any]],
    filings: list[dict[str, Any]],
    notice: dict[str, Any] | None,
    basis: str,
    company: dict[str, Any] | None,
) -> list[str]:
    """The checks that could change the answer, most pressing first."""
    out: list[str] = []
    out += [
        f"The date is {' and '.join(m['near'])}: confirm the exact date, and which date matters "
        "(award decision, signature or publication), before relying on the answer."
        for m in directors
        if m["near"]
    ]
    if notice:
        dates = {k: v for k, v in (notice.get("dates") or {}).items() if v}
        others = [f"{BASES[k].removeprefix('the date ')} {dmy(v)}" for k, v in dates.items() if k != basis]
        if others:
            out.append(
                f"The notice gives other dates too ({'; '.join(others)}): check the answer holds for the "
                "one that matters."
            )
        numbers = {s["company_number"] for s in notice.get("suppliers") or [] if s.get("company_number")}
        if numbers and number not in numbers:
            out.append(
                f"The notice's supplier is company {', '.join(sorted(numbers))}, not {number}: make sure "
                "the right company is being checked (a parent, subsidiary or similarly named company?)."
            )
        if not numbers and notice.get("suppliers"):
            out.append(
                "The notice gives the supplier's name but no company number: confirm the name and address "
                "match this company."
            )
    for f in own:
        if f["what"] == "appointed" and (f["days_late"] or 0) > LATE_DAYS:
            out.append(
                f"The appointment ({f['type']}) was filed {f['days_late']} days after it took effect: until "
                f"{dmy(f['filed'])} the public register did not show it. Check what the parties knew at the time."
            )
        if f["what"] == "resigned" and (f["days_late"] or 0) > LATE_DAYS:
            out.append(
                f"The resignation ({f['type']}) was filed {f['days_late']} days after the date it gives "
                f"(filed {dmy(f['filed'])}): a date reported late, so check it against other records, such as "
                "board minutes, the accounts or the resignation letter."
            )
        filed, took = _day(f["filed"]), _day(f["effective"])
        if filed and took and took <= on < filed:
            out.append(
                f"On {dmy(on)} this {f['what']} had happened but was not yet on the public register "
                f"(filed {dmy(f['filed'])})."
            )
    corrections = [f for f in own if f["what"] == "correction"]
    if corrections:
        out.append(
            f"{len(corrections)} correction or second filing{'s' if len(corrections) > 1 else ''} "
            "(RP04 and similar) on the officers' record: read them, the dates may have been changed."
        )
    if not filings:
        out.append(
            "The officers' filings could not be read: open the filing history and read the appointment "
            "(AP01) and resignation (TM01) forms themselves."
        )
    if len({m["born"] for m in directors}) > 1:
        out.append(
            "Directors of this name with different dates of birth: they are different people. Match the "
            "date of birth, nationality and service address to the person you mean."
        )
    elif directors and not any(m["born"] for m in directors):
        out.append(
            "The register gives no date of birth to tell this person apart from others of the same name: "
            "match the service address and occupation too."
        )
    elif directors:
        out.append(
            f"Make sure this {name} is the person you mean: match the date of birth "
            f"({dmy(directors[0]['born'])}), nationality and service address."
        )
    status = str((company or {}).get("company_status") or "")
    if status and status != "active":
        out.append(f"The company is {status.replace('-', ' ')}: its records may be incomplete for the last period.")
    out.append(
        "The register lists appointed officers only: someone can run or control a company without being "
        "appointed (a shadow or de facto director). Check the persons with significant control and the "
        "company's own documents if that matters."
    )
    return out


def sources(number: str, notice: dict[str, Any] | None) -> list[dict[str, str]]:
    out = [
        {"title": "Companies House: officers (current and resigned)", "url": f"{CH_SITE}/company/{number}/officers"},
        {
            "title": "Companies House: filing history (officers)",
            "url": f"{CH_SITE}/company/{number}/filing-history?category=officers",
        },
    ]
    if notice:
        out.insert(0, {"title": f"Find a Tender notice {notice['id']}", "url": notice["url"]})
    return out


def as_note(result: dict[str, Any]) -> tuple[str, str]:
    """The result as a case note: a title and a body with the sources and the open checks."""
    q = result["question"]
    title = f"Director check: {q['name']}, {q['company']}, on {dmy(q['date'])}"[:300]
    lines = [result["summary"], "", f"Date checked: {dmy(q['date'])} ({q['basis_text']})."]
    if result.get("notice"):
        n = result["notice"]
        lines.append(f"Award notice: {n['title'] or n['id']} ({n['url']}), buyer {n['buyer'] or 'not given'}.")
    lines += [
        f"- {m['name']}, {m['role']}: appointed {dmy(m['appointed_on']) or '?'}, "
        f"{'resigned ' + dmy(m['resigned_on']) if m['resigned_on'] else 'in post'}"
        f"{', born ' + dmy(m['born']) if m['born'] else ''} ({m['url']})"
        for m in result["officers"]
    ]
    lines += [
        f"- {f['type']} {f['what']}: took effect {dmy(f['effective']) or '?'}, filed {dmy(f['filed']) or '?'} ({f['url']})"
        for f in result["filings"]
    ]
    lines += ["", "Checks that could overturn this:", *(f"- {x}" for x in result["overturn"]), "", "Sources:"]
    lines += [f"- {s['title']}: {s['url']}" for s in result["sources"]]
    return title, "\n".join(lines)[:5000]
