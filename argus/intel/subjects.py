"""Known details: start from everything already known about a person, and find what else is theirs.

An investigator rarely starts from nothing. They usually know a name, perhaps a username or two,
an email address from a message, a phone number, a profile link, the town the person lives in and
where they work. A **subject** holds all of that in one place, inside a case, and one run searches
from every piece of it at once:

* each known username (and its likely variants), email address, phone number, name and website
  is searched with the same sources as the matching playbook; a profile link is searched by its
  handle;
* every account, address and record found is a **candidate**, scored against what is known: the
  same name, the same photo, the same town or employer, a link to a known account or website, a
  known address shown on the profile. Contradictions (a different name, another town, a
  different year of birth) count against it, and are shown;
* candidates that match very well (80 or more) are searched in turn, up to the depth chosen;
  everything else waits for the investigator;
* the investigator **confirms** or **rejects** each candidate. A confirmed one becomes a known
  detail, so everything else is scored again against it (and it can be searched); a rejected one
  is never suggested again.

Scores are aids to judgement, never identifications: two people can share a name, a town and even
a photo. The date of birth is only used to rule matches out, and Argus refuses a subject whose
known year of birth makes them a child.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from itertools import pairwise
from typing import Any
from urllib.parse import urlsplit

from argus.core.graph import IntelligenceGraph
from argus.core.mail_providers import is_public_mail
from argus.core.models import Entity, EntityType
from argus.intel import scoring
from argus.intel.gazetteer import legacy_key, place_id, same_place
from argus.intel.identity import _link_grade, _profile_facts
from argus.intel.names import similarity
from argus.intel.profiles import GENERIC_HOSTS, _host, _norm_url, _urls, compare
from argus.intel.transliterate import script_of

PEOPLE_DATA_BASES = {
    "fraud": "Preventing or detecting fraud",
    "legal_claim": "Establishing, exercising or defending a legal claim",
    "due_diligence": "Regulated due diligence (KYC, anti-money laundering)",
    "debt_recovery": "Tracing a debtor",
    "safeguarding": "Safeguarding or protecting someone from harm",
    "consent": "The person has consented",
}
LISTS = ("names", "usernames", "emails", "phones", "profiles", "websites", "wallets")
# Background known about the person: used to score what is found, never searched on its own.
CONTEXT_LISTS = ("schools", "past_employers")
MAX_EACH = 20
MAX_SUGGESTIONS = 250  # pending suggestions kept (an export can bring many at once)
ADULT_AGE = 18
AUTO_FOLLOW = 80  # candidates this good are searched in turn
LIKELY, POSSIBLE = 70, 40
GRADE_POINTS = {"verified": 60, "strong": 45, "probable": 25, "possible": 10}
CANDIDATE_TYPES = {EntityType.SOCIAL_PROFILE: "profile", EntityType.USERNAME: "username", EntityType.EMAIL: "email",
                   EntityType.PHONE: "phone", EntityType.PERSON: "record", EntityType.URL: "page"}  # fmt: skip
PAGE_CATEGORIES = {"mention", "image_match"}  # pages about the person; not every address a website search lists

# What each kind of known detail is searched with: the same sources as the matching playbook.
SEARCHES: dict[str, dict[str, Any]] = {
    "username": {"type": EntityType.USERNAME, "modules": ("username_hunter", "github_hunter", "profile_enricher",
                                                          "git_identity", "code_hosts", "developer_footprint", "ownership_proofs", "wikidata_accounts", "web_mentions", "person_dorks",
                                                          "profile_history", "social_pages", "profile_viewer",
                                                          "profile_snippets", "archived_accounts", "person_documents", "site_trackers", "page_archive", "account_activity"), "depth": 1,
                 "variants": True},
    "email": {"type": EntityType.EMAIL, "modules": ("email_recon", "hibp", "pgp_keyserver", "username_hunter",
                                                    "github_hunter", "profile_enricher", "web_mentions",
                                                    "git_identity", "person_dorks", "page_archive",
                                                    "domain_registrations", "account_activity"), "depth": 2},
    "phone": {"type": EntityType.PHONE, "modules": ("phone_recon", "person_dorks"), "depth": 1},
    "name": {"type": EntityType.PERSON, "modules": ("companies_house", "offshore_leaks", "sanctions_screen",
                                                    "name_guesser", "public_records", "web_mentions", "person_dorks", "news_mentions", "social_pages",
                                                    "profile_history", "profile_viewer", "profile_snippets", "person_documents",
                                                    "gazette_insolvency", "court_records", "site_trackers", "page_archive",
                                                    "domain_registrations", "professional_registers", "account_activity",
                                                    "opencorporates", "france_registry", "sec_insiders", "political_donations",
                                                    "patents_trademarks", "aircraft_owners", "app_publishers", "podcasts", "people_data"), "depth": 1},
    "profile": {"type": EntityType.SOCIAL_PROFILE, "modules": ("profile_enricher", "ownership_proofs", "wikidata_accounts", "profile_history", "social_pages",
                                                               "profile_viewer", "profile_snippets", "account_activity"),
                "depth": 1},
    "website": {"type": EntityType.DOMAIN, "modules": ("whois_lookup", "site_crawler", "profile_enricher",
                                                       "infrastructure_pivot", "site_history", "ownership_proofs"), "depth": 1},
    "photo": {"type": EntityType.URL, "modules": ("reverse_image", "page_archive"), "depth": 1, "hints": {"image_search": True}},
    "wallet": {"type": EntityType.CRYPTO_WALLET, "modules": ("bitcoin_wallet", "evm_wallet"), "depth": 1},
}  # fmt: skip

HANDLE_HOSTS_SKIP = {
    "google.com",
    "t.co",
    "bit.ly",
    "goo.gl",
    "facebook.com",
    "linkedin.com",
}  # paths that are no handle
NOT_HANDLES = {
    "about",
    "contact",
    "blog",
    "home",
    "index",
    "index.html",
    "en",
    "posts",
    "p",
    "pages",
    "page",
    "me",
    "search",
    "watch",
    "share",
    "status",
    "photo",
    "photos",
    "video",
    "videos",
    "groups",
    "events",
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class KnownDetailsError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------- normalising what is known
def norm_phone(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return ("+" if value.strip().startswith("+") else "") + digits


def norm_username(value: str) -> str:
    return value.strip().lstrip("@").lower()


def key_of(kind: str, value: str) -> str:
    """One identifier, normalised, so the same thing found twice (or already known) is recognised."""
    value = value.strip()
    if kind in ("profile", "website"):
        value = _norm_url(value)
    elif kind == "phone":
        value = norm_phone(value).lstrip("+")
    elif kind == "username":
        value = norm_username(value)
    else:
        value = value.lower()
    return f"{kind}:{value}"


def candidate_id(key: str) -> str:
    return "c_" + hashlib.sha256(key.encode()).hexdigest()[:16]


def handle_from_url(url: str) -> str | None:
    """The handle in a profile link (github.com/jdoe, x.com/@jdoe), when it has one."""
    parts = urlsplit(url if "//" in url else f"https://{url}")
    host = (parts.hostname or "").lower().removeprefix("www.")
    segments = [s for s in parts.path.split("/") if s]
    if not segments or host in HANDLE_HOSTS_SKIP:
        return None
    if segments[0].lower() in ("u", "user", "users", "in", "people", "profile", "@") and len(segments) > 1:
        segments = segments[1:]
    handle = segments[0].lstrip("@")
    if handle.lower() in NOT_HANDLES:
        return None
    return handle if re.fullmatch(r"[A-Za-z0-9._-]{2,40}", handle) else None


def clean_known(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and tidy the known details; raises :class:`KnownDetailsError` with a readable reason."""
    out: dict[str, Any] = {name: [] for name in LISTS}
    for name in LISTS:
        values = data.get(name) or []
        if isinstance(values, str):
            values = [values]
        seen: set[str] = set()
        for raw in values:
            value = str(raw or "").strip()[:300]
            if not value:
                continue
            if name == "emails" and not EMAIL_RE.match(value):
                raise KnownDetailsError(f"{value!r} is not an email address")
            if name == "phones":
                if sum(c.isdigit() for c in value) < 7:
                    raise KnownDetailsError(f"{value!r} is not a phone number (include the country code)")
                value = norm_phone(value)
            if name == "usernames":
                value = value.lstrip("@")
                if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
                    raise KnownDetailsError(f"{value!r} is not a username")
            if name == "wallets":
                from argus.intel.crypto import classify as classify_wallet

                address = classify_wallet(value)
                if address is None:
                    raise KnownDetailsError(f"{value!r} is not a wallet address (or its checksum is wrong)")
                value = address.value
            if name in ("profiles", "websites"):
                if not _host(value) or "." not in _host(value):
                    raise KnownDetailsError(f"{value!r} is not a web address")
                if "//" not in value:
                    value = f"https://{value}"
            key = key_of(name[:-1], value)
            if key not in seen:
                seen.add(key)
                out[name].append(value)
        if len(out[name]) > MAX_EACH:
            raise KnownDetailsError(f"At most {MAX_EACH} {name}")
    for name in CONTEXT_LISTS:
        values = data.get(name) or []
        if isinstance(values, str):
            values = [values]
        tidy: list[str] = []
        for raw in values:
            value = " ".join(str(raw or "").split())[:200]
            if value and value.casefold() not in {v.casefold() for v in tidy}:
                tidy.append(value)
        if len(tidy) > MAX_EACH:
            raise KnownDetailsError(f"At most {MAX_EACH} {name.replace('_', ' ')}")
        out[name] = tidy
    for name in ("city", "employer"):
        out[name] = str(data.get(name) or "").strip()[:200]
    year = data.get("birth_year")
    if year in (None, ""):
        out["birth_year"] = None
    else:
        try:
            year = int(year)
        except (TypeError, ValueError):
            raise KnownDetailsError("The year of birth must be a year, e.g. 1984") from None
        this_year = _now().year
        if not 1900 <= year <= this_year:
            raise KnownDetailsError("The year of birth must be a year, e.g. 1984")
        if this_year - year < ADULT_AGE:
            raise KnownDetailsError("Argus is not used to research children: this person would be under 18")
        out["birth_year"] = year
    offset = str(data.get("utc_offset") or "").strip()
    if offset and not re.fullmatch(r"[+-](0\d|1[0-4]):(00|30|45)", offset):
        raise KnownDetailsError("The time zone must be a UTC offset such as +01:00 or -05:00")
    out["utc_offset"] = offset or None
    basis = str(data.get("people_data_basis") or "").strip()
    if basis and basis not in PEOPLE_DATA_BASES:
        raise KnownDetailsError("Choose a lawful basis from the list, or none")
    out["people_data_basis"] = basis or None
    out["photo_urls"] = [str(u) for u in (data.get("photo_urls") or []) if str(u).startswith("https://")
                         and len(str(u)) <= 2000][:5]  # fmt: skip
    out["photo_hash"] = data.get("photo_hash") if re.fullmatch(r"[0-9a-f]{16}", str(data.get("photo_hash") or "")) \
        else None  # fmt: skip
    return out


def known_keys(known: dict[str, Any]) -> set[str]:
    keys = set()
    for name in LISTS:
        kind = name[:-1]  # names -> name, profiles -> profile...
        keys |= {key_of(kind, v) for v in known.get(name) or []}
    for url in known.get("profiles") or []:
        handle = handle_from_url(url)
        if handle:
            keys.add(key_of("username", handle))
    return keys


def hints(known: dict[str, Any]) -> dict[str, Any]:
    """What modules can use from the known details: the year of birth, and the person's own domains
    (their websites, and the domains of their non-webmail addresses) to guess addresses at."""
    domains = [_host(u) for u in known.get("websites") or []]
    domains += [e.rsplit("@", 1)[-1].lower() for e in known.get("emails") or [] if "@" in e]
    own = [d for d in dict.fromkeys(domains) if d and not is_public_mail(d) and d not in GENERIC_HOSTS]
    out: dict[str, Any] = {"domains": own[:5]}
    for field in ("city", "employer"):
        if known.get(field):
            out[field] = str(known[field])
    for field in ("schools", "past_employers"):  # searched with the name, one at a time (person_dorks)
        if known.get(field):
            out[field] = [str(v) for v in known[field]][:5]
    handles = [*(known.get("usernames") or []), *(h for h in map(handle_from_url, known.get("profiles") or []) if h)]
    if handles:  # searched together with the name (person_dorks)
        out["usernames"] = list(dict.fromkeys(str(h) for h in handles))[:5]
    if known.get("birth_year"):
        out["birth_year"] = int(known["birth_year"])
    if known.get("people_data_basis") in PEOPLE_DATA_BASES:  # commercial people data only with a recorded basis
        out["people_data_basis"] = known["people_data_basis"]
    return out


def search_signature(kind: str, known: dict[str, Any], available: set[str] | None) -> str:
    """What a search of one detail depends on: the sources that can run for it here, and for a name or a
    username the other details searched with it (town, employer, schools). When any of these changes (a
    source is set up, a school is added, a new Argus adds a technique), the detail is searched again."""
    parts = sorted(m for m in SEARCHES[kind]["modules"] if available is None or m in available)
    if kind in ("name", "username"):
        parts += [str(known.get("city") or "").lower(), str(known.get("employer") or "").lower()]
        parts += sorted(str(v).lower() for v in [*(known.get("schools") or []), *(known.get("past_employers") or [])])
    if kind == "name" and known.get("people_data_basis") and (available is None or "people_data" in available):
        parts.append("people-data-basis")  # a basis recorded later: the name is searched again with it
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def done_key(search: dict[str, Any], known: dict[str, Any], available: set[str] | None) -> str:
    return f"{search['key']}#{search_signature(search['kind'], known, available)}"


def searched_keys(data: dict[str, Any]) -> set[str]:
    """The searches done, each with what it was done with (older records without it count as not done)."""
    return {k for k in data.get("searched") or [] if "#" in k}


def searches(known: dict[str, Any], searched: set[str], available: set[str] | None = None,
             guessed: set[str] | frozenset[str] = frozenset()) -> list[dict[str, Any]]:  # fmt: skip
    """What a run searches: every known identifier not searched before with the same sources and details
    (profile links by their handle). ``searched`` holds done keys (``key#signature``) and, within a run, the
    plain keys of the searches already queued. Usernames in ``guessed`` were accepted from a guess: their
    searches are marked, and what they find is graded *possible* (see :func:`mark_guessed`)."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(kind: str, value: str, origin: str) -> None:
        key = key_of(kind, value)
        search: dict[str, Any] = {"kind": kind, "value": value, "key": key, "origin": origin}
        if origin == "a guessed username":
            search["guessed"] = True
        done = done_key(search, known, available)
        if key in searched or done in searched or key in seen:
            return
        seen.add(key)
        out.append({**search, "done": done})

    for name in known.get("names") or []:
        add("name", name, "known")
    for value in known.get("usernames") or []:
        add("username", value, "a guessed username" if norm_username(value) in guessed else "known")
    for url in known.get("profiles") or []:
        add("profile", url, "known")
        handle = handle_from_url(url)
        if handle:
            add("username", handle, f"handle in {url}")
    for value in known.get("emails") or []:
        add("email", value, "known")
    for value in known.get("phones") or []:
        add("phone", value, "known")
    for url in known.get("photo_urls") or []:
        add("photo", url, "a confirmed profile picture")
    for url in known.get("websites") or []:
        host = _host(url)
        if host and host not in GENERIC_HOSTS:
            add("website", host, "known")
    for value in known.get("wallets") or []:
        add("wallet", value, "known")
    return out


# ---------------------------------------------------------------------------- candidates and their scores
def best_name(known: dict[str, Any], shown: str) -> str:
    """The known name most like ``shown`` (the first known name when nothing is shown)."""
    names = known.get("names") or []
    if not names:
        return ""
    if not shown:
        return str(names[0])
    script = script_of(shown)  # on a tie, the known name written the way the profile writes it
    return str(max(names, key=lambda n: (similarity(shown, str(n), kind="person"), script_of(str(n)) == script)))


def reference(known: dict[str, Any], shown: str = "") -> dict[str, Any]:
    """What is known, shaped as a profile, so it can be compared with each one found (``shown``: the name the
    profile shows, so it is compared with the most alike of the known names: a variant counts)."""
    return {"url": None, "avatar_hash": known.get("photo_hash"),
            "facts": {"display_name": best_name(known, shown), "location": known.get("city") or "",
                      "bio": known.get("employer") or "",
                      "links": [*(known.get("profiles") or []), *(known.get("websites") or [])]}}  # fmt: skip


def _born_year(value: Any) -> int | None:
    match = re.search(r"(19|20)\d\d", str(value or ""))
    return int(match.group(0)) if match else None


def _facts_text(facts: dict[str, Any]) -> str:
    parts = [str(facts.get(k) or "") for k in ("bio", "display_name", "public_email", "email", "website", "company")]
    parts += _urls(facts.get("links"))
    return " ".join(parts).lower()


def scoring_version() -> str:
    """ "v1" or "v2" (ARGUS_SCORING): which scoring the person search uses."""
    from argus.core.settings import get_settings

    return str(getattr(get_settings(), "scoring", "v1") or "v1")


def score(candidate: dict[str, Any], known: dict[str, Any], extra: list[str] | None = None,
          against: list[str] | None = None) -> dict[str, Any]:  # fmt: skip
    """How well a candidate fits what is known: a score from 0 to 100, a verdict, and the reasons.
    ``extra``: what it strongly shares with confirmed accounts (a picture, a link), counted as agreements;
    ``against``: what sets it apart from them (posting at other hours of the day), counted as conflicts."""
    facts = candidate.get("facts") or {}
    agree: list[str] = list(extra or [])
    conflict: list[str] = list(against or [])
    kind = candidate["kind"]
    if kind == "profile":
        result = compare(reference(known, str(facts.get("display_name") or "")), {"url": candidate["value"], "facts": facts,
                                            "avatar_hash": candidate.get("avatar_hash")})  # fmt: skip
        agree += result["agree"]
        conflict += result["conflict"]
    else:
        shown = str(facts.get("display_name") or (candidate["value"] if kind == "record" else ""))
        name = best_name(known, shown)
        if name and shown and similarity(shown, name, kind="person") >= 0.9:
            agree.append(f"the same name ({name})")
    if facts.get("same_picture"):
        agree.append("uses the same picture (reverse image search)")
    text = _facts_text(facts)
    city = str(known.get("city") or "").strip().lower()
    if kind != "profile" and len(city) >= 3 and re.search(r"\b" + re.escape(city) + r"\b", text):
        agree.append(f"mentions the known town ({known['city']})")
    # Compare whole identifiers within a single source field. Digits separated by
    # field boundaries (or by prose) cannot establish a phone-number match.
    emails: dict[str, tuple[str, str]] = {}
    phones: dict[str, tuple[str, str]] = {}
    for field in ("public_email", "email", "public_phone", "phone", "bio"):
        value = str(facts.get(field) or "")
        for token in CONTACT_EMAIL.finditer(value):
            emails.setdefault(token.group().casefold(), (field, token.group()))
        for token in PHONE_TOKEN.finditer(value):
            phones.setdefault(re.sub(r"\D", "", token.group()), (field, token.group()))
    contact_evidence = []
    for email in known.get("emails") or []:
        if match := emails.get(email.casefold()):
            agree.append(f"shows a known email address ({email})")
            contact_evidence.append({"field": match[0], "quote": match[1]})
    for phone in known.get("phones") or []:
        digits = re.sub(r"\D", "", phone)
        if len(digits) >= 8 and (match := phones.get(digits)):
            agree.append(f"shows a known phone number ({phone})")
            contact_evidence.append({"field": match[0], "quote": match[1]})
    employer = (known.get("employer") or "").strip().lower()
    if employer and len(employer) >= 3 and kind != "profile" and employer in text:
        agree.append(f"names the known employer ({known['employer']})")
    if kind == "profile" and employer and employer in str(facts.get("company") or "").lower():
        agree.append(f"names the known employer ({known['employer']})")
    background = " ".join([text, *(str(x) for x in facts.get("positions") or []),
                           *(str(x) for x in facts.get("education") or [])]).lower()  # fmt: skip
    for school in known.get("schools") or []:
        if len(school) >= 3 and re.search(r"\b" + re.escape(school.lower()) + r"\b", background):
            agree.append(f"names a known school ({school})")
            break
    for past in known.get("past_employers") or []:
        if len(past) >= 3 and re.search(r"\b" + re.escape(past.lower()) + r"\b", background):
            agree.append(f"names a known past employer ({past})")
            break
    names = known.get("names") or []
    archived = [n for n in facts.get("archived_names") or [] if str(n) != str(facts.get("display_name") or "")]
    old = next((k for k in names for n in archived if similarity(str(n), str(k), kind="person") >= 0.9), None)
    if old:
        agree.append(f"showed the same name in an archived copy ({old})")
    zone = (facts.get("timezone") or {}).get("usual_offset") if isinstance(facts.get("timezone"), dict) else None
    if known.get("utc_offset") and zone:
        apart = abs(_minutes(zone) - _minutes(known["utc_offset"]))
        if apart <= 60:
            agree.append(f"works in the same time zone (UTC{zone})")
        elif apart >= 180:
            conflict.append(f"works in UTC{zone}, not UTC{known['utc_offset']}")
    birth = known.get("birth_year")
    found_birth = _born_year(facts.get("born") or facts.get("birth_year"))
    if birth and found_birth:
        if abs(found_birth - birth) <= 1:
            agree.append(f"born about the same year ({found_birth})")
        else:
            conflict.append(f"born in {found_birth}, not {birth}")
    agree = list(dict.fromkeys(agree))
    points = GRADE_POINTS.get(candidate.get("grade") or "probable", 25)
    points += 20 * min(3, len(agree)) - 30 * len(conflict)
    caveats: list[str] = []
    age = record_age(facts) if kind == "record" else None
    if age:
        year, years = age
        points -= next(cost for at, cost in AGE_COSTS if years >= at)
        caveats.append(f"from {year} ({years} years ago): the town, employer and phone may have changed since")
    if scoring_version() == "v2":
        v2 = scoring.evaluate(agree, conflict, grade=candidate.get("grade"), record_years=age[1] if age else None)
        return {"score": v2["score"], "verdict": v2["verdict"], "probability": v2["probability"], "agree": agree,
                "conflict": conflict, "caveats": caveats, "contact_evidence": contact_evidence,
                "explain": v2["explain"]}  # fmt: skip
    points = max(0, min(100, points))
    if conflict and (not agree or points < POSSIBLE):
        verdict = "unlikely"
    elif points >= LIKELY:
        verdict = "likely"
    elif points >= POSSIBLE:
        verdict = "possible"
    else:
        verdict = "weak"
    return {
        "score": points,
        "verdict": verdict,
        "agree": agree,
        "conflict": conflict,
        "caveats": caveats,
        "contact_evidence": contact_evidence,
    }


# 1.200.0: a record's age. A register entry describes the person when it was made: a 2009 address or employer
# says less about who they are now. Records this many years old or more lose these points (not a conflict:
# people move and change jobs). A name does not age, so the record still counts for it.
AGE_COSTS = ((20, 20), (10, 10))  # (years, points)


def _this_year() -> int:
    return datetime.now(UTC).year


def record_age(facts: dict[str, Any]) -> tuple[int, int] | None:
    """(year, years ago) for a record 10 years old or more, from its date; None when newer or undated."""
    found = re.match(r"\s*(\d{4})", str(facts.get("date") or ""))
    if not found:
        return None
    year, now = int(found.group(1)), _this_year()
    if not 1900 <= year <= now:
        return None
    years = now - year
    return (year, years) if years >= AGE_COSTS[-1][0] else None


def _minutes(offset: str) -> int:
    sign = -1 if offset.startswith("-") else 1
    hours, _, minutes = offset.lstrip("+-").partition(":")
    return sign * (int(hours) * 60 + int(minutes or 0))


def _platform(entity: Entity, url: str) -> str:
    return str(entity.metadata.get("platform") or _host(url) or "")


def _someone_there(entity: Entity) -> bool:
    """An address known only because it has a PGP key at the same domain as one of theirs: a colleague's, or at
    gmail.com a complete stranger's. An address on the *same* key as theirs (``same_key``) is theirs."""
    md = entity.metadata or {}
    return (entity.type == EntityType.EMAIL and not md.get("same_key")
            and set(md.get("sources") or [entity.source_module]) == {"pgp_keyserver"})  # fmt: skip


def drop_unfounded(candidates: dict[str, dict[str, Any]]) -> int:
    """Take out what versions before 2.1.1 wrongly suggested: other people's addresses, found because they have a
    PGP key at the same email provider or domain, and the data breaches those addresses were in. Only findings
    nobody has decided on. An address on the same key as theirs is found again by "Search everything again"."""
    wrong = {cid: c for cid, c in candidates.items()
             if c.get("kind") == "email" and c.get("status") == "open" and c.get("source") == "pgp_keyserver"
             and not (c.get("facts") or {}).get("same_key")}  # fmt: skip
    addresses = {str(c.get("value")).lower() for c in wrong.values()}
    if addresses:
        wrong |= {cid: c for cid, c in candidates.items()
                  if c.get("status") == "open" and (c.get("facts") or {}).get("record") == "Data breach"
                  and str((c.get("facts") or {}).get("email")).lower() in addresses}  # fmt: skip
    for cid in wrong:
        del candidates[cid]
    return len(wrong)


def drop_generated_picture(candidates: dict[str, dict[str, Any]], picture: str) -> int:
    """Take out the open findings that rest only on a reverse image search of a picture the site generated
    itself (``picture``): everyone who never chose a photo has one like it."""
    wrong = [cid for cid, c in candidates.items()
             if c.get("status") == "open" and c.get("source") == "reverse_image"
             and {(f.get("kind"), f.get("value")) for f in c.get("found_from") or []} == {("photo", picture)}]  # fmt: skip
    for cid in wrong:
        del candidates[cid]
    return len(wrong)


def from_graph(graph: IntelligenceGraph, search: dict[str, Any], investigation_id: str) -> list[dict[str, Any]]:
    """The candidates one search found: accounts, addresses, numbers and register records."""
    out = []
    entities = {e.id: e for e in graph.get_all_entities()}
    linked_orgs: dict[str, list[str]] = {}
    officers: dict[str, list[str]] = {}  # organisation -> the people linked to it
    breached: dict[str, list[str]] = {}  # breach -> the addresses found in it
    strangers = {e.id for e in entities.values() if _someone_there(e)}
    for rel in graph.get_all_relations():
        a, b = entities.get(rel.source_id), entities.get(rel.target_id)
        if a and b and a.type == EntityType.EMAIL and b.type == EntityType.BREACH and a.id not in strangers:
            breached.setdefault(b.id, []).append(a.value)
        if a and b and a.type == EntityType.PERSON and b.type == EntityType.ORGANIZATION:
            linked_orgs.setdefault(a.id, []).append(b.value)
            officers.setdefault(b.value, []).append(a.value)
    co_officers = {pid: sorted({f"{name} ({org})" for org in orgs for name in officers.get(org, [])
                                if name != entities[pid].value}) for pid, orgs in linked_orgs.items()}  # fmt: skip
    for entity in entities.values():
        if entity.id in strangers:
            continue
        if entity.type == EntityType.BREACH:
            out += _breach_candidates(entity, breached.get(entity.id, []), search, investigation_id)
            continue
        if entity.type == EntityType.DOMAIN and (entity.metadata or {}).get("registration"):
            out.append(_domain_candidate(entity, search, investigation_id))
            continue
        kind = CANDIDATE_TYPES.get(entity.type)
        if kind is None:
            continue
        md = entity.metadata or {}
        if entity.type == EntityType.PERSON:
            out += _record_candidates(entity, search, investigation_id)
        if kind == "page" and md.get("category") not in PAGE_CATEGORIES:
            continue
        facts: dict[str, Any] = {}
        if kind == "profile":
            facts = {k: v for k, v in _profile_facts(entity).items() if isinstance(v, (str, int, float, list))}
            for field in ("public_email", "public_phone"):
                if md.get(field):
                    facts.setdefault(field, md[field])
        elif kind == "record":
            if not md.get("born") and entity.id not in linked_orgs:
                continue  # a bare name: nothing to weigh it by
            facts = {"born": md.get("born"), "company": ", ".join(linked_orgs.get(entity.id, [])[:5])}
        elif kind == "page":
            doc = md.get("document") or {}
            authors = [a for a in doc.get("authors") or [] if len(str(a).split()) >= 2]
            archive = md.get("archive") or {}
            facts = {"bio": " ".join(x for x in (str(md.get("snippet") or ""), " ".join(doc.get("emails") or []),
                                                 str(archive.get("description") or ""),
                                                 " ".join(archive.get("emails") or [])) if x),
                     "display_name": authors[0] if authors else "", "company": doc.get("company") or "",
                     "created": doc.get("created"), "links": [*(doc.get("links") or []), *(archive.get("links") or [])],
                     "title": doc.get("title") or archive.get("title")}  # fmt: skip
            if archive.get("archived"):
                facts["archive"] = {k: archive.get(k) for k in ("first_archived", "last_archived", "versions",
                                                                 "archive_url")}  # fmt: skip
        elif md.get("gravatar_name"):  # an address whose public profile shows a name
            facts = {"display_name": md["gravatar_name"]}
        if md.get("guessed"):
            facts["guessed"] = True
        if md.get("same_key"):
            facts["same_key"] = True
        if md.get("timezone"):
            facts["timezone"] = md["timezone"]
        if (md.get("activity") or {}).get("hours_utc"):
            facts["activity"] = md["activity"]  # the hours of the day it posts at
        if md.get("engines"):
            facts["engines"] = md["engines"]  # the search engines that found it
        if md.get("mention_kind") in ("news", "paste site", "professional register"):
            facts["mention_kind"] = md["mention_kind"]
        if md.get("same_picture"):
            facts["same_picture"] = True
        elif md.get("similar_picture"):
            facts["similar_picture"] = True  # shown, never counted as agreement
        trackers = (md.get("site_trackers") or {}).get("ids") or {}
        if trackers:
            facts["trackers"] = {"site": md["site_trackers"].get("site"), "ids": trackers}
        snaps = (md.get("history") or {}).get("snapshots") or {}
        if snaps:
            facts["name_history"] = [{"date": v.get("date"), "name": v.get("name")} for v in snaps.values()
                                     if isinstance(v, dict) and v.get("name")]  # fmt: skip
        channel = md.get("telegram_channel") or {}
        if channel:
            facts["channel"] = {"first_shown": channel.get("first_shown"), "last_post": channel.get("last_post"),
                                "subscribers": channel.get("subscribers"),
                                "post_hours_utc": channel.get("post_hours_utc") or {}}  # fmt: skip
            facts["mentions"] = channel.get("mentions") or []
        if md.get("coauthors"):
            facts["coauthors"] = md["coauthors"][:15]
        if kind == "record" and entity.id in linked_orgs:
            facts["co_officers"] = co_officers.get(entity.id, [])[:15]
        if md.get("archived"):
            facts["archived"] = md["archived"]
        history = md.get("history") or {}
        if history.get("names_shown"):
            facts["archived_names"] = history["names_shown"][:5]
        if history.get("first_archived"):
            facts["first_archived"] = history["first_archived"]
        value = entity.value
        out.append({
            "id": candidate_id(key_of(kind, value)), "key": key_of(kind, value), "kind": kind, "value": value,
            "label": entity.label or value, "platform": _platform(entity, value) if kind == "profile" else "",
            "url": value if kind in ("profile", "page") else None, "grade": _grade(entity, kind),
            "avatar_hash": md.get("avatar_hash"), "facts": _trim(facts), "source": entity.source_module,
            "found_from": [{"kind": search["kind"], "value": search["value"], "investigation_id": investigation_id}],
        })  # fmt: skip
    return out


def _grade(entity: Entity, kind: str) -> str:
    md = entity.metadata or {}
    if md.get("same_picture"):
        return "strong"  # the same picture: someone could have copied it, so not "verified"
    if md.get("similar_picture"):
        return "possible"  # only a similar picture: often someone else
    if kind == "page":
        return "possible"  # a page naming them: a namesake's as easily as theirs
    if md.get("archived") and entity.source_module == "archived_accounts":
        return "possible"  # a handle once used there: maybe by someone else
    return _link_grade(entity)


def _breach_candidates(entity: Entity, emails: list[str], search: dict[str, Any],
                       investigation_id: str) -> list[dict[str, Any]]:  # fmt: skip
    """A data breach that included an address: the address had an account on that service, in use by that date.
    One record per address, so each can be confirmed (or rejected, for an address that turns out not to be theirs).
    Only what Have I Been Pwned publishes about the breach: never anything leaked in it."""
    md = entity.metadata or {}
    title = str(entity.label or entity.value).removeprefix("Breach: ")
    when = str(md.get("breach_date") or "")[:10]
    exposed = ", ".join(str(c) for c in (md.get("data_classes") or [])[:12])
    out = []
    for email in emails[:5]:
        value = f"Data breach: {entity.value} ({email})"
        key = key_of("record", value)
        out.append({
            "id": candidate_id(key), "key": key, "kind": "record", "value": value,
            "label": f"Data breach: {title} with {email}", "platform": "",
            "url": f"https://haveibeenpwned.com/Breach/{entity.value}", "grade": "probable", "avatar_hash": None,
            "source": entity.source_module,
            "facts": _trim({"bio": f"{email} was in the {title} breach. Exposed: {exposed}.", "date": when,
                            "record": "Data breach", "email": email, "service": md.get("domain"),
                            "exposed": md.get("data_classes") or [], "verified": md.get("is_verified")}),
            "found_from": [{"kind": search["kind"], "value": search["value"], "investigation_id": investigation_id}],
        })  # fmt: skip
    return out


def _domain_candidate(entity: Entity, search: dict[str, Any], investigation_id: str) -> dict[str, Any]:
    """A domain registered with a known email address or the person's name (WHOIS history): a record to check.
    Its website is in the facts, so confirming it offers the website to search."""
    reg = (entity.metadata or {}).get("registration") or {}
    shown = reg.get("registrant") or {}
    by_email = reg.get("found_by") == "email"
    years = " to ".join(dict.fromkeys(x[:4] for x in (reg.get("created"), reg.get("expires")) if x))
    value = f"Domain registration: {entity.value}"
    key = key_of("record", value)
    who = ", ".join(shown[k] for k in ("name", "organisation", "town", "region", "country") if shown.get(k))
    bio = (f"{entity.value} was registered {'with ' + reg.get('searched', '') if by_email else 'in the name of ' + (shown.get('name') or reg.get('searched', ''))}"
           f"{f' ({years})' if years else ''}. Registrant: {who or 'hidden'}."
           f"{' Email: ' + shown['email'] + '.' if shown.get('email') else ''}"
           f"{' Phone: ' + shown['phone'] + '.' if shown.get('phone') else ''}")  # fmt: skip
    return {
        "id": candidate_id(key), "key": key, "kind": "record", "value": value,
        "label": f"Registered {entity.value}{f' ({years})' if years else ''}", "platform": "",
        "url": f"https://{entity.value}", "grade": "strong" if by_email else "possible", "avatar_hash": None,
        "source": entity.source_module,
        "facts": _trim({"bio": bio, "display_name": shown.get("name") or "", "company": shown.get("organisation") or "",
                        "location": ", ".join(shown[k] for k in ("town", "country") if shown.get(k)),
                        "public_email": shown.get("email") or "", "public_phone": shown.get("phone") or "",
                        "website": f"https://{entity.value}", "date": reg.get("created") or "",
                        "record": "Domain registration", "registrar": reg.get("registrar") or "",
                        "registered": {k: reg.get(k) for k in ("created", "updated", "expires", "found_by")}}),
        "found_from": [{"kind": search["kind"], "value": search["value"], "investigation_id": investigation_id}],
    }  # fmt: skip


def mark_guessed(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What a guessed username found: at most *possible* (unless an account proves itself), marked as guessed."""
    for cand in found:
        if cand.get("grade") != "verified":
            cand["grade"] = "possible"
        cand.setdefault("facts", {})["guessed"] = True
    return found


MAX_RECORDS = 40


def fair_share(items: list[tuple[str, Any]], *, total: int) -> list[tuple[str, Any]]:
    """Up to ``total`` items taken in turns, one from each source (label) per round, kept in their order.
    One register with many entries (a prolific inventor) never pushes another register out of the list."""
    by_label: dict[str, list[int]] = {}
    for i, (label, _item) in enumerate(items):
        by_label.setdefault(label, []).append(i)
    keep: list[int] = []
    depth = 0
    while len(keep) < total and any(len(ix) > depth for ix in by_label.values()):
        for ix in by_label.values():
            if depth < len(ix) and len(keep) < total:
                keep.append(ix[depth])
        depth += 1
    return [items[i] for i in sorted(keep)]


RECORD_LISTS = (  # (the person's metadata list, the label when a record gives none, the module that fills it)
    ("insolvency_notices", "Insolvency notice", "gazette_insolvency"),
    ("court_cases", "Court case", "court_records"),
    ("professional_records", "Professional register", "professional_registers"),
    ("donations", "Political donation", "political_donations"),
    ("patents", "Patents", "patents_trademarks"),
    ("aircraft", "Aircraft", "aircraft_owners"),
    ("apps", "App developer", "app_publishers"),
    ("podcasts", "Podcast", "podcasts"),
    ("people_data", "People data", "people_data"),
)


def _record_candidates(entity: Entity, search: dict[str, Any], investigation_id: str) -> list[dict[str, Any]]:
    """Insolvency notices, court cases and register entries in the person's name: each a record to check."""
    md = entity.metadata or {}
    items: list[tuple[str, Any]] = []
    sources: dict[int, str] = {}
    for field, fallback, module in RECORD_LISTS:
        for r in md.get(field) or []:
            if not isinstance(r, dict):
                continue
            label = fallback if field in ("insolvency_notices", "court_cases") else str(r.get("register") or fallback)
            sources[id(r)] = module
            items.append((label, r))
    out = []
    for label, item in fair_share(items, total=MAX_RECORDS):
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        about = str(item.get("about") or item.get("name") or item.get("case_name") or item.get("caption") or "")
        when = str(item.get("date") or item.get("filed") or item.get("date_filed") or "")[:10]
        value = url or f"{label}: {about} {when}".strip()
        key = key_of("record", value)
        out.append({
            "id": candidate_id(key), "key": key, "kind": "record", "value": value,
            "label": f"{label}: {about[:120]}{f' ({when})' if when else ''}", "platform": "",
            "url": url or None, "grade": "possible", "avatar_hash": None,
            "source": sources.get(id(item)) or entity.source_module,
            "facts": _trim({"display_name": entity.value, "bio": f"{about} {item.get('summary') or ''}".strip(),
                            "date": when, "record": label,
                            "court": item.get("court"), "type": item.get("type"),
                            "location": ", ".join(x for x in (item.get("town"), item.get("state")) if x),
                            "public_phone": item.get("phone"), "company": item.get("employer")}),
            "found_from": [{"kind": search["kind"], "value": search["value"], "investigation_id": investigation_id}],
        })  # fmt: skip
    return out


def _trim(facts: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in facts.items():
        if v in (None, "", []):
            continue
        out[k] = v[:20] if isinstance(v, list) else (v[:1000] if isinstance(v, str) else v)
    return out


def record_observation(current: dict[str, Any], incoming: dict[str, Any], observed_at: str | None) -> None:
    """Keep bounded source observations for review. Rediscovery adds no scoring weight."""
    fields = ("display_name", "company", "location", "born")
    facts = {k: v[:300] for k in fields if isinstance(v := incoming["facts"].get(k), str) and v}
    if not facts:
        return
    observation = {"facts": facts, "collector": incoming.get("source"), "url": incoming.get("url")}
    history = current.setdefault("observations", [])
    if any(all(entry.get(k) == v for k, v in observation.items()) for entry in history):
        return
    history.append({**observation, "observed_at": observed_at})
    if len(history) > 24:
        del history[1]  # retain the baseline and most recent changes
        current["observations_truncated"] = True


def merge(existing: dict[str, dict[str, Any]], found: list[dict[str, Any]], *, skip: set[str],
          known: dict[str, Any]) -> list[dict[str, Any]]:  # fmt: skip
    """Add newly found candidates to ``existing`` (by id), merging duplicates; returns those that are new."""
    new = []
    for cand in found:
        if cand["key"] in skip:
            continue
        current = existing.get(cand["id"])
        if current is None:
            cand.update(status="open", first_seen=_now().isoformat())
            record_observation(cand, cand, cand["first_seen"])
            existing[cand["id"]] = cand
            new.append(cand)
        else:
            if "observations" not in current:
                record_observation(current, current, None)  # legacy aggregate has no field-level observation date
            record_observation(current, cand, _now().isoformat())
            current["found_from"] = (current.get("found_from") or []) + [
                f for f in cand["found_from"] if f not in (current.get("found_from") or [])][:10]  # fmt: skip
            for k, v in cand["facts"].items():
                current.setdefault("facts", {}).setdefault(k, v)
            current["avatar_hash"] = current.get("avatar_hash") or cand.get("avatar_hash")
            if GRADE_POINTS.get(cand["grade"], 0) > GRADE_POINTS.get(current.get("grade") or "", 0):
                current["grade"] = cand["grade"]
    rescore(existing, known)
    return new


def scoring_stale(candidates: dict[str, dict[str, Any]]) -> bool:
    """Whether an open candidate was scored by the other scoring version (v2 leaves an ``explain``), or under v2
    with another calibration than the workspace's now (1.226.0; set with :func:`argus.intel.scoring.calibrated`)."""
    from argus.intel.scoring import current_calibration

    v2 = scoring_version() == "v2"
    cal = current_calibration()
    now = cal.id if cal is not None else None

    def stale(c: dict[str, Any]) -> bool:
        if ("explain" in c) != v2:
            return True
        return v2 and ((c.get("explain") or {}).get("calibration") or {}).get("id") != now

    return any(c.get("status") == "open" and stale(c) for c in candidates.values())


def breach_reasons(cand: dict[str, Any]) -> list[str]:
    """The breached password it shares with a known account (found by the breach check), kept across rescoring."""
    shared = cand.get("breach_reuse") or []
    return [f"reuses a breached password with a known account ({shared[0]})"] if shared else []


def rescore(candidates: dict[str, dict[str, Any]], known: dict[str, Any]) -> None:
    shared = cluster_reasons({"candidates": candidates})
    same_hours, other_hours = activity_reasons(candidates)
    registers = record_reasons(candidates)
    for cand in candidates.values():
        if cand.get("status") == "open":
            extra = [*shared.get(cand["id"], []), *same_hours.get(cand["id"], []), *registers.get(cand["id"], []),
                     *breach_reasons(cand)]  # fmt: skip
            cand.pop("explain", None)  # a v2 explanation goes when scoring is switched back to v1
            cand.pop("probability", None)
            cand.update(score(cand, known, extra=extra, against=other_hours.get(cand["id"])))


COMPANY_SUFFIX = re.compile(r"\b(?:inc|incorporated|llc|llp|ltd|limited|corp|corporation|co|company|plc|gmbh|lp)\b")
BROKER_RECORD = "Commercial people data"  # compiled from registers like these: never an independent second source


def _record_place(facts: dict[str, Any]) -> str:
    """The town a record gives: its GeoNames place when resolved (1.219.0), else "akron, oh" from its town and
    state as written; "" unless it gives both (a town alone is too common)."""
    return place_id(facts) or legacy_key(str(facts.get("location") or ""))


def _record_company(facts: dict[str, Any]) -> str:
    name = COMPANY_SUFFIX.sub(" ", re.sub(r"[^\w\s]", " ", str(facts.get("company") or "").lower()))
    name = " ".join(name.split())
    return name if len(name) >= 3 else ""


def _record_phone(facts: dict[str, Any]) -> str:
    digits = re.sub(r"\D", "", str(facts.get("public_phone") or ""))
    return digits[-10:] if len(digits) >= 8 else ""


def record_reasons(candidates: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    """For each open record: the town (with its state), employer or phone that a record from another, independent
    source also gives. Records from the same source (one register's entries, or one module's registers, which can
    share their data) never back each other up, and a data broker's record never backs up anything: brokers
    compile the very registers it would be checked against. A broker's record can be backed up by a register."""
    records = [c for c in candidates.values() if c.get("kind") == "record" and c.get("status") in ("open", "confirmed")]
    records.sort(key=lambda c: c.get("status") != "confirmed")  # a confirmed record is the better reason
    out: dict[str, list[str]] = {}
    for cand in records:
        if cand.get("status") != "open":
            continue
        facts = cand.get("facts") or {}
        reasons = []
        for what, read in (("town", _record_place), ("employer", _record_company), ("phone number", _record_phone)):
            value = read(facts)
            if not value:
                continue
            for other in records:
                theirs = other.get("facts") or {}
                if (
                    other is cand
                    or other.get("source") == cand.get("source")
                    or str(theirs.get("record") or "").startswith(BROKER_RECORD)
                    or not (same_place(facts, theirs) if what == "town" else read(theirs) == value)
                ):
                    continue  # fmt: skip
                shown = {"town": theirs.get("location"), "employer": theirs.get("company"),
                         "phone number": theirs.get("public_phone")}[what]  # fmt: skip
                who = "a confirmed record" if other.get("status") == "confirmed" else "another register"
                year = re.match(r"\d{4}", str(theirs.get("date") or ""))
                dated = f", {year.group()}" if year else ""
                reasons.append(f"{who} gives the same {what} ({shown}: {theirs.get('record') or 'a record'}{dated})")
                break
        if reasons:
            out[cand["id"]] = reasons
    return out


def confirmed_hours(candidates: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The hours of the day the confirmed accounts post at, together (their own posts and channels)."""
    from argus.intel.activity_hours import combine

    found = []
    for c in candidates.values():
        if c.get("status") != "confirmed":
            continue
        facts = c.get("facts") or {}
        if (facts.get("activity") or {}).get("hours_utc"):
            found.append(facts["activity"])
        channel_hours = (facts.get("channel") or {}).get("post_hours_utc") or {}
        if channel_hours:
            found.append({"hours_utc": channel_hours})
    return combine(found)


def activity_reasons(candidates: dict[str, dict[str, Any]]) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """For each open account with enough posts: whether it keeps the confirmed accounts' hours of the day.
    The same hours count for it; hours far apart (the centre of its day 6 hours or more from theirs) against it."""
    from argus.intel.activity_hours import ALIKE, UNALIKE, alike, hours_apart

    theirs = confirmed_hours(candidates)
    same: dict[str, list[str]] = {}
    other: dict[str, list[str]] = {}
    if theirs is None:
        return same, other
    for cand in candidates.values():
        mine = (cand.get("facts") or {}).get("activity") or {}
        if cand.get("status") != "open" or not mine.get("hours_utc"):
            continue
        how = alike(mine, theirs)
        if how is None:
            continue
        if how >= ALIKE:
            same[cand["id"]] = [
                f"posts at the same hours of the day as the confirmed accounts ({int(how * 100)}% alike)"
            ]
        elif how <= UNALIKE and hours_apart(mine, theirs) >= 6:
            other[cand["id"]] = [f"posts at other hours of the day, about {round(hours_apart(mine, theirs))} hours "
                                 f"from the confirmed accounts (busiest {mine['busiest_utc'][0]:02d}:00 UTC, theirs "
                                 f"{theirs['busiest_utc'][0]:02d}:00 UTC)"]  # fmt: skip
    return same, other


def follow_up(cand: dict[str, Any]) -> dict[str, Any] | None:
    """The search a candidate leads to, if it is searchable (an account by its handle)."""
    if cand["kind"] in ("username", "email", "phone"):
        return {"kind": cand["kind"], "value": cand["value"], "key": key_of(cand["kind"], cand["value"]),
                "origin": f"found: {cand['label']}"}  # fmt: skip
    if cand["kind"] == "profile":
        handle = handle_from_url(cand["value"])
        if handle:
            return {"kind": "username", "value": handle, "key": key_of("username", handle),
                    "origin": f"handle in {cand['value']}"}  # fmt: skip
    return None


def add_to_known(known: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    """A confirmed candidate becomes a known detail."""
    field = {"profile": "profiles", "username": "usernames", "email": "emails", "phone": "phones"}.get(cand["kind"])
    known = {**known}
    if field:
        values = list(known.get(field) or [])
        if key_of(field[:-1], cand["value"]) not in {key_of(field[:-1], v) for v in values}:
            values.append(cand["value"])
        known[field] = values[:MAX_EACH]
    if cand["kind"] == "record" and not known.get("birth_year"):
        known["birth_year"] = _born_year((cand.get("facts") or {}).get("born"))
    zone = (cand.get("facts") or {}).get("timezone")
    if isinstance(zone, dict) and zone.get("usual_offset") and not known.get("utc_offset"):
        known["utc_offset"] = zone["usual_offset"]
    picture = (cand.get("facts") or {}).get("avatar_url")
    if cand["kind"] == "profile" and isinstance(picture, str) and picture.startswith("https://"):
        known["photo_urls"] = list(dict.fromkeys([*(known.get("photo_urls") or []), picture]))[:5]
    if cand["kind"] == "profile" and not known.get("photo_hash") and cand.get("avatar_hash"):
        known["photo_hash"] = cand["avatar_hash"]
    return known


CASE_ITEM_TYPES = {"profile": "account", "username": "username", "email": "email", "phone": "phone",
                   "record": "document", "page": "document"}  # fmt: skip


# ---------------------------------------------------------------------------- learning from confirmed accounts
CONTACT_EMAIL = re.compile(r"[\w.!#$%&'*+/=?^_`{|}~-]+@[\w-]+(?:\.[\w-]+)+")
PHONE_TOKEN = re.compile(r"(?<![\w+])\+?\d(?:[\d ().-]*\d)?(?!\w)")
BIO_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
BIO_URL = re.compile(r"\b(?:https?://|www\.)[^\s<>\"')|]+", re.I)
BIO_SOCIAL = re.compile(
    r"(?<![\w./])(?:(?:www|m)\.)?(?:tiktok\.com|instagram\.com|x\.com|twitter\.com|facebook\.com|t\.me|"
    r"snapchat\.com|youtube\.com|threads\.net|linkedin\.com|pinterest\.com)/[^\s<>\"')|,]+",
    re.I,
)
SUGGESTION_LABELS = {"names": "Name", "city": "Town or city", "employer": "Employer", "websites": "Website",
                     "profiles": "Account", "emails": "Email address", "phones": "Phone number",
                     "usernames": "Username", "schools": "School or university",
                     "past_employers": "Past employer", "wallets": "Wallet"}  # fmt: skip
LEARNED_LABELS = {**SUGGESTION_LABELS, "photo_urls": "Profile picture", "utc_offset": "Usual time zone",
                  "birth_year": "Year of birth"}  # fmt: skip


def _known_has(known: dict[str, Any], field: str, value: str) -> bool:
    """Whether ``value`` is already among the known details in ``field``."""
    value = str(value or "").strip()
    if field in LISTS:
        return key_of(field[:-1], value) in {key_of(field[:-1], v) for v in known.get(field) or []}
    if field in CONTEXT_LISTS or field == "photo_urls":
        return value.casefold() in {str(v).casefold() for v in known.get(field) or []}
    return bool(value) and str(known.get(field) or "").strip().casefold() == value.casefold()


def _suggestion(cand: dict[str, Any], field: str, value: str, why: str, via: str = "rules") -> dict[str, Any]:
    sid = "s_" + hashlib.sha256(f"{cand['id']}|{field}|{value.lower()}".encode()).hexdigest()[:12]
    return {"id": sid, "field": field, "label": SUGGESTION_LABELS[field], "value": value, "why": why, "via": via,
            "from": cand.get("label") or cand["value"], "candidate": cand["id"], "status": "pending"}  # fmt: skip


def _usable(field: str, value: str) -> bool:
    """Whether the value would be accepted as a known detail (a real email, phone, web address...)."""
    try:
        clean_known({field: [value] if field in LISTS or field in CONTEXT_LISTS else value})
    except KnownDetailsError:
        return False
    return True


def _real_name(name: str) -> bool:
    words = name.split()
    return 2 <= len(words) <= 5 and not any(c.isdigit() for c in name) and len(name) <= 80


def suggestions(cand: dict[str, Any], known: dict[str, Any]) -> list[dict[str, Any]]:
    """What a confirmed account shows about the person that is not known yet, for the investigator to
    tick: another name, the town, the employer, websites and other accounts it links to, and contact
    details it shows publicly. Suggestions only: a bio can mention a friend's account or an old job."""
    from argus.modules.identity.web_mentions import social_profile

    facts = cand.get("facts") or {}
    have = known_keys(known)
    names = known.get("names") or []
    out: list[dict[str, Any]] = []

    def add(field: str, value: Any, why: str) -> None:
        value = str(value or "").strip()
        if not value or len(value) > 300:
            return
        if field in LISTS and key_of(field[:-1], value) in have:
            return
        if field in CONTEXT_LISTS and _known_has(known, field, value):
            return
        if any(s["field"] == field and s["value"].lower() == value.lower() for s in out):
            return
        out.append(_suggestion(cand, field, value, why))

    shown = str(facts.get("display_name") or "").strip()

    def plain(n: str) -> str:
        return re.sub(r"[^a-z]", "", n.lower())

    if shown and _real_name(shown) and plain(shown) not in {plain(n) for n in names}:
        add("names", shown, "the name the account shows")
    if facts.get("location") and not known.get("city"):
        add("city", str(facts["location"]).split(",")[0], "where the account says they are")
    if facts.get("company") and not known.get("employer"):
        add(
            "employer",
            str(facts["company"]).split(",")[0],
            "a company the register record links them to"
            if cand.get("kind") == "record"
            else "the employer the account shows",
        )
    text = " ".join(str(facts.get(k) or "") for k in ("bio", "public_email", "email", "website"))
    links = [str(u) for u in _urls(facts.get("links"))] + [str(facts.get("website") or "")]
    bio = str(facts.get("bio") or "")
    links += [
        u if u.lower().startswith("http") else f"https://{u}" for u in BIO_URL.findall(bio) + BIO_SOCIAL.findall(bio)
    ]
    own = _norm_url(cand["value"]) if cand.get("kind") == "profile" else ""
    for link in links:
        link = link.strip().rstrip(".,;")
        if not link or (own and _norm_url(link) == own):
            continue
        found = social_profile(link if "//" in link else f"https://{link}")
        if found:
            add("profiles", found[1], f"linked from the account ({found[0]})")
        elif _host(link) and _host(link) not in GENERIC_HOSTS and "." in _host(link):
            add("websites", link if "//" in link else f"https://{link}", "the website the account links to")
    for address in BIO_EMAIL.findall(text):
        add("emails", address.lower(), "an address the account shows publicly")
    for field in ("public_phone", "phone"):
        if facts.get(field) and sum(c.isdigit() for c in str(facts[field])) >= 7:
            add("phones", norm_phone(str(facts[field])), "a number the account shows publicly")
    current = {c.strip().casefold() for c in str(facts.get("company") or "").split(",") if c.strip()}
    current.add(str(known.get("employer") or "").strip().casefold())
    for position in facts.get("positions") or []:
        _, sep, org = str(position).rpartition(" at ")
        org = org.strip()
        if sep and len(org) >= 2 and org.casefold() not in current:
            add("past_employers", org, f"a job the account lists ({str(position).strip()[:120]})")
    for school in facts.get("education") or []:
        add("schools", str(school).strip()[:200], "a school or university the account lists")
    return out[:16]


def from_known_accounts(data: dict[str, Any], found: list[dict[str, Any]]) -> int:
    """What the person's own accounts (the profiles given as known details) show, as suggestions to tick, like a
    confirmed account's. A search returns those profiles too; they aren't candidates (they're already known), but
    their town, employer, schools and links are worth learning. Returns how many suggestions were added."""
    known = data.get("known") or {}
    own = {key_of("profile", url) for url in known.get("profiles") or []}
    dismissed = set(data.get("dismissed_suggestions") or [])
    pending = {x["id"] for x in data.get("suggestions") or []}
    added: list[dict[str, Any]] = []
    for cand in found:
        if cand.get("kind") != "profile" or cand.get("key") not in own or not cand.get("facts"):
            continue
        for s in suggestions(cand, known):
            if s["id"] not in dismissed and s["id"] not in pending:
                s["why"] = f"{s['why']} (your known account)"
                pending.add(s["id"])
                added.append(s)
    if added:
        data["suggestions"] = [*(data.get("suggestions") or []), *added][-MAX_SUGGESTIONS:]
    return len(added)


def accept_suggestions(known: dict[str, Any], picked: list[dict[str, Any]]) -> dict[str, Any]:
    """Add the ticked suggestions to the known details (lists extended, empty fields filled)."""
    data = {**known}
    for s in picked:
        field = s["field"]
        if field in LISTS or field in CONTEXT_LISTS:
            data[field] = [*(data.get(field) or []), s["value"]]
        elif not data.get(field):
            data[field] = s["value"]
    return clean_known(data)


# Searched by themselves when "search what is found on what I confirm" is on: leads that identify the person.
# Town, employer, schools, names and websites stay suggestions: background, or (a website) visited when searched.
AUTO_FIELDS = ("emails", "phones", "usernames", "profiles")
MAX_AUTO = 5  # per confirmation: a page naming more is more likely naming other people too


def auto_pick(new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The suggestions to add and search by themselves, marked as added automatically."""
    picked = sorted((x for x in new if x["field"] in AUTO_FIELDS), key=lambda x: AUTO_FIELDS.index(x["field"]))
    return [{**x, "via": "auto", "why": f"{x['why']} (added automatically)"} for x in picked[:MAX_AUTO]]


# ---------------------------------------------------------------------------- what Argus learned, and from where
LEARN_FIELDS = {"name": "names", "city": "city", "employer": "employer", "past_employer": "past_employers",
                "school": "schools", "website": "websites", "account": "profiles", "username": "usernames",
                "email": "emails", "phone": "phones"}  # fmt: skip
MAX_LEARNED = 200


def learned_entry(s: dict[str, Any], *, by: str, at: str) -> dict[str, Any]:
    """A record of one detail added from a confirmed account: what, from which account, why, and who."""
    return {"id": s.get("id") or "l_" + hashlib.sha256(f"{s['candidate']}|{s['field']}|{s['value']}".encode())
            .hexdigest()[:12], "field": s["field"], "label": LEARNED_LABELS.get(s["field"], s["field"]),
            "value": str(s["value"]), "from": s.get("from") or "", "candidate": s.get("candidate"),
            "why": s.get("why") or "", "via": s.get("via") or "rules", "by": by, "at": at,
            **({"photo_hash": s["photo_hash"]} if s.get("photo_hash") else {})}  # fmt: skip


def confirm_learned(before: dict[str, Any], after: dict[str, Any], cand: dict[str, Any]) -> list[dict[str, Any]]:
    """What confirming an account filled in by itself (its picture, time zone, year of birth), as entries
    for :func:`learned_entry`. The account itself is recorded with the confirmation, not here."""
    out: list[dict[str, Any]] = []
    base = {"from": cand.get("label") or cand["value"], "candidate": cand["id"], "via": "confirm"}
    for url in after.get("photo_urls") or []:
        if url not in (before.get("photo_urls") or []):
            hashed = after.get("photo_hash") if after.get("photo_hash") != before.get("photo_hash") else None
            out.append({**base, "field": "photo_urls", "value": url, "photo_hash": hashed,
                        "why": "the profile picture, searched by reverse image search and compared with others"})  # fmt: skip
    if after.get("utc_offset") and not before.get("utc_offset"):
        out.append({**base, "field": "utc_offset", "value": after["utc_offset"],
                    "why": "the time of day the account is usually active"})  # fmt: skip
    if after.get("birth_year") and not before.get("birth_year"):
        out.append({**base, "field": "birth_year", "value": str(after["birth_year"]),
                    "why": "the date of birth on the record, used only to rule matches out"})  # fmt: skip
    return out


def record_learned(data: dict[str, Any], picked: list[dict[str, Any]], *, by: str, at: str) -> None:
    entries = [learned_entry(s, by=by, at=at) for s in picked]
    have = {e["id"] for e in entries}
    data["learned"] = [*(e for e in data.get("learned") or [] if e["id"] not in have), *entries][-MAX_LEARNED:]


def prune_learned(data: dict[str, Any]) -> None:
    """Drop entries for details no longer known (the investigator removed them by hand)."""
    known = data.get("known") or {}
    data["learned"] = [e for e in data.get("learned") or [] if _known_has(known, e["field"], e["value"])]


def withdraw_learned(data: dict[str, Any], candidate: dict[str, Any]) -> None:
    """Retire only details introduced by this decision and lacking another recorded source."""
    entries = data.get("learned") or []
    retiring = [e for e in entries if e["candidate"] == candidate["id"]]
    retained = [e for e in entries if e["candidate"] != candidate["id"]]
    field = candidate.pop("introduced_field", None)
    if field:
        retiring.append({"field": field, "value": candidate["value"]})
    alternatives = [
        (c, add_to_known({}, c))
        for c in data["candidates"].values()
        if c["id"] != candidate["id"] and c.get("status") == "confirmed"  # earlier confirmations count too
    ]
    remove = []
    for entry in retiring:
        field, value = entry["field"], entry["value"]
        if any(e["field"] == field and str(e["value"]).casefold() == str(value).casefold() for e in retained):
            continue
        for other, details in alternatives:
            if _known_has(details, field, value):
                retained.append(
                    learned_entry(
                        {
                            "field": field,
                            "value": value,
                            "candidate": other["id"],
                            "from": other["label"],
                            "why": "Also supported by this confirmed finding",
                            "via": "confirm",
                        },
                        by=other["decided_by"],
                        at=other["decided_at"],
                    )
                )
                break
        else:
            remove.append(entry)
    data["known"] = forget(data["known"], remove)
    data["learned"] = retained
    data["suggestions"] = [s for s in data.get("suggestions") or [] if s.get("candidate") != candidate["id"]]


def forget(known: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Take learned details back out of the known details."""
    data = {**known}
    for e in entries:
        field, value = e["field"], str(e["value"])
        if field in LISTS:
            data[field] = [v for v in data.get(field) or [] if key_of(field[:-1], v) != key_of(field[:-1], value)]
        elif field in CONTEXT_LISTS or field == "photo_urls":
            data[field] = [v for v in data.get(field) or [] if str(v).casefold() != value.casefold()]
            if field == "photo_urls" and e.get("photo_hash") and data.get("photo_hash") == e["photo_hash"]:
                data["photo_hash"] = None
        elif str(data.get(field) or "").casefold() == value.casefold():
            data[field] = None if field in ("birth_year", "utc_offset") else ""
    return clean_known(data)


def learn_material(cand: dict[str, Any]) -> str:
    """What one confirmed account shows, as text for Claude to read (and the quotes to be checked against)."""
    facts = cand.get("facts") or {}
    lines = [f"ACCOUNT: {cand.get('label') or cand['value']}"]
    if cand.get("url"):
        lines.append(f"ADDRESS: {cand['url']}")
    for key, label in (("display_name", "NAME SHOWN"), ("bio", "BIO"), ("location", "LOCATION"),
                       ("company", "WORKS AT"), ("website", "WEBSITE"), ("public_email", "EMAIL SHOWN"),
                       ("public_phone", "PHONE SHOWN"), ("born", "BORN")):  # fmt: skip
        if facts.get(key):
            lines.append(f"{label}: {' '.join(str(facts[key]).split())[:2000]}")
    for key, label in (("positions", "JOB"), ("education", "EDUCATION")):
        lines.extend(f"{label}: {' '.join(str(v).split())[:300]}" for v in (facts.get(key) or [])[:12])
    lines.extend(f"LINK: {url}" for url in _urls(facts.get("links"))[:20])
    return "\n".join(lines)


def ai_suggestions(cand: dict[str, Any], known: dict[str, Any], output: dict[str, Any],
                   source: str) -> tuple[list[dict[str, Any]], int]:  # fmt: skip
    """Claude's reading of a confirmed account, as suggestions. Each fact must quote the account
    exactly, with the value inside the quote; the rest are dropped (returned as a count)."""
    from argus.intel.analyst import quoted

    out: list[dict[str, Any]] = []
    dropped = 0
    for fact in (output or {}).get("facts") or []:
        field = LEARN_FIELDS.get(str(fact.get("field") or ""))
        value = " ".join(str(fact.get("value") or "").split())
        quote = str(fact.get("quote") or "")
        if not field or not value or len(value) > 300:
            dropped += 1
            continue
        if field == "profiles" and "//" not in value:
            value = f"https://{value}"
        bare = value.split("//", 1)[-1] if field in ("profiles", "websites") else value.lstrip("@")
        if not quoted(quote, source) or not quoted(bare, quote):
            dropped += 1
            continue
        if field == "phones":
            value = norm_phone(value)
        elif field == "usernames":
            value = norm_username(value)
        if _known_has(known, field, value) or not _usable(field, value):
            continue
        if field in ("city", "employer") and known.get(field):
            continue
        if any(s["field"] == field and s["value"].casefold() == value.casefold() for s in out):
            continue
        out.append(_suggestion(cand, field, value, f"the account says “{' '.join(quote.split())[:200]}”", "claude"))
    return out[:20], dropped


# ---------------------------------------------------------------------------- timeline, associates, dossier
def _day(value: Any) -> str | None:
    match = re.match(r"(\d{4})(?:-(\d{2}))?(?:-(\d{2}))?", str(value or ""))
    if not match:
        return None
    return "-".join(p for p in match.groups() if p)


def timeline(data: dict[str, Any], *, include_open: bool = False) -> list[dict[str, Any]]:
    """The person's online life from what was found: when accounts were created, first and last archived,
    renamed, posted, and when documents and records are dated. Confirmed findings by default."""
    events: list[dict[str, Any]] = []
    wanted = {"confirmed"} | ({"open"} if include_open else set())
    for cand in (data.get("candidates") or {}).values():
        if cand.get("status") not in wanted:
            continue
        facts = cand.get("facts") or {}
        what = cand.get("label") or cand["value"]

        def add(date: Any, title: str, kind: str, cand: dict[str, Any] = cand) -> None:
            day = _day(date)
            if day:
                events.append({"date": day, "title": title, "kind": kind, "candidate": cand["id"],
                               "status": cand.get("status"), "url": cand.get("url")})  # fmt: skip

        add(facts.get("created_at"), f"Account created: {what}", "created")
        archived = facts.get("archived") or {}
        add(archived.get("first"), f"First archived copy: {what}", "archived")
        if archived.get("last") and archived.get("last") != archived.get("first"):
            add(archived.get("last"), f"Last archived copy: {what}", "archived")
        if not archived:
            add(facts.get("first_archived"), f"First archived copy: {what}", "archived")
        names = [n for n in facts.get("name_history") or [] if n.get("date")]
        ordered = sorted(names, key=lambda n: n["date"])
        for older, newer in pairwise(ordered):
            if older["name"] != newer["name"]:
                add(newer["date"], f'Shown as "{newer["name"]}" (was "{older["name"]}"): {what}', "renamed")
        for n in names[:1]:
            add(n["date"], f'Shown as "{n["name"]}": {what}', "name")
        channel = facts.get("channel") or {}
        add(channel.get("last_post"), f"Latest post in their Telegram channel: {what}", "posted")
        add(facts.get("created"), f"Document created: {facts.get('title') or what}", "document")
        add(facts.get("date"), what, "record")
        add(facts.get("born"), f"Born (per {what})", "born")
    events.extend({"date": b["date"], "title": f"In the {b['breach']} breach: {b['identifier']}",
                   "kind": "breach", "candidate": None, "status": "confirmed", "url": None}
                  for b in data.get("breaches") or [] if b.get("date"))  # fmt: skip
    events.sort(key=lambda e: e["date"])
    return events


def contradictions(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Where confirmed findings disagree with each other or with what is known: towns, years of birth,
    time zones. Either one of them is wrong, or one of them is not this person."""
    known = data.get("known") or {}
    confirmed = [c for c in (data.get("candidates") or {}).values() if c.get("status") == "confirmed"]
    out: list[dict[str, Any]] = []
    places: dict[str, list[str]] = {}
    for c in confirmed:
        loc = str((c.get("facts") or {}).get("location") or "").split(",")[0].strip()
        if loc:
            places.setdefault(loc.lower(), []).append(c.get("label") or c["value"])
    if known.get("city"):
        places.setdefault(str(known["city"]).lower(), []).append("known details")
    if len(places) > 1:
        out.append(
            {"what": "different towns", "detail": "; ".join(f"{p.title()}: {', '.join(v)}" for p, v in places.items())}
        )
    years = {}
    for c in confirmed:
        year = _born_year((c.get("facts") or {}).get("born"))
        if year:
            years[c.get("label") or c["value"]] = year
    if known.get("birth_year"):
        years["known details"] = int(known["birth_year"])
    if years and max(years.values()) - min(years.values()) > 1:
        out.append({"what": "different years of birth", "detail": "; ".join(f"{k}: {v}" for k, v in years.items())})
    zones = {}
    for c in confirmed:
        zone = (c.get("facts") or {}).get("timezone")
        if isinstance(zone, dict) and zone.get("usual_offset"):
            zones[c.get("label") or c["value"]] = zone["usual_offset"]
    if known.get("utc_offset"):
        zones["known details"] = known["utc_offset"]
    if zones and max(_minutes(z) for z in zones.values()) - min(_minutes(z) for z in zones.values()) >= 180:
        out.append({"what": "different time zones", "detail": "; ".join(f"{k}: UTC{v}" for k, v in zones.items())})
    return out


def associates(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Other people connected to the person through confirmed findings: co-authors, fellow company
    officers, accounts their channel mentions. Listed, never researched: they are not the subject."""
    found: dict[str, dict[str, Any]] = {}
    for c in (data.get("candidates") or {}).values():
        if c.get("status") != "confirmed":
            continue
        facts = c.get("facts") or {}
        via = c.get("label") or c["value"]
        for relation, names in (("co-author", facts.get("coauthors")), ("fellow company officer", facts.get("co_officers")),
                                ("mentioned in their Telegram channel", [f"@{m}" for m in facts.get("mentions") or []])):  # fmt: skip
            for name in names or []:
                entry = found.setdefault(str(name).lower(), {"name": str(name), "relations": [], "via": []})
                if relation not in entry["relations"]:
                    entry["relations"].append(relation)
                if via not in entry["via"]:
                    entry["via"].append(via)
    return sorted(found.values(), key=lambda a: (-len(a["via"]), a["name"]))[:60]


def dossier_material(name: str, data: dict[str, Any]) -> tuple[str, dict[str, dict[str, Any]]]:
    """The person's material for the AI analyst, each part with a reference the dossier cites."""
    known = data.get("known") or {}
    sources: dict[str, dict[str, Any]] = {}
    lines = [f"PERSON: {name}", "", "KNOWN DETAILS (entered or accepted by the investigator):"]
    n = 0
    for key, label in (("names", "Name"), ("usernames", "Username"), ("emails", "Email"), ("phones", "Phone"),
                       ("profiles", "Account"), ("websites", "Website"), ("schools", "School"),
                       ("past_employers", "Past employer")):  # fmt: skip
        for value in known.get(key) or []:
            n += 1
            sources[f"K{n}"] = {"kind": "known", "label": f"{label}: {value}"}
            lines.append(f"[K{n}] {label}: {value}")
    for key, label in (("city", "Town"), ("employer", "Employer"), ("birth_year", "Year of birth"),
                       ("utc_offset", "Usual time zone (UTC)")):  # fmt: skip
        if known.get(key):
            n += 1
            sources[f"K{n}"] = {"kind": "known", "label": f"{label}: {known[key]}"}
            lines.append(f"[K{n}] {label}: {known[key]}")
    cands = list((data.get("candidates") or {}).values())

    def describe(c: dict[str, Any]) -> str:
        facts = c.get("facts") or {}
        shown = {k: facts[k] for k in ("display_name", "location", "company", "bio", "website", "born", "created_at",
                                       "positions", "education") if facts.get(k)}  # fmt: skip
        parts = [f"{c.get('label') or c['value']} ({c['kind']}, score {c.get('score')}/100)"]
        if c.get("url"):
            parts.append(f"address: {c['url']}")
        if c.get("agree"):
            parts.append("for: " + "; ".join(c["agree"]))
        if c.get("conflict"):
            parts.append("against: " + "; ".join(c["conflict"]))
        if shown:
            parts.append("shows: " + "; ".join(f"{k}={str(v)[:300]}" for k, v in shown.items()))
        return " | ".join(parts)

    lines += ["", "CONFIRMED BY THE INVESTIGATOR:"]
    for i, c in enumerate([c for c in cands if c.get("status") == "confirmed"][:40], 1):
        sources[f"C{i}"] = {"kind": "confirmed", "label": c.get("label") or c["value"], "candidate": c["id"]}
        lines.append(f"[C{i}] {describe(c)}")
    lines += ["", "OPEN CANDIDATES (not reviewed; possibilities only):"]
    open_ = sorted([c for c in cands if c.get("status") == "open" and c.get("verdict") in ("likely", "possible")],
                   key=lambda c: -(c.get("score") or 0))[:30]  # fmt: skip
    for i, c in enumerate(open_, 1):
        sources[f"P{i}"] = {"kind": "open", "label": c.get("label") or c["value"], "candidate": c["id"]}
        lines.append(f"[P{i}] {describe(c)}")
    rejected = sum(1 for c in cands if c.get("status") == "rejected")
    lines += ["", f"RULED OUT BY THE INVESTIGATOR: {rejected} (not listed)", "", "TIMELINE (confirmed findings):"]
    for i, e in enumerate(timeline(data)[:60], 1):
        sources[f"T{i}"] = {"kind": "timeline", "label": f"{e['date']}: {e['title']}"}
        lines.append(f"[T{i}] {e['date']}: {e['title']}")
    clashes = contradictions(data)
    if clashes:
        lines += ["", "CONTRADICTIONS FOUND:"] + [f"- {c['what']}: {c['detail']}" for c in clashes]
    lines += ["", f"OTHER PEOPLE CONNECTED (not to be described): {len(associates(data))}"]
    return "\n".join(lines), sources


def check_dossier(output: dict[str, Any], sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Citations resolved; a finding citing nothing real is marked unsupported; an open candidate is never
    presented as established."""

    def resolve(findings: list[dict[str, Any]], section: str) -> list[dict[str, Any]]:
        out = []
        for f in findings:
            cited = [{"ref": r, **sources[r]} for r in f.get("sources") or [] if r in sources]
            item = {**f, "sources": cited, "unsupported": not cited}
            if section == "established" and cited and all(c["kind"] == "open" for c in cited):
                item["confidence"] = "possible"  # only open candidates behind it: not established
                item["downgraded"] = True
            out.append(item)
        return out

    result = {**output, **{k: resolve(output.get(k) or [], k) for k in ("established", "likely", "conflicts")}}
    return classify_dossier(result)


def classify_dossier(result: dict[str, Any]) -> dict[str, Any]:
    """Apply the same placement rules to new findings and previously stored drafts."""
    sections: dict[str, list[dict[str, Any]]] = {key: [] for key in ("established", "likely", "conflicts", "review")}
    for original in sections:
        for finding in result.get(original) or []:
            section = original
            if finding.get("unsupported") or not finding.get("sources"):
                section = "review"
            elif original == "established" and all(s["kind"] == "open" for s in finding["sources"]):
                section = "likely"
                finding = {**finding, "confidence": "possible", "downgraded": True}
            sections[section].append(finding)
    return {**result, **sections}


def dossier_revision(material: str, sources: dict[str, Any]) -> str:
    content = json.dumps([material, sources], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(content.encode()).hexdigest()


# ---------------------------------------------------------------------------- clusters and the person's graph
STRONG_LINKS = {"the same profile picture", "the same profile picture, flipped", "one links to the other"}
STRONG_PREFIXES = ("the same analytics ID",)  # one tracking account: one operator


def _strong(reason: str) -> bool:
    return reason in STRONG_LINKS or reason.startswith(STRONG_PREFIXES)


def _bio_words(facts: dict[str, Any]) -> set[str]:
    from argus.intel.profiles import _words

    return _words(str(facts.get("bio") or ""))


def _hosts(cand: dict[str, Any]) -> set[str]:
    facts = cand.get("facts") or {}
    urls = [*_urls(facts.get("links")), str(facts.get("website") or "")]
    return {_host(u) for u in urls if u and _host(u) and _host(u) not in GENERIC_HOSTS and "." in _host(u)}


def _pair_reasons(a: dict[str, Any], b: dict[str, Any]) -> list[str]:
    """What two candidates share that suggests one owner."""
    from argus.intel.avatars import picture_match, same_platform

    fa, fb = a.get("facts") or {}, b.get("facts") or {}
    reasons = []
    # Never between two accounts on one site: both may show that site's default picture.
    match = None if same_platform(a.get("platform"), b.get("platform")) else picture_match(a.get("avatar_hash"),
                                                                                          b.get("avatar_hash"))  # fmt: skip
    if match:
        reasons.append("the same profile picture" if match == "same" else "the same profile picture, flipped")
    la, lb = {_norm_url(u) for u in _urls(fa.get("links"))}, {_norm_url(u) for u in _urls(fb.get("links"))}
    if (a.get("url") and _norm_url(a["url"]) in lb) or (b.get("url") and _norm_url(b["url"]) in la):
        reasons.append("one links to the other")
    shared_hosts = _hosts(a) & _hosts(b)
    if shared_hosts:
        reasons.append(f"both link to {', '.join(sorted(shared_hosts)[:2])}")
    na, nb = str(fa.get("display_name") or "").strip(), str(fb.get("display_name") or "").strip()
    if na and nb and _real_name(na) and na.lower() == nb.lower():
        reasons.append(f"the same name ({na})")
    words = _bio_words(fa) & _bio_words(fb)
    if len(words) >= 3:
        reasons.append(f"similar bios ({', '.join(sorted(words)[:4])})")
    ta = set(((fa.get("trackers") or {}).get("ids") or {}).keys())
    tb = set(((fb.get("trackers") or {}).get("ids") or {}).keys())
    if ta & tb:
        reasons.append(f"the same analytics ID on their websites ({sorted(ta & tb)[0]})")
    ea = {str(fa.get(k) or "").lower() for k in ("public_email", "email") if fa.get(k)}
    eb = {str(fb.get(k) or "").lower() for k in ("public_email", "email") if fb.get(k)}
    if ea & eb:
        reasons.append("the same public email address")
    return reasons


def clusters(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Groups of candidates that share a picture, links, a website, a name, bio wording or an address:
    probably one owner. A group that includes a confirmed account points at more of the person's accounts."""
    cands = [c for c in (data.get("candidates") or {}).values() if c.get("status") in ("open", "confirmed")]
    cands = cands[:400]
    parent = {c["id"]: c["id"] for c in cands}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    links: list[dict[str, Any]] = []
    for i, a in enumerate(cands):
        for b in cands[i + 1 :]:
            reasons = _pair_reasons(a, b)
            if not reasons:
                continue
            strong = any(_strong(r) for r in reasons) or len(reasons) >= 2
            links.append({"a": a["id"], "b": b["id"], "reasons": reasons, "strong": strong})
            if strong:  # a single weak signal (a shared website or similar bios) is shown, not grouped
                parent[find(a["id"])] = find(b["id"])
    groups: dict[str, list[dict[str, Any]]] = {}
    for c in cands:
        groups.setdefault(find(c["id"]), []).append(c)
    out = []
    for members in groups.values():
        if len(members) < 2:
            continue
        ids = {m["id"] for m in members}
        out.append({
            "members": [{"id": m["id"], "label": m.get("label") or m["value"], "status": m.get("status")}
                        for m in members],
            "links": [x for x in links if x["a"] in ids and x["b"] in ids],
            "includes_confirmed": any(m.get("status") == "confirmed" for m in members),
        })  # fmt: skip
    out.sort(key=lambda g: (not g["includes_confirmed"], -len(g["members"])))  # type: ignore[arg-type]
    return out


def cluster_reasons(data: dict[str, Any]) -> dict[str, list[str]]:
    """For each open candidate, what it strongly shares with a confirmed account (for the score)."""
    cands = data.get("candidates") or {}
    confirmed = [c for c in cands.values() if c.get("status") == "confirmed"]
    out: dict[str, list[str]] = {}
    for cand in cands.values():
        if cand.get("status") != "open":
            continue
        for other in confirmed:
            reasons = [r for r in _pair_reasons(cand, other) if _strong(r)]
            if reasons:
                out.setdefault(cand["id"], []).append(
                    f"shares {reasons[0]} with a confirmed account ({other.get('label')})"
                )
    return out


def graph(name: str, data: dict[str, Any], *, include_rejected: bool = False) -> dict[str, Any]:
    """The person at the centre; what is known; the candidates, linked to the detail they were found from;
    links between candidates (shared picture, links, websites); shared websites; and connected people."""
    known = data.get("known") or {}
    nodes: list[dict[str, Any]] = [{"id": "person", "label": name, "type": "person", "status": "subject"}]
    edges: list[dict[str, Any]] = []
    by_value: dict[str, str] = {}
    confirmed_keys = {
        c["key"]: c["id"] for c in (data.get("candidates") or {}).values() if c.get("status") == "confirmed"
    }
    n = 0
    for field in LISTS:
        for value in known.get(field) or []:
            if key_of(field[:-1], value) in confirmed_keys:  # shown once, as the confirmed account
                by_value[key_of(field[:-1], value)] = confirmed_keys[key_of(field[:-1], value)]
                continue
            n += 1
            node_id = f"k{n}"
            nodes.append({"id": node_id, "label": value, "type": field[:-1], "status": "known"})
            edges.append({"source": "person", "target": node_id, "label": "known"})
            by_value[key_of(field[:-1], value)] = node_id
            if field == "profiles":
                handle = handle_from_url(value)
                if handle:
                    by_value.setdefault(key_of("username", handle), node_id)
            if field == "websites":
                by_value.setdefault(key_of("website", _host(value)), node_id)
    shown = [c for c in (data.get("candidates") or {}).values()
             if c.get("status") in ("open", "confirmed") or (include_rejected and c.get("status") == "rejected")]  # fmt: skip
    shown.sort(key=lambda c: (c.get("status") != "confirmed", -(c.get("score") or 0)))
    shown = shown[:150]
    ids = {c["id"] for c in shown}
    for c in shown:
        nodes.append({"id": c["id"], "label": c.get("label") or c["value"], "type": c["kind"], "status": c.get("status"),
                      "verdict": c.get("verdict"), "score": c.get("score"), "url": c.get("url")})  # fmt: skip
        source = "person"
        for f in c.get("found_from") or []:
            source = by_value.get(key_of(f.get("kind", ""), str(f.get("value") or "")), source)
            if source != "person":
                break
        edges.append(
            {"source": source, "target": c["id"], "label": "confirmed" if c.get("status") == "confirmed" else "found"}
        )
    edges.extend(
        {"source": link["a"], "target": link["b"], "label": "; ".join(link["reasons"]), "kind": "shared"}
        for group in clusters({"candidates": {c["id"]: c for c in shown}})
        for link in group["links"]
    )
    host_users: dict[str, list[str]] = {}
    for c in shown:
        for host in _hosts(c):
            host_users.setdefault(host, []).append(c["id"])
    for host, users in host_users.items():
        if len(users) >= 2:
            node_id = f"site:{host}"
            nodes.append({"id": node_id, "label": host, "type": "domain", "status": "shared"})
            edges += [{"source": u, "target": node_id, "label": "links to", "kind": "shared"} for u in users]
    via_label = {c.get("label") or c["value"]: c["id"] for c in shown}
    for i, a in enumerate(associates(data)[:40], 1):
        node_id = f"a{i}"
        nodes.append({"id": node_id, "label": a["name"], "type": "associate", "status": "associate"})
        for via in a["via"]:
            if via in via_label and via_label[via] in ids:
                edges.append(
                    {
                        "source": via_label[via],
                        "target": node_id,
                        "label": ", ".join(a["relations"]),
                        "kind": "associate",
                    }
                )
    return {"nodes": nodes, "edges": edges}


# ---------------------------------------------------------------------------- one timeline, activity, gaps
GAP_DAYS = 365


def _moment(day: str) -> tuple[datetime, str] | None:
    parts = day.split("-")
    try:
        if len(parts) == 1:
            return datetime(int(parts[0]), 1, 1, tzinfo=UTC), "year"
        if len(parts) == 2:
            return datetime(int(parts[0]), int(parts[1]), 1, tzinfo=UTC), "month"
        return datetime(int(parts[0]), int(parts[1]), int(parts[2]), tzinfo=UTC), "day"
    except ValueError:
        return None


def case_timeline_entries(subject_id: str, name: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """The person's confirmed online life as entries of the case's own timeline."""
    out = []
    for e in timeline(data):
        found = _moment(e["date"])
        if found is None:
            continue
        at, precision = found
        out.append({"at": at.isoformat(), "precision": precision, "kind": "person", "title": f"{name}: {e['title']}",
                    "detail": e.get("url") or "", "ref": {"type": "subject", "id": subject_id, "candidate": e["candidate"]},
                    "by": None})  # fmt: skip
    return out


def activity(data: dict[str, Any]) -> dict[str, Any]:
    """When the person is active: posting hours (UTC) from their channels and account dates, the busiest
    hours, and the long stretches with nothing found (gaps of a year or more between dated findings)."""
    hours: dict[int, int] = {}
    for c in (data.get("candidates") or {}).values():
        if c.get("status") != "confirmed":
            continue
        facts = c.get("facts") or {}
        for hour, count in ((facts.get("channel") or {}).get("post_hours_utc") or {}).items():
            hours[int(hour)] = hours.get(int(hour), 0) + int(count)
        for hour, count in ((facts.get("activity") or {}).get("hours_utc") or {}).items():
            hours[int(hour)] = hours.get(int(hour), 0) + int(count)
        created = str(facts.get("created_at") or "")
        if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}", created):
            hours[int(created[11:13])] = hours.get(int(created[11:13]), 0) + 1
    total = sum(hours.values())
    busiest = sorted(hours, key=lambda h: -hours[h])[:3] if total else []
    events = [(m[0], e) for e in timeline(data) if (m := _moment(e["date"])) is not None]
    events.sort(key=lambda x: x[0])
    gaps = []
    for (a, ea), (b, eb) in pairwise(events):
        days = (b - a).days
        if days >= GAP_DAYS:
            gaps.append({"from": ea["date"], "to": eb["date"], "days": days,
                         "after": ea["title"], "before": eb["title"]})  # fmt: skip
    zone = (data.get("known") or {}).get("utc_offset")
    from argus.intel.activity_hours import MIN_POSTS, describe

    rhythm = describe(hours) if total >= MIN_POSTS else {}
    return {"hours_utc": {str(h): hours[h] for h in sorted(hours)}, "samples": total, "busiest_utc": busiest,
            "quiet_utc": rhythm.get("quiet_utc"), "likely_utc_offset": rhythm.get("likely_utc_offset"),
            "utc_offset": zone, "gaps": gaps,
            "note": "Hours are in UTC; with a known time zone, local time = UTC + offset. A few samples say little."}  # fmt: skip
