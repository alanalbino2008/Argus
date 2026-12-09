"""Does searching for the work beat searching for the name? A comparison on the same consented cases.

For each test case (a person researched in an Argus case, with their consent), two methods are compared:

* **the person search** as it was run in the case: the findings it listed, the requests its scans made (from
  each scan's own count), and the analyst's decisions;
* **leads from profiles**, run here from the same profiles: every clue followed, breadth first, until a budget
  of requests is spent. Each request and its answer is kept in a **cassette** file. A later run replays the
  cassette instead of the live web, so a change to Argus is measured on the same pages, not on a web that has
  moved since.

What is counted, per case and in total:

* **findings**: what each method put in front of the analyst;
* **independently supported**: findings published by someone other than the person (not their accounts or
  sites, and not a page repeating their profile);
* **verified**: findings the case's truth file says are theirs;
* **ruled out**: findings that were someone else's and the analyst set aside: the sorting a method costs;
* **wrong person**: findings attributed to them (marked theirs, or supported by a lead) that the truth file says
  are someone else's. Where the truth file says nothing about a
  finding, the analyst's decision in the case is used (marked theirs or ruled out; a lead kept as a finding);
  anything else is unknown, never counted as verified;
* **requests per verified finding**: the cost measure. One decisive programme in three requests beats fifty
  more profiles to sort through.

The truth file is the analyst's own record of what is known to be theirs and not theirs. A case without a
``consent`` note is refused.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from argus.intel import leads as L

BUDGET = 20  # requests per case for the leads pass
ORDER = {"doi": 0, "orcid": 1, "work": 2, "site": 3, "grant": 4}  # the cheapest decisive records first


class CompareError(ValueError):
    """A test case that can't be used."""


def load_cases(text: str) -> list[dict[str, Any]]:
    """The test cases: ``{"cases": [{"case_id", "subject_id", "consent", "truth": {"theirs": [...],
    "not_theirs": [...]}}]}``. Truth lists hold web addresses (a profile, a record, a page)."""
    raw = json.loads(text)
    cases = raw.get("cases") if isinstance(raw, dict) else None
    if not isinstance(cases, list) or not cases:
        raise CompareError('The file needs a "cases" list')
    out = []
    for i, c in enumerate(cases, 1):
        if not isinstance(c, dict) or not c.get("case_id") or not c.get("subject_id"):
            raise CompareError(f"Case {i}: give its case_id and subject_id")
        if len(str(c.get("consent") or "").strip()) < 10:
            raise CompareError(f"Case {i}: say how the person consented (a consent note of at least 10 characters)")
        truth = c.get("truth") or {}
        out.append({"case_id": str(c["case_id"]), "subject_id": str(c["subject_id"]), "consent": str(c["consent"]),
                    "label": str(c.get("label") or f"case {i}"),
                    "theirs": {_norm(u) for u in truth.get("theirs") or []},
                    "not_theirs": {_norm(u) for u in truth.get("not_theirs") or []}})  # fmt: skip
    return out


def _norm(url: Any) -> str:
    u = str(url or "").strip().casefold()
    for prefix in ("https://", "http://"):
        u = u.removeprefix(prefix)
    return u.removeprefix("www.").rstrip("/")


# ---------------------------------------------------------------------------------------------- the cassette
class Cassette:
    """Every request of a leads pass and its answer: recorded from the live web, or replayed."""

    def __init__(self, data: dict[str, Any] | None = None, *, replay: bool = False):
        self.fetches: dict[str, list[Any]] = dict((data or {}).get("fetch") or {})
        self.searches: dict[str, list[dict[str, Any]]] = dict((data or {}).get("search") or {})
        self.replay = replay
        self.missing = 0
        self.searching: bool | None = (data or {}).get("searching")  # recorded without a search key: replayed so

    def dump(self) -> str:
        return json.dumps({"fetch": self.fetches, "search": self.searches, "searching": self.searching},
                          ensure_ascii=False, indent=1)  # fmt: skip

    def fetch(self, live: L.Fetch | None) -> L.Fetch:
        async def run(url: str, headers: dict[str, str], body: str | None = None) -> tuple[int, str]:
            key = url if body is None else f"POST {url} {body}"
            if key in self.fetches:
                status, text = self.fetches[key]
                return int(status), str(text)
            if self.replay or live is None:
                self.missing += 1
                return 0, ""
            status, text = await live(url, headers, body)
            self.fetches[key] = [status, text]
            return status, text

        return run

    def search(self, live: L.Search | None) -> L.Search | None:
        if self.replay and self.searching is False:
            return None  # titles weren't searched when it was recorded
        if not self.replay:
            self.searching = bool(self.searching) or live is not None
            if live is None:
                return None

        async def run(query: str) -> list[dict[str, Any]]:
            if query in self.searches:
                return self.searches[query]
            if self.replay or live is None:
                self.missing += 1
                return []
            found = [{"url": r.get("url"), "title": r.get("title")} for r in await live(query)][:10]
            self.searches[query] = found
            return found

        return run


# ---------------------------------------------------------------------------------------------- the two methods
def starting_profiles(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in (data.get("candidates") or {}).values()
            if c.get("status") == "confirmed" and c.get("kind") in ("profile", "page", "username") and c.get("url")]  # fmt: skip


async def leads_pass(data: dict[str, Any], names: list[str], fetch: L.Fetch, search: L.Search | None, *,
                     budget: int = BUDGET, at: str = "") -> list[dict[str, Any]]:  # fmt: skip
    """Every clue on the profiles followed, breadth first and cheapest first, until ``budget`` requests."""
    store = data.get("leads") or {}
    queue: list[tuple[dict[str, Any], dict[str, Any]]] = []
    said: dict[str, str] = {}  # each profile's own wording: what repeats it doesn't support it
    for cand in starting_profiles(data):
        excerpt = ((store.get("excerpts") or {}).get(cand["id"]) or {}).get("text") or ""
        answers = [str(a.get("text") or "") for a in (store.get("answers") or {}).get(cand["id"]) or []]
        page = (store.get("pages") or {}).get(cand["id"])
        said[cand["id"]] = L.profile_text(cand, excerpt, page)
        queue += [(cand, c) for c in L.clues(cand, excerpt, answers, page)]
    queue.sort(key=lambda x: ORDER.get(x[1]["kind"], 9))
    seen: set[str] = set()
    spent, out = 0, []
    while queue and spent < budget:
        cand, clue = queue.pop(0)
        if clue["id"] in seen:  # a title is still looked for among publications without a search
            continue
        seen.add(clue["id"])
        result = await L.follow(fetch, clue, names=names, data=data, profile=said[cand["id"]], at=at,
                              search=search)  # fmt: skip
        spent += int(result["requests"])
        out.append({**result, "candidate": cand["id"], "clue_value": clue["value"]})
        queue += [(cand, n) for n in result["next"] if n["id"] not in seen]
    return out


def _decide(url: str, case: dict[str, Any], analyst: bool | None) -> tuple[bool | None, str]:
    """Theirs (True), someone else's (False) or unknown (None), and where that came from."""
    u = _norm(url)
    if u and u in case["theirs"]:
        return True, "truth"
    if u and u in case["not_theirs"]:
        return False, "truth"
    return analyst, "analyst" if analyst is not None else "unknown"


def _tally(rows: list[tuple[bool, bool | None, str, bool]], requests: int) -> dict[str, Any]:
    """Rows: (independent, theirs, how it is known, attributed to them)."""
    verified = sum(1 for _, theirs, _, _ in rows if theirs is True)
    return {
        "findings": len(rows),
        "independent": sum(1 for independent, theirs, _, _ in rows if independent and theirs is not False),
        "verified": verified,
        "wrong_person": sum(1 for _, theirs, _, attributed in rows if theirs is False and attributed),
        "ruled_out": sum(1 for _, theirs, _, attributed in rows if theirs is False and not attributed),
        "unknown": sum(1 for _, theirs, _, _ in rows if theirs is None),
        "from_truth": sum(1 for _, _, how, _ in rows if how == "truth"),
        "requests": requests,
        "requests_per_verified": round(requests / verified, 1) if verified else None,
    }


def search_metrics(data: dict[str, Any], case: dict[str, Any], requests: int) -> dict[str, Any]:
    """The person search, as it was run and decided in the case."""
    rows = []
    for c in (data.get("candidates") or {}).values():
        if c.get("confirmed_from_known"):
            continue  # given, not found
        analyst = True if c.get("status") == "confirmed" else False if c.get("status") == "rejected" else None
        url = str(c.get("url") or c.get("value") or "")
        theirs, how = _decide(url, case, analyst)
        independent = bool(c.get("url")) and L.independent_of(str(c["url"]), data)
        rows.append((independent, theirs, how, c.get("status") == "confirmed"))
    return _tally(rows, requests)


def kept_records(data: dict[str, Any]) -> set[str]:
    """Records of leads an analyst kept as findings in the case: their decision that it is theirs."""
    results = (data.get("leads") or {}).get("results") or {}
    return {_norm(r["record"].get("url")) for r in results.values() if r.get("kept") and r.get("supported")}


def leads_metrics(results: list[dict[str, Any]], case: dict[str, Any], search_urls: set[str],
                  kept: set[str] | None = None) -> dict[str, Any]:  # fmt: skip
    """The leads pass: its supported findings, and how many the person search hadn't found."""
    rows, new = [], 0
    for r in results:
        if not r.get("supported"):
            continue
        url = str(r["record"].get("url") or "")
        theirs, how = _decide(url, case, True if _norm(url) in (kept or set()) else None)
        rows.append((bool(r["independent"]), theirs, how, True))
        new += int(_norm(url) not in search_urls and bool(r["independent"]) and theirs is not False)
    out = _tally(rows, sum(int(r["requests"]) for r in results))
    out["new_independent"] = new
    out["followed"] = len(results)
    return out


def total(per_case: list[dict[str, Any]], method: str) -> dict[str, Any]:
    keys = ("findings", "independent", "verified", "wrong_person", "ruled_out", "unknown", "requests")
    out: dict[str, Any] = {k: sum(int(c[method][k]) for c in per_case) for k in keys}
    out["requests_per_verified"] = round(out["requests"] / out["verified"], 1) if out["verified"] else None
    n = len(per_case) or 1
    out["independent_per_case"] = round(out["independent"] / n, 2)
    if method == "leads":
        out["new_independent"] = sum(int(c["leads"]["new_independent"]) for c in per_case)
        out["new_independent_per_case"] = round(out["new_independent"] / n, 2)
    return out


def as_markdown(report: dict[str, Any]) -> str:
    def row(label: str, s: dict[str, Any], lead: dict[str, Any]) -> str:
        def cell(m: dict[str, Any]) -> str:
            rpv = m["requests_per_verified"]
            return (f"{m['findings']} | {m['independent']} | {m['verified']} | {m['wrong_person']} | {m['ruled_out']} | "
                    f"{m['requests']} | {'-' if rpv is None else rpv}")  # fmt: skip

        return f"| {label} | search | {cell(s)} |\n| | leads | {cell(lead)} |"

    head = ("| Case | Method | Findings | Independent | Verified | Wrong person | Ruled out | Requests | Requests per verified |\n"
            "|---|---|---|---|---|---|---|---|---|")  # fmt: skip
    lines = [f"# Leads from profiles vs the person search ({report['at'][:10]})", "",
             f"{len(report['cases'])} consented case(s); leads budget {report['budget']} requests per case; "
             f"cassette {'replayed' if report['replay'] else 'recorded'}"
             + (f", {report['missing']} request(s) not in it" if report["missing"] else "") + ".", "", head]  # fmt: skip
    lines += [row(c["label"], c["search"], c["leads"]) for c in report["cases"]]
    t = report["totals"]
    lines += [row("**All**", t["search"], t["leads"]), "",
              f"New independently supported findings per case (leads, not found by the search): "
              f"{t['leads']['new_independent_per_case']}.",
              "Theirs or not: from the truth file where it says, otherwise the analyst's decision in the case "
              "(marked theirs or ruled out; a lead kept as a finding). Anything else is counted as unknown, not as "
              "verified: label it in the truth file for a fair comparison."]  # fmt: skip
    return "\n".join(lines) + "\n"


async def run(cases: list[dict[str, Any]], load: Callable[[dict[str, Any]], Awaitable[tuple[dict[str, Any], list[str], int]]],
              cassette: Cassette, fetch: L.Fetch | None, search: L.Search | None, *, budget: int = BUDGET,
              at: str = "") -> dict[str, Any]:  # fmt: skip
    """Compare the two methods on every case. ``load`` gives a case's subject data, the person's names and the
    requests its person search made."""
    per_case = []
    for case in cases:
        data, names, requests = await load(case)
        found = await leads_pass(data, names, cassette.fetch(fetch), cassette.search(search), budget=budget, at=at)
        searched = {_norm(c.get("url") or "") for c in (data.get("candidates") or {}).values()} - {""}
        per_case.append({"label": case["label"], "case_id": case["case_id"], "subject_id": case["subject_id"],
                         "search": search_metrics(data, case, requests),
                         "leads": leads_metrics(found, case, searched, kept_records(data)),
                         "followed": [{k: r.get(k) for k in ("kind", "clue_value", "outcome", "independent", "requests")}
                                      | {"record": r["record"].get("url")} for r in found]})  # fmt: skip
    return {"at": at, "budget": budget, "replay": cassette.replay, "missing": cassette.missing, "cases": per_case,
            "totals": {"search": total(per_case, "search"), "leads": total(per_case, "leads")}}  # fmt: skip
