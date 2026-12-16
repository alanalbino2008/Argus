"""The Argus Index (1.216.0): every page Argus has captured, searchable by its words, with its change history.

Evidence captures (1.1xx) already keep each page's visible text (``text.txt``) and a web archive (``page.warc``).
The Argus Index makes them findable across a workspace's cases:

* **Search** by words and "exact phrases", leaving out -words, ranked by how specific the words are.
* **History** of one address: every capture of it, oldest first, saying what changed in the text each time.
* **Export** of one address's captures as one WARC file, for replay tools and archives.

How it keeps to Argus's rules:

* **Need-to-know.** Pages in a restricted case appear only for the people on it, as in the case views.
* **Looked up, not listed.** Words and addresses are stored as keyed hashes (the workspace's knowledge-graph
  key) and the text encrypted, like the rest of the evidence. The table alone doesn't say what a workspace
  captured.
* **Chain of custody.** Argus reading a capture to index it is logged on the capture ("indexed"), as is each
  export.
* **No new fetching.** The index only reads what was captured already.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import hmac
import logging
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from argus.storage.case_repo import CaseRepository, visible
from argus.storage.db import CaseRow, Database, EvidenceCaptureRow, EvidenceFileRow, IndexPageRow, IndexTermRow

logger = logging.getLogger("argus.index")
BATCH = 25  # captures indexed per pass
POLL_SECONDS = 30.0
MAX_TEXT = 500_000  # characters of a page indexed and kept
MAX_TERMS = 20  # words in one search
CANDIDATES = 300  # pages read for phrases and snippets per search
SNIPPET = 220
DIFF_LINES = 12
WORD = re.compile(r"\w+")
TEXT_MEDIA = ("text/plain", "text/html", "text/markdown", "text/csv", "application/xhtml+xml")
INDEXED, NO_TEXT, UNREADABLE = "indexed", "no_text", "unreadable"


# ----------------------------------------------------------------------------- words and addresses
def fold(text: str) -> str:
    """Lower case, accents dropped: "Café" and "cafe" are one word."""
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def words(text: str) -> list[str]:
    return [w for w in WORD.findall(fold(text)) if 1 < len(w) <= 40 or (len(w) == 1 and not w.isascii())]


def same_page(url: str) -> str:
    """One spelling per address: scheme and host in lower case, no default port, no #fragment, no lone "/"."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    host = (parts.hostname or "").rstrip(".")
    port = parts.port if parts.port and parts.port not in (80, 443) else None
    netloc = f"{host}:{port}" if port else host
    path = "" if parts.path in ("", "/") else parts.path
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


@dataclass
class Query:
    terms: list[str] = field(default_factory=list)  # every word that must be on the page
    phrases: list[str] = field(default_factory=list)  # folded, as words joined by spaces
    without: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.terms


def parse(text: str) -> Query:
    """``word "an exact phrase" -left-out``: every word and phrase must be on the page, no left-out word."""
    query = Query()
    for phrase in re.findall(r'"([^"]+)"', text):
        found = words(phrase)
        if found:
            query.phrases.append(" ".join(found))
            query.terms += found
    for token in re.sub(r'"[^"]*"?', " ", text).split():
        found = words(token)
        (query.without if token.startswith("-") and len(token) > 1 else query.terms).extend(found)
    query.terms = list(dict.fromkeys(query.terms))[:MAX_TERMS]
    query.without = [w for w in dict.fromkeys(query.without) if w not in query.terms][:MAX_TERMS]
    return query


def snippet(text: str, query: Query) -> str:
    """The part of the page around the first phrase or word found, on one line."""
    flat = " ".join(text.split())
    folded = fold(flat)
    at = -1
    for needle in [*query.phrases, *query.terms]:
        match = re.search(r"\b" + r"\W+".join(map(re.escape, needle.split())) + r"\b", folded)
        if match:
            at = match.start()
            break
    if len(folded) != len(flat):  # folding changed the length (rare letters): no reliable position
        at = -1
    start = 0
    if at > SNIPPET // 2:  # far in: start a little before the match, at a word
        start = at - SNIPPET // 3
        start = flat.find(" ", start) + 1 or start
    piece = flat[start : start + SNIPPET]
    return ("…" if start else "") + piece + ("…" if start + SNIPPET < len(flat) else "")


def _has_phrases(text: str, phrases: list[str]) -> bool:
    flat = " ".join(words(text))
    return all(f" {p} " in f" {flat} " for p in phrases)


def changes(before: str, after: str) -> dict[str, Any]:
    """Lines added and removed between two captures' text."""
    added: list[str] = []
    removed: list[str] = []
    for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0):
        if line.startswith(("+++", "---", "@@")):
            continue
        (added if line.startswith("+") else removed).append(line[1:])
    return {"added": len(added), "removed": len(removed), "added_lines": added[:DIFF_LINES],
            "removed_lines": removed[:DIFF_LINES]}  # fmt: skip


# ----------------------------------------------------------------------------- the index
class ArgusIndex:
    def __init__(self, db: Database, cases: CaseRepository, keys: Any, *, enabled: bool = True):
        self.db = db
        self.cases = cases
        self.keys = keys  # the knowledge graph (its per-workspace lookup key)
        self.enabled = enabled

    def _insert(self, model: type[Any]) -> Any:
        return (pg_insert if self.db.dialect == "postgresql" else sqlite_insert)(model)

    async def _digest(self, workspace: str) -> Any:
        key = await self.keys.key(workspace)
        return lambda kind, text: hmac.new(key, f"index-{kind}\x00{text}".encode(), hashlib.sha256).hexdigest()

    # -------------------------------------------------------------- indexing
    async def pending(self, limit: int = BATCH) -> list[EvidenceCaptureRow]:
        """Captures not indexed yet, oldest first."""
        async with self.db.session() as s:
            return list((await s.scalars(
                select(EvidenceCaptureRow).outerjoin(IndexPageRow, IndexPageRow.capture_id == EvidenceCaptureRow.id)
                .where(IndexPageRow.capture_id.is_(None)).order_by(EvidenceCaptureRow.captured_at).limit(limit)
            )).all())  # fmt: skip

    async def _text(self, capture: EvidenceCaptureRow) -> tuple[str, str]:
        """(status, text) of a capture: its visible text, or a text file someone added."""
        from argus.evidence.capture import visible_text

        async with self.db.session() as s:
            files = {f.name: f.media_type for f in (await s.scalars(
                select(EvidenceFileRow).where(EvidenceFileRow.capture_id == capture.id))).all()}  # fmt: skip
        name = "text.txt" if "text.txt" in files else next(
            (n for n, media in files.items() if media.split(";")[0].strip().lower() in TEXT_MEDIA), None)  # fmt: skip
        if name is None:
            return NO_TEXT, ""
        found = await self.cases.file(capture.id, name, by="argus", action="indexed")
        if found is None:
            return UNREADABLE, ""
        media, data = found
        text = data.decode("utf-8", "replace")
        if name != "text.txt" and "html" in media:
            text = visible_text(text)[1]
        return INDEXED, text[:MAX_TEXT]

    async def index(self, capture: EvidenceCaptureRow) -> str:
        status, text = await self._text(capture)
        digest = await self._digest(capture.workspace_id)
        counts = Counter(words(text))
        url = same_page(capture.url) if capture.kind == "web" and capture.url else ""
        page = {"capture_id": capture.id, "workspace_id": capture.workspace_id, "case_id": capture.case_id,
                "url_key": digest("url", url) if url else "", "text_key": digest("text", " ".join(text.split())),
                "text": text, "words": sum(counts.values()), "status": status, "captured_at": capture.captured_at,
                "indexed_at": datetime.now(UTC)}  # fmt: skip
        terms = [{"capture_id": capture.id, "term_key": digest("term", w)[:32], "workspace_id": capture.workspace_id,
                  "count": n} for w, n in counts.items()]  # fmt: skip
        async with self.db.session() as s, s.begin():
            if await s.get(EvidenceCaptureRow, capture.id) is None:  # deleted meanwhile
                return "gone"
            result = await s.execute(self._insert(IndexPageRow).values(**page).on_conflict_do_nothing())
            if getattr(result, "rowcount", 1) == 0:  # another indexer got there first
                return "done"
            for i in range(0, len(terms), 1000):
                await s.execute(self._insert(IndexTermRow).values(terms[i : i + 1000]).on_conflict_do_nothing())
        return status

    async def tick(self, limit: int = BATCH) -> int:
        """Index what is waiting. Returns how many captures were indexed."""
        done = 0
        for capture in await self.pending(limit):
            try:
                await self.index(capture)
            except Exception:
                logger.exception("Indexing capture %s failed", capture.id)
                continue
            done += 1
        return done

    async def run_forever(self) -> None:
        await asyncio.sleep(5.0)  # after start-up
        while True:
            try:
                done = await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("The Argus Index pass failed")
                done = 0
            await asyncio.sleep(1.0 if done >= BATCH else POLL_SECONDS)

    async def status(self, workspace: str) -> dict[str, int]:
        async with self.db.session() as s:
            captures = (await s.execute(select(func.count()).select_from(EvidenceCaptureRow)
                                        .where(EvidenceCaptureRow.workspace_id == workspace))).scalar_one()  # fmt: skip
            by_status = dict((await s.execute(select(IndexPageRow.status, func.count())
                                              .where(IndexPageRow.workspace_id == workspace)
                                              .group_by(IndexPageRow.status))).all())  # fmt: skip
        done = sum(by_status.values())
        return {"captures": int(captures), "indexed": int(by_status.get(INDEXED, 0)),
                "without_text": int(by_status.get(NO_TEXT, 0)) + int(by_status.get(UNREADABLE, 0)),
                "waiting": max(int(captures) - done, 0)}  # fmt: skip

    # -------------------------------------------------------------- reading
    async def _cases(self, workspace: str, who: str) -> dict[str, dict[str, Any]]:
        """The workspace's cases this person may open: {id: {title, restricted}}."""
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseRow).where(CaseRow.workspace_id == workspace))).all()
        return {r.id: {"id": r.id, "title": r.title, "restricted": bool(r.restricted)} for r in rows if visible(r, who)}

    async def search(self, workspace: str, who: str, text: str, *, case_id: str | None = None,
                     limit: int = 20) -> dict[str, Any]:  # fmt: skip
        query = parse(text)
        if query.empty:
            return {"items": [], "total": 0}
        cases = await self._cases(workspace, who)
        if case_id is not None:
            cases = {case_id: cases[case_id]} if case_id in cases else {}
        if not cases:
            return {"items": [], "total": 0}
        digest = await self._digest(workspace)
        keys = {digest("term", w)[:32]: w for w in [*query.terms, *query.without]}
        async with self.db.session() as s:
            pages = (await s.execute(select(func.count()).select_from(IndexPageRow)
                                     .where(IndexPageRow.workspace_id == workspace,
                                            IndexPageRow.status == INDEXED))).scalar_one()  # fmt: skip
            rows = (await s.execute(
                select(IndexTermRow.term_key, IndexTermRow.capture_id, IndexTermRow.count, IndexPageRow.case_id)
                .join(IndexPageRow, IndexPageRow.capture_id == IndexTermRow.capture_id)
                .where(IndexTermRow.workspace_id == workspace, IndexTermRow.term_key.in_(list(keys)),
                       IndexPageRow.case_id.in_(list(cases)))
            )).all()  # fmt: skip
        per_term: dict[str, dict[str, int]] = {}
        for key, capture_id, count, _case in rows:
            per_term.setdefault(keys[key], {})[capture_id] = count
        found = set.intersection(*(set(per_term.get(w, {})) for w in query.terms))
        for w in query.without:
            found -= set(per_term.get(w, {}))
        score: dict[str, float] = {}
        for w in query.terms:
            hits = per_term.get(w, {})
            idf = math.log(1 + max(pages, 1) / max(len(hits), 1))
            for capture_id in found:
                tf = hits[capture_id]
                score[capture_id] = score.get(capture_id, 0.0) + idf * tf / (tf + 1.2)
        ranked = sorted(found, key=lambda c: score[c], reverse=True)[:CANDIDATES]
        if not ranked:
            return {"items": [], "total": 0}
        async with self.db.session() as s:
            info = {r.id: r for r in (await s.scalars(select(EvidenceCaptureRow)
                                                     .where(EvidenceCaptureRow.id.in_(ranked)))).all()}  # fmt: skip
            texts = dict((await s.execute(select(IndexPageRow.capture_id, IndexPageRow.text)
                                          .where(IndexPageRow.capture_id.in_(ranked)))).all())  # fmt: skip
        items = []
        for capture_id in ranked:
            capture, page_text = info.get(capture_id), texts.get(capture_id) or ""
            if capture is None or (query.phrases and not _has_phrases(page_text, query.phrases)):
                continue
            items.append({"capture_id": capture_id, "case": cases[capture.case_id], "kind": capture.kind,
                          "url": capture.url, "title": capture.title, "captured_at": capture.captured_at.isoformat(),
                          "snippet": snippet(page_text, query), "score": round(score[capture_id], 3)})  # fmt: skip
        return {"items": items[:limit], "total": len(items)}

    async def _captures_of(self, workspace: str, who: str, url: str) -> tuple[dict[str, Any], list[Any]]:
        cases = await self._cases(workspace, who)
        digest = await self._digest(workspace)
        async with self.db.session() as s:
            rows = (await s.execute(
                select(IndexPageRow, EvidenceCaptureRow).join(EvidenceCaptureRow,
                                                              EvidenceCaptureRow.id == IndexPageRow.capture_id)
                .where(IndexPageRow.workspace_id == workspace, IndexPageRow.url_key == digest("url", same_page(url)))
                .order_by(IndexPageRow.captured_at)
            )).all()  # fmt: skip
        return cases, [(page, capture) for page, capture in rows if page.case_id in cases]

    async def history(self, workspace: str, who: str, url: str) -> list[dict[str, Any]]:
        """Every capture of an address you can see, oldest first, with what changed since the one before."""
        cases, rows = await self._captures_of(workspace, who, url)
        out: list[dict[str, Any]] = []
        before: IndexPageRow | None = None
        for page, capture in rows:
            entry = {"capture_id": capture.id, "case": cases[page.case_id], "url": capture.url, "title": capture.title,
                     "captured_at": capture.captured_at.isoformat(), "words": page.words, "status": page.status}  # fmt: skip
            if before is not None:
                entry["changed"] = page.text_key != before.text_key
                if entry["changed"]:
                    entry["changes"] = changes(before.text, page.text)
            out.append(entry)
            before = page
        return out

    async def export(self, workspace: str, who: str, url: str, *, by: str) -> tuple[bytes, int]:
        """The captures of an address you can see, as one WARC file (WARC files can be joined end to end)."""
        _cases, rows = await self._captures_of(workspace, who, url)
        parts = []
        for _page, capture in rows:
            found = await self.cases.file(capture.id, "page.warc", by=by, action="exported")
            if found is not None:
                parts.append(found[1])
        return b"".join(parts), len(parts)
