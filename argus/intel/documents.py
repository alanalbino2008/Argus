"""Reading a document: the passages that mention someone, each with exactly where it is.

A search result says a document mentions a name; the document itself says *what* it says, and *where*.
This reads a preserved copy of a web page or a PDF and cuts it into passages, each with its place:

* in a **PDF**: the page number, the section it is under (from the PDF's own outline, when it has one)
  and the paragraph on that page; and a link that opens the PDF at that page (``#page=N``);
* in a **web page**: the headings it is under (h1 to h6) and the paragraph in that section; and a link that
  opens the page scrolled to it: the section's anchor followed by the words themselves
  (``#section:~:text=...``, a text fragment, understood by Chrome, Edge and Safari; other browsers go to the
  section).

Each passage also keeps the links in it, which citation tracing follows back to the original record.

The document's own dates are read too: a PDF's creation and modification dates, a web page's published and
modified dates (its meta tags). They say when the document was *written*, which is not when what it
describes *happened*.

Only the preserved copy is read (see :mod:`argus.evidence.capture`), so a quote can always be checked against
the exact bytes it came from, and :func:`verify` does that before a passage is kept in a case.
"""

from __future__ import annotations

import contextlib
import html.parser
import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar
from urllib.parse import quote, urljoin, urlsplit

MAX_PAGES = 500
MAX_SEGMENTS = 20000
MAX_PASSAGE = 700  # characters of a long paragraph kept around the match
MAX_PASSAGES = 50
BLOCKS = frozenset({"p", "li", "td", "th", "dd", "dt", "blockquote", "pre", "figcaption", "caption", "address"})
HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
DATE_META = {
    "article:published_time": "published", "datepublished": "published", "dc.date": "published",
    "dc.date.issued": "published", "citation_publication_date": "published", "date": "published",
    "article:modified_time": "modified", "datemodified": "modified", "last-modified": "modified",
    "dc.date.modified": "modified",
}  # fmt: skip


class DocumentError(Exception):
    """The document could not be read; the message is safe to show."""


@dataclass
class Segment:
    """One paragraph of a document, with where it is."""

    text: str
    page: int | None = None  # PDFs only
    headings: list[str] = field(default_factory=list)  # the section it is under, outermost first
    paragraph: int = 0  # its number on the page (PDF) or in its section (web page), from 1
    anchor: str = ""  # the nearest id above it (web pages)
    links: list[dict[str, str]] = field(default_factory=list)  # {"url", "text"}


@dataclass
class Document:
    kind: str  # "pdf" or "html"
    url: str
    title: str
    segments: list[Segment]
    pages: int | None = None
    dates: dict[str, str] = field(default_factory=dict)
    author: str = ""
    notes: list[str] = field(default_factory=list)
    ids: dict[str, int] = field(default_factory=dict)  # element id -> the paragraph it is in (footnotes)

    def outline(self) -> list[dict[str, Any]]:
        """The sections, in order, with the page (PDF) each starts on."""
        out: list[dict[str, Any]] = []
        for s in self.segments:
            if s.headings and (not out or out[-1]["headings"] != s.headings):
                out.append({"headings": s.headings, "page": s.page})
        return out[:300]


# ------------------------------------------------------------------ web pages
class _Html(html.parser.HTMLParser):
    SKIP: ClassVar[frozenset[str]] = frozenset({"script", "style", "noscript", "template", "svg", "nav", "footer"})

    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.segments: list[Segment] = []
        self.title = ""
        self.meta: dict[str, str] = {}
        self._skip = 0
        self._stack: list[str] = []  # open block/heading tags
        self._buf: list[str] = []
        self._links: list[dict[str, str]] = []
        self._href: str | None = None
        self._link_text: list[str] = []
        self._headings: list[tuple[int, str]] = []
        self._anchor = ""
        self._count = 0  # paragraphs in the current section
        self._in_title = False
        self._time: str | None = None
        self.ids: dict[str, int] = {}
        self._pending_ids: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag in self.SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if tag == "title":
            self._in_title = True
        if tag == "meta":
            key = (a.get("property") or a.get("name") or a.get("itemprop") or a.get("http-equiv") or "").lower()
            if key and a.get("content"):
                self.meta.setdefault(key, a["content"].strip()[:300])
        if tag == "time" and a.get("datetime"):
            self._time = self._time or a["datetime"]
        if tag in HEADINGS:  # a section's own id: stable, unlike the ids sites generate for every element
            self._anchor = a.get("id", "")
        elif self._stack and self._stack[-1] in HEADINGS and a.get("id") and not self._anchor:
            self._anchor = a["id"]  # an id just inside the heading (<h2><span id=...>)
        if tag in HEADINGS or tag in BLOCKS:
            self._flush()
            self._stack.append(tag)
        if a.get("id") and tag not in ("html", "body"):  # the paragraph it is in, once that paragraph ends
            self._pending_ids = [*self._pending_ids[-49:], a["id"][:200]]
        if tag == "br":
            self._buf.append(" ")
        if tag == "a" and a.get("href"):
            href = urljoin(self.base, a["href"])
            if urlsplit(href).scheme in ("http", "https"):
                self._href, self._link_text = href, []

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP:
            self._skip = max(0, self._skip - 1)
            return
        if self._skip:
            return
        if tag == "title":
            self._in_title = False
        if tag == "a" and self._href:
            self._links.append({"url": self._href, "text": " ".join("".join(self._link_text).split())[:200]})
            self._href = None
        if (tag in HEADINGS or tag in BLOCKS) and tag in self._stack:
            self._flush(heading=tag if tag in HEADINGS else None)
            while self._stack and self._stack.pop() != tag:
                pass

    def handle_data(self, data: str) -> None:
        if self._in_title and not self.title:
            self.title = " ".join(data.split())[:300]
        if self._skip or self._in_title:
            return
        self._buf.append(data)
        if self._href is not None:
            self._link_text.append(data)

    def _flush(self, heading: str | None = None) -> None:
        text = " ".join("".join(self._buf).split())
        self._buf = []
        if heading:
            if text:
                level = int(heading[1])
                self._headings = [h for h in self._headings if h[0] < level] + [(level, text[:200])]
                self._count = 0
            self._links = []
            return
        if not text:
            return
        self._count += 1
        self.segments.append(Segment(text=text, headings=[h for _, h in self._headings], paragraph=self._count,
                                     anchor=self._anchor, links=self._links))  # fmt: skip
        self._links = []
        for element_id in self._pending_ids:
            self.ids.setdefault(element_id, len(self.segments) - 1)
        self._pending_ids = []

    def close(self) -> None:
        super().close()
        self._flush()


def read_html(markup: str, url: str) -> Document:
    parser = _Html(url)
    try:
        parser.feed(markup)
        parser.close()
    except Exception as exc:  # html.parser is forgiving; this is a last resort
        raise DocumentError("The page could not be read") from exc
    dates: dict[str, str] = {}
    for key, value in parser.meta.items():
        what = DATE_META.get(key)
        if what and what not in dates and _iso(value):
            dates[what] = _iso(value)
    if "published" not in dates and parser._time and _iso(parser._time):
        dates["published"] = _iso(parser._time)
    author = parser.meta.get("author") or parser.meta.get("article:author") or parser.meta.get("citation_author") or ""
    return Document("html", url, parser.title, parser.segments[:MAX_SEGMENTS], dates=dates, author=author[:200],
                    ids={k: v for k, v in parser.ids.items() if v < MAX_SEGMENTS})  # fmt: skip


# ------------------------------------------------------------------ PDFs
def _pdf_date(value: Any) -> str:
    """A PDF date (D:20240131120000Z) or datetime as YYYY-MM-DD."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    match = re.match(r"^D?:?(\d{4})(\d{2})?(\d{2})?", str(value or ""))
    if not match:
        return ""
    return "-".join(p for p in (match.group(1), match.group(2), match.group(3)) if p)


def _paragraphs(text: str) -> list[str]:
    """A page's text as paragraphs: split at blank lines, or where a line ends a sentence and is short."""
    text = re.sub(r"(\w)-\n(\w)", r"\1\2", text.replace("\r", ""))  # words broken across lines
    lines = [ln.strip() for ln in text.split("\n")]
    longest = max((len(ln) for ln in lines), default=0)
    out: list[str] = []
    current: list[str] = []
    for ln in lines:
        if not ln:
            if current:
                out.append(" ".join(current))
                current = []
            continue
        current.append(ln)
        if ln[-1] in ".:!?" and len(ln) < 0.8 * longest:
            out.append(" ".join(current))
            current = []
    if current:
        out.append(" ".join(current))
    return [" ".join(p.split()) for p in out if p.strip()]


def read_pdf(data: bytes, url: str) -> Document:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as exc:  # pragma: no cover - pypdf is a dependency
        raise DocumentError("PDF reading is not installed") from exc
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise DocumentError("The PDF is password-protected")
        pages = list(reader.pages)
    except DocumentError:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError) as exc:
        raise DocumentError("The PDF could not be read (damaged or not a PDF)") from exc
    notes: list[str] = []
    if len(pages) > MAX_PAGES:
        notes.append(f"Only the first {MAX_PAGES} of {len(pages)} pages were read")
    starts = _outline(reader)
    segments: list[Segment] = []
    empty = 0
    for number, page in enumerate(pages[:MAX_PAGES], start=1):
        try:
            text = page.extract_text() or ""
        except Exception:  # noqa: BLE001 - pypdf raises many kinds on a damaged page: the rest still count
            text = ""
            notes.append(f"Page {number} could not be read")
        if not text.strip():
            empty += 1
        headings = next((h for p, h in reversed(starts) if p <= number), [])
        links = _pdf_links(page)
        for i, para in enumerate(_paragraphs(text), start=1):
            segments.append(Segment(text=para, page=number, headings=headings, paragraph=i,
                                    links=[x for x in links if x["text"] and x["text"] in para] or
                                          ([] if i > 1 else links)))  # fmt: skip
    if pages and empty == min(len(pages), MAX_PAGES):
        notes.append("The PDF has no text layer (a scan?): there is nothing to search without OCR")
    elif empty:
        notes.append(f"{empty} page(s) have no text (scanned images?)")
    meta: Any = reader.metadata or {}
    dates = {k: v for k, v in (("created", _pdf_date(meta.get("/CreationDate"))),
                                ("modified", _pdf_date(meta.get("/ModDate")))) if v}  # fmt: skip
    title = str(meta.get("/Title") or "").strip()[:300]
    return Document("pdf", url, title, segments[:MAX_SEGMENTS], pages=len(pages), dates=dates,
                    author=str(meta.get("/Author") or "").strip()[:200], notes=notes)  # fmt: skip


def _outline(reader: Any) -> list[tuple[int, list[str]]]:
    """(first page, heading path) for each entry of the PDF's outline (bookmarks), in page order."""
    out: list[tuple[int, list[str]]] = []

    def walk(items: Any, path: list[str]) -> None:
        last: list[str] = path
        for item in items:
            if isinstance(item, list):
                walk(item, last)
                continue
            try:
                page = reader.get_destination_page_number(item) + 1
            except Exception:  # noqa: BLE001, S112 - an entry pointing nowhere: skip it
                continue
            last = [*path, str(getattr(item, "title", "") or "").strip()[:200]]
            out.append((page, last))

    try:
        walk(reader.outline, [])
    except Exception:  # noqa: BLE001 - a broken outline: read the pages without it
        return []
    return sorted(out, key=lambda x: x[0])


def _pdf_links(page: Any) -> list[dict[str, str]]:
    """The web links on a PDF page (link annotations), with the text they sit on when it can be found."""
    out = []
    try:
        for ref in page.get("/Annots") or []:
            annot = ref.get_object()
            uri = (annot.get("/A") or {}).get("/URI") if annot.get("/Subtype") == "/Link" else None
            if uri and urlsplit(str(uri)).scheme in ("http", "https"):
                out.append({"url": str(uri)[:2000], "text": ""})
    except Exception:  # noqa: BLE001 - damaged annotations: keep the links read so far
        return out
    text = ""
    with contextlib.suppress(Exception):
        text = page.extract_text() or ""
    for link in out:  # a link written out in the text, or its domain: the passage it belongs to
        host = (urlsplit(link["url"]).hostname or "").removeprefix("www.")
        for candidate in (link["url"], host):
            if candidate and candidate in text:
                link["text"] = candidate
                break
    return out


def read(files: dict[str, tuple[str, bytes]], url: str) -> Document:
    """Read a capture's files: its PDF (served or uploaded) or its web page."""
    for name, (media, data) in files.items():
        if data.startswith(b"%PDF") and (media == "application/pdf" or name != "page.pdf"):
            return read_pdf(data, url)
    page = files.get("rendered.html") or files.get("page.html")
    if page:
        return read_html(page[1].decode("utf-8", errors="replace"), url)
    for media, data in files.values():
        if media.startswith("text/html"):
            return read_html(data.decode("utf-8", errors="replace"), url)
    raise DocumentError("This evidence is not a web page or a PDF")


# ------------------------------------------------------------------ passages
def term_pattern(term: str) -> re.Pattern[str] | None:
    """A whole-word pattern for a name (a middle name or initial may sit between its words), an email,
    a number or any other phrase."""
    term = " ".join(str(term or "").split())[:120]
    if len(term) < 3:
        return None
    if re.fullmatch(r"[^\W\d_][\w'.-]*(?: [^\W\d_][\w'.-]*){1,4}", term):  # a name
        words = [re.escape(w) for w in term.split()]
        return re.compile(r"(?<!\w)" + r"(?:\s+\S{1,15})?\s+".join(words) + r"(?!\w)", re.I)
    return re.compile(r"(?<!\w)" + r"\s*".join(re.escape(w) for w in term.split()) + r"(?!\w)", re.I)


def _clip(text: str, start: int, end: int) -> tuple[str, bool]:
    if len(text) <= MAX_PASSAGE:
        return text, False
    room = (MAX_PASSAGE - (end - start)) // 2
    a, b = max(0, start - room), min(len(text), end + room)
    a = text.rfind(" ", 0, a) + 1 if a else 0
    b2 = text.find(" ", b)
    b = len(text) if b2 < 0 else b2
    return ("… " if a else "") + text[a:b] + (" …" if b < len(text) else ""), True


def link_to(doc: Document, seg: Segment, quote_text: str) -> str:
    """A link that opens the document at the passage."""
    base = doc.url.split("#")[0]
    if doc.kind == "pdf":
        return f"{base}#page={seg.page}"
    # The section's anchor, then the words themselves (a text fragment): a browser that understands text
    # fragments scrolls to the passage, any other to the section.
    section = quote(seg.anchor, safe="") if seg.anchor else ""
    words = re.sub(r"^… |\s…$", "", quote_text).split()
    enc = lambda s: quote(s, safe="")  # noqa: E731 - commas and dashes must be encoded in a fragment
    if len(words) <= 10:
        return f"{base}#{section}:~:text={enc(' '.join(words))}"
    return f"{base}#{section}:~:text={enc(' '.join(words[:5]))},{enc(' '.join(words[-5:]))}"


def where(doc: Document, seg: Segment) -> str:
    """Where a passage is, in words: "page 4, under Directors, paragraph 2"."""
    parts = [f"page {seg.page}"] if seg.page else []
    if seg.headings:
        parts.append("under “" + " > ".join(seg.headings[-2:]) + "”")
    parts.append(f"paragraph {seg.paragraph}")
    return ", ".join(parts)


def passages(doc: Document, terms: list[str]) -> list[dict[str, Any]]:
    """Every paragraph that mentions one of ``terms``, with its place and a link to it."""
    patterns = [(t, p) for t in terms if (p := term_pattern(t))]
    out: list[dict[str, Any]] = []
    for index, seg in enumerate(doc.segments):
        hits = [(t, m) for t, p in patterns if (m := p.search(seg.text))]
        if not hits:
            continue
        first = min(m.start() for _, m in hits)
        last = max(m.end() for _, m in hits)
        text, clipped = _clip(seg.text, first, last)
        out.append({
            "index": index,
            "quote": text,
            "clipped": clipped,
            "terms": sorted({t for t, _ in hits}),
            "page": seg.page,
            "headings": seg.headings,
            "paragraph": seg.paragraph,
            "where": where(doc, seg),
            "link": link_to(doc, seg, text),
            "links": seg.links[:20],
        })  # fmt: skip
        if len(out) >= MAX_PASSAGES:
            break
    return out


def verify(doc: Document, index: int, quote_text: str) -> dict[str, Any] | None:
    """The passage at ``index`` when ``quote_text`` is really in it (clipping marks aside); else None."""
    if not 0 <= index < len(doc.segments):
        return None
    seg = doc.segments[index]
    core = " ".join(re.sub(r"^… |\s…$", "", quote_text).split())
    if not core or core not in seg.text:
        return None
    return {"quote": quote_text, "page": seg.page, "headings": seg.headings, "paragraph": seg.paragraph,
            "where": where(doc, seg), "link": link_to(doc, seg, quote_text), "links": seg.links[:20]}  # fmt: skip


def summary(doc: Document) -> dict[str, Any]:
    return {"kind": doc.kind, "url": doc.url, "title": doc.title, "pages": doc.pages, "dates": doc.dates,
            "author": doc.author, "paragraphs": len(doc.segments), "outline": doc.outline(), "notes": doc.notes}  # fmt: skip


def _iso(value: str) -> str:
    match = re.match(r"^\s*(\d{4}-\d{2}-\d{2})", str(value or ""))
    return match.group(1) if match else ""
