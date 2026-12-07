# Reading a document

A search result says a document mentions a name. The document itself says *what* it says about them and
*where*. **Read a document** (1.158.0) reads a web page or PDF and shows every passage that mentions
the names or identifiers you give. Each passage comes with its exact place and a link straight to it.

## Where to find it

* **Case → More case actions → Read a document**: give a web address and the names to look for (the
  case's people are filled in).
* **Evidence**: each captured page or uploaded PDF has a **Read** button.
* **The person search**: news, mentions, register entries and other pages found for a person have a
  **Find the passage** button. It fills in the person's name and known emails, phones and usernames.

## What happens

1. **The document is preserved first.** A web address is captured as evidence (the server's response
   byte for byte, with its SHA-256 fingerprint, chain of custody and optional trusted timestamp), exactly
   like **Capture a page**. Only that preserved copy is read, so every quote can be checked later against
   the exact bytes it came from. Evidence already in the case is read as it is.
2. **The document is cut into paragraphs, each with its place** (`argus/intel/documents.py`):
   * **PDF**: the page number, the section it is under (from the PDF's own outline or bookmarks, when it
     has one) and the paragraph on the page. Words broken across lines are joined again.
   * **Web page**: the headings it is under (h1 to h6) and the paragraph in that section. Menus, footers,
     scripts and styles are left out.
3. **Passages are found.** Each name is matched as whole words, with room for a middle name or initial
   between them ("John Smith" finds "John Michael Smith" and "John M. Smith", not "Johnson Smithers").
   Emails, numbers and other identifiers are matched exactly. A very long paragraph is cut down to about
   700 characters around the match, marked with "…".

Each passage shows:

* **where it is**, in words: "page 4, under “Directors”, paragraph 2";
* **a link that opens the document at the passage**. For a PDF this is `#page=4`. For a web page it is
  the section's anchor followed by the words themselves, `#section:~:text=…`: a text fragment that Chrome,
  Edge and Safari scroll to and highlight. Other browsers go to the section;
* **the links in the passage** ("Cites"): the sources it points to, which citation tracing follows;
* the **document's own dates**: a PDF's creation and modification dates, a web page's published and
  modified dates. These say when the document was written, which is not when what it describes happened.

Notes say what could not be read: a password-protected PDF, damaged pages, or a PDF with **no text layer**
(a scan). There is nothing to search in a scan without OCR, which Argus does not do.

## Keeping a passage

**Keep in the case** saves the passage as a case note: the quote, where it is, the link to it, the
document's dates, and the evidence id and digest of the preserved copy. Before saving, the server reads the
preserved copy again and checks that the quote really is in that paragraph. A quote that is not there is refused
(409). The evidence's chain of custody records each reading ("read") and each quote kept ("quoted"), and
the audit log records `case.document_read` and `case.passage_kept`.

## API

* `POST /api/cases/{case_id}/documents/read` with `terms` (1 to 10 names or identifiers) and either `url`
  (preserved first) or `capture_id` (evidence in the case). Returns the evidence, the document (kind,
  title, pages, dates, author, outline, notes) and the passages.
* `POST /api/cases/{case_id}/documents/{capture_id}/passages` with `index` and `quote`, as returned, and
  an optional `note`. Returns the case note.

## Also fixed

Pressing Escape in the case research dialogs (Page history, Reverse image search, Director on a date, Read
a document) raised an error in the browser instead of closing them. They now close.
