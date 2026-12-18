# The report studio: writing a report from a case

The case report (one HTML file with everything in the case) is a record, not a report anyone wants to read. From
1.238.0 each case has a **Report** tab: a studio for writing the report a client, an editor or a court will read,
with every statement tied to what it rests on.

## Starting

Choose a template, give the report a title (or keep the template's name), and **Start**:

| Template | Sections |
|---|---|
| **Investigation summary** | Purpose · What we found · How we know · What remains open |
| **Due diligence** | The subject · Companies and roles · Adverse findings · Sanctions, registers and courts · Conclusion |
| **Brief** | Key judgement · The evidence · Gaps |
| **Blank** | Nothing: build it yourself |

Each empty section says, in grey, what belongs in it. A grey hint is never exported. A case can hold up to 50 reports,
and **New report** starts another.

## Writing

A report is a list of blocks:

- **Headings** and **text**, in your own words.
- **Findings from the case**: an entity, a link, an event, a note, a piece of evidence, or a question weighed on the
  board. A finding shows what the case has **now**, not a copy that can drift from it, and can have your comment
  under it.

To bring a finding in, **drag** it from **From the case** onto the report (it lands before the block you drop it
on, or at the end), or use its **Add** button. Something selected in the Timeline, Link chart, Map or Table offers
**Add the selection**. Blocks move by dragging, or with the up and down buttons.

Text **cites** the case: drop something on a text's **Drop here to cite** row, or select it anywhere in the case and
use **Cite …**.

Changes save by themselves, a moment after you stop typing, and when you leave the tab. If someone else saved the
report after you opened it, nothing is overwritten: you choose between **Load their version** and **Keep mine**.

## Citations

The **Preview** shows the report as it will be exported. Each finding and each citing text carries numbers, [1] [2],
that point to one **Sources** list at the end, each source listed once however often it is cited:

| Source | What the list says |
|---|---|
| Evidence | Its title, its address, when it was preserved, whether it has a trusted timestamp, and its SHA-256 |
| A case record (entity, link, event, note) | What it is, who recorded it and when |
| A note the AI analyst wrote | The note, and in turn the evidence and records it cites |
| A question weighed on the board | The question, and in turn the evidence its rows point at |

A finding whose item has since been removed from the case stays in the report as *Something since removed from the
case*, and the report says how many there are, so nothing silently disappears.

## Sharing: redaction

Under **Sharing**, list the words to redact when the report goes outside: names, addresses, account numbers.
Argus also suggests the email addresses and phone numbers it finds in your text. In the shared version:

- each word is replaced by **[redacted]** everywhere: the text, the findings, the sources and their addresses,
  whatever the capitalisation;
- who in the team recorded what is left out;
- protected people are never named, in either version.

**Preview as shared** shows exactly what a reader outside will see.

## Exporting

Choose the format, and whether it is **Redacted for sharing**:

| Format | Notes |
|---|---|
| **HTML, signed** | One self-contained file, no scripts, nothing loaded. Signed with the same key as the case report, so it can be checked the same way (`argus --verify-report FILE`, or Cases → Verify a report) |
| **PDF** | Marked confidential on every page, with page numbers |
| **Word** | A `.docx` that opens in Word, LibreOffice and Google Docs, for a client who will edit it |

Every export is in the audit log with its format, whether it was redacted, and its SHA-256 (also returned in
`X-Argus-Report-SHA256`), so a copy handed over can later be shown to be the one Argus produced. A report that cites a
note written by the AI analyst is not exported while any sentence of that note cites nothing in the case, as for the
case report. If the case isn't ready to rely on (see *Ready to rely on?*), the export says so at the top.

## Who can do what

Viewers can read reports, preview them and export them; analysts and administrators can write them. Starting,
removing and exporting a report appear in the case's activity feed; each save is in the audit log only.

## API

| Method and path | What it does | Role |
|---|---|---|
| `GET /api/report-templates` | The templates and their sections | viewer |
| `GET /api/cases/{id}/reports` | The case's reports | viewer |
| `POST /api/cases/{id}/reports` | Start one: `template`, `title` | analyst |
| `GET /api/cases/{id}/reports/{rid}?redact=` | The report, and the document it makes (`document`: blocks with citation marks, and the numbered `sources`) | viewer |
| `PATCH /api/cases/{id}/reports/{rid}` | Save `title`, `blocks` or `redactions`, made to `version`; a stale version answers **409** with `detail.current` | analyst |
| `DELETE /api/cases/{id}/reports/{rid}` | Remove a report | analyst |
| `GET /api/cases/{id}/reports/{rid}/export?format=html\|pdf\|docx&redact=` | The file | viewer |

A block is `{"id", "type": "heading", "text"}`, `{"id", "type": "text", "text", "cites": [ref]}` or
`{"id", "type": "finding", "ref", "text"}`, where a `ref` is `{"type": "item" | "capture" | "question", "id"}`.
A report holds up to 300 blocks and 100 words to redact. Something a report newly points at must be in the case.
Audit actions: `case.report_draft_add`, `case.report_draft_update`, `case.report_draft_delete` and
`case.report_export`, without the report's text.
