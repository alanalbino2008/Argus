# Grounded writing: AI text leaves Argus only when every sentence cites the case

The AI analyst drafts reports and briefings from a case's material: its notes, entities, events and the text of its
evidence. Each part of that material has a reference, like `[D2]` for the second document or `[N1]` for the first
note. Until 1.227.0, the analyst was asked to cite them, and its briefing findings were checked one by one, but a
report was free text. A sentence with no citation looked just like one with a citation, and nothing stopped it from
reaching a client.

From 1.227.0, Argus checks every sentence. AI-written text leaves Argus (as a download, in the case report or in
the evidence bundle) only when every sentence cites something that is in the case.

## What counts as a sentence

Argus reads the draft as Markdown:

- Paragraphs are split at `.`, `!` and `?` followed by a capital letter, a digit, a quote or a bracket. It doesn't
  split after common abbreviations (`e.g.`, `Dr.`, `St.`, months) or initials (`J. Smith`). A company name like
  "Acme Ltd." at the end of a sentence still ends it.
- Each list item and each block quote is read on its own.
- Each table row is one sentence. The header row isn't one.
- Headings, horizontal rules and code blocks aren't sentences.
- Citations written after a full stop (`…in 2019. [D2]`) or alone on the next line belong to the sentence before.

## The four statuses

| Status | Meaning |
|---|---|
| **cited** | It cites at least one reference, and every one of them is in the case |
| **uncited** | It cites nothing |
| **unknown** | It cites a reference that wasn't in the material sent to the analyst, so the analyst made it up |
| **removed** | It cites something that has been deleted from the case since the draft was written |

Only **cited** passes. A draft is exportable when every sentence is cited. An empty draft is exportable too, because
it has nothing ungrounded in it.

Argus checks that each sentence points at the case. It doesn't check that the source says what the sentence says.
That is still the investigator's job, and the analyst's view still says "check every finding against its sources".
From 1.228.0, **Verify against sources** has the AI read each cited sentence against its sources
([223](223-verifying-drafts.md)).

## How a draft is checked

Every answer from the analyst now includes `sources`: what each reference stood for (kind, id and title) when the
draft was written. A report answer also includes `grounding`, the status of each sentence.

In the **AI analyst** tab, a report draft shows its problem sentences with their line numbers. **Check citations**
checks an edited draft again. Nothing leaves Argus for that: the check runs on the server, not by sending the text
to Claude. **Download (.md)** is disabled until every sentence is cited. The server checks the draft again before
returning it, and adds a **Sources** list at the end, so a reader outside Argus can see what `[D1]` was.

## Drafts saved to the case

**Save as a note** saves the draft as a case note marked as written by the AI analyst. The note keeps what each
reference stood for, the model and when the draft was written. In the case it has an **AI draft** label and an
**Edit** button, which opens it in the analyst tab to fix its citations and save it again.

A draft can be saved with problems, because it is work in progress. But while any AI note in a case has a sentence
that isn't cited, the case can't be exported: the **case report** and the **evidence bundle** are refused (409),
and the refusal names the note and its first problem sentences. Cite them, rewrite them, remove them or delete the
note, then export again. The check runs at every export, so deleting a note or a piece of evidence that a draft
cites stops the export again until the draft is fixed.

A saved **briefing** is checked the same way. Its summary and findings cite their sources, but its next steps, open
questions and cautions usually don't, because they are advice rather than claims. Cite them or remove them before
the case is exported. The save says how many sentences still need a citation.

In the case report, an AI note says that it was drafted by the AI analyst and who saved it, and it is followed by a
table of the references it cites.

## The mark can't be faked or removed

`data.ai` on a note is reserved. The ordinary items API drops it when a note is created, and keeps the existing
one when a note is edited. Only `POST /cases/{id}/analyst/notes` sets it, and only with sources that are in the
case. So an AI draft can't be turned into an ordinary note to get around the check, and an ordinary note can't
claim to be checked.

## The prompts

The report prompt now asks for at least one reference in every sentence, table row and list item, including
limitations, open questions and the method. It tells the analyst to leave out anything the material doesn't
support. The briefing prompt asks for a reference in every sentence of the summary. The check doesn't depend on
the analyst following these instructions: they only make a clean draft more likely.

## API

| Endpoint | Who | What |
|---|---|---|
| `POST /api/cases/{id}/analyst/check` | viewers | `{markdown, sources}` → each sentence with its status, `counts`, `exportable` |
| `POST /api/cases/{id}/analyst/notes` | analysts | Save a draft as an AI note (201). 422 if a source isn't in the case, 409 if the case is closed. Audited as `case.analyst_note` with the counts |
| `POST /api/cases/{id}/analyst/export` | analysts | The draft with its Sources list, or 409 with the problem sentences. Audited as `case.analyst_export` (success or failure) |

A 409 detail is `{message, ungrounded_notes: [{note, title, counts, sentences}]}`. The case report and evidence
bundle refusals are audited as failures of `case.report` and `case.export`.

## Limits

- A reference must look like a letter and up to four digits (`D1`, `N12`). Up to 2,000 references, and 50,000
  characters of draft.
- The sentence splitter is rule-based. An unusual abbreviation may end a sentence early. That only splits one
  cited sentence into two, and the second then needs its own citation.
