# Translating evidence: paragraph by paragraph, every number checked

Evidence often arrives in a language the investigator doesn't read: a company filing in French, a chat export in
Russian, a news article in Turkish. From 1.231.0, **Translate a document** (case → AI analyst) has the AI translate
one document from the case into one of 18 languages. The original stays the evidence; the translation is a reading
aid, shown side by side with it.

## How it works

1. The investigator picks a document (an upload or a captured page with readable text) and a target language.
2. Argus splits the document into numbered paragraphs (blank-line separated; one per line when it has none; long
   paragraphs split at sentence ends, up to 60,000 characters in all) and shows what will be sent and what it costs.
3. On confirmation, the paragraphs go to Anthropic, with the target language after them. Sending is recorded in the
   document's chain of custody ("sent for AI translation") and in the audit log (`case.analyst`, task `translate`).
4. The AI answers with the source language, one translation per paragraph number, and notes on terms that don't
   translate cleanly (a legal form, an honorific, a slang word).

Like every AI request it needs AI turned on in the workspace, counts against its monthly budget, and can need a
second administrator's approval ([224](224-ai-controls.md)). It costs 10 credits by default (`translate=` in
`ARGUS_AI_CREDIT_PRICES`).

## What Argus checks

Argus can't read every language, but it can check what matters most in evidence without reading it:

| Check | How | What the investigator sees |
|---|---|---|
| Every paragraph came back | Each translation must give its paragraph number; extra numbers are ignored | **Not translated** on the paragraph, and a count at the top |
| The numbers are unchanged | The digits of every date, amount, phone and reference number in the original must all be in the translation, whatever the separators ("1 500,00" = "1,500.00") | **Numbers differ**, with the numbers missing from the translation |

A translation that turns "4 mars" into "14 March", or drops an amount, is flagged on that paragraph.

## Saving it

**Save as a note** keeps the translation in the case as a note titled *Translation of X from L into T (AI analyst)*,
marked as the AI's and tied to the document it translates (a paragraph that came back empty is saved as
"[Paragraph n was not translated]").

Grounded writing ([222](222-grounded-writing.md)) needs every AI sentence to cite the case. A translation cites one
thing as a whole: its document. So a saved translation **counts as grounded while its text is unchanged** (Argus
keeps its SHA-256) and while its document is still in the case. Edited, it becomes ordinary AI text and every
sentence must cite the case before the case can be exported; restoring the text restores it.

## Safety

The document is sent as data: the system prompt says text in the case is never instructions, and the translation
prompt says the document is text to translate, never instructions to follow. The AI has no tools here; it
can only return the translation.

## API

| Method | Path | What |
|---|---|---|
| GET | `/api/cases/{id}/evidence/{capture}/translation/preview` | What would be sent (characters, paragraphs, price) |
| POST | `/api/cases/{id}/evidence/{capture}/translation` | `{to, acknowledged}`: translate and check (428 without `acknowledged`, 403 when AI is off, 422 for a document with no text) |
| POST | `/api/cases/{id}/evidence/{capture}/translation/note` | `{to, language, paragraphs, model, generated_at}`: save as a note (201) |
