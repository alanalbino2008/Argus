# Languages and right to left

From 1.239.0 each analyst can choose the language Argus speaks to them in: **English**, **العربية** (Arabic,
written right to left), **Español** or **Français**. The whole page mirrors for Arabic, and the case workspace (where
analysts spend their day) speaks the chosen language.

## Choosing a language

**Settings → Appearance → Language.** The page reloads in that language.

- The choice is yours and this browser's: it is kept in the browser, like the light or dark theme, and changes
  nothing for anyone else in the workspace.
- Argus starts in English and doesn't follow the browser's language, because some pages are still English only (see
  below). Choosing a language is a deliberate step.
- The language is set before the page first draws, so an Arabic page never flashes left to right.

## What is translated

- **The frame**: the navigation, the top bar, search, the "More" sheet, the language and theme controls.
- **Cases**: the list of cases and the case's header (its status, actions and counts).
- **The case workspace's tabs**: the tab names, the linked views and their filters, the **Table**, the **Board** (its
  columns and cards), **Questions to weigh** (the matrix, its ratings and its reading), the **Report** studio,
  **comments** and @mentions, the **inbox**, the **Activity** feed, and who else has the case open.
- **Times and counts**: "5 min ago", "3 rows", lists of names ("A, B and C" in each language's own way), with the
  plural each language needs (Arabic has six forms: none, one, two, a few, many and other).
- **Report templates**: a report started in Arabic, Spanish or French gets the template's headings and hints in that
  language. What you write is yours, in any language.

What stays in English for now: the other pages (Overview, monitoring, people search, the graph, settings beyond the
language control), the owner console, the public home page, emails, and the fixed words inside exported files
(the case report, CSV headers outside the table). What analysts write, and what the records say, is never
translated.

## Right to left

In Arabic the page is `<html lang="ar" dir="rtl">`. Argus's styles are written with logical sides ("start" and
"end", not "left" and "right"), so the navigation moves to the right, text starts at the right, and arrows point
the way you read. The map, centred dialogs and charts keep their own geometry.

Names, titles and addresses are often in another script. Each piece of user text is laid out by its own first strong
letter (`unicode-bidi: plaintext`), and a value put into a translated sentence (a name in "commented on …") is
isolated so its direction can't reorder the sentence around it. Arabic uses Western digits, as the records are
written.

**Exports:** the signed HTML report marks each heading and paragraph `dir="auto"`, so Arabic text reads right to
left in any browser. Word keeps the text, but paragraphs start left to right: set the direction in Word. The PDF
export doesn't draw Arabic script yet: for an Arabic report, export HTML or Word.

## Fixing or adding a translation

Each language is one file, `argus/web/locales/<code>.json`, mapping the English sentence to its translation:

```json
{
  "Comments on {what}": "التعليقات على {what}",
  "{n} rows": {"zero": "لا صفوف", "one": "صف واحد", "two": "صفان", "few": "{n} صفوف", "many": "{n} صفًا", "other": "{n} صف"}
}
```

- `{name}` places are filled in by Argus. Keep them, exactly, in the translation.
- A counted phrase is keyed by its English plural and has one form per plural category the language uses (`one` and
  `other` in Spanish and French; all six in Arabic). `{n}` is the count.
- A sentence missing from the file shows in English, never as a key.

`tests/test_translations.py` reads every sentence the interface can show (the `t()` and `tn()` calls, the frame in
`index.html`, the server's activity phrases and the report templates) and fails if a language lacks one, keeps one
nothing uses, changes a `{place}`, or misses a plural form. Adding a language means a new file, one line in each of
`argus/i18n.py`, `frontend/src/i18n.ts` and `argus/web/js/lang.js` (the test checks the three agree), and its
direction.

The translations were written carefully but not yet reviewed by native speakers: before relying on a language with
clients, have someone who reads it check the file. Fixes are a one-line change.

## For API clients

- `GET /api/report-templates?language=ar` returns the templates' names, headings and hints in that language;
  `POST /api/cases/{id}/reports` takes `"language": "ar"` to start a report in it. An unknown language gets English;
  more than 8 characters is refused (422).
- Activity entries keep their English `text` and add `phrase`: the sentence's English form and its values (a value can
  itself be a phrase), so a client can say it in its own language from the same catalogues, served at
  `/static/locales/<code>.json`.
