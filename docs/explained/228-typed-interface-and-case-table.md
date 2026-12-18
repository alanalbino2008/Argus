# The typed interface and the case Table

From 1.233.0, new parts of the Argus interface are written in **TypeScript with Preact** instead of untyped
JavaScript. The first is the case **Table** tab. It also sets up the shared selection that the case's other views
will follow in later releases.

## The case Table

Case → **Table** lists everything in the case in one place:

| Kind | Shows |
|---|---|
| Entities | The type (person, organisation, email…), the value, attributes and notes, and *Protected* where it applies |
| Links | Both ends ("Mara Quist → Quist Shipping"), the relationship, confidence, label and when it held |
| Events | The title, what happened and when it happened |
| Notes | The title, the text, and *AI draft* for notes the AI analyst wrote |
| Scans | The scan's target |
| Evidence | The page's title, its address (and where it redirected), and the start of its SHA-256 fingerprint |

- **Sort** by kind, name, date or who added it; choose a column heading again to reverse the order. Rows with no
  date always come last. The order chosen is kept while the page stays open.
- **Filter** by words (every word must appear somewhere in the row) and by kind. A count shows how many rows match.
- **Download CSV** saves the rows currently shown. A cell that starts with `=`, `+`, `-` or `@` gets a leading `'`,
  so a spreadsheet won't run it as a formula.
- **Select a row** by choosing its name. The details appear below the table: the full text, an evidence
  capture's address, fingerprint, time and warnings, and an entity's links (choose one to select the other end).
  The selection belongs to the case, not the tab: switching tabs and coming back keeps it, and opening another case
  clears it.

Large cases show 200 rows at first; **Show more** adds 200 more each time.

## One selection for the whole case

The selection and filters live in one shared module (`argus/web/js/app/selection.js`) rather than in each view:

- `select(ref, origin)` selects an item or capture of the case (or `null` to clear);
- `subscribe(fn)` is told about every change, with the view that made it, so a view can follow a selection without
  reacting to its own;
- `setFilters({ text, kinds })` changes the shared filters;
- `openCase(id)` keeps the selection for the same case and clears it for another.

Both the typed views and the existing ones can use it: `import { select, subscribe } from "../app/selection.js"`.
The timeline, link chart, map and documents will follow it in 1.234.0.

## How the typed interface is built

| | |
|---|---|
| Sources | `frontend/src/*.ts(x)`, checked by `tsc` in strict mode (with `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`) |
| Build | `cd frontend && npm ci && npm run build` (esbuild) writes `argus/web/js/app/` |
| Shipped | The built files are committed and included in the Python package, so **installing or running Argus never needs Node** |
| Existing code | Typed code imports existing modules as `@legacy/dom.js`; the build turns that back into `../dom.js`, so both share one copy of each module and its state |
| Dependencies | Exact versions in `frontend/package-lock.json`: Preact 11.2.0 (MIT, credited in `argus/web/vendor/preact-LICENSE`), TypeScript 6.0.3 and esbuild 0.28.2 to build |
| Content Security Policy | Unchanged: the built files are ordinary same-origin modules with no `eval` |

The first line of every built file carries a fingerprint of the sources it was built from. A change to
`frontend/` that wasn't rebuilt is caught in two places:

- CI's **Interface (TypeScript)** job type-checks, runs the unit tests (`npm test`), rebuilds, fails if the result
  differs from the committed files by a single byte (`npm run verify`), and runs `npm audit`;
- `tests/test_frontend.py` recomputes the fingerprint without Node, so the ordinary Python test run catches it too.

Old views keep working until each is replaced, one at a time.

## Accessibility: WCAG 2.2 AA

The accessibility check (axe-core, every page in light and dark, on a phone, and with the command palette and the
phone's *More* sheet open) now tests against **WCAG 2.2 AA**, not 2.1 AA. It also opens a case's Table tab, with
real rows and one selected, in each of those three ways. The table:

- sits in a labelled scrolling region that can be reached with the keyboard;
- has `aria-sort` on its sortable columns;
- uses real buttons for selection, with `aria-pressed`;
- announces the matching-row count politely;
- makes every control at least 24 pixels tall (WCAG 2.2's minimum target size).

## Not changed

No API, data or setting changes. The case Table only reads the case the page has already loaded.
