# 146 — Navigation and pages that fit every screen (1.147.0)

## What changed

- **Wide screens (1200px and up)** show a labelled sidebar: the Argus name, then the pages grouped as
  *Investigate*, *Monitoring* and *Risk & compliance*. Narrower desktops keep the compact icon rail;
  phones keep the bottom tabs and the "More" sheet.
- The current page is marked with `aria-current="page"`. "More" is highlighted only when the page you're
  on is hidden behind it, and this is re-checked when the window crosses the phone breakpoint.
- The top bar shows the page title. An investigation's name and status appear only on the investigation
  pages (Overview, Graph, Paths, People) or while a scan is running.
- A "Skip to page content" button (first Tab stop) moves focus to the page, past the navigation.

## Layout rules shared by every page

| Element | Rule |
|---|---|
| Page header | Title and actions wrap; the description is capped at 72 characters per line |
| Tables | `setHTML` (`argus/web/js/dom.js`) wraps every `table.table` in a `.table-scroll` region with `role="region"`, `tabindex="0"` and a label taken from the nearest heading, so it scrolls sideways on its own and can be scrolled with the keyboard. This covers the app and the owner console. |
| Dialogs on phones | Fit the screen (`100dvh`), smaller padding, footer buttons wrap |
| Forms on phones | 16px text, so mobile browsers don't zoom in; buttons at least 40px tall |

## How it's checked

`tests/a11y/axe_audit.mjs` (run by `tests/test_accessibility.py` and the CI Accessibility job) visits
every page at desktop light, desktop dark and phone size and fails on any WCAG 2.1 AA violation, on a
page wider than the screen, or on a table outside a scrolling region. It also checks that opening
"More" keeps the current page and that Escape returns focus to the "More" button.

## The case workspace (1.148.0)

The case page reuses a few shared pieces, all in `argus/web/styles.css` under "case workspace":

| Piece | Used for |
|---|---|
| `.case-hero`, `.case-stats` | The case header and its counts |
| `.case-tabs` | The case's tabs (an ARIA tablist) |
| `.card-head h2 > svg` | The icon tile in every card heading |
| `.choice-grid`, `.choice-card` | Picking one of several options (playbooks); `role="radio"` with `aria-checked` |
| `.plan`, `.steps` | What a choice will do, as numbered steps |
| `.form-stack`, `.field`, `.check-row` | Forms with labels and tick boxes |
| `.dropzone` | Choosing a file to upload |
| `.known-chips` | Known details of a person |
| `.search-bar` | A row of search options |
| `details.fold` | Sections that open in place, with an icon, a title and a one-line description |
| `.cands`, `.cand`, `.score` | Candidates with a score dial and their agreeing and conflicting signals |
| `.ent`, `.scan-row` | Entities and linked scans |
| `.empty-hint` | What goes in an empty card |
