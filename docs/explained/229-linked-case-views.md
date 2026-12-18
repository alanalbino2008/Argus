# Linked case views: one selection and one filter

A case can be looked at in several ways: the **Timeline**, the **Link chart**, the **Map** and the **Table**, with
the **Overview** for its evidence and entities. Before 1.234.0 each kept its own selection, so following one person
from the network to the map to the documents meant finding them again in each view. From 1.234.0 the views are
linked: **one selection and one filter for the whole case**, shared by every view.

## The bar above the views

The Timeline, Link chart, Map and Table tabs share a bar at the top:

- **Filter every view**: words every match must contain, in any field (a name, an address, a word from a note);
- **Show**: one kind of thing (entities, links, events, notes, scans or evidence), or everything;
- **Selected**: what is selected now, with **Show in …** for each view that can show it, and **Clear selection**.

The filter and the selection stay as they are when you switch tab. Opening another case clears both.

## What each view does with them

| View | Selecting there | Following a selection made elsewhere | The filter |
|---|---|---|---|
| Table | Choose a row's name | The row is highlighted, with its details below | Hides rows that don't match |
| Link chart | Tap a person, an organisation or a link | The node (or the link and both ends) is selected and centred; the rest is faded; details at the side | Fades what doesn't match, keeping the network's shape |
| Map | Choose a marker or a place in the list | The place is centred, zoomed in and opened | Hides markers and places that don't match |
| Timeline | Choose an entry's title | The entry is marked and scrolled into view | Hides entries that don't match, and the activity chart counts only what is shown |
| Overview | (choose in another view, then **Show in Overview**) | The entity or the evidence is outlined and scrolled into view | — |

**Show in …** offers only the views that can show the selection:

| Selected | Shown in |
|---|---|
| A person, organisation or other entity | Table, Link chart, Map (if it has a place), Overview |
| A link between two entities | Table, Link chart |
| An event | Table, Timeline |
| Evidence | Table, Timeline, Map (a photo with a location), Overview |
| A note or a scan | Table |

Some timeline entries refer to nothing in the case itself (a change a linked scan found, say). They follow the
words of the filter, and are hidden while a kind is chosen.

## Privacy

Nothing new leaves the browser, and nothing is stored: the selection and the filter live in the open page only. A
protected person stays unnamed on the link chart. Filtering by their name there matches nothing, because the chart
never had their name.

## Accessibility

Every selection can be made by keyboard: titles and names are buttons, with `aria-pressed` showing what is selected.
The selection is announced politely. The accessibility check (WCAG 2.2 AA, light, dark and phone) now covers the
Link chart, the Map and the Timeline as well as the Table, with something selected. Opening them up to the check
found three problems, all fixed in this release:

- the timeline's activity chart was marked as a picture although its bars are buttons; it is now a labelled group;
- the label of a selected timeline entry lost contrast on the highlighted background; the entry is now marked with a
  bar at its edge instead;
- in dark mode, names in the link chart's side panel didn't stand out enough from the text around them; they are now
  underlined.

## For developers

Each view subscribes to `argus/web/js/app/selection.js` (1.233.0). Helpers added in this release:

- `kindOf(case, ref)` gives the kind the filter matches;
- `refPasses(filters, case, ref, text)` filters anything that refers to a case item;
- `showIn(element, tab)` asks the case page to switch tab.

A view ignores changes it made itself (`origin`), so it never redraws in a loop.
