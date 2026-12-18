// The bar above a case's linked views (1.234.0): one filter and one selection for the Timeline, Link chart,
// Map and Table, and buttons that show the selection in the other views.

import { t } from "./i18n";
import { render } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { Icon, KINDS, rowsOf } from "./casetable";
import { current, filtering, select, setFilters, showIn, subscribe } from "./selection";
import type { Case } from "./types";

/** The tabs that follow the selection, in the order the case page shows them. */
export const LINKED: readonly (readonly [string, string])[] = [
  ["timeline", t("Timeline")], ["chart", t("Link chart")], ["map", t("Map")], ["table", t("Table")],
];
const ORIGIN = "linkbar";

/** Where a selection can be shown: everything is in the Table; dated things (events, evidence) on the timeline;
 * entities and links on the link chart; entities and evidence (photos) can have a place on the map, and appear in
 * the Overview. */
export function tabsFor(kind: string): string[] {
  const tabs = ["table"];
  if (kind === "event" || kind === "capture") tabs.push("timeline");
  if (kind === "entity" || kind === "link") tabs.push("chart");
  if (kind === "entity" || kind === "capture") tabs.push("map", "overview");
  return tabs;
}

export function LinkBar({ c, tab }: { c: Case; tab: string }) {
  const [snap, setSnap] = useState(current());
  useEffect(() => subscribe(setSnap), []);
  const rows = useMemo(() => rowsOf(c), [c]);
  const sel = snap.selected ? rows.find((r) => r.ref.type === snap.selected!.type && r.ref.id === snap.selected!.id) : undefined;
  const kind = snap.filters.kinds.length === 1 ? snap.filters.kinds[0]! : "";
  const targets = sel ? tabsFor(sel.kind).filter((x) => x !== tab) : [];
  const label = (x: string): string => LINKED.find(([k]) => k === x)?.[1] ?? t("Overview");

  return (
    <div class="case-linkbar" role="search" aria-label={t("Filter and selection for this case’s views")}>
      <label class="sr-only" for="case-filter">{t("Filter the case’s views")}</label>
      <input id="case-filter" class="input" type="search" placeholder={t("Filter every view: a name, a word, an address…")}
        value={snap.filters.text} onInput={(e) => setFilters({ text: e.currentTarget.value }, ORIGIN)} />
      <label class="sr-only" for="case-filter-kind">{t("Show")}</label>
      <select id="case-filter-kind" class="select sm" value={kind}
        onChange={(e) => setFilters({ kinds: e.currentTarget.value ? [e.currentTarget.value] : [] }, ORIGIN)}>
        <option value="">{t("Everything")}</option>
        {KINDS.map(([k, text]) => <option value={k}>{text}</option>)}
      </select>
      {filtering(snap.filters) && (
        <button type="button" class="btn sm ghost" onClick={() => setFilters({ text: "", kinds: [] }, ORIGIN)}>{t("Clear filter")}</button>
      )}
      {sel ? (
        <div class="case-selection" aria-live="polite">
          <span class="pill accent"><Icon name="check" />{t("Selected: {kind} · {what}", { kind: sel.label, what: sel.what || t("(untitled)") })}</span>
          {targets.map((x) => (
            <button type="button" class="btn sm" key={x} onClick={(e) => showIn(e.currentTarget, x)}>{t("Show in {view}", { view: label(x) })}</button>
          ))}
          <button type="button" class="btn sm ghost" onClick={() => select(null, ORIGIN)}>{t("Clear selection")}</button>
        </div>
      ) : (
        <span class="muted small case-selection-hint">{t("Select something in any view to follow it in the others.")}</span>
      )}
    </div>
  );
}

let mounted: HTMLElement | null = null;

export function mountLinkBar(el: HTMLElement, c: Case, tab: string): void {
  teardownLinkBar();
  el.textContent = "";
  render(<LinkBar c={c} tab={tab} />, el);
  mounted = el;
}

export function teardownLinkBar(): void {
  if (mounted) render(null, mounted);
  mounted = null;
}
