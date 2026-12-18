// One selection and one set of filters for a case, shared by all its views (1.233.0).
//
// The Table selects here; the timeline, link chart, map and documents follow it (1.234.0). Plain
// subscribe/notify, so the untyped views in argus/web/js/ can use it as easily as Preact ones:
//
//   import { select, subscribe } from "../app/selection.js";

/** What is selected: an item of the case (entity, event, note, link, scan) or a capture (evidence). */
export interface Ref {
  type: "item" | "capture";
  id: string;
}

export interface Filters {
  /** Words every shown row must contain (case-insensitive). */
  text: string;
  /** Row kinds to show; empty means all. */
  kinds: readonly string[];
}

export interface Snapshot {
  caseId: string | null;
  selected: Ref | null;
  /** The view that made the selection, so it doesn't react to its own change. */
  origin: string;
  filters: Filters;
}

type Listener = (now: Snapshot) => void;

const EMPTY: Filters = Object.freeze({ text: "", kinds: Object.freeze([]) as readonly string[] });
let snapshot: Snapshot = Object.freeze({ caseId: null, selected: null, origin: "", filters: EMPTY });
const listeners = new Set<Listener>();

function update(change: Partial<Snapshot>): void {
  snapshot = Object.freeze({ ...snapshot, ...change });
  for (const fn of [...listeners]) {
    try {
      fn(snapshot);
    } catch (err) {
      console.error("selection listener failed", err);
    }
  }
}

export const current = (): Snapshot => snapshot;

/** Calls `fn` on every change; returns the function that stops it. */
export function subscribe(fn: Listener): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** A different case clears the selection and the filters; the same case keeps them. */
export function openCase(caseId: string): void {
  if (snapshot.caseId !== caseId) update({ caseId, selected: null, origin: "", filters: EMPTY });
}

export function select(ref: Ref | null, origin = ""): void {
  const same = ref && snapshot.selected && ref.type === snapshot.selected.type && ref.id === snapshot.selected.id;
  if (same || (!ref && !snapshot.selected)) return;
  update({ selected: ref ? Object.freeze({ type: ref.type, id: ref.id }) : null, origin });
}

export const isSelected = (ref: Ref): boolean =>
  snapshot.selected?.type === ref.type && snapshot.selected.id === ref.id;

export function setFilters(change: Partial<Filters>, origin = ""): void {
  const filters = Object.freeze({ ...snapshot.filters, ...change });
  update({ filters, origin });
}

/** Does a row's searchable text and kind pass the filters? */
export function passes(filters: Filters, kind: string, text: string): boolean {
  if (filters.kinds.length && !filters.kinds.includes(kind)) return false;
  const words = filters.text.toLowerCase().split(/\s+/).filter(Boolean);
  const hay = text.toLowerCase();
  return words.every((w) => hay.includes(w));
}

/** A case's item kinds (entity, link, event, note, scan) and "capture" for evidence: what the kind filter matches. */
export function kindOf(c: { items: readonly { id: string; kind: string }[] }, ref: { type: string; id: string } | null | undefined): string {
  if (!ref) return "";
  if (ref.type === "capture") return "capture";
  if (ref.type !== "item") return "";
  return c.items.find((i) => i.id === ref.id)?.kind ?? "";
}

/** Does something that refers to `ref` (a timeline entry, a map place, a chart node) pass the filters? Things
 * that refer to nothing in the case (a linked scan's own findings, say) only pass while no kind is chosen. */
export function refPasses(filters: Filters, c: Parameters<typeof kindOf>[0], ref: { type: string; id: string } | null | undefined, text: string): boolean {
  const kind = kindOf(c, ref);
  if (!kind && filters.kinds.length) return false;
  return passes(kind ? filters : { ...filters, kinds: [] }, kind, text);
}

export const filtering = (f: Filters): boolean => Boolean(f.text.trim() || f.kinds.length);

/** The case tab that should show the selection: the case page listens for this event and switches tab. */
export const TAB_EVENT = "argus:case-tab";

export function showIn(from: Element, tab: string): void {
  from.dispatchEvent(new CustomEvent(TAB_EVENT, { bubbles: true, detail: { tab } }));
}
