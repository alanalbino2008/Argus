// The Table tab of a case (1.233.0): every entity, link, event, note, scan and piece of evidence in
// one sortable, filterable table. A row selected here is the case's selection (selection.ts), which
// the other views of the case follow.

import { dmy, formatDate, timeAgo } from "@legacy/dom.js";
import { render } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { type Filters, type Ref, current, openCase, passes, select, setFilters, subscribe } from "./selection";
import type { Capture, Case, CaseItem } from "./types";

const ORIGIN = "table";
/** Rows drawn at first; "Show more" adds this many again, so a case with thousands of items stays quick. */
export const PAGE = 200;

export const KINDS: readonly (readonly [string, string])[] = [
  ["entity", "Entities"], ["link", "Links"], ["event", "Events"], ["note", "Notes"], ["scan", "Scans"], ["capture", "Evidence"],
];


export interface Row {
  ref: Ref;
  kind: string;
  /** What the row is, in a few words: an entity's type, "Evidence"… */
  label: string;
  what: string;
  detail: string;
  /** When it happened (an event), was captured (evidence) or was added (everything else). */
  when: string | null;
  by: string;
  protected: boolean;
  ai: boolean;
}

const str = (v: unknown): string => (typeof v === "string" ? v : v === null || v === undefined ? "" : String(v));
const titleCase = (s: string): string => (s ? s[0]!.toUpperCase() + s.slice(1) : s);

function itemRow(item: CaseItem, names: Map<string, string>): Row {
  const d = item.data;
  const base = { ref: { type: "item", id: item.id } as Ref, kind: item.kind, by: item.created_by, protected: false, ai: false };
  switch (item.kind) {
    case "entity": {
      const attrs = Object.entries((d["attributes"] as Record<string, unknown> | undefined) ?? {})
        .map(([k, v]) => `${k}: ${str(v)}`).join(" · ");
      return { ...base, label: titleCase(str(d["type"]) || "entity"), what: str(d["value"]) || item.title,
        detail: [attrs, item.body].filter(Boolean).join(" — "), when: item.created_at, protected: d["protected"] === true };
    }
    case "link": {
      const span = [str(d["since"]), str(d["until"])].some(Boolean) ? `${dmy(str(d["since"])) || "?"}–${dmy(str(d["until"])) || "now"}` : "";
      const detail = [str(d["relation"]), str(d["confidence"]), str(d["label"]), span].filter(Boolean).join(" · ");
      return { ...base, label: "Link", what: `${names.get(str(d["from"])) ?? "?"} → ${names.get(str(d["to"])) ?? "?"}`,
        detail, when: item.created_at };
    }
    case "event":
      return { ...base, label: "Event", what: item.title, detail: item.body, when: item.occurred_at ?? item.created_at };
    case "scan":
      return { ...base, label: "Scan", what: str(d["target"]) || item.title, detail: "Linked scan", when: item.created_at };
    default:
      return { ...base, label: "Note", what: item.title, detail: item.body, when: item.created_at, ai: Boolean(d["ai"]) };
  }
}

function captureRow(c: Capture): Row {
  const detail = [c.final_url && c.final_url !== c.url ? `${c.url} → ${c.final_url}` : c.url, c.digest ? `SHA-256 ${c.digest.slice(0, 16)}…` : ""];
  return { ref: { type: "capture", id: c.id }, kind: "capture", label: "Evidence", what: c.title || c.url || c.id,
    detail: detail.filter(Boolean).join(" · "), when: c.captured_at, by: c.captured_by, protected: false, ai: false };
}

/** Every row of a case, in no particular order. Protected entities keep their mark everywhere they appear. */
export function rowsOf(c: Case): Row[] {
  const names = new Map(c.items.filter((i) => i.kind === "entity").map((i) => [i.id, str(i.data["value"]) || i.title]));
  return [...c.items.map((i) => itemRow(i, names)), ...c.captures.map(captureRow)];
}

export type SortKey = "when" | "kind" | "what" | "by";
export interface Sort { key: SortKey; desc: boolean }

const time = (iso: string | null): number => (iso ? Date.parse(iso) || 0 : 0);

export function sortRows(rows: Row[], sort: Sort): Row[] {
  const cmp = (a: Row, b: Row): number => {
    if (sort.key === "when") {
      if (!a.when !== !b.when) return a.when ? -1 : 1; // undated rows last, whichever the direction
      return (time(a.when) - time(b.when)) * (sort.desc ? -1 : 1);
    }
    const av = sort.key === "kind" ? a.label : a[sort.key];
    const bv = sort.key === "kind" ? b.label : b[sort.key];
    return av.localeCompare(bv, undefined, { sensitivity: "base", numeric: true }) * (sort.desc ? -1 : 1);
  };
  return [...rows].sort(cmp);
}

export const filterRows = (rows: Row[], f: Filters): Row[] =>
  rows.filter((r) => passes(f, r.kind, `${r.label} ${r.what} ${r.detail} ${r.by}`));

/** A spreadsheet cell that can't run as a formula when the file is opened (CSV injection). */
export function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

export function toCsv(rows: Row[]): string {
  const lines = [["Kind", "What", "Details", "When", "By"], ...rows.map((r) => [r.label, r.what, r.detail, r.when ?? "", r.by])];
  return `${lines.map((cells) => cells.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

function download(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([`\ufeff${text}`], { type: "text/csv;charset=utf-8" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Icon({ name }: { name: string }) {
  return (
    <svg width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <use href={`#i-${name}`} />
    </svg>
  );
}

const COLUMNS: readonly (readonly [SortKey | null, string])[] = [["kind", "Kind"], ["what", "What"], [null, "Details"], ["when", "When"], ["by", "By"]];

function Header({ sort, onSort }: { sort: Sort; onSort: (key: SortKey) => void }) {
  return (
    <thead>
      <tr>
        {COLUMNS.map(([key, label]) => {
          if (!key) return <th scope="col">{label}</th>;
          const here = sort.key === key;
          return (
            <th scope="col" aria-sort={here ? (sort.desc ? "descending" : "ascending") : "none"}>
              <button type="button" class="th-sort" onClick={() => onSort(key)}>
                {label}<span aria-hidden="true">{here ? (sort.desc ? " ↓" : " ↑") : ""}</span>
              </button>
            </th>
          );
        })}
      </tr>
    </thead>
  );
}

function Details({ row, c }: { row: Row; c: Case }) {
  const item = row.ref.type === "item" ? c.items.find((i) => i.id === row.ref.id) : undefined;
  const capture = row.ref.type === "capture" ? c.captures.find((x) => x.id === row.ref.id) : undefined;
  const names = new Map(c.items.filter((i) => i.kind === "entity").map((i) => [i.id, str(i.data["value"]) || i.title]));
  const links = item?.kind === "entity"
    ? c.items.filter((i) => i.kind === "link" && (i.data["from"] === item.id || i.data["to"] === item.id))
    : [];
  return (
    <section class="card card-pad case-table-detail" aria-label="Selected row" id="case-table-detail">
      <div class="card-head">
        <h2><Icon name="info" />{row.label}: {row.what}</h2>
        <button type="button" class="btn sm ghost" onClick={() => select(null, ORIGIN)}>Clear selection</button>
      </div>
      {row.protected && <p class="pill warn">Protected: not named on the link chart, never profiled or sent to the AI analyst</p>}
      {item?.body && <p class="pre-wrap">{item.body}</p>}
      {capture && (
        <dl class="kv">
          <dt>Address</dt><dd class="break">{capture.final_url || capture.url}</dd>
          <dt>SHA-256</dt><dd class="mono break">{capture.digest}</dd>
          <dt>Captured</dt><dd>{formatDate(capture.captured_at)} by {capture.captured_by}{capture.timestamped ? " · timestamped" : ""}</dd>
          {capture.warnings.length > 0 && <><dt>Warnings</dt><dd>{capture.warnings.join("; ")}</dd></>}
        </dl>
      )}
      {links.length > 0 && (
        <>
          <h3 class="small">Links ({links.length})</h3>
          <ul class="plain-list">
            {links.map((l) => {
              const other = l.data["from"] === item?.id ? str(l.data["to"]) : str(l.data["from"]);
              return (
                <li>
                  <button type="button" class="link-button" onClick={() => select({ type: "item", id: other }, ORIGIN)}>{names.get(other) ?? "?"}</button>
                  <span class="muted"> · {str(l.data["relation"])}{l.data["label"] ? ` · ${str(l.data["label"])}` : ""}</span>
                </li>
              );
            })}
          </ul>
        </>
      )}
      <p class="muted small">Added by {row.by} · {timeAgo(row.when)}</p>
    </section>
  );
}

/** The order chosen last, kept while the page is open, so coming back to the tab doesn't reset it. */
let lastSort: Sort = { key: "when", desc: true };

export function CaseTable({ c }: { c: Case }) {
  const [snap, setSnap] = useState(current());
  const [sort, setSortState] = useState<Sort>(lastSort);
  const setSort = (next: (s: Sort) => Sort): void => setSortState((s) => (lastSort = next(s)));
  const [shown, setShown] = useState(PAGE);
  useEffect(() => subscribe(setSnap), []);

  const all = useMemo(() => rowsOf(c), [c]);
  const rows = useMemo(() => sortRows(filterRows(all, snap.filters), sort), [all, snap.filters, sort]);
  const selected = snap.selected ? all.find((r) => r.ref.type === snap.selected!.type && r.ref.id === snap.selected!.id) : undefined;
  const isSel = (r: Row): boolean => r.ref === selected?.ref;
  const onSort = (key: SortKey): void => setSort((s) => ({ key, desc: s.key === key ? !s.desc : key === "when" }));
  const kind = snap.filters.kinds.length === 1 ? snap.filters.kinds[0]! : "";

  return (
    <div class="case-table">
      <div class="case-table-tools" role="search" aria-label="Filter the table">
        <label class="sr-only" for="case-table-filter">Filter rows</label>
        <input id="case-table-filter" class="input" type="search" placeholder="Filter: a name, a word, an address…" value={snap.filters.text}
          onInput={(e) => { setShown(PAGE); setFilters({ text: e.currentTarget.value }, ORIGIN); }} />
        <label class="sr-only" for="case-table-kind">Show</label>
        <select id="case-table-kind" class="select sm" value={kind}
          onChange={(e) => { setShown(PAGE); setFilters({ kinds: e.currentTarget.value ? [e.currentTarget.value] : [] }, ORIGIN); }}>
          <option value="">Everything</option>
          {KINDS.map(([k, label]) => <option value={k}>{label}</option>)}
        </select>
        <button type="button" class="btn sm" disabled={!rows.length} onClick={() => download(`${c.title || "case"} table.csv`, toCsv(rows))}>
          <Icon name="download" />Download CSV
        </button>
        <span class="muted small" role="status" aria-live="polite">{rows.length === all.length ? `${all.length} rows` : `${rows.length} of ${all.length} rows`}</span>
      </div>
      {rows.length ? (
        <div class="table-scroll card" role="region" tabIndex={0} aria-label="Case table">
          <table class="table" id="case-table">
            <caption class="sr-only">Everything in the case. Choose a row's name to select it in every view of the case.</caption>
            <Header sort={sort} onSort={onSort} />
            <tbody>
              {rows.slice(0, shown).map((r) => (
                <tr key={`${r.ref.type}:${r.ref.id}`} class={isSel(r) ? "selected" : undefined} data-ref={`${r.ref.type}:${r.ref.id}`}>
                  <td class="nowrap">{r.label}</td>
                  <td>
                    <button type="button" class="link-button" aria-pressed={isSel(r)} onClick={() => select(isSel(r) ? null : r.ref, ORIGIN)}>{r.what || "(untitled)"}</button>
                    {r.protected && <span class="pill warn">Protected</span>}
                    {r.ai && <span class="pill">AI draft</span>}
                  </td>
                  <td class="case-table-detail-cell">{r.detail}</td>
                  <td class="nowrap">{r.when ? (r.kind === "event" ? formatDate(r.when) : dmy(r.when)) : "—"}</td>
                  <td>{r.by}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > shown && (
            <div class="card-pad">
              <button type="button" class="btn sm" onClick={() => setShown((n) => n + PAGE)}>Show {Math.min(PAGE, rows.length - shown)} more</button>
            </div>
          )}
        </div>
      ) : (
        <div class="empty-hint"><Icon name="info" /><span>{all.length ? "No row matches the filter." : "Nothing in this case yet: add entities, events, notes or evidence."}</span></div>
      )}
      {selected && <Details row={selected} c={c} />}
    </div>
  );
}

let mounted: HTMLElement | null = null;

/** Draw the table in `view`; the case's other tabs call teardownTable() when they take over. */
export async function renderTable(view: HTMLElement, c: Case): Promise<void> {
  teardownTable();
  openCase(c.id);
  view.textContent = "";
  render(<CaseTable c={c} />, view);
  mounted = view;
}

export function teardownTable(): void {
  if (mounted) render(null, mounted);
  mounted = null;
}

