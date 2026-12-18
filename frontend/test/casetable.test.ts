import assert from "node:assert/strict";
import { test } from "node:test";
import { PAGE, csvCell, filterRows, rowsOf, sortRows, toCsv } from "../src/casetable";
import { current, isSelected, openCase, passes, select, setFilters, subscribe } from "../src/selection";
import type { Case, CaseItem } from "../src/types";

const at = (d: string): string => `${d}T10:00:00+00:00`;

function item(id: string, kind: CaseItem["kind"], fields: Partial<CaseItem> = {}): CaseItem {
  return { id, case_id: "c1", kind, title: id, body: "", data: {}, occurred_at: null, created_by: "ana",
    created_at: at("2026-01-01"), updated_at: null, ...fields };
}

const CASE: Case = {
  id: "c1", title: "Harbour fraud", status: "open",
  items: [
    item("p1", "entity", { data: { type: "person", value: "Mara Quist", attributes: { born: "1980" } }, created_at: at("2026-02-01") }),
    item("p2", "entity", { data: { type: "person", value: "Child", protected: true }, created_at: at("2026-02-02") }),
    item("o1", "entity", { data: { type: "organisation", value: "Quist Shipping" }, created_at: at("2026-02-03") }),
    item("l1", "link", { data: { from: "p1", to: "o1", relation: "director", confidence: "likely", since: "2019" } }),
    item("e1", "event", { title: "Board meeting", occurred_at: at("2019-05-04"), created_by: "ben" }),
    item("n1", "note", { title: "Lead", body: "=cmd|' /C calc'!A0", data: { ai: true } }),
    item("s1", "scan", { data: { target: "quist.example", investigation_id: "inv" } }),
  ],
  captures: [{ id: "cap1", case_id: "c1", kind: "page", url: "https://quist.example/", final_url: "https://www.quist.example/",
    title: "Home page", note: "", digest: "ab".repeat(32), captured_by: "ana", captured_at: at("2026-03-01"), timestamped: true, warnings: [] }],
};

test("every item and capture becomes one row, described for people", () => {
  const rows = rowsOf(CASE);
  assert.equal(rows.length, 8);
  const by = new Map(rows.map((r) => [r.ref.id, r]));
  assert.equal(by.get("p1")!.label, "Person");
  assert.match(by.get("p1")!.detail, /born: 1980/);
  assert.equal(by.get("p2")!.protected, true);
  assert.equal(by.get("l1")!.what, "Mara Quist → Quist Shipping");
  assert.match(by.get("l1")!.detail, /director · likely · 2019–now/);
  assert.equal(by.get("e1")!.when, at("2019-05-04"));
  assert.equal(by.get("n1")!.ai, true);
  assert.equal(by.get("s1")!.what, "quist.example");
  assert.deepEqual(by.get("cap1")!.ref, { type: "capture", id: "cap1" });
  assert.match(by.get("cap1")!.detail, /→ https:\/\/www\.quist\.example\/ · SHA-256 abab/);
});

test("sorting by date puts undated rows last in both directions, and text sorts ignore case", () => {
  const rows = rowsOf({ ...CASE, items: [...CASE.items, item("x", "note", { created_at: null })] });
  const newest = sortRows(rows, { key: "when", desc: true });
  assert.equal(newest[0]!.ref.id, "cap1");
  assert.equal(newest.at(-1)!.ref.id, "x");
  const oldest = sortRows(rows, { key: "when", desc: false });
  assert.equal(oldest[0]!.ref.id, "e1");
  assert.equal(oldest.at(-1)!.ref.id, "x");
  const byWhat = sortRows(rows, { key: "what", desc: false }).map((r) => r.what);
  assert.deepEqual(byWhat.slice(0, 2), ["Board meeting", "Child"]);
});

test("filters match every word, in any field, and by kind", () => {
  const rows = rowsOf(CASE);
  assert.deepEqual(filterRows(rows, { text: "quist SHIPPING", kinds: [] }).map((r) => r.ref.id).sort(), ["l1", "o1"]);
  assert.deepEqual(filterRows(rows, { text: "", kinds: ["capture"] }).map((r) => r.ref.id), ["cap1"]);
  assert.deepEqual(filterRows(rows, { text: "ben", kinds: [] }).map((r) => r.ref.id), ["e1"]);
  assert.equal(passes({ text: "", kinds: [] }, "note", "anything"), true);
  assert.equal(passes({ text: "zzz", kinds: [] }, "note", "anything"), false);
});

test("CSV cells can't run as formulas and quote what needs quoting", () => {
  assert.equal(csvCell("=1+1"), "'=1+1");
  assert.equal(csvCell("+44 20"), "'+44 20");
  assert.equal(csvCell("@SUM(A1)"), "'@SUM(A1)");
  assert.equal(csvCell('say "hi", then'), '"say ""hi"", then"');
  assert.equal(csvCell("plain"), "plain");
  const csv = toCsv(rowsOf(CASE));
  assert.ok(csv.startsWith("Kind,What,Details,When,By\r\n"));
  assert.ok(csv.includes(`Lead,"'=cmd|' /C calc'!A0"`) || csv.includes("'=cmd|' /C calc'!A0"));
  assert.equal(csv.split("\r\n").length, 8 + 2);
});

test("the selection is shared, cleared by another case and kept by the same one", () => {
  const seen: (string | null)[] = [];
  const stop = subscribe((s) => seen.push(s.selected?.id ?? null));
  openCase("c1");
  select({ type: "item", id: "p1" }, "table");
  assert.equal(current().origin, "table");
  assert.ok(isSelected({ type: "item", id: "p1" }));
  assert.ok(!isSelected({ type: "capture", id: "p1" }));
  select({ type: "item", id: "p1" }, "map"); // the same selection again: nobody is told
  setFilters({ text: "quist" });
  openCase("c1");
  assert.equal(current().selected?.id, "p1");
  assert.equal(current().filters.text, "quist");
  openCase("c2");
  assert.equal(current().selected, null);
  assert.equal(current().filters.text, "");
  stop();
  select({ type: "item", id: "zz" });
  assert.deepEqual(seen, [null, "p1", "p1", null]); // opened, selected, filtered, another case
  assert.ok(Object.isFrozen(current()) && Object.isFrozen(current().filters));
});

test("a failing listener doesn't stop the others", () => {
  let reached = false;
  const a = subscribe(() => { throw new Error("boom"); });
  const b = subscribe(() => { reached = true; });
  const quiet = console.error;
  console.error = () => {};
  try {
    select({ type: "capture", id: "cap1" });
  } finally {
    console.error = quiet;
    a();
    b();
  }
  assert.ok(reached);
});

test("the first page is large enough for an ordinary case", () => {
  assert.ok(PAGE >= 100);
});
