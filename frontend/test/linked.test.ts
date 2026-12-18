import assert from "node:assert/strict";
import { test } from "node:test";
import { LINKED, tabsFor } from "../src/linkbar";
import { filtering, kindOf, refPasses } from "../src/selection";

const CASE = { items: [{ id: "p1", kind: "entity" }, { id: "l1", kind: "link" }, { id: "e1", kind: "event" }] };
const none = { text: "", kinds: [] as string[] };

test("a reference's kind comes from the case: items by their kind, captures as evidence", () => {
  assert.equal(kindOf(CASE, { type: "item", id: "p1" }), "entity");
  assert.equal(kindOf(CASE, { type: "item", id: "l1" }), "link");
  assert.equal(kindOf(CASE, { type: "capture", id: "x" }), "capture");
  assert.equal(kindOf(CASE, { type: "item", id: "gone" }), "");
  assert.equal(kindOf(CASE, { type: "investigation", id: "inv" }), "");
  assert.equal(kindOf(CASE, null), "");
});

test("the filter applies to timeline entries and places through what they refer to", () => {
  const people = { text: "", kinds: ["entity"] };
  assert.ok(refPasses(people, CASE, { type: "item", id: "p1" }, "Mara"));
  assert.ok(!refPasses(people, CASE, { type: "item", id: "e1" }, "Board meeting"));
  // a linked scan's own finding refers to nothing in the case: shown only while no kind is chosen
  assert.ok(!refPasses(people, CASE, { type: "investigation", id: "inv" }, "Mara"));
  assert.ok(refPasses({ text: "mara", kinds: [] }, CASE, { type: "investigation", id: "inv" }, "Found Mara"));
  assert.ok(!refPasses({ text: "mara", kinds: [] }, CASE, undefined, "Board meeting"));
  assert.ok(refPasses(none, CASE, undefined, "anything"));
});

test("filtering is on only with words or a kind", () => {
  assert.equal(filtering(none), false);
  assert.equal(filtering({ text: "  ", kinds: [] }), false);
  assert.equal(filtering({ text: "x", kinds: [] }), true);
  assert.equal(filtering({ text: "", kinds: ["note"] }), true);
});

test("a selection is offered only in the views that can show it", () => {
  assert.deepEqual(tabsFor("entity").sort(), ["chart", "map", "overview", "table"]);
  assert.deepEqual(tabsFor("link").sort(), ["chart", "table"]);
  assert.deepEqual(tabsFor("capture").sort(), ["map", "overview", "table", "timeline"]);
  assert.deepEqual(tabsFor("event").sort(), ["table", "timeline"]);
  assert.deepEqual(tabsFor("note"), ["table"]);
  assert.deepEqual(LINKED.map(([k]) => k), ["timeline", "chart", "map", "table"]);
});
