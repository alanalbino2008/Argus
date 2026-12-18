import assert from "node:assert/strict";
import { test } from "node:test";
import { type Block, cite, cleanTerms, dropAt, finding, insertAt, marksText, moveTo, newId, nudge, slug, suggestions, uncite, used } from "../src/studiocore";

const h = (id: string): Block => ({ id, type: "heading", text: id });
const t = (id: string, text = ""): Block => ({ id, type: "text", text, cites: [] });
const ids = (bs: Block[]): string[] => bs.map((b) => b.id);

test("blocks are added, moved and dropped in the right place", () => {
  const bs = [h("a"), t("b"), h("c")];
  assert.deepEqual(ids(insertAt(bs, 1, t("x"))), ["a", "x", "b", "c"]);
  assert.deepEqual(ids(insertAt(bs, 99, t("x"))), ["a", "b", "c", "x"]);
  assert.deepEqual(ids(nudge(bs, "a", 1)), ["b", "a", "c"]);
  assert.deepEqual(ids(nudge(bs, "a", -1)), ["a", "b", "c"]); // already first
  assert.deepEqual(ids(moveTo(bs, "c", dropAt(bs, "a", "c"))), ["c", "a", "b"]);
  assert.deepEqual(ids(moveTo(bs, "a", dropAt(bs, "c", "a"))), ["b", "a", "c"]); // before c, counted without a
  assert.equal(dropAt(bs, null), 3);
  assert.equal(dropAt(bs, "gone"), 3);
  assert.equal(newId([h("b1"), h("b3")]), "b4");
  assert.equal(newId([h("b3")]), "b2");
});

test("citing once, uncitng, and what the report uses", () => {
  const ref = { type: "capture", id: "c1" } as const;
  const once = cite(cite(t("b"), ref), ref);
  assert.equal(once.type === "text" && once.cites.length, 1);
  assert.deepEqual(cite(h("a"), ref), h("a")); // only text cites
  assert.equal(uncite(once, ref).type === "text" && (uncite(once, ref) as { cites: unknown[] }).cites.length, 0);
  const f = finding([once], { type: "item", id: "i1" });
  assert.equal(f.type, "finding");
  assert.deepEqual([...used([once, f])].sort(), ["capture:c1", "item:i1"]);
  assert.equal(marksText([1, 3]), "[1][3]");
  assert.equal(marksText(undefined), "");
});

test("redaction terms and suggestions", () => {
  assert.deepEqual(cleanTerms([" Mara  Quist ", "x", "Mara Quist", "AB"]), ["Mara Quist", "AB"]);
  const bs = [t("a", "Write to mara@example.org or call +44 20 7946 0958."), t("b", "mara@example.org again")];
  assert.deepEqual(suggestions(bs, []), ["mara@example.org", "+44 20 7946 0958"]);
  assert.deepEqual(suggestions(bs, ["MARA@example.org"]), ["+44 20 7946 0958"]);
  assert.equal(slug("  Quist: a brief!  "), "quist-a-brief");
  assert.equal(slug("—"), "report");
});
