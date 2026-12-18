import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type Comment, countsByTarget, initials, insertMention, mentionsIn, openThreads, splitMentions, targetOf, threadsFor,
  viewersText,
} from "../src/collabcore";

const comment = (id: string, extra: Partial<Comment> = {}): Comment => ({
  id, case_id: "c1", target: { type: "item", id: "i1" }, parent_id: null, body: id, mentions: [], created_by: "ana@x.org",
  created_at: null, edited_at: null, deleted: false, resolved_at: null, resolved_by: null, ...extra,
});

test("comments are about the selection, or the case when nothing is selected", () => {
  assert.deepEqual(targetOf("c1", null), { type: "case", id: "c1" });
  assert.deepEqual(targetOf("c1", { type: "capture", id: "ev1" }), { type: "capture", id: "ev1" });
});

test("threads group replies under their first comment, per target", () => {
  const all = [
    comment("a"), comment("b", { parent_id: "a" }), comment("c", { target: { type: "case", id: "c1" } }),
    comment("d", { parent_id: "gone" }), comment("e", { resolved_at: "2026-01-01T00:00:00Z" }),
  ];
  const threads = threadsFor(all, { type: "item", id: "i1" });
  assert.deepEqual(threads.map((t) => [t.root.id, t.replies.map((r) => r.id)]), [["a", ["b"]], ["d", []], ["e", []]]);
  assert.equal(openThreads(threads), 2); // "e" is resolved
  assert.equal(openThreads([{ root: comment("x", { deleted: true }), replies: [] }]), 0);
  const counts = countsByTarget([...all, comment("f", { deleted: true })]);
  assert.equal(counts.get("item:i1"), 4);
  assert.equal(counts.get("case:c1"), 1);
});

test("mentions are inserted at the caret and kept only while their name is in the text", () => {
  const people = [{ id: "ben@x.org", name: "Ben Field" }, { id: "cy@x.org", name: "Cy" }];
  assert.deepEqual(insertMention("Look", 4, "Ben Field"), { text: "Look @Ben Field ", caret: 16 });
  assert.deepEqual(insertMention("", 0, "Cy"), { text: "@Cy ", caret: 4 });
  assert.equal(insertMention("a b", 2, "Cy").text, "a @Cy b");
  assert.deepEqual(mentionsIn("thanks @Ben Field", ["ben@x.org", "cy@x.org", "ben@x.org"], people), ["ben@x.org"]);
  assert.deepEqual(mentionsIn("@Cy", ["nobody@x.org"], people), []);
});

test("mentioned names are picked out of a comment's text", () => {
  assert.deepEqual(splitMentions("ask @Ben Field and @Ben", ["Ben", "Ben Field"]), [
    { text: "ask ", mention: false }, { text: "@Ben Field", mention: true }, { text: " and ", mention: false },
    { text: "@Ben", mention: true },
  ]);
  assert.deepEqual(splitMentions("no one", []), [{ text: "no one", mention: false }]);
});

test("who else is here, in words", () => {
  const v = (name: string, tab: string, you = false) => ({ who: name, name, tab, you });
  assert.equal(viewersText([v("Me", "map", true)]), "");
  assert.equal(viewersText([v("Me", "map", true), v("Ben", "chart")]), "Also here: Ben (Link chart)");
  assert.equal(viewersText([v("A", "table"), v("B", "map"), v("C", "weird")]), "Also here: A (Table), B (Map) and C (the case)");
  assert.equal(initials("Ana Lyst"), "AL");
  assert.equal(initials("ben@example.org"), "B");
});
