import assert from "node:assert/strict";
import { test } from "node:test";
import { type Question, formatScore, newest, nextId, ratingOf, refreshed, scoreOf, standing, undiagnostic, withCell } from "../src/achcore";

const question = (extra: Partial<Question> = {}): Question => ({
  id: "qn_1", case_id: "c1", question: "Who?", status: "open", conclusion: "", version: 1, created_by: "ana",
  created_at: null, updated_by: "ana", updated_at: null,
  hypotheses: [{ id: "h1", text: "The director" }, { id: "h2", text: "A fraudster" }],
  evidence: [{ id: "e1", text: "Laptop", credibility: "high", relevance: "high" }, { id: "e2", text: "Abroad", credibility: "medium", relevance: "low" }],
  ratings: { "e1:h1": "C", "e1:h2": "II", "e2:h1": "N", "e2:h2": "N" },
  analysis: {
    ranking: [{ hypothesis: "h1", inconsistency: 0, support: 1, rated: 2 }, { hypothesis: "h2", inconsistency: 2, support: 0, rated: 2 }],
    leading: ["h1"], diagnostic: { e1: true, e2: false }, rests_on: ["e1"], unrated: 0,
  },
  ...extra,
});

test("new ids skip the ones already taken", () => {
  assert.equal(nextId("h", []), "h1");
  assert.equal(nextId("h", [{ id: "h1" }, { id: "h3" }]), "h4");
  assert.equal(nextId("e", [{ id: "e2" }]), "e3");
  assert.equal(nextId("e", [{ id: "e2" }, { id: "e3" }]), "e4");
});

test("cells, scores and rows that tell nothing apart", () => {
  const q = question();
  assert.equal(ratingOf(q, "e1", "h2"), "II");
  assert.equal(ratingOf(q, "e9", "h1"), "NA");
  assert.deepEqual(scoreOf(q, "h2"), { hypothesis: "h2", inconsistency: 2, support: 0, rated: 2 });
  assert.equal(scoreOf(q, "h9").inconsistency, 0);
  assert.equal(undiagnostic(q, "e2"), true); // N for both answers
  assert.equal(undiagnostic(q, "e1"), false);
  assert.equal(undiagnostic(question({ ratings: {}, analysis: { ...q.analysis, diagnostic: { e1: false } } }), "e1"), false); // not rated yet
});

test("changing a cell leaves the question it came from alone; NA clears it", () => {
  const q = question();
  const changed = withCell(q, "e2", "h1", "I");
  assert.equal(changed.ratings["e2:h1"], "I");
  assert.equal(q.ratings["e2:h1"], "N");
  assert.equal("e1:h1" in withCell(q, "e1", "h1", "NA").ratings, false);
});

test("where the question stands, in words", () => {
  const q = question();
  assert.equal(standing(q), "Least evidence against: “The director”.");
  assert.equal(standing({ ...q, analysis: { ...q.analysis, leading: ["h1", "h2"] } }), "Tied, with the same evidence against: “The director” and “A fraudster”.");
  assert.equal(standing({ ...q, analysis: { ...q.analysis, leading: [] } }), "Not rated yet.");
  assert.equal(standing({ ...q, hypotheses: [q.hypotheses[0]!] }), "Add at least two possible answers.");
  assert.deepEqual([formatScore(0), formatScore(2), formatScore(1.4), formatScore(2.25)], ["0", "2", "1.4", "2.3"]);
});

test("replies that arrive late never put an older version back", () => {
  const v3 = question({ version: 3 }), v2 = question({ version: 2, question: "old" }), other = question({ id: "qn_2", version: 1 });
  assert.equal(newest([v3, other], v2)[0]!.question, "Who?");
  assert.equal(newest([v2, other], v3)[0]!.version, 3);
  assert.equal(newest([v3], withCell(v3, "e1", "h1", "I"))[0]!.ratings["e1:h1"], "I"); // same version: the reader's own change
  const fresh = refreshed([v3, other], [v2, question({ id: "qn_2", version: 4 }), question({ id: "qn_3" })]);
  assert.deepEqual(fresh.map((q) => [q.id, q.version]), [["qn_1", 3], ["qn_2", 4], ["qn_3", 1]]);
});
