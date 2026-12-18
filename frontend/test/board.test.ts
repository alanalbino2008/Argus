import assert from "node:assert/strict";
import { test } from "node:test";
import { type Task, columnsOf, dropIndex, dueState, today } from "../src/boardcore";

const card = (id: string, extra: Partial<Task> = {}): Task => ({
  id, case_id: "c1", kind: "task", title: id, body: "", status: "todo", assignee: null, due_on: null, about: null,
  position: 1, created_by: "ana", created_at: `2026-01-01T00:00:0${id.length}Z`, updated_at: null, done_at: null, ...extra,
});

test("cards fall into their columns in order, and can be narrowed to one person's", () => {
  const tasks = [card("b", { position: 2 }), card("a", { position: 1, assignee: "ben" }), card("c", { status: "done", assignee: "ben" }),
    card("d", { status: "dropped" })];
  const cols = columnsOf(tasks);
  assert.deepEqual(cols.todo.map((t) => t.id), ["a", "b"]);
  assert.deepEqual([cols.done.length, cols.dropped.length, cols.doing.length], [1, 1, 0]);
  const mine = columnsOf(tasks, "ben");
  assert.deepEqual([mine.todo.map((t) => t.id), mine.done.map((t) => t.id)], [["a"], ["c"]]);
});

test("due dates: overdue, due today, and never for finished or dropped cards", () => {
  assert.equal(dueState({ due_on: "2026-01-01", status: "todo" }, "2026-01-02"), "overdue");
  assert.equal(dueState({ due_on: "2026-01-02", status: "doing" }, "2026-01-02"), "today");
  assert.equal(dueState({ due_on: "2026-01-03", status: "todo" }, "2026-01-02"), "");
  assert.equal(dueState({ due_on: "2026-01-01", status: "done" }, "2026-01-02"), "");
  assert.equal(dueState({ due_on: null, status: "todo" }, "2026-01-02"), "");
  assert.equal(today(new Date(2027, 0, 5)), "2027-01-05");
});

test("a dropped card lands before the card it was dropped on, counting without itself", () => {
  const col = [card("a"), card("b"), card("c")];
  assert.equal(dropIndex(col, "x", "b"), 1);
  assert.equal(dropIndex(col, "a", "c"), 1); // a leaves its place first
  assert.equal(dropIndex(col, "a", null), 2);
  assert.equal(dropIndex(col, "x", "gone"), 3);
});
