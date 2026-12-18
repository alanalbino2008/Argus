// The case board (1.236.0): the card shape the API returns, and the pure logic the board uses. No DOM here.

import { t } from "./i18n";

export type Status = "todo" | "doing" | "done" | "dropped";

export interface Task {
  id: string;
  case_id: string;
  kind: "lead" | "task";
  title: string;
  body: string;
  status: Status;
  assignee: string | null;
  due_on: string | null;
  about: { type: "item" | "capture"; id: string } | null;
  position: number;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
  done_at: string | null;
}

export const COLUMNS: readonly (readonly [Status, string])[] = [["todo", t("To do")], ["doing", t("In progress")], ["done", t("Done")]];
export const STATUS_NAMES: Record<Status, string> = { todo: t("To do"), doing: t("In progress"), done: t("Done"), dropped: t("Dropped") };
export const BOARD_EVENT = "argus:case-board";

/** The cards of each column in their order; ``mine`` keeps only the cards given to that person. */
export function columnsOf(tasks: readonly Task[], mine: string | null = null): Record<Status, Task[]> {
  const out: Record<Status, Task[]> = { todo: [], doing: [], done: [], dropped: [] };
  for (const task of tasks) if (!mine || task.assignee === mine) out[task.status].push(task);
  for (const list of Object.values(out)) list.sort((a, b) => a.position - b.position || String(a.created_at).localeCompare(String(b.created_at)));
  return out;
}

/** Today as YYYY-MM-DD, in the reader's own time zone. */
export function today(now: Date = new Date()): string {
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}

/** "overdue", "due today" or "" for a card's date; a finished or dropped card is never overdue. */
export function dueState(task: Pick<Task, "due_on" | "status">, on: string): "" | "overdue" | "today" {
  if (!task.due_on || task.status === "done" || task.status === "dropped") return "";
  return task.due_on < on ? "overdue" : task.due_on === on ? "today" : "";
}

/** Where a card dropped on ``before`` (or at the end, when null) lands in ``column``, counting without itself. */
export function dropIndex(column: readonly Task[], moving: string, before: string | null): number {
  const others = column.filter((task) => task.id !== moving);
  if (!before) return others.length;
  const at = others.findIndex((task) => task.id === before);
  return at < 0 ? others.length : at;
}
