// Working together on a case (1.235.0): the shapes the collaboration API returns, and the pure logic the comments
// panel, the presence strip and the activity feed share. No DOM here, so the unit tests can run it in Node.

import { list, t } from "./i18n";

import type { Ref } from "./selection";

/** Something may have changed what is unread: the bell looks again. */
export const INBOX_EVENT = "argus:inbox";

export interface Target { type: "case" | "item" | "capture"; id: string }

export interface Comment {
  id: string;
  case_id: string;
  target: Target;
  parent_id: string | null;
  body: string;
  mentions: string[];
  created_by: string;
  created_at: string | null;
  edited_at: string | null;
  deleted: boolean;
  resolved_at: string | null;
  resolved_by: string | null;
}

export interface Person { id: string; name: string; role?: string }

export interface Viewer { who: string; name: string; tab: string; you: boolean; seen_at?: string | null }

export interface LiveState {
  viewers: Viewer[];
  case_version: string;
  comments_version: string;
  board_version: string;
  signature: string;
}

export interface Activity {
  id: string;
  at: string | null;
  who: string;
  name: string;
  kind: "action" | "item" | "capture" | "comment" | "task" | "question";
  text: string;
  /** The sentence as fixed English words and values (1.239.0), so it can be said in the analyst's language. */
  phrase?: Phrase;
  excerpt?: string;
  ref?: Target;
}

export interface Phrase { phrase: string; values?: Record<string, string | Phrase> }

/** A phrase from the server in the analyst's language: its words translated, each value put in (a value that is
 *  itself a phrase is said first). */
export function say(p: Phrase): string {
  const values: Record<string, string> = {};
  for (const [k, v] of Object.entries(p.values ?? {})) values[k] = typeof v === "string" ? v : say(v);
  return t(p.phrase, values);
}

export interface Notification {
  id: string;
  kind: "mention" | "reply" | "assigned" | "break_glass";
  case_id: string;
  case_title: string;
  comment_id: string;
  actor: string;
  actor_name?: string;
  excerpt: string;
  created_at: string | null;
  read: boolean;
}

export interface Thread { root: Comment; replies: Comment[] }

/** What a comment is about: the selection, or the whole case when nothing is selected. */
export function targetOf(caseId: string, ref: Ref | null): Target {
  return ref ? { type: ref.type, id: ref.id } : { type: "case", id: caseId };
}

const same = (a: Target, b: Target): boolean => a.type === b.type && a.id === b.id;

/** The threads on one target, oldest first, each with its replies in order. Replies whose first comment is
 * missing (more than the panel shows) start a thread of their own rather than vanish. */
export function threadsFor(comments: readonly Comment[], target: Target): Thread[] {
  const on = comments.filter((c) => same(c.target, target));
  const roots = new Map<string, Thread>(); // comments come oldest first, so a thread's first comment comes first
  for (const c of on) {
    const thread = c.parent_id ? roots.get(c.parent_id) : undefined;
    if (thread) thread.replies.push(c);
    else roots.set(c.id, { root: c, replies: [] });
  }
  return [...roots.values()];
}

/** How many comments (not deleted) each target has, keyed "type:id". */
export function countsByTarget(comments: readonly Comment[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const c of comments) {
    if (c.deleted) continue;
    const key = `${c.target.type}:${c.target.id}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

/** Open threads (unresolved, with something in them). */
export const openThreads = (threads: readonly Thread[]): number =>
  threads.filter((th) => !th.root.resolved_at && !(th.root.deleted && th.replies.every((r) => r.deleted))).length;

/** The people still @mentioned in the text: those picked whose "@Name" is still there. */
export function mentionsIn(text: string, picked: readonly string[], people: readonly Person[]): string[] {
  const byId = new Map(people.map((p) => [p.id, p.name]));
  return picked.filter((id, i) => picked.indexOf(id) === i && byId.has(id) && text.includes(`@${byId.get(id)}`));
}

/** The text with "@Name " put in at the caret (or the end), and where the caret goes after it. */
export function insertMention(text: string, caret: number, name: string): { text: string; caret: number } {
  const at = Math.max(0, Math.min(caret, text.length));
  const before = text.slice(0, at);
  const pad = before && !/\s$/.test(before) ? " " : "";
  const insert = `${pad}@${name} `;
  return { text: before + insert + text.slice(at), caret: at + insert.length };
}

const TAB_NAMES: Record<string, string> = {
  overview: t("Overview"), timeline: t("Timeline"), chart: t("Link chart"), map: t("Map"), table: t("Table"), board: t("Board"),
  report: t("Report"), activity: t("Activity"), people: t("People"), data: t("Data"), playbooks: t("Playbooks"), analyst: t("AI analyst"),
};

export const tabName = (tab: string): string => TAB_NAMES[tab] ?? t("the case");

/** "Also here: Ben Field (Map) and Ana Lyst (Table)", or "" when nobody else has the case open. */
export function viewersText(viewers: readonly Viewer[]): string {
  const others = viewers.filter((v) => !v.you).map((v) => t("{name} ({tab})", { name: v.name, tab: tabName(v.tab) }));
  return others.length ? t("Also here: {people}", { people: list(others) }) : "";
}

/** Initials for an avatar: "Ana Lyst" → "AL", "ben@example.org" → "B". */
export function initials(name: string): string {
  const words = name.replace(/@.*$/, "").split(/[\s._-]+/).filter(Boolean);
  return (words.length > 1 ? words[0]![0]! + words[words.length - 1]![0]! : (words[0] ?? "?")[0]!).toUpperCase();
}

export interface Segment { text: string; mention: boolean }

/** The text cut into plain runs and "@Name" runs, for the names of the people a comment mentions. */
export function splitMentions(text: string, names: readonly string[]): Segment[] {
  const tags = [...new Set(names.filter(Boolean).map((n) => `@${n}`))].sort((a, b) => b.length - a.length);
  const out: Segment[] = [];
  let rest = text;
  while (rest) {
    let at = -1;
    let tag = "";
    for (const candidate of tags) {
      const i = rest.indexOf(candidate);
      if (i >= 0 && (at < 0 || i < at)) { at = i; tag = candidate; }
    }
    if (at < 0) { out.push({ text: rest, mention: false }); break; }
    if (at > 0) out.push({ text: rest.slice(0, at), mention: false });
    out.push({ text: tag, mention: true });
    rest = rest.slice(at + tag.length);
  }
  return out;
}
