// Competing hypotheses (1.237.0): the question shape the API returns, and the pure logic the matrix uses. No DOM.
// The scoring itself is done by the server (argus/intel/ach.py), so every reader sees the same ranking.

import { list, t } from "./i18n";

export type Rating = "CC" | "C" | "N" | "I" | "II" | "NA";
export type Level = "high" | "medium" | "low";

export interface Hypothesis { id: string; text: string }
export interface Evidence {
  id: string;
  text: string;
  credibility: Level;
  relevance: Level;
  ref?: { type: "item" | "capture"; id: string };
}

export interface Analysis {
  ranking: { hypothesis: string; inconsistency: number; support: number; rated: number }[];
  leading: string[];
  diagnostic: Record<string, boolean>;
  rests_on: string[];
  unrated: number;
}

export interface Question {
  id: string;
  case_id: string;
  question: string;
  hypotheses: Hypothesis[];
  evidence: Evidence[];
  ratings: Record<string, Rating>;
  status: "open" | "concluded";
  conclusion: string;
  version: number;
  created_by: string;
  created_at: string | null;
  updated_by: string;
  updated_at: string | null;
  analysis: Analysis;
}

export const RATINGS: readonly (readonly [Rating, string, string])[] = [
  ["NA", "–", t("Not rated")],
  ["CC", "CC", t("Very consistent")],
  ["C", "C", t("Consistent")],
  ["N", "N", t("Neutral or not applicable")],
  ["I", "I", t("Inconsistent")],
  ["II", "II", t("Very inconsistent")],
];
export const RATING_NAMES: Record<Rating, string> = Object.fromEntries(RATINGS.map(([r, , name]) => [r, name])) as Record<Rating, string>;
export const LEVELS: readonly (readonly [Level, string])[] = [["high", t("High")], ["medium", t("Medium")], ["low", t("Low")]];
export const MAX_HYPOTHESES = 12;
export const MAX_EVIDENCE = 200;

export const cellKey = (evidence: string, hypothesis: string): string => `${evidence}:${hypothesis}`;

export function ratingOf(q: Pick<Question, "ratings">, evidence: string, hypothesis: string): Rating {
  return q.ratings[cellKey(evidence, hypothesis)] ?? "NA";
}

/** A new id with ``prefix`` that none of ``taken`` uses: h1, h2… or e1, e2… */
export function nextId(prefix: string, taken: readonly { id: string }[]): string {
  const used = new Set(taken.map((t) => t.id));
  let n = taken.length + 1;
  while (used.has(`${prefix}${n}`)) n += 1;
  return `${prefix}${n}`;
}

/** The score row: each answer's weighted inconsistency, in the order of the columns. */
export function scoreOf(q: Pick<Question, "analysis">, hypothesis: string): { inconsistency: number; support: number; rated: number } {
  return q.analysis.ranking.find((r) => r.hypothesis === hypothesis) ?? { inconsistency: 0, support: 0, rated: 0 };
}

/** One line on where the question stands, in plain words. */
export function standing(q: Pick<Question, "hypotheses" | "analysis" | "status">): string {
  const name = (id: string): string => q.hypotheses.find((h) => h.id === id)?.text ?? id;
  const lead = q.analysis.leading;
  if (q.hypotheses.length < 2) return t("Add at least two possible answers.");
  if (!lead.length) return t("Not rated yet.");
  if (lead.length === 1) return t("Least evidence against: “{answer}”.", { answer: name(lead[0]!) });
  return t("Tied, with the same evidence against: {answers}.", { answers: list(lead.map((id) => `“${name(id)}”`)) });
}

/** Whether a row tells nothing apart: rated, but the same way for every answer it was rated for. */
export function undiagnostic(q: Pick<Question, "analysis" | "ratings" | "hypotheses">, evidence: string): boolean {
  if (q.analysis.diagnostic[evidence]) return false;
  return q.hypotheses.some((h) => ratingOf(q, evidence, h.id) !== "NA");
}

/** The question with one cell changed, before the server answers (it answers with the real thing). */
export function withCell<T extends Pick<Question, "ratings">>(q: T, evidence: string, hypothesis: string, rating: Rating): T {
  const ratings = { ...q.ratings };
  if (rating === "NA") delete ratings[cellKey(evidence, hypothesis)];
  else ratings[cellKey(evidence, hypothesis)] = rating;
  return { ...q, ratings };
}

/** Scores read best short: 0, 1, 1.4, 2.25 → "2.3". */
export function formatScore(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

/** The questions with ``incoming`` in place, unless the reader already has a newer version of it: replies to saves
 * made at the same moment can arrive in any order, and the latest must win. A same-version reply replaces (it is
 * the server's answer to a cell the reader just changed). */
export function newest(list: readonly Question[], incoming: Question): Question[] {
  return list.map((q) => (q.id === incoming.id && incoming.version >= q.version ? incoming : q));
}

/** A fresh list from the server, keeping any question the reader already has a newer version of. */
export function refreshed(list: readonly Question[], fresh: readonly Question[]): Question[] {
  const mine = new Map(list.map((q) => [q.id, q]));
  return fresh.map((q) => { const had = mine.get(q.id); return had && had.version > q.version ? had : q; });
}
