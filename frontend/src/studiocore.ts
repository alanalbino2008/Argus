// The report studio (1.238.0): the draft shape the API returns, and the pure logic the editor uses. No DOM here.
// The server composes the document (citations, sources, redaction), so the preview is what the export will hold.

import { t } from "./i18n";

export type RefType = "item" | "capture" | "question";
export interface StudioRef { type: RefType; id: string }

export type Block =
  | { id: string; type: "heading"; text: string }
  | { id: string; type: "text"; text: string; hint?: string; cites: StudioRef[] }
  | { id: string; type: "finding"; ref: StudioRef; text: string };

export interface DocBlock {
  type: "heading" | "text" | "finding";
  text?: string;
  title?: string;
  detail?: string;
  lines?: string[];
  comment?: string;
  marks?: number[];
  removed?: boolean;
}

export interface DocSource { n: number; kind: string; title: string; detail?: string; url?: string; sha256?: string }

export interface ReportDoc {
  title: string;
  case_title: string;
  blocks: DocBlock[];
  sources: DocSource[];
  redacted: boolean;
  removed: number;
}

export interface Draft {
  id: string;
  case_id: string;
  title: string;
  template: string;
  blocks: Block[];
  redactions: string[];
  version: number;
  updated_by: string;
  updated_at: string | null;
  document?: ReportDoc;
  can_write?: boolean;
}

export interface DraftSummary { id: string; title: string; template: string; version: number; updated_by: string; updated_at: string | null }
export interface Template { id: string; title: string; sections: string[] }

export const MAX_BLOCKS = 300;
export const FORMATS: readonly (readonly ["html" | "pdf" | "docx", string])[] = [
  ["html", t("HTML, signed")], ["pdf", "PDF"], ["docx", "Word"],
];

export const refKey = (r: StudioRef): string => `${r.type}:${r.id}`;
export const sameRef = (a: StudioRef, b: StudioRef): boolean => a.type === b.type && a.id === b.id;

/** A block id none of ``blocks`` uses. */
export function newId(blocks: readonly Block[], prefix = "b"): string {
  const used = new Set(blocks.map((b) => b.id));
  let n = blocks.length + 1;
  while (used.has(`${prefix}${n}`)) n += 1;
  return `${prefix}${n}`;
}

export function insertAt(blocks: readonly Block[], index: number, block: Block): Block[] {
  const at = Math.max(0, Math.min(index, blocks.length));
  return [...blocks.slice(0, at), block, ...blocks.slice(at)];
}

/** Move a block to ``index`` counted without itself (so "before the block at index n" after it is taken out). */
export function moveTo(blocks: readonly Block[], id: string, index: number): Block[] {
  const block = blocks.find((b) => b.id === id);
  if (!block) return [...blocks];
  return insertAt(blocks.filter((b) => b.id !== id), index, block);
}

/** Move a block up (-1) or down (+1) one place. */
export function nudge(blocks: readonly Block[], id: string, delta: -1 | 1): Block[] {
  const at = blocks.findIndex((b) => b.id === id);
  if (at < 0 || at + delta < 0 || at + delta >= blocks.length) return [...blocks];
  return moveTo(blocks, id, at + delta);
}

/** Where something dropped on the block ``before`` lands (before it), or at the end when null; ``moving`` is the
 * block being moved, if it is one, which leaves its place first. */
export function dropAt(blocks: readonly Block[], before: string | null, moving: string | null = null): number {
  const others = moving ? blocks.filter((b) => b.id !== moving) : blocks;
  if (!before) return others.length;
  const at = others.findIndex((b) => b.id === before);
  return at < 0 ? others.length : at;
}

export function finding(blocks: readonly Block[], ref: StudioRef): Block {
  return { id: newId(blocks, "f"), type: "finding", ref, text: "" };
}

/** A text block citing ``ref`` as well (once). Other blocks are returned as they are. */
export function cite(block: Block, ref: StudioRef): Block {
  if (block.type !== "text" || block.cites.some((c) => sameRef(c, ref))) return block;
  return { ...block, cites: [...block.cites, ref] };
}

export function uncite(block: Block, ref: StudioRef): Block {
  return block.type === "text" ? { ...block, cites: block.cites.filter((c) => !sameRef(c, ref)) } : block;
}

/** Everything the draft points at: findings and citations. */
export function used(blocks: readonly Block[]): Set<string> {
  const out = new Set<string>();
  for (const b of blocks) {
    if (b.type === "finding") out.add(refKey(b.ref));
    if (b.type === "text") for (const c of b.cites) out.add(refKey(c));
  }
  return out;
}

export const marksText = (marks: readonly number[] | undefined): string => (marks ?? []).map((n) => `[${n}]`).join("");

/** Redaction terms as the server keeps them: trimmed, at least two characters, each once. */
export function cleanTerms(terms: readonly string[]): string[] {
  return [...new Set(terms.map((t) => t.split(/\s+/).filter(Boolean).join(" ")).filter((t) => t.length >= 2))];
}

/** Email addresses and phone numbers in the draft's own text: suggestions for what to redact. */
export function suggestions(blocks: readonly Block[], terms: readonly string[]): string[] {
  const have = new Set(terms.map((t) => t.toLowerCase()));
  const found = new Set<string>();
  for (const b of blocks) {
    const text = b.text ?? "";
    for (const m of text.matchAll(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g)) found.add(m[0]);
    for (const m of text.matchAll(/\+?\d[\d ()-]{7,}\d/g)) found.add(m[0].trim());
  }
  return [...found].filter((t) => !have.has(t.toLowerCase()));
}

export function slug(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "report";
}
