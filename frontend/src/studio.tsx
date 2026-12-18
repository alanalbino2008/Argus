// The report studio (1.238.0): write a report from the case. Start from a template, drag findings in from the case
// (or add them with the keyboard), cite the case in your own text, choose what to redact when it is shared, and
// export it as signed HTML, PDF or Word. Every change saves by itself; if someone else saved first, you are asked
// before anything is overwritten.

import { language, t, tn } from "./i18n";
import { ApiError, api, download, enc } from "@legacy/api.js";
import { confirmDialog, timeAgo, toast } from "@legacy/dom.js";
import { render } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { Question } from "./achcore";
import { Icon, type Row, rowsOf } from "./casetable";
import { current, select, showIn, subscribe } from "./selection";
import {
  type Block, type Draft, type DraftSummary, FORMATS, MAX_BLOCKS, type ReportDoc, type StudioRef, type Template, cite,
  cleanTerms, dropAt, finding, insertAt, marksText, moveTo, newId, nudge, refKey, slug, suggestions, uncite, used,
} from "./studiocore";
import type { Case } from "./types";

const ORIGIN = "report";
const SAVE_AFTER = 1200; // ms after the last change

const base = (caseId: string, rest = ""): string => `/api/cases/${enc(caseId)}/reports${rest}`;

interface Thing { ref: StudioRef; label: string; what: string; detail: string }

/** Everything in the case a report can point at, as the palette lists it. */
function things(rows: Row[], questions: Question[]): Thing[] {
  return [
    ...questions.map((q) => ({ ref: { type: "question", id: q.id } as StudioRef, label: t("Question"), what: q.question, detail: q.status === "concluded" ? t("Concluded") : t("Open") })),
    ...rows.map((r) => ({ ref: r.ref as StudioRef, label: r.label, what: r.protected ? t("A protected person") : r.what, detail: r.protected ? "" : r.detail })),
  ];
}

let lastSave: Promise<unknown> = Promise.resolve(); // a save made on leaving, which the next visit waits for
let dragged: { kind: "block"; id: string } | { kind: "thing"; ref: StudioRef } | null = null;

function Start({ caseId, templates, onMade }: { caseId: string; templates: Template[]; onMade: (d: Draft) => void }) {
  const [template, setTemplate] = useState("summary");
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async (e: Event): Promise<void> => {
    e.preventDefault();
    setBusy(true);
    try { onMade(await api.post<Draft>(base(caseId), { template, title, language: language() })); } catch (err) { toast((err as Error).message, "error"); } finally { setBusy(false); }
  };
  return (
    <form class="card card-pad studio-start" onSubmit={send}>
      <div class="card-head"><h2><Icon name="report" />{t("Start a report")}</h2></div>
      <fieldset class="studio-templates">
        <legend class="small">{t("Template")}</legend>
        {templates.map((th) => (
          <label key={th.id} class={`studio-template${template === th.id ? " on" : ""}`}>
            <input type="radio" name="studio-template" value={th.id} checked={template === th.id} onChange={() => setTemplate(th.id)} />
            <span><b>{th.title}</b><span class="muted small">{th.sections.length ? th.sections.join(" · ") : t("Start from nothing")}</span></span>
          </label>
        ))}
      </fieldset>
      <div class="board-form-row">
        <label class="small" for="studio-new-title">{t("Title")}</label>
        <input id="studio-new-title" class="input" maxLength={300} placeholder={t("The template’s name, if you leave it empty")} value={title} onInput={(e) => setTitle(e.currentTarget.value)} />
        <button type="submit" class="btn sm primary" disabled={busy}>{busy ? t("Starting…") : t("Start")}</button>
      </div>
    </form>
  );
}

interface EditorProps {
  names: Record<string, string>;
  draft: Draft;
  caseId: string;
  canWrite: boolean;
  palette: Thing[];
  onChange: (d: Draft) => void;
  onRemoved: () => void;
}

function Editor({ names, draft, caseId, canWrite, palette, onChange, onRemoved }: EditorProps) {
  const [blocks, setBlocks] = useState<Block[]>(draft.blocks);
  const [title, setTitle] = useState(draft.title);
  const [terms, setTerms] = useState<string[]>(draft.redactions);
  const [doc, setDoc] = useState<ReportDoc | undefined>(draft.document);
  const [state, setState] = useState<"saved" | "dirty" | "saving" | "stale" | "error">("saved");
  const [problem, setProblem] = useState("");
  const [theirs, setTheirs] = useState<Draft | null>(null);
  const [filter, setFilter] = useState("");
  const [shared, setShared] = useState(false);
  const [preview, setPreview] = useState<ReportDoc | undefined>(undefined);
  const [format, setFormat] = useState<"html" | "pdf" | "docx">("html");
  const [redact, setRedact] = useState(false);
  const [term, setTerm] = useState("");
  const [over, setOver] = useState<string | null>(null);
  const [snap, setSnap] = useState(current());
  const version = useRef(draft.version);
  const timer = useRef<number | null>(null);
  const pending = useRef<Record<string, unknown> | null>(null);
  useEffect(() => subscribe(setSnap), []);
  useEffect(() => () => {
    // leaving the tab (or the case) saves what hasn't been saved yet
    if (timer.current) window.clearTimeout(timer.current);
    if (pending.current) lastSave = api.patch(base(caseId, `/${enc(draft.id)}`), { ...pending.current, version: version.current }).catch(() => {});
  }, []);

  const url = base(caseId, `/${enc(draft.id)}`);
  const inReport = useMemo(() => used(blocks), [blocks]);
  const byKey = useMemo(() => new Map(palette.map((th) => [refKey(th.ref), th])), [palette]);
  const name = (ref: StudioRef): string => {
    const th = byKey.get(refKey(ref));
    return th ? `${th.label}: ${th.what}` : t("Something since removed from the case");
  };

  const flush = async (): Promise<boolean> => {
    if (timer.current) { window.clearTimeout(timer.current); timer.current = null; }
    const body = pending.current;
    if (!body) return state !== "stale";
    pending.current = null;
    setState("saving");
    try {
      const saved = await api.patch<Draft>(url, { ...body, version: version.current });
      version.current = saved.version;
      setDoc(saved.document);
      onChange(saved);
      setState(pending.current ? "dirty" : "saved");
      if (pending.current) timer.current = window.setTimeout(() => void flush(), SAVE_AFTER);
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const now = (err.detail as { current?: Draft } | undefined)?.current;
        pending.current = { ...body, ...(pending.current ?? {}) };
        if (now) setTheirs(now);
        setState("stale");
      } else {
        pending.current = { ...body, ...(pending.current ?? {}) };
        setProblem((err as Error).message);
        setState("error");
      }
      return false;
    }
  };
  const change = (patch: { blocks?: Block[]; title?: string; redactions?: string[] }): void => {
    if (patch.blocks) setBlocks(patch.blocks);
    if (patch.title !== undefined) setTitle(patch.title);
    if (patch.redactions) setTerms(patch.redactions);
    pending.current = { ...(pending.current ?? {}), ...patch };
    if (state === "stale") return; // waits for the reader to choose
    setState("dirty");
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => void flush(), SAVE_AFTER);
  };
  const takeTheirs = (): void => {
    if (!theirs) return;
    pending.current = null;
    version.current = theirs.version;
    setBlocks(theirs.blocks); setTitle(theirs.title); setTerms(theirs.redactions);
    setTheirs(null); setState("saved");
    onChange(theirs);
    void api.get<Draft>(url).then((d) => setDoc(d.document)).catch(() => {});
  };
  const keepMine = (): void => {
    if (!theirs) return;
    version.current = theirs.version; // overwrite, knowingly
    setTheirs(null);
    pending.current = { blocks, title, redactions: terms };
    void flush();
  };

  const setBlock = (id: string, fn: (b: Block) => Block): void => change({ blocks: blocks.map((b) => (b.id === id ? fn(b) : b)) });
  const add = (block: Block, at = blocks.length): void => {
    if (blocks.length >= MAX_BLOCKS) { toast(t("A report holds at most {n} blocks", { n: MAX_BLOCKS }), "error"); return; }
    change({ blocks: insertAt(blocks, at, block) });
  };
  const addThing = (ref: StudioRef, at = blocks.length): void => add(finding(blocks, ref), at);
  const remove = async (b: Block): Promise<void> => {
    const filled = b.type === "finding" || (b.text ?? "").trim();
    if (filled && !(await confirmDialog({ title: t("Remove this block?"), message: t("It goes from the report. Nothing in the case changes."), confirm: t("Remove"), danger: true }))) return;
    change({ blocks: blocks.filter((x) => x.id !== b.id) });
  };
  const drop = (e: DragEvent, before: string | null): void => {
    e.preventDefault();
    e.stopPropagation();
    setOver(null);
    const what = dragged;
    dragged = null;
    if (!what || !canWrite) return;
    if (what.kind === "block") { change({ blocks: moveTo(blocks, what.id, dropAt(blocks, before, what.id)) }); return; }
    addThing(what.ref, dropAt(blocks, before));
  };
  const dropCite = (e: DragEvent, onto: Block): void => {
    e.preventDefault();
    e.stopPropagation();
    setOver(null);
    const what = dragged;
    dragged = null;
    if (what?.kind === "thing" && canWrite) setBlock(onto.id, (b) => cite(b, what.ref));
  };
  const selected = snap.selected ? palette.find((th) => th.ref.type === snap.selected!.type && th.ref.id === snap.selected!.id) : undefined;

  const showShared = async (on: boolean): Promise<void> => {
    setShared(on);
    if (!on) { setPreview(undefined); return; }
    if (await flush()) {
      try { setPreview((await api.get<Draft>(`${url}?redact=true`)).document); } catch (err) { toast((err as Error).message, "error"); }
    }
  };
  const exportIt = async (): Promise<void> => {
    if (!(await flush()) && state === "stale") { toast(t("Choose which version to keep first."), "error"); return; }
    try {
      await download(`${url}/export?format=${format}&redact=${redact}`, `argus-report-${slug(title)}${redact ? "-redacted" : ""}.${format}`);
    } catch (err) {
      toast((err as Error).message, "error");
    }
  };
  const removeReport = async (): Promise<void> => {
    if (!(await confirmDialog({ title: t("Remove this report?"), message: t("“{title}” goes from the studio for good. Files already exported are not affected.", { title }), confirm: t("Remove"), danger: true }))) return;
    try { await api.del(url); onRemoved(); } catch (err) { toast((err as Error).message, "error"); }
  };

  const shown = filter.trim()
    ? palette.filter((th) => `${th.label} ${th.what} ${th.detail}`.toLowerCase().includes(filter.trim().toLowerCase()))
    : palette;
  const status = { saved: t("Saved"), dirty: t("Changes not saved yet"), saving: t("Saving…"), stale: t("Not saved: someone else saved first"), error: t("Not saved: {problem}", { problem }) }[state];
  const view = shared ? preview : doc;
  const hints = canWrite ? suggestions(blocks, terms) : [];

  const blockEditor = (b: Block, i: number) => {
    const label = b.type === "heading" ? t("Section heading") : b.type === "text" ? t("Text") : name(b.ref);
    return (
      <li key={b.id} class={`studio-block studio-${b.type}${over === b.id ? " over" : ""}`} data-block={b.id}
        draggable={canWrite}
        onDragStart={(e) => { if ((e.target as HTMLElement).closest("input, textarea, select, button")) { e.preventDefault(); return; } dragged = { kind: "block", id: b.id }; e.dataTransfer?.setData("text/plain", b.id); }}
        onDragOver={(e) => { if (canWrite && dragged) { e.preventDefault(); setOver(b.id); } }}
        onDragLeave={(e) => { if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node)) setOver(null); }}
        onDrop={(e) => drop(e, b.id)}>
        {b.type === "heading" && (
          <input class="input studio-heading-input" aria-label={t("Section heading {n}", { n: i + 1 })} value={b.text} maxLength={300} readOnly={!canWrite}
            onInput={(e) => { const v = e.currentTarget.value; setBlock(b.id, (x) => ({ ...x, text: v })); }} />
        )}
        {b.type === "text" && (
          <>
            <textarea class="input" rows={Math.min(12, Math.max(3, Math.ceil((b.text.length || 1) / 90)))} aria-label={t("Text, block {n}", { n: i + 1 })}
              placeholder={b.hint || t("Write here…")} value={b.text} maxLength={20000} readOnly={!canWrite}
              onInput={(e) => { const v = e.currentTarget.value; setBlock(b.id, (x) => ({ ...x, text: v })); }} />
            <div class={`studio-cites${over === `cite:${b.id}` ? " over" : ""}`}
              onDragOver={(e) => { if (canWrite && dragged?.kind === "thing") { e.preventDefault(); e.stopPropagation(); setOver(`cite:${b.id}`); } }}
              onDrop={(e) => dropCite(e, b)}>
              {b.cites.map((c) => (
                <span class="studio-cite" key={refKey(c)}>
                  <span>{t("Cites {what}", { what: name(c) })}</span>
                  {canWrite && <button type="button" class="btn sm icon ghost" aria-label={t("Stop citing {what}", { what: name(c) })} onClick={() => setBlock(b.id, (x) => uncite(x, c))}><Icon name="x" /></button>}
                </span>
              ))}
              {canWrite && !b.cites.length && <span class="muted small">{t("Drop here to cite")}</span>}
              {canWrite && (
                <button type="button" class="btn sm ghost" disabled={!selected} onClick={() => selected && setBlock(b.id, (x) => cite(x, selected.ref))}
                  title={selected ? "" : t("Select something in the case first, or drag it here from the list")}>
                  <Icon name="plus" />{selected ? t("Cite {kind}: {what}", { kind: selected.label.toLowerCase(), what: selected.what }) : t("Cite the selection")}
                </button>
              )}
            </div>
          </>
        )}
        {b.type === "finding" && (
          <>
            <p class="studio-finding-title"><span class="pill">{byKey.get(refKey(b.ref))?.label ?? t("Removed")}</span> {byKey.get(refKey(b.ref))?.what ?? t("Something since removed from the case")}</p>
            {b.ref.type !== "question" && byKey.has(refKey(b.ref)) && (
              <button type="button" class="link-button small studio-show" onClick={(e) => { select(b.ref as { type: "item" | "capture"; id: string }, ORIGIN); showIn(e.currentTarget, "table"); }}>{t("Show in the case")}</button>
            )}
            <textarea class="input" rows={2} aria-label={t("Your comment on {what}", { what: name(b.ref) })} placeholder={t("Your comment under it (optional)")} value={b.text} maxLength={20000} readOnly={!canWrite}
              onInput={(e) => { const v = e.currentTarget.value; setBlock(b.id, (x) => ({ ...x, text: v })); }} />
          </>
        )}
        {canWrite && (
          <div class="studio-block-actions">
            <span class="muted small">{b.type === "heading" ? t("Heading") : b.type === "text" ? t("Text") : t("From the case")}</span>
            <span class="spacer" />
            <button type="button" class="btn sm icon ghost studio-up" aria-label={t("Move {what} up", { what: label })} disabled={i === 0} onClick={() => change({ blocks: nudge(blocks, b.id, -1) })}><Icon name="chevron" /></button>
            <button type="button" class="btn sm icon ghost studio-down" aria-label={t("Move {what} down", { what: label })} disabled={i === blocks.length - 1} onClick={() => change({ blocks: nudge(blocks, b.id, 1) })}><Icon name="chevron" /></button>
            <button type="button" class="btn sm icon ghost" aria-label={t("Remove {what}", { what: label })} onClick={() => void remove(b)}><Icon name="trash" /></button>
          </div>
        )}
      </li>
    );
  };

  return (
    <div class="studio">
      <div class="studio-head">
        <label class="sr-only" for="studio-title">{t("Report title")}</label>
        <input id="studio-title" class="input studio-title" value={title} maxLength={300} readOnly={!canWrite} onInput={(e) => change({ title: e.currentTarget.value })} />
        <span class={`small studio-status ${state}`} role="status">{status}</span>
      </div>
      {theirs && (
        <div class="studio-stale" role="alert">
          <p><b>{t("{name} saved this report", { name: names[theirs.updated_by] ?? theirs.updated_by })}</b> {t("{when}, after you opened it. Your latest changes aren’t saved.", { when: timeAgo(theirs.updated_at ?? "") })}</p>
          <div class="board-form-row">
            <button type="button" class="btn sm" onClick={takeTheirs}>{t("Load their version")}</button>
            <button type="button" class="btn sm danger" onClick={keepMine}>{t("Keep mine (replaces theirs)")}</button>
          </div>
        </div>
      )}
      <div class="studio-grid">
        <section class="studio-outline" aria-labelledby="studio-outline-head">
          <h3 id="studio-outline-head" class="sr-only">{t("The report")}</h3>
          {blocks.length ? <ol class="studio-blocks">{blocks.map(blockEditor)}</ol> : <p class="muted small">{t("Empty. Add a heading or text, or bring something in from the case.")}</p>}
          {canWrite && (
            <div class={`studio-end${over === "end" ? " over" : ""}`}
              onDragOver={(e) => { if (dragged) { e.preventDefault(); setOver("end"); } }} onDragLeave={() => setOver(null)} onDrop={(e) => drop(e, null)}>
              <button type="button" class="btn sm" onClick={() => add({ id: newId(blocks), type: "heading", text: t("New section") })}><Icon name="plus" />{t("Heading")}</button>
              <button type="button" class="btn sm" onClick={() => add({ id: newId(blocks), type: "text", text: "", cites: [] })}><Icon name="plus" />{t("Text")}</button>
              <span class="muted small">{t("Drag here to add at the end, or onto a block to put it before.")}</span>
            </div>
          )}
        </section>
        <aside class="studio-side">
          {canWrite && (
            <section class="card card-pad studio-palette" aria-labelledby="studio-palette-head">
              <h3 id="studio-palette-head">{t("From the case")}</h3>
              {selected && (
                <button type="button" class="btn sm primary" onClick={() => addThing(selected.ref)}>Add the selection: {selected.what}</button>
              )}
              <label class="sr-only" for="studio-filter">{t("Filter what is in the case")}</label>
              <input id="studio-filter" class="input" type="search" placeholder={t("Filter…")} value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
              <ul class="studio-things">
                {shown.slice(0, 200).map((th) => (
                  <li key={refKey(th.ref)} draggable onDragStart={(e) => { dragged = { kind: "thing", ref: th.ref }; e.dataTransfer?.setData("text/plain", refKey(th.ref)); }} onDragEnd={() => { dragged = null; }}>
                    <span class="studio-thing-text"><span class="muted small">{th.label}</span> {th.what}</span>
                    {inReport.has(refKey(th.ref)) && <span class="small muted">{t("In the report")}</span>}
                    <button type="button" class="btn sm" aria-label={t("Add {kind} “{what}” to the report", { kind: th.label.toLowerCase(), what: th.what })} onClick={() => addThing(th.ref)}>{t("Add")}</button>
                  </li>
                ))}
              </ul>
              {shown.length > 200 && <p class="muted small">Showing 200 of {shown.length}: filter to find the rest.</p>}
              {!palette.length && <p class="muted small">{t("Nothing in the case yet.")}</p>}
            </section>
          )}
          <section class="card card-pad studio-share" aria-labelledby="studio-share-head">
            <h3 id="studio-share-head">{t("Sharing")}</h3>
            <p class="muted small">{t("Words to redact when the report is shared: each becomes “[redacted]” everywhere, sources included. Who recorded what is left out too. Protected people are never named.")}</p>
            <ul class="studio-terms">
              {terms.map((th) => (
                <li key={th}><span>{th}</span>{canWrite && <button type="button" class="btn sm icon ghost" aria-label={t("Stop redacting “{word}”", { word: th })} onClick={() => change({ redactions: terms.filter((x) => x !== th) })}><Icon name="x" /></button>}</li>
              ))}
            </ul>
            {canWrite && (
              <form class="board-form-row" onSubmit={(e) => { e.preventDefault(); const next = cleanTerms([...terms, term]); if (next.length !== terms.length) change({ redactions: next }); setTerm(""); }}>
                <label class="sr-only" for="studio-term">{t("A word or name to redact")}</label>
                <input id="studio-term" class="input" maxLength={200} placeholder={t("A name, an address…")} value={term} onInput={(e) => setTerm(e.currentTarget.value)} />
                <button type="submit" class="btn sm" disabled={term.trim().length < 2}>{t("Redact")}</button>
              </form>
            )}
            {hints.length > 0 && (
              <p class="small">Found in your text: {hints.slice(0, 5).map((h) => (
                <button key={h} type="button" class="btn sm ghost" onClick={() => change({ redactions: cleanTerms([...terms, h]) })}>{t("Redact {word}", { word: h })}</button>
              ))}</p>
            )}
            <label class="small studio-check"><input type="checkbox" checked={shared} onChange={(e) => void showShared(e.currentTarget.checked)} /> {t("Preview as shared")}</label>
          </section>
          <section class="card card-pad studio-export" aria-labelledby="studio-export-head">
            <h3 id="studio-export-head">{t("Export")}</h3>
            <div class="board-form-row">
              <label class="small" for="studio-format">{t("Format")}</label>
              <select id="studio-format" class="select sm" value={format} onChange={(e) => setFormat(e.currentTarget.value as typeof format)}>
                {FORMATS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
              <label class="small studio-check"><input type="checkbox" checked={redact} onChange={(e) => setRedact(e.currentTarget.checked)} /> {t("Redacted for sharing")}</label>
            </div>
            <button type="button" class="btn sm primary" onClick={() => void exportIt()}><Icon name="download" />{t("Download")}</button>
            {canWrite && <button type="button" class="btn sm ghost danger" onClick={() => void removeReport()}>{t("Remove report")}</button>}
          </section>
        </aside>
      </div>
      <section class="card card-pad studio-preview" aria-labelledby="studio-preview-head">
        <h3 id="studio-preview-head">{shared ? t("Preview, as shared") : t("Preview")}</h3>
        {view ? <Preview doc={view} /> : <p class="muted small">{t("Loading…")}</p>}
      </section>
    </div>
  );
}

function Preview({ doc }: { doc: ReportDoc }) {
  return (
    <article class="studio-doc">
      {doc.redacted && <p class="studio-kicker">{t("Redacted for sharing")}</p>}
      <h4 class="studio-doc-title">{doc.title}</h4>
      {doc.removed > 0 && <p class="small studio-warn">{tn(doc.removed, "{n} of the things this report cites has since been removed from the case.", "{n} of the things this report cites have since been removed from the case.")}</p>}
      {doc.blocks.map((b, i) => {
        const marks = b.marks?.length ? <span class="studio-marks"> {marksText(b.marks)}</span> : null;
        if (b.type === "heading") return <h5 key={i}>{b.text}</h5>;
        if (b.type === "text") return <p key={i} class="studio-doc-text">{b.text}{marks}</p>;
        return (
          <div key={i} class="studio-doc-finding">
            <p><b>{b.title}</b>{marks}</p>
            {b.detail && <p class="small">{b.detail}</p>}
            {b.lines?.length ? <ul class="small">{b.lines.map((l) => <li key={l}>{l}</li>)}</ul> : null}
            {b.comment && <p class="studio-doc-text">{b.comment}</p>}
          </div>
        );
      })}
      {doc.sources.length > 0 && (
        <>
          <h5>{t("Sources")}</h5>
          <ol class="studio-sources">
            {doc.sources.map((s) => (
              <li key={s.n} value={s.n}>
                <b>{s.title}</b> <span class="muted small">{s.detail}</span>
                {s.url && <div class="mono small">{s.url}</div>}
                {s.sha256 && <div class="mono small">SHA-256 {s.sha256}</div>}
              </li>
            ))}
          </ol>
        </>
      )}
    </article>
  );
}

export function ReportStudio({ c }: { c: Case }) {
  const [list, setList] = useState<DraftSummary[] | null>(null);
  const [canWrite, setCanWrite] = useState(false);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [questions, setQuestions] = useState<Question[]>([]);
  const [open, setOpen] = useState<Draft | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const [names, setNames] = useState<Record<string, string>>({});
  const rows = useMemo(() => rowsOf(c), [c]);
  const palette = useMemo(() => things(rows, questions), [rows, questions]);

  const load = async (id?: string): Promise<void> => {
    try {
      await lastSave;
      const r = await api.get<{ reports: DraftSummary[]; can_write: boolean }>(base(c.id));
      setList(r.reports); setCanWrite(r.can_write); setError("");
      const pick = id ?? r.reports[0]?.id;
      setOpen(pick ? await api.get<Draft>(base(c.id, `/${enc(pick)}`)) : null);
    } catch (err) {
      setError((err as Error).message);
    }
  };
  useEffect(() => {
    void load();
    api.get<{ templates: Template[] }>(`/api/report-templates?language=${language()}`).then((r) => setTemplates(r.templates)).catch(() => {});
    api.get<{ questions: Question[]; names: Record<string, string> }>(`/api/cases/${enc(c.id)}/questions`)
      .then((r) => { setQuestions(r.questions); setNames(r.names); }).catch(() => {});
  }, [c.id]);

  if (error) return <p class="error-text">{error}</p>;
  if (!list) return <p class="muted">{t("Loading…")}</p>;
  if (!list.length || starting) {
    if (!canWrite) return <p class="muted">{t("No reports have been started for this case yet.")}</p>;
    return (
      <>
        {starting && <button type="button" class="btn sm ghost" onClick={() => setStarting(false)}>{t("Back to the report")}</button>}
        <Start caseId={c.id} templates={templates} onMade={(d) => { setStarting(false); void load(d.id); }} />
      </>
    );
  }
  return (
    <div class="report-studio">
      <div class="board-toolbar">
        {list.length > 1 ? (
          <label class="small">{t("Report")}{" "}
            <select class="select sm" value={open?.id ?? ""} onChange={(e) => void load(e.currentTarget.value)}>
              {list.map((d) => <option key={d.id} value={d.id}>{d.title}</option>)}
            </select>
          </label>
        ) : <span class="muted small">{t("Changed {when} by {name}", { when: timeAgo(list[0]!.updated_at ?? ""), name: names[list[0]!.updated_by] ?? list[0]!.updated_by })}</span>}
        {canWrite && <button type="button" class="btn sm" onClick={() => setStarting(true)}><Icon name="plus" />{t("New report")}</button>}
      </div>
      {open && (
        <Editor key={open.id} names={names} draft={open} caseId={c.id} canWrite={canWrite && open.can_write !== false} palette={palette}
          onChange={(d) => setList((l) => l?.map((x) => (x.id === d.id ? { ...x, title: d.title, version: d.version, updated_at: d.updated_at, updated_by: d.updated_by } : x)) ?? l)}
          onRemoved={() => void load()} />
      )}
    </div>
  );
}

let mounted: HTMLElement | null = null;

export async function renderStudio(view: HTMLElement, c: Case): Promise<void> {
  teardownStudio();
  view.textContent = "";
  render(<ReportStudio c={c} />, view);
  mounted = view;
}

export function teardownStudio(): void {
  if (mounted) render(null, mounted);
  mounted = null;
}
