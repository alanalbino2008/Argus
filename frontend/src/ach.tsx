// Competing hypotheses (1.237.0): the questions weighed in a case, each a matrix of the possible answers (columns)
// against the evidence (rows). Every cell is a select, so the whole matrix works from the keyboard and reads well
// to a screen reader; the server scores it, so everyone sees the same ranking.
//
// Rating a cell saves at once and merges with what others rate at the same time. Changing the answers, the evidence
// or the conclusion names the version it was made to; if someone saved first, the reader gets their version back.

import { t, tn } from "./i18n";
import { ApiError, api, enc } from "@legacy/api.js";
import { confirmDialog, timeAgo, toast } from "@legacy/dom.js";
import { useEffect, useState } from "preact/hooks";
import {
  type Evidence, type Hypothesis, LEVELS, type Level, MAX_EVIDENCE, MAX_HYPOTHESES, type Question, RATINGS,
  RATING_NAMES, type Rating, formatScore, newest, nextId, ratingOf, refreshed, scoreOf, standing, undiagnostic, withCell,
} from "./achcore";
import { BOARD_EVENT } from "./boardcore";
import { Icon, type Row } from "./casetable";
import { select, showIn } from "./selection";
import type { Case } from "./types";

const ORIGIN = "board";

interface Reply { questions: Question[]; names: Record<string, string>; can_write: boolean }

const url = (caseId: string, rest = ""): string => `/api/cases/${enc(caseId)}/questions${rest}`;

const open = new Set<string>(); // questions left open while the page is

interface Ctx {
  caseId: string;
  rows: Row[];
  canWrite: boolean;
  names: Record<string, string>;
  about: { ref: Evidence["ref"] | null; label: string } | null;
  replace: (q: Question) => void;
}

function stale(err: unknown, ctx: Ctx): boolean {
  if (err instanceof ApiError && err.status === 409) {
    const current = (err.detail as { current?: Question } | undefined)?.current;
    if (current) {
      ctx.replace(current);
      toast(t("Someone else changed this question first. You now see their version; make your change again."), "error");
      return true;
    }
  }
  return false;
}

function Matrix({ q, ctx }: { q: Question; ctx: Ctx }) {
  const [busy, setBusy] = useState(false);
  const base = url(ctx.caseId, `/${enc(q.id)}`);
  const lead = new Set(q.analysis.leading);
  const rests = new Set(q.analysis.rests_on);
  const legend = `ach-legend-${q.id}`;
  const label = (e: Evidence): string => {
    if (!e.ref) return "";
    const row = ctx.rows.find((r) => r.ref.type === e.ref!.type && r.ref.id === e.ref!.id);
    return row ? (row.protected ? "a protected person" : row.what || row.label) : "something removed";
  };

  const rate = async (e: Evidence, h: Hypothesis, rating: Rating): Promise<void> => {
    ctx.replace(withCell(q, e.id, h.id, rating));
    try {
      ctx.replace(await api.patch<Question>(base, { cells: { [`${e.id}:${h.id}`]: rating } }));
    } catch (err) {
      toast((err as Error).message, "error");
      ctx.replace(q);
    }
  };
  const save = async (body: Record<string, unknown>): Promise<boolean> => {
    if (busy) return false;
    setBusy(true);
    try {
      ctx.replace(await api.patch<Question>(base, { ...body, version: q.version }));
      return true;
    } catch (err) {
      if (!stale(err, ctx)) toast((err as Error).message, "error");
      return false;
    } finally {
      setBusy(false);
    }
  };
  const dropAnswer = async (h: Hypothesis): Promise<void> => {
    if (!(await confirmDialog({ title: t("Remove this answer?"), message: t("“{text}” and its ratings go from the question.", { text: h.text }), confirm: t("Remove"), danger: true }))) return;
    await save({ hypotheses: q.hypotheses.filter((x) => x.id !== h.id) });
  };
  const dropEvidence = async (e: Evidence): Promise<void> => {
    if (!(await confirmDialog({ title: t("Remove this evidence?"), message: t("“{text}” and its ratings go from the question.", { text: e.text }), confirm: t("Remove"), danger: true }))) return;
    await save({ evidence: q.evidence.filter((x) => x.id !== e.id) });
  };
  const reweigh = (e: Evidence, field: "credibility" | "relevance", value: Level): Promise<boolean> =>
    save({ evidence: q.evidence.map((x) => (x.id === e.id ? { ...x, [field]: value } : x)) });

  if (!q.hypotheses.length) return <p class="muted small">{t("Add the possible answers to start the matrix.")}</p>;
  return (
    <>
      <p id={legend} class="ach-legend small muted">
        {RATINGS.filter(([r]) => r !== "NA").map(([r, short, name]) => <span key={r}><b>{short}</b> {name.toLowerCase()}</span>)}
        <span>{t("Answers are ranked by the evidence against them: lower is better.")}</span>
      </p>
      <div class="ach-scroll" tabIndex={0} role="region" aria-label={t("Matrix: {question}", { question: q.question })}>
        <table class="ach-matrix">
          <caption class="sr-only">{q.question}: possible answers in columns, evidence in rows</caption>
          <thead>
            <tr>
              <th scope="col" class="ach-evidence-head">{t("Evidence")}</th>
              <th scope="col" class="ach-weight-head">{t("Credibility · relevance")}</th>
              {q.hypotheses.map((h) => (
                <th scope="col" key={h.id} class={lead.has(h.id) ? "ach-lead" : ""}>
                  <span class="ach-answer">{h.text}</span>
                  {lead.has(h.id) && <span class="pill ok">{t("Least against")}</span>}
                  {ctx.canWrite && q.status === "open" && (
                    <button type="button" class="btn sm icon ghost" disabled={busy} onClick={() => void dropAnswer(h)} aria-label={t("Remove the answer “{text}”", { text: h.text })}>
                      <Icon name="x" />
                    </button>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {q.evidence.map((e) => (
              <tr key={e.id}>
                <th scope="row" class="ach-evidence">
                  <span>{e.text}</span>
                  <span class="ach-flags">
                    {e.ref && (
                      <button type="button" class="link-button small" onClick={(ev) => { select(e.ref!, ORIGIN); showIn(ev.currentTarget, "table"); }}>
                        About {label(e)}
                      </button>
                    )}
                    {undiagnostic(q, e.id) && <span class="ach-note">{t("Doesn’t tell the answers apart")}</span>}
                    {rests.has(e.id) && <span class="ach-note warn">{t("The leading answer rests on this")}</span>}
                  </span>
                  {ctx.canWrite && q.status === "open" && (
                    <button type="button" class="btn sm icon ghost" disabled={busy} onClick={() => void dropEvidence(e)} aria-label={t("Remove the evidence “{text}”", { text: e.text })}>
                      <Icon name="x" />
                    </button>
                  )}
                </th>
                <td class="ach-weight">
                  {(["credibility", "relevance"] as const).map((field) => (
                    <select key={field} class="select sm" disabled={!ctx.canWrite || q.status !== "open" || busy} value={e[field]}
                      aria-label={field === "credibility" ? t("Credibility of “{text}”", { text: e.text }) : t("Relevance of “{text}”", { text: e.text })}
                      onChange={(ev) => void reweigh(e, field, ev.currentTarget.value as Level)}>
                      {LEVELS.map(([v, name]) => <option value={v} key={v}>{name}</option>)}
                    </select>
                  ))}
                </td>
                {q.hypotheses.map((h) => {
                  const r = ratingOf(q, e.id, h.id);
                  return (
                    <td key={h.id} class={`ach-cell ach-r-${r}`}>
                      <select class="select sm" value={r} disabled={!ctx.canWrite || q.status !== "open"} aria-describedby={legend}
                        aria-label={t("“{evidence}” against “{answer}”: {rating}", { evidence: e.text, answer: h.text, rating: RATING_NAMES[r] })}
                        onChange={(ev) => void rate(e, h, ev.currentTarget.value as Rating)}>
                        {RATINGS.map(([v, short, name]) => <option value={v} key={v} title={name}>{short}</option>)}
                      </select>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr>
              <th scope="row" colSpan={2}>{t("Evidence against (weighted)")}</th>
              {q.hypotheses.map((h) => <td key={h.id} class={lead.has(h.id) ? "ach-lead" : ""}>{formatScore(scoreOf(q, h.id).inconsistency)}</td>)}
            </tr>
            <tr>
              <th scope="row" colSpan={2}>{t("Evidence for (shown, never ranks)")}</th>
              {q.hypotheses.map((h) => <td key={h.id}>{formatScore(scoreOf(q, h.id).support)}</td>)}
            </tr>
          </tfoot>
        </table>
      </div>
    </>
  );
}

function AddAnswer({ q, ctx }: { q: Question; ctx: Ctx }) {
  const [text, setText] = useState("");
  const id = `ach-answer-${q.id}`;
  const full = q.hypotheses.length >= MAX_HYPOTHESES;
  const add = async (e: Event): Promise<void> => {
    e.preventDefault();
    if (!text.trim() || full) return;
    try {
      ctx.replace(await api.patch<Question>(url(ctx.caseId, `/${enc(q.id)}`), {
        version: q.version, hypotheses: [...q.hypotheses, { id: nextId("h", q.hypotheses), text }],
      }));
      setText("");
    } catch (err) {
      if (!stale(err, ctx)) toast((err as Error).message, "error");
    }
  };
  return (
    <form class="board-form-row" onSubmit={add}>
      <label class="small" for={id}>{t("Possible answer")}</label>
      <input id={id} class="input" maxLength={1000} value={text} disabled={full} placeholder={full ? t("At most {n} answers", { n: MAX_HYPOTHESES }) : t("Another explanation…")}
        onInput={(e) => setText(e.currentTarget.value)} />
      <button type="submit" class="btn sm" disabled={!text.trim() || full}>{t("Add answer")}</button>
    </form>
  );
}

function AddEvidence({ q, ctx }: { q: Question; ctx: Ctx }) {
  const [text, setText] = useState("");
  const [credibility, setCredibility] = useState<Level>("medium");
  const [relevance, setRelevance] = useState<Level>("medium");
  const [linked, setLinked] = useState(false);
  const id = `ach-evidence-${q.id}`;
  const full = q.evidence.length >= MAX_EVIDENCE;
  const add = async (e: Event): Promise<void> => {
    e.preventDefault();
    if (!text.trim() || full) return;
    const row: Evidence = { id: nextId("e", q.evidence), text, credibility, relevance };
    if (linked && ctx.about?.ref) row.ref = ctx.about.ref;
    try {
      ctx.replace(await api.patch<Question>(url(ctx.caseId, `/${enc(q.id)}`), { version: q.version, evidence: [...q.evidence, row] }));
      setText(""); setLinked(false);
    } catch (err) {
      if (!stale(err, ctx)) toast((err as Error).message, "error");
    }
  };
  return (
    <form class="board-form" onSubmit={add}>
      <div class="board-form-row">
        <label class="small" for={id}>{t("Evidence")}</label>
        <input id={id} class="input" maxLength={1000} value={text} disabled={full} placeholder={full ? t("At most {n} pieces", { n: MAX_EVIDENCE }) : t("A fact, a record, an absence…")}
          onInput={(e) => setText(e.currentTarget.value)} />
      </div>
      <div class="board-form-row">
        <label class="small" for={`${id}-cred`}>{t("Credibility")}</label>
        <select id={`${id}-cred`} class="select sm" value={credibility} onChange={(e) => setCredibility(e.currentTarget.value as Level)}>
          {LEVELS.map(([v, name]) => <option value={v} key={v}>{name}</option>)}
        </select>
        <label class="small" for={`${id}-rel`}>{t("Relevance")}</label>
        <select id={`${id}-rel`} class="select sm" value={relevance} onChange={(e) => setRelevance(e.currentTarget.value as Level)}>
          {LEVELS.map(([v, name]) => <option value={v} key={v}>{name}</option>)}
        </select>
        {ctx.about && (
          <label class="small board-about-check">
            <input type="checkbox" checked={linked} onChange={(e) => setLinked(e.currentTarget.checked)} /> {t("About {what}", { what: ctx.about.label })}
          </label>
        )}
        <span class="spacer" />
        <button type="submit" class="btn sm" disabled={!text.trim() || full}>{t("Add evidence")}</button>
      </div>
    </form>
  );
}

function Conclusion({ q, ctx }: { q: Question; ctx: Ctx }) {
  const [text, setText] = useState(q.conclusion);
  const [busy, setBusy] = useState(false);
  useEffect(() => setText(q.conclusion), [q.conclusion]);
  const id = `ach-conclusion-${q.id}`;
  const save = async (status: Question["status"]): Promise<void> => {
    setBusy(true);
    try {
      ctx.replace(await api.patch<Question>(url(ctx.caseId, `/${enc(q.id)}`), { version: q.version, status, conclusion: text }));
    } catch (err) {
      if (!stale(err, ctx)) toast((err as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };
  if (!ctx.canWrite) {
    return q.conclusion ? <p class="ach-conclusion"><b>{t("Conclusion:")}</b> {q.conclusion}</p> : null;
  }
  return (
    <div class="board-form">
      <label class="small" for={id}>{q.status === "concluded" ? t("Conclusion") : t("Conclusion (when you reach one)")}</label>
      <textarea id={id} class="input" rows={2} maxLength={4000} value={text} readOnly={q.status === "concluded"}
        onInput={(e) => setText(e.currentTarget.value)} />
      <div class="board-form-row">
        <span class="spacer" />
        {q.status === "open"
          ? <button type="button" class="btn sm primary" disabled={busy || !text.trim()} onClick={() => void save("concluded")}>{t("Conclude")}</button>
          : <button type="button" class="btn sm" disabled={busy} onClick={() => void save("open")}>{t("Reopen")}</button>}
      </div>
    </div>
  );
}

function QuestionCard({ q, ctx, onRemove }: { q: Question; ctx: Ctx; onRemove: () => void }) {
  const [shown, setShown] = useState(open.has(q.id));
  const toggle = (e: Event): void => {
    const now = (e.currentTarget as HTMLDetailsElement).open;
    if (now) open.add(q.id); else open.delete(q.id);
    setShown(now);
  };
  const who = ctx.names[q.updated_by] ?? q.updated_by;
  return (
    <details class="ach-question card card-pad" open={shown} onToggle={toggle} data-question={q.id}>
      <summary>
        <span class="ach-question-title">{q.question}</span>
        {q.status === "concluded" ? <span class="pill ok">{t("Concluded")}</span> : <span class="pill">{t("Open")}</span>}
        <span class="muted small">{standing(q)}</span>
      </summary>
      {shown && (
        <div class="ach-body">
          <p class="muted small">
            {tn(q.hypotheses.length, "{n} answer", "{n} answers")} · {tn(q.evidence.length, "{n} piece of evidence", "{n} pieces of evidence")}
            {q.analysis.unrated > 0 && ` · ${tn(q.analysis.unrated, "{n} cell not rated", "{n} cells not rated")}`} · {t("changed {when} by {name}", { when: timeAgo(q.updated_at ?? ""), name: who })}
          </p>
          <Matrix q={q} ctx={ctx} />
          {ctx.canWrite && q.status === "open" && (
            <div class="ach-add">
              <AddAnswer q={q} ctx={ctx} />
              <AddEvidence q={q} ctx={ctx} />
            </div>
          )}
          <Conclusion q={q} ctx={ctx} />
          {ctx.canWrite && (
            <div class="board-form-row">
              <span class="spacer" />
              <button type="button" class="btn sm ghost danger" onClick={onRemove}>{t("Remove question")}</button>
            </div>
          )}
        </div>
      )}
    </details>
  );
}

function NewQuestion({ caseId, onMade }: { caseId: string; onMade: (q: Question) => void }) {
  const [text, setText] = useState("");
  const [answers, setAnswers] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async (e: Event): Promise<void> => {
    e.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    const lines = answers.split("\n").map((l) => l.trim()).filter(Boolean).slice(0, MAX_HYPOTHESES);
    try {
      const q = await api.post<Question>(url(caseId), { question: text, hypotheses: lines.map((t, n) => ({ id: `h${n + 1}`, text: t })) });
      setText(""); setAnswers("");
      onMade(q);
    } catch (err) {
      toast((err as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form class="board-form" onSubmit={send}>
      <label class="small" for="ach-new-question">{t("Question")}</label>
      <input id="ach-new-question" class="input" maxLength={500} placeholder={t("What are we trying to decide?")} value={text}
        onInput={(e) => setText(e.currentTarget.value)} />
      <label class="small" for="ach-new-answers">{t("Possible answers, one per line (you can add more later)")}</label>
      <textarea id="ach-new-answers" class="input" rows={3} value={answers} onInput={(e) => setAnswers(e.currentTarget.value)} />
      <div class="board-form-row">
        <span class="spacer" />
        <button type="submit" class="btn sm primary" disabled={busy || !text.trim()}>{busy ? t("Saving…") : t("Add question")}</button>
      </div>
    </form>
  );
}

export function Questions({ c, rows, about }: { c: Case; rows: Row[]; about: Ctx["about"] }) {
  const [data, setData] = useState<Reply | null>(null);
  const [error, setError] = useState("");
  const reload = async (): Promise<void> => {
    try {
      const fresh = await api.get<Reply>(url(c.id));
      setData((d) => (d ? { ...fresh, questions: refreshed(d.questions, fresh.questions) } : fresh));
      setError("");
    } catch (err) {
      setError((err as Error).message);
    }
  };
  useEffect(() => {
    void reload();
    const heard = (e: Event): void => { if ((e as CustomEvent).detail?.caseId === c.id) void reload(); };
    window.addEventListener(BOARD_EVENT, heard);
    return () => window.removeEventListener(BOARD_EVENT, heard);
  }, [c.id]);

  if (error) return <p class="error-text">{error}</p>;
  if (!data) return <p class="muted">{t("Loading questions…")}</p>;
  const replace = (q: Question): void => setData((d) => (d ? { ...d, questions: newest(d.questions, q) } : d));
  const ctx = (): Ctx => ({ caseId: c.id, rows, canWrite: data.can_write, names: data.names, about, replace });
  const remove = async (q: Question): Promise<void> => {
    if (!(await confirmDialog({ title: t("Remove this question?"), message: t("“{question}”, its matrix and its conclusion go for good.", { question: q.question }), confirm: t("Remove"), danger: true }))) return;
    try { await api.del(url(c.id, `/${enc(q.id)}`)); await reload(); } catch (err) { toast((err as Error).message, "error"); }
  };
  return (
    <section class="ach" aria-labelledby="ach-head">
      <div class="card-head"><h2 id="ach-head"><Icon name="compare" />{t("Questions to weigh")}</h2></div>
      <p class="muted small">
        For a question with more than one possible answer: list the answers, rate how each piece of evidence bears on
        each, and see which answer has the least evidence against it, and what that rests on.
      </p>
      {data.questions.map((q) => <QuestionCard key={q.id} q={q} ctx={ctx()} onRemove={() => void remove(q)} />)}
      {!data.questions.length && <p class="muted small">{t("No questions yet.")}</p>}
      {data.can_write && (
        <details class="card card-pad ach-new">
          <summary>{t("New question")}</summary>
          <NewQuestion caseId={c.id} onMade={(q) => { open.add(q.id); setData((d) => (d ? { ...d, questions: [...d.questions, q] } : d)); }} />
        </details>
      )}
    </section>
  );
}

