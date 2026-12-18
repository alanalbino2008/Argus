// Review (1.240.0): what is waiting for you, made to be worked through on a phone. Approvals another administrator
// asked for, alerts that are yours or nobody's, and steps the AI analyst planned in your cases. Each card has its
// decision on it; a decision that can't be undone (approving, running a search on a person) asks once more.

import { t, tn } from "./i18n";
import { ApiError, api, enc } from "@legacy/api.js";
import { timeAgo, toast } from "@legacy/dom.js";
import { render } from "preact";
import { useState } from "preact/hooks";
import { Icon } from "./casetable";

export interface Approval {
  id: string;
  label: string;
  summary: string;
  reason: string;
  requested_by: string;
  requested_at: string | null;
  expires_at: string | null;
}

export interface Alert {
  id: string;
  severity: string;
  headline: string;
  detail: string;
  target: string;
  created_at: string | null;
  acknowledged_at: string | null;
  status: string;
  assignee: string | null;
}

export interface Step {
  case_id: string;
  case_title: string;
  case_purpose: string;
  plan_id: string;
  proposed_at: string | null;
  n: number;
  name: string;
  target: string;
  why: string;
  people_data: boolean;
  paid: string[];
  needs_approval: boolean;
  visits_site: boolean;
  already_run: boolean;
}

export interface ReviewReply {
  you: string;
  can: { decide: boolean; triage: boolean; run: boolean };
  approvals: Approval[];
  waiting: Approval[];
  alerts: Alert[];
  steps: Step[];
  counts: { approvals: number; waiting: number; alerts: number; steps: number; total: number };
}

const SEVERITY_NAMES: Record<string, () => string> = {
  critical: () => t("Critical"), high: () => t("High"), medium: () => t("Medium"), low: () => t("Low"), info: () => t("Info"),
};
const SEVERITY_TONE: Record<string, string> = { critical: "high", high: "high", medium: "warn", low: "", info: "" };

/** "in 3 h" for a time still to come (an approval's expiry). */
export function expiresIn(iso: string | null, now = Date.now()): string {
  if (!iso) return "";
  const minutes = Math.round((Date.parse(iso) - now) / 60000);
  if (Number.isNaN(minutes)) return "";
  if (minutes <= 0) return t("expired");
  if (minutes < 60) return tn(minutes, "expires in {n} minute", "expires in {n} minutes");
  return tn(Math.round(minutes / 60), "expires in {n} hour", "expires in {n} hours");
}

function failed(err: unknown): void {
  // An action that needs a second administrator answers 202: it was sent for approval, which is not a failure.
  if (err instanceof ApiError && err.status === 202) toast(t("Sent for approval: another administrator must approve it. Run it again once they have."), "info", 6000);
  else toast((err as Error).message, "error");
}

interface Busy { busy: string; run: (key: string, work: () => Promise<unknown>, done: string) => Promise<void> }

function ApprovalCard({ a, can, act }: { a: Approval; can: boolean; act: Busy }) {
  const [deciding, setDeciding] = useState<"" | "approve" | "reject">("");
  const [note, setNote] = useState("");
  const decide = (how: "approve" | "reject") =>
    act.run(`apr:${a.id}`, () => api.post(`/api/approvals/${enc(a.id)}/${how}`, { note }),
      how === "approve" ? t("Approved: they can go ahead.") : t("Rejected."));
  return (
    <li class="review-card" data-review="approval">
      <div class="review-card-head"><span class="pill accent"><Icon name="shield" />{a.label}</span>
        <span class="muted small">{timeAgo(a.requested_at)}</span></div>
      <p class="review-what" dir="auto">{a.summary}</p>
      {a.reason ? <p class="review-why" dir="auto"><b>{t("Reason given:")}</b> {a.reason}</p> : null}
      <p class="muted small">{t("Asked by {name}", { name: a.requested_by })} · {expiresIn(a.expires_at)}</p>
      {!can ? <p class="muted small">{t("Only an administrator can decide this.")}</p>
        : deciding ? (
          <div class="review-confirm">
            <label class="field-label" for={`apr-note-${a.id}`}>{deciding === "approve" ? t("Note for the record (optional)") : t("Why not? (optional)")}</label>
            <textarea id={`apr-note-${a.id}`} class="input" rows={2} maxLength={500} value={note} onInput={(e) => setNote((e.target as HTMLTextAreaElement).value)} />
            <div class="review-actions">
              <button type="button" class={`btn ${deciding === "approve" ? "primary" : "danger"}`} disabled={act.busy === `apr:${a.id}`} onClick={() => void decide(deciding)}>
                {deciding === "approve" ? t("Approve now") : t("Reject now")}
              </button>
              <button type="button" class="btn" onClick={() => setDeciding("")}>{t("Cancel")}</button>
            </div>
          </div>
        ) : (
          <div class="review-actions">
            <button type="button" class="btn primary" onClick={() => setDeciding("approve")}><Icon name="check" />{t("Approve…")}</button>
            <button type="button" class="btn" onClick={() => setDeciding("reject")}><Icon name="x" />{t("Reject…")}</button>
          </div>
        )}
    </li>
  );
}

function AlertCard({ a, can, act }: { a: Alert; can: boolean; act: Busy }) {
  const severity = a.severity.toLowerCase();
  const key = `alert:${a.id}`;
  const patch = (body: Record<string, string>, done: string) => act.run(key, () => api.patch(`/api/alerts/${enc(a.id)}`, body), done);
  return (
    <li class="review-card" data-review="alert">
      <div class="review-card-head">
        <span class={`pill ${SEVERITY_TONE[severity] ?? ""}`}><Icon name="bell" />{SEVERITY_NAMES[severity]?.() ?? a.severity}</span>
        <span class="muted small">{timeAgo(a.created_at)}</span>
      </div>
      <p class="review-what" dir="auto">{a.headline}</p>
      {a.target ? <p class="muted small" dir="auto">{a.target}</p> : null}
      {a.detail ? <p class="review-why" dir="auto">{a.detail}</p> : null}
      <p class="muted small">{a.assignee ? t("Yours") : t("Nobody has it yet")}{a.acknowledged_at ? ` · ${t("Seen")}` : ""} · <a href="#/monitoring">{t("Open in Monitor")}</a></p>
      {can ? (
        <div class="review-actions">
          {!a.assignee ? <button type="button" class="btn primary" disabled={act.busy === key} onClick={() => void patch({ assignee: "me", status: "investigating" }, t("It's yours now."))}><Icon name="person" />{t("Take it")}</button>
            : !a.acknowledged_at ? <button type="button" class="btn primary" disabled={act.busy === key} onClick={() => void act.run(key, () => api.post(`/api/alerts/${enc(a.id)}/acknowledge`), t("Marked as seen."))}><Icon name="eye" />{t("Seen")}</button> : null}
          <button type="button" class="btn" disabled={act.busy === key} onClick={() => void patch({ status: "resolved" }, t("Resolved."))}><Icon name="check" />{t("Resolve")}</button>
          <button type="button" class="btn" disabled={act.busy === key} onClick={() => void patch({ status: "false_positive" }, t("Marked as a false positive."))}><Icon name="x" />{t("False positive")}</button>
        </div>
      ) : null}
    </li>
  );
}

function StepCard({ s, can, act, open }: { s: Step; can: boolean; act: Busy; open: (id: string) => void }) {
  const [necessary, setNecessary] = useState(false);
  const key = `step:${s.plan_id}:${s.n}`;
  const base = `/api/cases/${enc(s.case_id)}/plans/${enc(s.plan_id)}/steps/${s.n}`;
  const flags = [
    s.people_data ? t("Searches a person") : "",
    s.paid.length ? t("Uses paid sources: {names}", { names: s.paid.join(", ") }) : "",
    s.needs_approval ? t("Needs a second administrator if the workspace asks for one") : "",
    s.visits_site ? t("Visits the target's site") : "",
    s.already_run ? t("Already run in this case") : "",
  ].filter(Boolean);
  return (
    <li class="review-card" data-review="step">
      <div class="review-card-head"><span class="pill"><Icon name="sparkle" />{s.name}</span>
        <span class="muted small">{timeAgo(s.proposed_at)}</span></div>
      <p class="review-what" dir="auto">{s.target}</p>
      <p class="muted small"><button type="button" class="link-button" dir="auto" onClick={() => open(s.case_id)}>{t("In {case}", { case: s.case_title })}</button></p>
      {s.why ? <p class="review-why" dir="auto">{s.why.length > 280 ? `${s.why.slice(0, 280)}…` : s.why}</p> : null}
      {flags.length ? <ul class="review-flags">{flags.map((f) => <li key={f}>{f}</li>)}</ul> : null}
      {can ? (
        <>
          {s.people_data ? (
            <label class="review-check">
              <input type="checkbox" checked={necessary} onChange={(e) => setNecessary((e.target as HTMLInputElement).checked)} />
              <span>{t("This search is necessary and proportionate to the case's purpose:")} <i dir="auto">{s.case_purpose}</i></span>
            </label>
          ) : null}
          <div class="review-actions">
            <button type="button" class="btn primary" disabled={act.busy === key || (s.people_data && !necessary)}
              onClick={() => void act.run(key, () => api.post(`${base}/run`, { necessity_confirmed: necessary }), t("Started: the results go into the case."))}>
              <Icon name="search" />{t("Run")}
            </button>
            <button type="button" class="btn" disabled={act.busy === key} onClick={() => void act.run(key, () => api.post(`${base}/dismiss`), t("Left out."))}><Icon name="x" />{t("Leave out")}</button>
          </div>
        </>
      ) : null}
    </li>
  );
}

function Section({ id, title, count, children, empty }: { id: string; title: string; count: number; children: preact.ComponentChildren; empty: string }) {
  return (
    <section class="review-section" aria-labelledby={id}>
      <h2 id={id}>{title} <span class="count-pill">{count}</span></h2>
      {count ? <ul class="review-list">{children}</ul> : <p class="muted small">{empty}</p>}
    </section>
  );
}

function Review({ data, reload }: { data: ReviewReply; reload: () => Promise<void> }) {
  const [busy, setBusy] = useState("");
  const act: Busy = {
    busy,
    async run(key, work, done) {
      setBusy(key);
      try {
        await work();
        toast(done, "ok");
      } catch (err) {
        failed(err);
      } finally {
        setBusy("");
        await reload();
      }
    },
  };
  const { counts } = data;
  return (
    <div class="page review-page">
      <div class="page-head">
        <div><h1>{t("Review")}</h1>
          <p>{counts.total ? tn(counts.total, "{n} thing is waiting for you.", "{n} things are waiting for you.") : t("Nothing is waiting for you.")}</p></div>
        <div class="page-actions"><button type="button" class="btn" onClick={() => void reload()}><Icon name="history" />{t("Refresh")}</button></div>
      </div>
      {data.can.decide || counts.approvals ? (
        <Section id="review-approvals" title={t("Approvals")} count={counts.approvals} empty={t("No requests are waiting for an administrator.")}>
          {data.approvals.map((a) => <ApprovalCard key={a.id} a={a} can={data.can.decide} act={act} />)}
        </Section>
      ) : null}
      <Section id="review-alerts" title={t("Alerts")} count={counts.alerts} empty={t("No open alerts are yours or unassigned.")}>
        {data.alerts.map((a) => <AlertCard key={a.id} a={a} can={data.can.triage} act={act} />)}
      </Section>
      {data.can.run ? (
        <Section id="review-steps" title={t("Planned steps")} count={counts.steps} empty={t("No AI-planned steps are waiting in your open cases.")}>
          {data.steps.map((s) => <StepCard key={`${s.plan_id}:${s.n}`} s={s} can={data.can.run} act={act} open={openCase} />)}
        </Section>
      ) : null}
      {data.waiting.length ? (
        <section class="review-section" aria-labelledby="review-waiting">
          <h2 id="review-waiting">{t("Your requests waiting for approval")} <span class="count-pill">{data.waiting.length}</span></h2>
          <ul class="review-list">{data.waiting.map((a) => (
            <li key={a.id} class="review-card" data-review="waiting">
              <div class="review-card-head"><span class="pill"><Icon name="shield" />{a.label}</span><span class="muted small">{timeAgo(a.requested_at)}</span></div>
              <p class="review-what" dir="auto">{a.summary}</p>
              <p class="muted small">{expiresIn(a.expires_at)}</p>
            </li>
          ))}</ul>
        </section>
      ) : null}
    </div>
  );
}

let root: HTMLElement | null = null;
let openCase: (id: string) => void = () => {};
let badgeTimer = 0;

/** Show the number waiting on the Review item in the navigation. */
function badge(total: number): void {
  const el = document.getElementById("review-count");
  if (!el) return;
  el.hidden = total === 0;
  el.textContent = total > 99 ? "99+" : String(total);
  el.setAttribute("aria-label", tn(total, "{n} waiting", "{n} waiting"));
}

async function load(): Promise<ReviewReply | null> {
  try {
    const data = await api.get<ReviewReply>("/api/review");
    badge(data.counts.total);
    return data;
  } catch {
    return null;
  }
}

/** Draw the Review page (when it is opened, and after each decision). */
export async function refreshReview(): Promise<void> {
  if (!root) return;
  const data = await load();
  if (!data) {
    render(<div class="page"><div class="empty-hint"><Icon name="info" /><span>{t("Couldn't load what is waiting. Try again in a moment.")}</span></div></div>, root);
    return;
  }
  render(<Review data={data} reload={refreshReview} />, root);
}

/** Set up the page, and keep the count on its navigation item current while Argus is open. */
export function initReview(el: HTMLElement, open: (id: string) => void): void {
  root = el;
  openCase = open;
  window.clearInterval(badgeTimer);
  const tick = () => { if (!document.hidden) void load(); };
  badgeTimer = window.setInterval(tick, 120000);
  document.addEventListener("visibilitychange", tick);
  void load();
}
