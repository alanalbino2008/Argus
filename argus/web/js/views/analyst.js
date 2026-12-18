// The AI analyst tab of a case: a briefing with next steps, names and dates found in the evidence
// (reviewed before anything is added), and a report draft to edit.
//
// Nothing is sent without the investigator's confirmation, every time: the dialog says how much
// of the case goes to Anthropic, from which documents, and what it costs.

import { api, enc } from "../api.js";
import { ico } from "../components.js";
import { $, confirmDialog, dmy, formatDate, html, on, setHTML, toast } from "../dom.js";
import { state } from "../state.js";

const TASKS = {
  brief: ["Brief me", "What the case shows so far, what is missing, and the next steps worth taking."],
  extract: ["Find names & dates", "People, organisations, accounts, places and dates named in the evidence, each checked against the words it came from. You choose what to add."],
  report: ["Draft a report", "A first draft of a written report, citing its sources, for you to edit."],
};
const CONFIDENCE = { confirmed: "ok", likely: "accent", possible: "warn" };
const canEdit = () => ["analyst", "admin"].includes(state.workspace?.role);
const results = new Map(); // case id -> {task -> last answer}, kept while Argus is open
let status = null;
let caseRef = null;
let el = null;
let busy = null; // the task running now
let plans = []; // 1.230.0: the plans proposed for this case, newest first
let goal = ""; // what the investigator typed for the next plan
const translations = new Map(); // 1.231.0: case id -> the last translation, kept while Argus is open
const LANGUAGES = ["English", "French", "German", "Spanish", "Portuguese", "Italian", "Dutch", "Polish", "Romanian",
  "Russian", "Ukrainian", "Turkish", "Arabic", "Persian", "Hindi", "Chinese", "Japanese", "Korean"];
let translateTo = "English";
let batchList = []; // 1.232.0: this case's batches, newest first
let batchKind = "extract";
let onChanged = () => {};
const size = (n) => (n < 1000 ? `${n} characters` : `${Math.round(n / 1000)}k characters`);

export async function renderAnalyst(target, caseObj) {
  el = target;
  caseRef = caseObj;
  el.dataset.mode = "analyst";
  status = await api.get("/api/analyst");
  plans = status.available && status.enabled !== false ? await api.get(`/api/cases/${enc(caseObj.id)}/plans`).catch(() => []) : [];
  batchList = status.available && status.enabled !== false ? await api.get(`/api/cases/${enc(caseObj.id)}/batches`).catch(() => []) : [];
  draw();
}

// 1.230.0: the next searches the AI proposes, each checked by Argus; nothing runs until someone runs it.
const STEP_STATE = { started: ["ok", "Started"], dismissed: ["", "Left out"], starting: ["", "Starting…"] };
function stepRow(plan, s) {
  const flags = [
    s.people_data ? html`<span class="pill warn">Searches a person</span>` : "",
    s.paid.length ? html`<span class="pill warn" title="${s.paid.join("; ")}">Paid source</span>` : "",
    s.visits_site ? html`<span class="pill">Visits the site</span>` : "",
    s.only_web_pages ? html`<span class="pill critical" title="The target appears only in pages collected from the web. A page can try to steer the AI: check where it came from.">Only in collected pages</span>` : "",
    s.already_run ? html`<span class="pill">Already run</span>` : "",
  ];
  const where = s.found_in.length ? html`<span class="muted small">Found in ${s.found_in.map((f) => f.title || f.ref).join(", ")}.</span>` : "";
  let action;
  if (s.status === "proposed") {
    action = canEdit() ? html`<button class="btn sm primary" data-analyst="plan-run" data-plan="${plan.id}" data-n="${s.n}">Run</button>
      <button class="btn sm ghost" data-analyst="plan-dismiss" data-plan="${plan.id}" data-n="${s.n}">Leave out</button>` : html`<span class="muted small">Analysts can run it.</span>`;
  } else if (s.status === "blocked") {
    action = html`<span class="small error-text">${s.problem}</span>`;
  } else {
    const [cls, label] = STEP_STATE[s.status] || ["", s.status];
    action = html`<span class="pill ${cls}">${label}</span>${s.run ? html` <span class="muted small">run ${s.run.status}</span>` : ""}`;
  }
  return html`<tr>
    <td><b>${s.name}</b> on <b>${s.target}</b><div style="display:flex;gap:6px;flex-wrap:wrap;margin:4px 0">${flags}</div>
      <div class="small">${s.why}</div>${s.people_data && s.necessity ? html`<div class="muted small">Why it is needed: ${s.necessity}</div>` : ""}${where}</td>
    <td class="small">${s.services} outside source${s.services === 1 ? "" : "s"}${s.paid.length ? html`<div class="muted">${s.paid.join("; ")}</div>` : ""}</td>
    <td style="white-space:nowrap">${action}</td></tr>`;
}

function planView(plan) {
  return html`<div style="margin-top:14px">
    <p class="muted small">${formatDate(plan.generated_at || plan.created_at)} · ${plan.created_by}${plan.goal ? html` · goal: “${plan.goal}”` : ""} · ${plan.model || ""}</p>
    ${plan.summary ? html`<p>${plan.summary}</p>` : ""}
    ${plan.cautions?.length ? html`<ul class="small">${plan.cautions.map((c) => html`<li>${c}</li>`)}</ul>` : ""}
    ${plan.steps.length ? html`<div class="table-scroll"><table class="table"><thead><tr><th>Step</th><th>Sends the target to</th><th>Status</th></tr></thead><tbody>${plan.steps.map((s) => stepRow(plan, s))}</tbody></table></div>`
      : html`<p class="muted">No step to propose.</p>`}
    ${plan.dropped ? html`<p class="muted small">${plan.dropped} proposal(s) left out: repeats, or not an Argus playbook.</p>` : ""}
  </div>`;
}

function planCard() {
  return html`<div class="card card-pad" style="margin-top:16px" id="analyst-plan">
    <div class="card-head"><h2>${ico("paths")}Plan next steps</h2></div>
    <p class="muted small">The AI proposes searches (Argus playbooks) on names, accounts, sites and numbers from this case. Argus checks each: that the target is really in the case, what it sends and to whom, whether it searches a person and whether it uses a paid source. Nothing runs until you run it.</p>
    ${canEdit() ? html`<label class="small" for="plan-goal" style="display:block;margin-top:8px">What do you want to find out next? (optional)</label>
      <textarea id="plan-goal" class="input" rows="2" maxlength="2000" style="width:100%">${goal}</textarea>
      <button class="btn sm ${plans.length ? "" : "primary"}" style="margin-top:8px" data-analyst="plan" ${busy ? "disabled" : ""}>${busy === "plan" ? "Planning… (this can take a minute)" : plans.length ? "Plan again" : "Plan next steps"}</button>` : ""}
    ${plans[0] ? planView(plans[0]) : ""}
  </div>`;
}

async function runStep(planId, n) {
  const plan = plans.find((p) => p.id === planId);
  const s = plan?.steps[n];
  if (!s) return;
  const sends = html`<p>Running <b>${s.name}</b> on <b>${s.target}</b> sends it to ${s.services} outside source${s.services === 1 ? "" : "s"}${s.paid.length ? `, including ${s.paid.join("; ")}` : ""}${s.visits_site ? ", and visits the site itself through this case's route" : ""}. It runs as a playbook in this case.</p>`;
  const ok = await confirmDialog(s.people_data ? {
    title: "Search a person?",
    message: html`${sends}<p>This searches a person. The case's purpose: <i>${caseRef.purpose || "—"}</i></p>${s.necessity ? html`<p class="small">The AI's reason: ${s.necessity}</p>` : ""}
      ${s.only_web_pages ? html`<p class="error-text small">${ico("shield")} This target appears only in pages collected from the web. Check where it came from.</p>` : ""}
      <p>Run it only if it is necessary and proportionate to that purpose.</p>`,
    confirm: "It is necessary: run it",
  } : { title: "Run this step?", message: html`${sends}${s.only_web_pages ? html`<p class="error-text small">${ico("shield")} This target appears only in pages collected from the web. Check where it came from.</p>` : ""}`, confirm: "Run" });
  if (!ok) return;
  await api.post(`/api/cases/${enc(caseRef.id)}/plans/${enc(planId)}/steps/${n}/run`, { necessity_confirmed: s.people_data });
  toast("Started: follow it in the Playbooks tab", "success", 6000);
  plans = await api.get(`/api/cases/${enc(caseRef.id)}/plans`);
  draw();
  onChanged();
}

// 1.231.0: translate one document, paragraph by paragraph. Argus checks every paragraph came back and its numbers match.
function translationView(t) {
  const flagged = t.missing.length + t.numbers_differ.length;
  return html`<div style="margin-top:14px" id="translation-result">
    <p class="muted small">${t.capture.title} · from ${t.language || "?"} into ${t.to} · ${t.model || ""}${t.shortened ? " · only the start of the document was translated (it is long)" : ""}</p>
    <p class="${flagged ? "error-text" : "muted"} small">${flagged ? `${t.missing.length ? `${t.missing.length} paragraph(s) not translated. ` : ""}${t.numbers_differ.length ? `${t.numbers_differ.length} paragraph(s) whose numbers differ from the original: check them.` : ""}` : "Every paragraph came back and its numbers match the original."} The original stays the evidence.</p>
    ${t.notes.length ? html`<ul class="small">${t.notes.map((n) => html`<li>${n}</li>`)}</ul>` : ""}
    <div class="table-scroll"><table class="table"><thead><tr><th>#</th><th>Original</th><th>${t.to}</th></tr></thead><tbody>
      ${t.paragraphs.map((r) => html`<tr><td class="muted small">${r.n}</td><td class="small" style="white-space:pre-wrap">${r.original}</td>
        <td class="small" style="white-space:pre-wrap">${r.missing ? html`<span class="pill critical">Not translated</span>` : r.text}${r.numbers_differ ? html`<div><span class="pill warn" title="In the original but not in the translation: ${r.lost_numbers.join(", ")}">Numbers differ</span> <span class="muted small">missing: ${r.lost_numbers.join(", ")}</span></div>` : ""}</td></tr>`)}
    </tbody></table></div>
    ${canEdit() && !t.saved ? html`<button class="btn sm" style="margin-top:8px" data-analyst="save-translation">Save as a note</button>` : ""}
    ${t.saved ? html`<p class="muted small">Saved as a note. Unchanged, it counts as grounded in its document; edited, every sentence must cite the case.</p>` : ""}
  </div>`;
}

function translateCard() {
  const docs = (caseRef.captures || []).slice().reverse();
  const t = translations.get(caseRef.id);
  return html`<div class="card card-pad" style="margin-top:16px" id="analyst-translate">
    <div class="card-head"><h2>${ico("location")}Translate a document</h2></div>
    <p class="muted small">The AI translates one document from this case, paragraph by paragraph. Argus checks that every paragraph came back and that its numbers (dates, amounts, phone and reference numbers) are unchanged. The translation is a reading aid: the original stays the evidence.</p>
    ${!docs.length ? html`<p class="muted small">No evidence in this case yet.</p>` : canEdit() ? html`<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end;margin-top:8px">
      <label class="small">Document<br><select id="translate-doc" class="input">${docs.map((c) => html`<option value="${c.id}" ${t?.capture.id === c.id ? "selected" : ""}>${(c.title || c.url || c.id).slice(0, 80)}</option>`)}</select></label>
      <label class="small">Into<br><select id="translate-to" class="input">${LANGUAGES.map((l) => html`<option ${l === translateTo ? "selected" : ""}>${l}</option>`)}</select></label>
      <button class="btn sm ${t ? "" : "primary"}" data-analyst="translate" ${busy ? "disabled" : ""}>${busy === "translate" ? "Translating… (this can take a few minutes)" : "Translate"}</button></div>` : html`<span class="muted small">Analysts can translate.</span>`}
    ${t ? translationView(t) : ""}
  </div>`;
}

async function translate() {
  const capture = $("#translate-doc").value;
  translateTo = $("#translate-to").value;
  const base = `/api/cases/${enc(caseRef.id)}/evidence/${enc(capture)}/translation`;
  const p = await api.get(`${base}/preview`);
  const ok = await confirmDialog({
    title: "Translate: send this document to the AI analyst?",
    message: html`<p><b>${p.title}</b>: about <b>${size(p.characters)}</b> in ${p.paragraphs} paragraph${p.paragraphs === 1 ? "" : "s"} will be sent to <b>Anthropic</b>, the company that makes Claude, to be translated into <b>${translateTo}</b>.</p>
      ${p.shortened ? html`<p class="small">The document is long: only its start is sent.</p>` : ""}
      ${caseRef.opsec_mode === "anonymous" ? html`<p class="error-text">${ico("shield")} This is an anonymous case. The document will leave this computer. Only continue if that is safe.</p>` : ""}
      <p>${p.charged ? html`Cost: <b>${p.price} credits</b>${p.credits_available != null ? ` of the ${p.credits_available} left` : ""} (refunded if it fails).` : "Billed to this server's Anthropic account."} Sending it is recorded in its chain of custody.</p>`,
    confirm: p.charged ? `Send (${p.price} credits)` : "Send",
    danger: caseRef.opsec_mode === "anonymous",
  });
  if (!ok) return;
  busy = "translate";
  draw();
  try {
    translations.set(caseRef.id, await api.post(base, { to: translateTo, acknowledged: true }));
  } finally {
    busy = null;
    draw();
  }
  onChanged();
}

async function saveTranslation() {
  const t = translations.get(caseRef.id);
  await api.post(`/api/cases/${enc(caseRef.id)}/evidence/${enc(t.capture.id)}/translation/note`, {
    to: t.to, language: t.language, model: t.model, generated_at: t.generated_at,
    paragraphs: t.paragraphs.map((r) => r.text || `[Paragraph ${r.n} was not translated]`),
  });
  t.saved = true;
  draw();
  toast("Saved as a note, tied to its document", "success");
  onChanged();
}

// 1.232.0: every document at once, as one Message Batch: half the price, answered within 24 hours.
const BATCH_STATUS = { submitted: ["", "Waiting"], collecting: ["", "Collecting"], ended: ["ok", "Done"], cancelled: ["", "Cancelled"], failed: ["critical", "Failed"] };
function batchRow(b) {
  const n = b.documents.length;
  const answered = (b.counts.succeeded || 0) + (b.counts.errored || 0);
  const [cls, label] = BATCH_STATUS[b.status] || ["", b.status];
  const what = b.kind === "translate" ? `Translate into ${b.to}` : "Names & dates";
  let actions = "";
  if (b.status === "submitted" && canEdit()) {
    actions = html`<button class="btn sm" data-analyst="batch-check" data-batch="${b.id}">Check now</button>
      <button class="btn sm ghost" data-analyst="batch-cancel" data-batch="${b.id}">Cancel</button>`;
  } else if (b.status === "ended") {
    actions = html`<button class="btn sm primary" data-analyst="batch-open" data-batch="${b.id}">Review</button>`;
  }
  return html`<tr><td class="small">${formatDate(b.created_at)}<div class="muted">${b.created_by}</div></td><td class="small">${what}</td>
    <td class="small">${n} document${n === 1 ? "" : "s"}${b.credits ? html`<div class="muted">${b.credits} credits</div>` : ""}</td>
    <td class="small"><span class="pill ${cls}">${label}</span>${b.status === "submitted" ? html`<div class="muted">${answered} of ${n} answered</div>` : ""}${b.counts.refunded_credits ? html`<div class="muted">${b.counts.refunded_credits} credits given back</div>` : ""}${b.error && b.status === "submitted" ? html`<div class="muted">Last check: ${b.error}</div>` : ""}</td>
    <td style="white-space:nowrap">${actions}</td></tr>`;
}

function batchResults(b) {
  if (!b || b.kind !== "translate" || !b.results) return "";
  return html`<div style="margin-top:12px" id="batch-results"><h3>Translating ${b.results.length} document${b.results.length === 1 ? "" : "s"} into ${b.to}</h3>
    <div class="table-scroll"><table class="table"><thead><tr><th>Document</th><th>Check</th><th></th></tr></thead><tbody>
    ${b.results.map((r, i) => html`<tr><td class="small">${r.title}</td>
      <td class="small">${!r.ok ? html`<span class="pill critical">Not answered</span> <span class="muted">${r.error}</span>`
        : r.result.missing.length || r.result.numbers_differ.length ? html`<span class="pill warn">${r.result.missing.length + r.result.numbers_differ.length} paragraph(s) to check</span>` : html`<span class="pill ok">Every paragraph, numbers match</span>`}</td>
      <td>${r.ok ? html`<button class="btn sm" data-analyst="batch-view" data-batch="${b.id}" data-i="${i}">View</button>` : ""}</td></tr>`)}
    </tbody></table></div></div>`;
}

let openBatch = null; // the batch whose translations are listed
function batchCard() {
  const docs = (caseRef.captures || []).length;
  return html`<div class="card card-pad" style="margin-top:16px" id="analyst-batch">
    <div class="card-head"><h2>${ico("layout")}Read every document</h2></div>
    <p class="muted small">Sends every document of this case to the AI at once, each as its own request, at half the price. Anthropic answers within 24 hours (most within an hour); Argus collects the answers and checks each against its own document. Nothing is added to the case until you add it.</p>
    ${!docs ? html`<p class="muted small">No evidence in this case yet.</p>` : canEdit() ? html`<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end;margin-top:8px">
      <label class="small">Do<br><select id="batch-kind" class="input"><option value="extract" ${batchKind === "extract" ? "selected" : ""}>Find names &amp; dates in each</option><option value="translate" ${batchKind === "translate" ? "selected" : ""}>Translate each</option></select></label>
      <label class="small">Into (translations)<br><select id="batch-to" class="input">${LANGUAGES.map((l) => html`<option ${l === translateTo ? "selected" : ""}>${l}</option>`)}</select></label>
      <button class="btn sm" data-analyst="batch-start" ${busy ? "disabled" : ""}>${busy === "batch" ? "Sending…" : "Send as a batch"}</button></div>` : ""}
    ${batchList.length ? html`<div class="table-scroll" style="margin-top:12px"><table class="table"><thead><tr><th>Sent</th><th>What</th><th>Documents</th><th>Status</th><th></th></tr></thead><tbody>${batchList.map(batchRow)}</tbody></table></div>` : ""}
    ${batchResults(openBatch)}
  </div>`;
}

async function startBatch() {
  batchKind = $("#batch-kind").value;
  translateTo = $("#batch-to").value;
  const p = await api.get(`/api/cases/${enc(caseRef.id)}/batches/preview?kind=${enc(batchKind)}`);
  if (!p.documents.length) return toast("No document in this case has text to read", "error");
  if (p.too_many) return toast(`A batch holds at most ${p.max_documents} documents`, "error", 6000);
  const ok = await confirmDialog({
    title: batchKind === "translate" ? `Translate ${p.documents.length} documents into ${translateTo}?` : `Find names & dates in ${p.documents.length} documents?`,
    message: html`<p>About <b>${size(p.characters)}</b> from <b>${p.documents.length}</b> document${p.documents.length === 1 ? "" : "s"} will be sent to <b>Anthropic</b>, the company that makes Claude, as one batch. Answers come within 24 hours, most within an hour.</p>
      ${p.documents.some((d) => d.shortened) ? html`<p class="small">Long documents are read from their start: ${p.documents.filter((d) => d.shortened).map((d) => d.title).join(", ")}.</p>` : ""}
      ${p.unreadable.length ? html`<p class="muted small">Not readable as text, so not sent: ${p.unreadable.join(", ")}.</p>` : ""}
      ${p.anonymous_case ? html`<p class="error-text">${ico("shield")} This is an anonymous case. Its documents will leave this computer. Only continue if that is safe.</p>` : ""}
      <p>${p.charged ? html`Cost: <b>${p.price} credits</b>, half the usual price${p.credits_available != null ? ` (${p.credits_available} left)` : ""}; documents not answered are given back.` : "Billed to this server's Anthropic account, at half the usual price."} Each document sent is recorded in its chain of custody.</p>`,
    confirm: p.charged ? `Send (${p.price} credits)` : "Send",
    danger: p.anonymous_case,
  });
  if (!ok) return;
  busy = "batch";
  draw();
  try {
    await api.post(`/api/cases/${enc(caseRef.id)}/batches`, { kind: batchKind, to: translateTo, acknowledged: true });
    toast("Sent. Argus collects the answers when they come: check back here", "success", 8000);
    onChanged();
  } finally {
    busy = null;
    batchList = await api.get(`/api/cases/${enc(caseRef.id)}/batches`);
    draw();
  }
}

async function openBatchResults(id) {
  const b = await api.get(`/api/cases/${enc(caseRef.id)}/batches/${enc(id)}`);
  if (b.kind === "extract") {
    const sources = b.documents.length;
    results.set(caseRef.id, { ...(results.get(caseRef.id) || {}), extract: {
      result: b.merged, model: b.model, generated_at: b.ended_at, credits: null,
      material: { characters: b.documents.reduce((n, d) => n + d.characters, 0), sources, shortened: b.documents.filter((d) => d.shortened).map((d) => d.title), left_out: [], unreadable: [] },
    } });
    openBatch = null;
    draw();
    document.querySelector("#analyst-extract")?.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  openBatch = b;
  draw();
}

function sourceChips(sources) {
  return html`${(sources || []).map((s) => html`<span class="pill" title="${s.kind}: ${s.title}" style="margin:2px 4px 2px 0;text-transform:none">${s.ref} · ${s.title.length > 40 ? `${s.title.slice(0, 40)}…` : s.title}</span>`)}`;
}

function materialNote(m) {
  if (!m) return "";
  const parts = [`${size(m.characters)} from ${m.sources} source${m.sources === 1 ? "" : "s"}`];
  if (m.shortened.length) parts.push(`${m.shortened.length} document(s) shortened`);
  if (m.left_out.length) parts.push(`${m.left_out.length} left out (too large)`);
  if (m.unreadable.length) parts.push(`${m.unreadable.length} without readable text (photos, other files)`);
  return parts.join(" · ");
}

function header(answer) {
  return html`<p class="muted small">${formatDate(answer.generated_at)} · ${answer.model || ""} · ${answer.credits ? `${answer.credits.charged} credits (${answer.credits.available} left)` : "Claude, by Anthropic"} · ${materialNote(answer.material)}</p>
    ${answer.cut_off ? html`<p class="error-text">The answer was too long and stopped early.</p>` : ""}
    <p class="muted small">${ico("info")} Written by AI from this case's material. Check every finding against its sources before relying on it.</p>`;
}

/** A briefing, as shown here and in a playbook run (``save``: offer to save it as a note). */
export function briefView(answer, { save = true } = {}) {
  const r = answer.result;
  return html`${header(answer)}
    <h3>Summary</h3><p style="white-space:pre-wrap">${r.summary}</p>
    <h3>Key findings</h3>${r.key_findings.length ? r.key_findings.map((f) => html`<div class="note">
      <div><span class="pill ${CONFIDENCE[f.confidence] || ""}">${f.confidence}</span>${f.unsupported ? html` <span class="pill warn" title="The analyst cited no source in this case">no source</span>` : ""} ${f.finding}</div>
      <div style="margin-top:4px">${sourceChips(f.sources)}</div></div>`) : html`<p class="muted small">None yet.</p>`}
    <h3>Next steps</h3>${r.next_steps.length ? html`<ol>${r.next_steps.map((s) => html`<li style="margin-bottom:8px"><b>${s.action}</b><div class="small">${s.why}</div><div class="muted small">How: ${s.how}</div></li>`)}</ol>` : html`<p class="muted small">None suggested.</p>`}
    ${r.gaps.length ? html`<h3>Gaps and open questions</h3><ul>${r.gaps.map((g) => html`<li>${g}</li>`)}</ul>` : ""}
    ${r.cautions.length ? html`<h3>Cautions</h3><ul>${r.cautions.map((c) => html`<li>${c}</li>`)}</ul>` : ""}
    ${save && canEdit() ? html`<button class="btn sm" data-analyst="save-brief">${ico("plus")}Save as a note</button>` : ""}`;
}

function suggestionRow(kind, s, i) {
  const ticked = s.verified && !s.already_in_case;
  return html`<tr>
    <td>${canEdit() ? html`<input type="checkbox" data-pick="${kind}:${i}" aria-label="Add ${s.value || s.title}" ${ticked ? "checked" : ""}>` : ""}</td>
    <td>${kind === "entity" ? html`<span class="pill">${s.type}</span>` : html`${dmy(s.date)}${s.approximate ? " (approx.)" : ""}`}</td>
    <td><b>${kind === "entity" ? s.value : s.title}</b>${s.details ? html`<div class="muted small">${s.details}</div>` : ""}
      <div class="small" style="margin-top:2px">“${s.quote}”</div></td>
    <td>${s.source ? sourceChips([s.source]) : html`<span class="pill warn">unknown source</span>`}</td>
    <td>${s.verified ? html`<span class="pill ok" title="These exact words were found in the source">checked</span>` : html`<span class="pill warn" title="The quoted words were not found in the source: check by hand">unverified</span>`}
      ${s.already_in_case ? html`<div class="muted small">already in case</div>` : ""}</td></tr>`;
}

function extractView(answer) {
  const r = answer.result;
  const table = (kind, rows, heads) => html`<div style="overflow-x:auto"><table class="table"><thead><tr><th></th>${heads.map((h) => html`<th>${h}</th>`)}</tr></thead>
    <tbody>${rows.map((s, i) => suggestionRow(kind, s, i))}</tbody></table></div>`;
  return html`${header(answer)}
    ${r.possible_minors_removed ? html`<p class="small">${ico("shield")} ${r.possible_minors_removed} person(s) who may be children were left out. Argus never profiles children.</p>` : ""}
    <h3>Entities (${r.entities.length})</h3>${r.entities.length ? table("entity", r.entities, ["Type", "Value and the words it came from", "Source", "Check"]) : html`<p class="muted small">None found.</p>`}
    <h3>Dated events (${r.events.length})</h3>${r.events.length ? table("event", r.events, ["Date", "Event and the words it came from", "Source", "Check"]) : html`<p class="muted small">None found.</p>`}
    ${canEdit() && (r.entities.length || r.events.length) ? html`<p class="muted small">Checked items whose words were found in their source are ticked. Unverified ones need checking by hand.</p>
      <button class="btn sm primary" data-analyst="add-picked">${ico("plus")}Add ticked to the case</button>` : ""}`;
}

// 1.227.0: every sentence must cite the case. "Check citations" checks an edited draft (nothing leaves Argus), and
// a draft is saved or downloaded only through the server, which checks it again.
const STATUS_TEXT = { uncited: "cites nothing", unknown: "cites a reference that isn't in this case", removed: "cites something deleted from the case", contradicted: "is contradicted by the case, as the verification found" };
const VERDICT = {
  supported: ["ok", "Supported", "The cited material says it"],
  partly: ["accent", "Partly", "The material says some of it, or says it less firmly"],
  not_supported: ["warn", "Not supported", "The material doesn't say it"],
  contradicted: ["critical", "Contradicted", "The material says otherwise"],
  unchecked: ["warn", "Not checked", "The verifier gave no verdict"],
};

function passageLine(p) {
  if (!p) return "";
  return html`<div class="small" style="margin:2px 0 0 0">“${p.quote.length > 300 ? `${p.quote.slice(0, 300)}…` : p.quote}”
    <span class="muted">${p.source ? `${p.source.title}` : "unknown source"}${p.found ? "" : " · these words weren't found in the material: check by hand"}</span></div>`;
}

/** What a verification found (1.228.0): every sentence that isn't plainly supported, the conflicts in the
 * material, and the questions it leaves open. */
function verificationBlock(v, stale) {
  if (!v) return "";
  const c = v.counts || {};
  const flagged = (v.sentences || []).filter((x) => x.verdict !== "supported");
  const pill = (k) => html`<span class="pill ${c[k] ? VERDICT[k][0] : ""}" style="text-transform:none;margin:0 6px 4px 0" title="${VERDICT[k][2]}">${c[k] || 0} ${VERDICT[k][1].toLowerCase()}</span>`;
  return html`<div class="note" style="margin:8px 0" role="status"><p class="small"><b>${v.carried ? "Verified before it was saved" : "Verified against the sources"}</b> ${formatDate(v.at)}${v.model ? ` · ${v.model}` : ""}${stale ? html` · <span class="pill warn" style="text-transform:none">before the last edit</span>` : ""}</p>
    <p class="small">${["supported", "partly", "not_supported", "contradicted"].map(pill)}${c.unchecked ? pill("unchecked") : ""}</p>
    ${c.contradicted ? html`<p class="small error-text">${ico("alert")} Sentences contradicted by the case stop it leaving Argus until they are changed.</p>` : ""}
    ${flagged.length ? html`<ol class="small" style="margin:6px 0 0 18px">${flagged.slice(0, 20).map((x) => html`<li style="margin-bottom:6px"><span class="pill ${VERDICT[x.verdict][0]}" style="text-transform:none">${VERDICT[x.verdict][1]}</span> “${x.text.length > 200 ? `${x.text.slice(0, 200)}…` : x.text}”${x.note ? html` <span class="muted">${x.note}</span>` : ""}${passageLine(x.passage)}</li>`)}</ol>` : ""}
    ${(v.conflicts || []).length ? html`<p class="small" style="margin-top:8px"><b>Conflicts in the material</b></p><ul class="small" style="margin:0 0 0 18px">${v.conflicts.map((k) => html`<li style="margin-bottom:6px">${k.about}${passageLine(k.first)}${passageLine(k.second)}</li>`)}</ul>` : ""}
    ${(v.gaps || []).length ? html`<p class="small" style="margin-top:8px"><b>Open questions</b> <span class="muted">(the material can't answer them)</span></p><ul class="small" style="margin:0 0 0 18px">${v.gaps.map((g) => html`<li>${g}</li>`)}</ul>` : ""}</div>`;
}

function groundingBlock(g) {
  if (!g) return "";
  const bad = g.sentences.filter((x) => x.status !== "cited");
  if (!bad.length) return html`<p class="small"><span class="pill ok" style="text-transform:none">Every sentence cited</span> ${g.total} sentence${g.total === 1 ? "" : "s"}, each citing this case's material.</p>`;
  return html`<div class="note" role="status"><p class="small"><span class="pill ${bad.some((x) => x.status === "contradicted") ? "critical" : "warn"}" style="text-transform:none">${bad.length} of ${g.total} to fix</span> A draft can be saved, but it can't leave Argus (download, case report or evidence bundle) until every sentence cites the case and none is contradicted by it.</p>
    <ol class="small" style="margin:6px 0 0 18px">${bad.slice(0, 12).map((x) => html`<li>Line ${x.line}: “${x.text.length > 160 ? `${x.text.slice(0, 160)}…` : x.text}” <span class="muted">(${STATUS_TEXT[x.status]}${x.unknown.length ? `: ${x.unknown.join(", ")}` : ""}${x.removed.length ? `: ${x.removed.join(", ")}` : ""})</span></li>`)}</ol>
    ${bad.length > 12 ? html`<p class="muted small">… and ${bad.length - 12} more.</p>` : ""}</div>`;
}

async function sha256(text) {
  if (!globalThis.crypto?.subtle) return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Open an AI draft saved as a note here, to fix its citations (1.227.0). */
export async function editDraft(caseId, note) {
  const ai = note.data.ai;
  const answer = { result: { markdown: note.body || "" }, savedText: note.body || "", sources: ai.sources || {}, model: ai.model, generated_at: ai.generated_at || note.created_at, note: note.id, title: note.title };
  if (ai.verification) {
    answer.verification = ai.verification;
    answer.contradicted = ai.verification.contradicted || [];
    answer.verificationStale = (await sha256(answer.result.markdown)) !== ai.verification.body_sha256;
  }
  answer.grounding = await api.post(`/api/cases/${enc(caseId)}/analyst/check`, { markdown: answer.result.markdown, sources: answer.sources, contradicted: answer.contradicted || [] });
  results.set(caseId, { ...(results.get(caseId) || {}), report: answer });
}

function reportView(answer) {
  return html`${answer.note ? html`<p class="small">${ico("report")}Editing the note <b>${answer.title}</b>, drafted by the AI analyst${answer.model ? ` (${answer.model})` : ""}.</p>` : header(answer)}
    <div id="analyst-grounding">${groundingBlock(answer.grounding)}${verificationBlock(answer.verification, answer.verificationStale)}</div>
    <textarea class="input" id="analyst-report" rows="24" style="width:100%;font-family:var(--mono, monospace);font-size:13px" aria-label="Report draft" aria-describedby="analyst-grounding">${answer.result.markdown}</textarea>
    <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
      <button class="btn sm" data-analyst="check-report">${ico("check")}Check citations</button>
      ${canEdit() ? html`<button class="btn sm" data-analyst="verify-report" title="The AI reads each cited sentence against its sources" ${busy ? "disabled" : ""}>${busy === "verify" ? "Verifying… (this can take a few minutes)" : html`${ico("sparkle")}Verify against sources`}</button>` : ""}
      ${canEdit() ? html`<button class="btn sm" data-analyst="save-report">${answer.note ? html`${ico("check")}Save changes to the note` : html`${ico("plus")}Save as a note`}</button>` : ""}
      ${canEdit() ? html`<button class="btn sm" data-analyst="download-report" ${answer.grounding && !answer.grounding.exportable ? "disabled" : ""}>${ico("download")}Download (.md)</button>` : ""}</div>`;
}

const VIEWS = { brief: briefView, extract: extractView, report: reportView };

function draw() {
  if (!el) return;
  if (!status.available) {
    setHTML(el, html`<div class="card card-pad"><div class="card-head"><h2>${ico("sparkle")}AI analyst</h2></div>
      <p>The AI analyst reads this case (notes, entities, events and the text of its evidence) and briefs you, suggests next steps, finds names and dates in documents, and drafts reports.</p>
      <p class="muted">To use it, sign in to an Argus account (it is paid for with Argus credits) or set your own Claude API key: <code>ARGUS_ANTHROPIC_API_KEY</code>.</p></div>`);
    return;
  }
  if (status.enabled === false) { // 1.229.0: AI is opt-in per workspace
    setHTML(el, html`<div class="card card-pad"><div class="card-head"><h2>${ico("sparkle")}AI analyst</h2><span class="pill">Off here</span></div>
      <p>The AI analyst reads this case and briefs you, suggests next steps, finds names and dates in documents, and drafts reports. It is off in this workspace, so nothing is sent to Anthropic.</p>
      <p class="muted small">A workspace administrator can turn it on, and set a monthly budget, under Settings → Workspace → AI analyst.</p></div>`);
    return;
  }
  const done = results.get(caseRef.id) || {};
  setHTML(el, html`<div class="card card-pad">
      <div class="card-head"><h2>${ico("sparkle")}AI analyst</h2><span class="muted small">Claude · ${status.model}</span></div>
      <p class="muted small">Reads this case and helps you think. It is sent to Anthropic, the company that makes Claude, only when you confirm${status.approval ? " and another administrator approves" : ""}. Its findings cite their sources; check them before relying on them.${status.monthly_budget_usd != null ? ` This workspace's AI budget has US$${Number(status.budget_left_usd || 0).toFixed(2)} left this month.` : ""}</p>
      <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:12px">
        ${Object.entries(TASKS).map(([task, [label, text]]) => html`<div class="note">
          <b>${label}</b><p class="muted small" style="margin:4px 0 8px">${text}</p>
          ${canEdit() ? html`<button class="btn sm ${done[task] ? "" : "primary"}" data-analyst="run" data-task="${task}" ${busy ? "disabled" : ""}>${busy === task ? "Working… (this can take a few minutes)" : done[task] ? "Run again" : label}</button>` : html`<span class="muted small">Analysts can run this.</span>`}</div>`)}
      </div></div>
    ${planCard()}
    ${translateCard()}
    ${batchCard()}
    ${Object.keys(VIEWS).filter((t) => done[t]).map((t) => html`<div class="card card-pad" style="margin-top:16px" id="analyst-${t}"><div class="card-head"><h2>${TASKS[t][0]}</h2></div>${VIEWS[t](done[t])}</div>`)}`);
}

async function confirmSend(task, extraChars = 0) {
  const p = await api.get(`/api/cases/${enc(caseRef.id)}/analyst/preview?task=${enc(task)}&extra_chars=${extraChars}`);
  return confirmDialog({
    title: task === "verify" ? "Verify this draft: send it and the case to the AI analyst?" : task === "plan" ? "Plan next steps: send this case to the AI analyst?" : `${TASKS[task][0]}: send this case to the AI analyst?`,
    message: html`<p>About <b>${size(p.characters)}</b> from <b>${p.sources}</b> source${p.sources === 1 ? "" : "s"} (notes, entities, events${p.documents.length ? ` and ${p.documents.length} document${p.documents.length === 1 ? "" : "s"}` : ""}) will be sent to <b>Anthropic</b>, the company that makes Claude.</p>
      ${p.shortened.length || p.left_out.length ? html`<p class="small">${p.shortened.length ? `Shortened to fit: ${p.shortened.join(", ")}. ` : ""}${p.left_out.length ? `Left out (too large): ${p.left_out.join(", ")}.` : ""}</p>` : ""}
      ${p.unreadable.length ? html`<p class="muted small">Not readable as text, so not sent: ${p.unreadable.join(", ")}.</p>` : ""}
      ${p.anonymous_case ? html`<p class="error-text">${ico("shield")} This is an anonymous case. Its material, including what you know about the subjects, will leave this computer. Only continue if that is safe.</p>` : ""}
      <p>${p.charged ? html`Cost: <b>${p.price} credits</b>${p.credits_available != null ? ` of the ${p.credits_available} left` : ""} (refunded if it fails).` : "Billed to this server's Anthropic account."} Each document sent is recorded in its chain of custody.</p>`,
    confirm: p.charged ? `Send (${p.price} credits)` : "Send",
    danger: p.anonymous_case,
  });
}

async function run(task) {
  if (!(await confirmSend(task))) return;
  busy = task;
  draw();
  try {
    const answer = await api.post(`/api/cases/${enc(caseRef.id)}/analyst`, { task, acknowledged: true });
    results.set(caseRef.id, { ...(results.get(caseRef.id) || {}), [task]: answer });
  } finally {
    busy = null;
    draw();
  }
}

function briefNote(r) {
  // References inline, as the analyst wrote them, so the saved note is checked like a report (1.227.0)
  const refs = (sources) => sources.map((x) => `[${x.ref}]`).join("");
  return [`## Summary\n\n${r.summary}`,
    `## Key findings\n\n${r.key_findings.map((f) => `- (${f.confidence}) ${f.finding.replace(/[.\s]+$/, "")}${f.sources.length ? ` ${refs(f.sources)}` : ""}.`).join("\n")}`,
    r.next_steps.length ? `## Next steps\n\n${r.next_steps.map((s, i) => `${i + 1}. ${s.action}: ${s.why} How: ${s.how}`).join("\n")}` : "",
    r.gaps.length ? `## Gaps\n\n${r.gaps.map((g) => `- ${g}`).join("\n")}` : "",
    r.cautions.length ? `## Cautions\n\n${r.cautions.map((c) => `- ${c}`).join("\n")}` : ""].filter(Boolean).join("\n\n");
}

async function saveDraft(task, answer, markdown) {
  const saved = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/notes`, {
    task, markdown: markdown.slice(0, 50000), sources: answer.sources || {}, model: answer.model, generated_at: answer.generated_at, contradicted: answer.contradicted || [],
    title: task === "report" ? "Report draft (AI analyst)" : `AI analyst briefing (${formatDate(answer.generated_at)})`,
  });
  const g = saved.grounding;
  toast(g.exportable ? "Saved as a note: every sentence cites the case" : `Saved as a note. ${g.total - g.counts.cited} sentence(s) still need a citation before it can leave Argus`, g.exportable ? "success" : "info", 8000);
}

async function addPicked(answer) {
  const picked = [...el.querySelectorAll("[data-pick]:checked")].map((b) => b.dataset.pick.split(":"));
  if (!picked.length) return toast("Tick the items to add", "error");
  let added = 0;
  for (const [kind, index] of picked) {
    const s = answer.result[kind === "entity" ? "entities" : "events"][Number(index)];
    const origin = `${s.source ? `[${s.source.ref}] ${s.source.title}` : "unknown source"}${s.verified ? "" : " (unverified)"}`;
    const body = kind === "entity"
      ? { kind: "entity", title: s.value, body: `Found by the AI analyst in ${origin}: “${s.quote}”`,
        data: { type: s.type, value: s.value, attributes: { ...(s.details ? { details: s.details } : {}), found_in: origin.slice(0, 900) } } }
      : { kind: "event", title: s.title, occurred_at: s.occurred_at,
        body: `${s.approximate ? `Date given as ${dmy(s.date)}. ` : ""}Found by the AI analyst in ${origin}: “${s.quote}”` };
    await api.post(`/api/cases/${enc(caseRef.id)}/items`, body);
    added++;
  }
  toast(`${added} item${added === 1 ? "" : "s"} added to the case`, "success");
  onChanged();
}

export function initAnalyst(root, changed) {
  onChanged = changed;
  on(root, "click", "[data-analyst]", async (e, btn) => {
    e.preventDefault();
    const done = results.get(caseRef?.id) || {};
    try {
      const act = btn.dataset.analyst;
      if (act === "run") return await run(btn.dataset.task);
      if (act === "plan") {
        goal = $("#plan-goal")?.value || "";
        if (!(await confirmSend("plan", goal.length + 4000))) return;
        busy = "plan";
        draw();
        try {
          plans = [await api.post(`/api/cases/${enc(caseRef.id)}/plans`, { goal, acknowledged: true }), ...plans];
          goal = "";
        } finally {
          busy = null;
          draw();
        }
        return;
      }
      if (act === "translate") return await translate();
      if (act === "batch-start") return await startBatch();
      if (act === "batch-open") return await openBatchResults(btn.dataset.batch);
      if (act === "batch-check" || act === "batch-cancel") {
        const path = `/api/cases/${enc(caseRef.id)}/batches/${enc(btn.dataset.batch)}`;
        if (act === "batch-cancel") {
          if (!(await confirmDialog({ title: "Cancel this batch?", message: "Documents not answered yet are given up, and their credits given back.", confirm: "Cancel the batch", danger: true }))) return;
          await api.post(`${path}/cancel`);
        }
        const b = await api.get(path);
        if (act === "batch-check") toast(b.status === "ended" ? "Done: the answers are in" : "Still waiting for Anthropic", b.status === "ended" ? "success" : "info");
        batchList = await api.get(`/api/cases/${enc(caseRef.id)}/batches`);
        return draw();
      }
      if (act === "batch-view") {
        const r = openBatch.results[Number(btn.dataset.i)];
        translations.set(caseRef.id, { ...r.result, capture: { id: r.capture, title: r.title }, to: openBatch.to, model: openBatch.model, generated_at: openBatch.ended_at, shortened: openBatch.documents.find((d) => d.capture === r.capture)?.shortened });
        draw();
        document.querySelector("#translation-result")?.scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
      if (act === "save-translation") return await saveTranslation();
      if (act === "plan-run") return await runStep(btn.dataset.plan, Number(btn.dataset.n));
      if (act === "plan-dismiss") {
        await api.post(`/api/cases/${enc(caseRef.id)}/plans/${enc(btn.dataset.plan)}/steps/${Number(btn.dataset.n)}/dismiss`);
        plans = await api.get(`/api/cases/${enc(caseRef.id)}/plans`);
        return draw();
      }
      if (act === "add-picked") return await addPicked(done.extract);
      if (act === "save-brief") {
        await saveDraft("brief", done.brief, briefNote(done.brief.result));
        return onChanged();
      }
      const text = $("#analyst-report")?.value || "";
      if (act === "check-report") {
        if (done.report.verification && done.report.verifiedText !== undefined) done.report.verificationStale = text !== done.report.verifiedText;
        done.report.grounding = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/check`, { markdown: text, sources: done.report.sources || {}, contradicted: done.report.contradicted || [] });
        done.report.result.markdown = text;
        draw();
        return;
      }
      if (act === "verify-report") {
        if (done.report.note && text !== done.report.savedText) return toast("Save your changes to the note first: the saved text is what is verified", "error", 6000);
        if (!(await confirmSend("verify", text.length))) return;
        busy = "verify";
        draw();
        try {
          const out = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/verify`, { markdown: text, sources: done.report.sources || {}, note: done.report.note || null, acknowledged: true });
          Object.assign(done.report, { verification: out.result, contradicted: out.result.contradicted, grounding: out.grounding, verificationStale: false, verifiedText: text });
          done.report.result.markdown = text;
          const n = out.result.counts.contradicted;
          toast(n ? `${n} sentence(s) contradicted by the case` : "Verified: no sentence is contradicted by the case", n ? "error" : "success", 8000);
        } finally {
          busy = null;
          draw();
        }
        return done.report.note ? onChanged() : undefined;
      }
      if (act === "save-report" && done.report.note) {
        await api.patch(`/api/cases/${enc(caseRef.id)}/items/${enc(done.report.note)}`, { body: text });
        done.report.savedText = text;
        if (done.report.verification) done.report.verificationStale = (await sha256(text)) !== done.report.verification.body_sha256;
        done.report.grounding = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/check`, { markdown: text, sources: done.report.sources || {}, contradicted: done.report.contradicted || [] });
        done.report.result.markdown = text;
        draw();
        const g = done.report.grounding;
        toast(g.exportable ? "Note saved: every sentence cites the case" : `Note saved. ${g.total - g.counts.cited} sentence(s) still need a citation before it can leave Argus`, g.exportable ? "success" : "info", 8000);
        return onChanged();
      }
      if (act === "save-report") {
        await saveDraft("report", done.report, text);
        return onChanged();
      }
      if (act === "download-report") {
        let out;
        try {
          out = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/export`, { markdown: text, sources: done.report.sources || {}, contradicted: done.report.contradicted || [] });
        } catch (err) {
          if (err.status === 409) {
            done.report.grounding = await api.post(`/api/cases/${enc(caseRef.id)}/analyst/check`, { markdown: text, sources: done.report.sources || {}, contradicted: done.report.contradicted || [] });
            done.report.result.markdown = text;
            draw();
          }
          throw err;
        }
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([out.markdown], { type: "text/markdown" }));
        a.download = `argus-case-${caseRef.id}-report.md`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      }
    } catch (err) {
      toast(err.message, err.status === 202 ? "info" : "error", 8000);
    }
  });
}
