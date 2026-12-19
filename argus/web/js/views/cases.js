// Cases: an investigation as a body of work. Notes, people and links, a timeline, linked scans,
// and evidence preserved with fingerprints and a chain of custody.

import { list, t, tn } from "../app/i18n.js";
import { api, download, enc, request } from "../api.js";
import { initInspector, inspectable, openInspector } from "./inspector.js";
import { initCaseViews, renderMap, renderTimeline, teardownMap } from "./casemap.js";
import { renderTable, teardownTable } from "../app/casetable.js";
import { mountLinkBar, teardownLinkBar } from "../app/linkbar.js";
import { mountComments, mountLive, renderActivity, teardownActivity, teardownComments, teardownLive } from "../app/collab.js";
import { renderBoard, teardownBoard } from "../app/board.js";
import { renderStudio, teardownStudio } from "../app/studio.js";
import { TAB_EVENT, current as selection, openCase as openSelectionCase, subscribe as onSelection } from "../app/selection.js";
import { editDraft, initAnalyst, renderAnalyst } from "./analyst.js";
import { initPlaybooks, renderPlaybooks } from "./playbooks.js";
import { initSubjects, renderSubjects } from "./subjects.js";
import { initImports, renderImports } from "./imports.js";
import { initChart, renderChart } from "./casechart.js";
import { openProfile } from "./profile.js";
import { openCoverage, openDirectorCheck, openDocumentReader, openImageSearch, openPageHistory, openReadiness, openReviews, openWindowSearch } from "./research.js";
import { empty, ico } from "../components.js";
import { attachMenu } from "../menu.js";
import { $, closeModal, confirmDialog, formatDate, formatDay, html, on, openModal, setHTML, timeAgo, toast } from "../dom.js";
import { on as onState, state } from "../state.js";
import { loadRoutes, routeOptions, routeWarning } from "../opsec.js";

let root;
let cases = null;
let current = null; // the open case (with items and captures)
let routes = []; // egress routes (names only), loaded with the case
let watches = []; // accounts this case watches
let caseTab = "overview"; // overview | timeline | map | people | playbooks | analyst
let watchable = null; // platforms that can be watched
let kinds = null; // relationship kinds, loaded once
let glass = []; // 1.241.0: openings of a restricted case by break-glass (for its owner and members)
let glassCase = null; // the case the break-glass dialog is for
let actionsRef = null;
let pendingEntity = null; // an entity sent from the graph, waiting for a case to be chosen
const thumbs = new Map(); // capture id -> object URL of its screenshot
// 1.216.0: the Argus Index. on: null until asked; result of the last search; history of one address.
const idx = { on: null, status: null, q: "", busy: false, result: null, error: "", history: null };

const ENTITY_TYPES = ["person", "organisation", "username", "account", "email", "phone", "domain", "ip", "address",
  "location", "vehicle", "document", "wallet", "other"];
const FROM_GRAPH = { person: "person", email: "email", username: "username", phone: "phone", domain: "domain",
  subdomain: "domain", ip_address: "ip", organization: "organisation", location: "location", crypto_wallet: "wallet" };
// Break-glass access (1.241.0) is read only: nothing to edit, add or delete.
const canEdit = () => ["analyst", "admin"].includes(state.workspace?.role) && current?.access !== "break_glass";
const short = (digest) => `${digest.slice(0, 12)}…`;
const anonymous = (c) => c.opsec_mode === "anonymous";
const CASE_STATUS = { open: () => t("Open"), closed: () => t("Closed"), archived: () => t("Archived") };

function safetyPills(c) {
  return html`${anonymous(c) ? html`<span class="pill ok" title="${t("Nothing in this case touches its subjects directly")}">${ico("shield")}${t("Anonymous")}</span>` : ""}
    <span class="pill ${c.egress ? "" : "high"}" title="${t("How captures and scans reach the internet")}">${c.egress ? t("via {route}", { route: c.egress }) : t("Direct")}</span>`;
}

function showWarning(id, text) {
  const el = $(id);
  el.textContent = text;
  el.hidden = !text;
}

// ---------------------------------------------------------------------------- list
function renderList() {
  teardownLive();
  teardownStudio(); // saves what the report studio hasn't saved yet
  teardownComments();
  setHTML(root, html`<div class="page">
    <div class="page-head">
      <div><h1>${t("Cases")}</h1><p>${t("Review evidence, notes and the timeline for each investigation.")}</p></div>
      <div class="page-actions"><button class="btn" data-act="verify-report" title="${t("Check that a case report is genuine and unaltered")}">${ico("check")}${t("Verify a report")}</button>
        ${cases.length && canEdit() ? html`<button class="btn primary" data-act="new-case">${ico("plus")}${t("New case")}</button>` : ""}
      </div>
    </div>
    ${cases.some((c) => c.review_due) ? html`<div class="callout warn" style="margin-bottom:12px">${ico("history")}<span><b>${tn(cases.filter((c) => c.review_due).length, "{n} case hasn't been touched in a long time.", "{n} cases haven't been touched in a long time.")}</b> ${t("Data protection law expects you to keep personal information only while you need it: close, export or delete the ones you've finished with.")}</span></div>` : ""}
    ${idx.on ? indexCard() : ""}
    ${!cases.length ? html`<div class="card">${empty("report", t("No cases yet"), canEdit() ? t("Create a case to start an evidence record.") : t("Cases shared with you will appear here."),
        canEdit() ? html`<button class="btn primary" data-act="new-case">${ico("plus")}${t("New case")}</button><button class="btn" data-act="investigate">${ico("person")}${t("Investigate a person")}</button>` : "")}</div>`
      : html`<div class="case-grid">${cases.map((c) => html`<div class="case-tile"><button class="card card-pad case-card" data-open-case="${c.id}">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center"><b>${c.title}</b>
          <span>${c.restricted ? html`<span class="pill" title="${t("Only the owner and members can open it")}">${ico("shield")}${t("Restricted")}</span>` : ""} ${anonymous(c) ? html`<span class="pill ok">${t("Anonymous")}</span>` : ""} ${c.review_due ? html`<span class="pill warn" title="${t("Untouched for a long time: keep it only if you still need it")}">${t("Review")}</span>` : ""} <span class="pill ${c.status === "open" ? "accent" : ""}">${CASE_STATUS[c.status]?.() ?? c.status}</span></span></div>
        <p class="muted small" style="margin:6px 0">${c.purpose}</p>
        <div class="muted small">${tn(c.counts.entity || 0, "{n} person or entity", "{n} people & entities")} · ${tn(c.counts.evidence || 0, "{n} piece of evidence", "{n} pieces of evidence")} · ${tn(c.counts.note || 0, "{n} note", "{n} notes")} · ${t("updated {when}", { when: timeAgo(c.updated_at) })}</div>
      </button>${canEdit() && !c.legal_hold ? html`<button class="btn sm ghost icon case-del" data-del-case="${c.id}" aria-label="${t("Delete case {title}", { title: c.title })}" title="${t("Delete case")}">${ico("trash")}</button>` : ""}</div>`)}</div>`}
  </div>`);
}

// ---------------------------------------------------------------------------- one case
function timeline() {
  const events = [
    ...current.items.filter((i) => i.occurred_at).map((i) => ({ at: i.occurred_at, icon: "history", title: i.title, sub: i.body, kind: i.kind })),
    ...current.captures.map((c) => ({ at: c.captured_at, icon: "eye", title: `Captured: ${c.title || c.url || "evidence"}`, sub: c.url || c.note, kind: "capture" })),
  ].sort((a, b) => (a.at < b.at ? 1 : -1));
  return events.length ? html`<ol class="timeline">${events.map((e) => html`<li><b>${e.title}</b> <span class="muted small">${formatDate(e.at)}</span>${e.sub ? html`<div class="muted small" style="white-space:pre-line">${e.sub.slice(0, 600)}</div>` : ""}</li>`)}</ol>`
    : html`<p class="muted small">Events you add, and every capture, appear here in order.</p>`;
}

function evidenceCard(c) {
  const shot = c.files.find((f) => f.name === "screenshot.png" || /\.(png|jpe?g|gif|webp)$/i.test(f.name));
  return html`<div class="card card-pad evidence-card" data-ref="capture:${c.id}">
    ${shot ? html`<img class="evidence-thumb" data-thumb="${c.id}" data-file="${shot.name}" alt="Screenshot of ${c.title || c.url || "evidence"}">` : html`<div class="evidence-thumb none">${ico("report")}<span>No screenshot</span></div>`}
    <div style="min-width:0">
      <b>${c.title || c.url || "Evidence"}</b>
      ${c.url ? html`<div class="mono small" style="overflow-wrap:anywhere">${c.url}</div>` : ""}
      <div class="muted small">${c.kind === "web" ? "Captured" : "Added"} ${formatDate(c.captured_at)} by ${c.captured_by}${c.status ? ` · HTTP ${c.status}` : ""}${c.route ? ` · ${c.route.kind === "direct" ? "direct" : `via ${c.route.name}`}` : ""}</div>
      <div class="small" style="margin-top:4px"><span class="mono" title="SHA-256 of the capture manifest">${short(c.digest)}</span>
        ${c.timestamped ? html` <span class="pill ok" title="An RFC 3161 timestamp authority signed this digest">Timestamped</span>` : ""}</div>
      ${c.note ? html`<div class="small" style="margin-top:4px"><i>${c.note}</i></div>` : ""}
      ${c.warnings.length ? html`<div class="muted small" style="margin-top:4px">${ico("info")} ${c.warnings.join(" · ")}</div>` : ""}
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <button class="btn sm" data-act="verify" data-id="${c.id}">${ico("check")}Verify</button>
        ${c.files.some((f) => /\.(html|pdf|bin)$/.test(f.name) || f.media_type === "application/pdf") ? html`<button class="btn sm" data-act="read-evidence" data-id="${c.id}" title="Passages that mention someone, with page and section">${ico("report")}Read</button>` : ""}
        ${c.files.filter(inspectable).map((f) => html`<button class="btn sm" data-act="inspect" data-id="${c.id}" data-file="${f.name}" title="Hidden details and signs of editing">${ico("search")}Inspect ${c.files.filter(inspectable).length > 1 ? f.name : ""}</button>`)}
        ${c.files.map((f) => html`<button class="btn sm ghost" data-act="file" data-id="${c.id}" data-file="${f.name}" title="${f.sha256}">${ico("download")}${f.name}</button>`)}
        ${c.timestamped ? html`<button class="btn sm ghost" data-act="tsr" data-id="${c.id}">${ico("download")}timestamp.tsr</button>` : ""}
      </div>
    </div>
  </div>`;
}

function entities() {
  const people = current.items.filter((i) => i.kind === "entity");
  const byId = Object.fromEntries(people.map((p) => [p.id, p]));
  const links = current.items.filter((i) => i.kind === "link" && byId[i.data.from] && byId[i.data.to]);
  if (!people.length) return html`<div class="empty-hint">${ico("info")}<span>Add people, accounts, addresses and other entities, or send them here from the graph.</span></div>`;
  return html`${people.map((p) => {
    const attrs = Object.entries(p.data.attributes || {});
    const mine = links.filter((l) => l.data.from === p.id);
    const facts = attrs.filter(([k]) => k !== "subject");
    return html`<div class="ent" data-ref="item:${p.id}">
      <span class="ent-icon">${ico(ENTITY_ICON[p.data.type] || "generic")}</span>
      <div class="ent-main">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:flex-start"><div style="min-width:0"><div class="ent-type">${p.data.type}${p.data.protected ? html` <span class="pill warn" title="Not named on the link chart, left out of suggestions and profiling, never sent to the AI analyst">${ico("shield")}Protected</span>` : ""}</div>
          <a href="#" data-act="profile" data-id="${p.id}" title="Open the full profile"><b>${p.data.value}</b></a></div>
          ${canEdit() ? html`<button class="btn sm ghost icon" data-act="del-item" data-id="${p.id}" aria-label="Remove ${p.data.value}">${ico("trash")}</button>` : ""}</div>
        ${facts.length ? html`<div class="ent-facts">${facts.map(([k, v]) => html`<span><b>${k.replace(/_/g, " ")}</b>${v}</span>`)}</div>` : ""}
        ${p.body ? html`<div class="ent-body">${p.body}</div>` : ""}
        ${mine.map((l) => html`<div class="small" style="margin-top:4px">→ ${l.data.label || (kinds?.kinds.find((k) => k.kind === l.data.relation)?.label) || "linked to"} <b>${byId[l.data.to].data.value}</b> <span class="muted">(${l.data.confidence})</span></div>`)}
      </div>
    </div>`;
  })}`;
}

const WATCH_STATUS = { active: ["ok", "Watching"], pending: ["", "First check due"], gone: ["critical", "Gone"], error: ["high", "Problem"] };
const EVERY = { 6: "every 6 hours", 24: "daily", 168: "weekly" };

function watchRow(w) {
  const [cls, label] = WATCH_STATUS[w.status] || ["", w.status];
  const s = w.snapshot || {};
  const sub = [w.last_checked_at ? `checked ${timeAgo(w.last_checked_at)}` : "not checked yet", EVERY[w.interval_hours],
    w.changes_count ? `${w.changes_count} change${w.changes_count === 1 ? "" : "s"}` : "no changes", w.capture_on_change ? "captures on change" : ""].filter(Boolean).join(" · ");
  return html`<div class="list-row" style="flex-wrap:wrap">
    <div class="list-main"><div class="list-title">${w.platform} <span class="muted">@${w.handle}</span></div>
      ${s.display_name || s.bio ? html`<div class="list-sub">${[s.display_name, s.bio].filter(Boolean).join(" — ")}</div>` : ""}
      <div class="list-sub">${sub}</div>
      ${w.message ? html`<div class="list-sub">${ico("info")} ${w.message}</div>` : ""}</div>
    <span class="pill ${cls}">${label}</span>
    <span style="display:flex;gap:4px">
      <button class="btn sm ghost" data-act="watch-history" data-id="${w.id}">History</button>
      ${canEdit() ? html`<button class="btn sm ghost" data-act="watch-check" data-id="${w.id}" title="Check now">${ico("check")}</button>
        <button class="btn sm ghost icon" data-act="watch-remove" data-id="${w.id}" aria-label="Stop watching">${ico("trash")}</button>` : ""}
    </span>
  </div>`;
}

// The less frequent case actions, in one "More" menu. Each runs the same action as the old button did.
/** Ask, then delete a case. True when it was deleted. */
async function deleteCase(c) {
  if (!(await confirmDialog({ title: `Delete “${c.title}”?`, message: "Its notes, people, timeline and evidence files are deleted for good. This is recorded in the audit log.", confirm: "Delete case", danger: true }))) return false;
  await api.del(`/api/cases/${enc(c.id)}`);
  toast("Case deleted", "success");
  return true;
}

function runAct(act) {
  const b = document.createElement("button");
  b.hidden = true;
  b.dataset.act = act;
  root.appendChild(b);
  b.click();
  b.parentNode?.removeChild(b);
}

/** The case's people (searched for and noted), to look for in a document. */
async function peopleNames() {
  const subjects = await api.get(`/api/cases/${enc(current.id)}/subjects`).catch(() => []);
  const noted = (current.items || []).filter((i) => i.kind === "entity" && i.data?.type === "person").map((i) => i.data.value);
  return [...new Set([...(Array.isArray(subjects) ? subjects : subjects.subjects || []).map((x) => x.name), ...noted].filter(Boolean))].slice(0, 10);
}

function readinessHooks() {
  return {
    onClosed: () => openCase(current.id),
    onDone: () => refresh(),
    onCapture: async (url) => {
      runAct("capture");
      for (let i = 0; i < 40; i++) { // the capture dialog opens once the case's routes are loaded
        await new Promise((r) => setTimeout(r, 50));
        const input = $("#capture-url");
        if (input?.offsetParent) { input.value = url || ""; input.focus(); return; }
      }
    },
  };
}

function caseMenu() {
  const c = current;
  const admin = state.workspace?.role === "admin";
  return [
    { label: "Scan for this case", hint: "A domain or IP, linked to this case", icon: "search", run: () => runAct("case-scan") },
    { label: "Page history", hint: "Every archived version of a web page", icon: "history", run: () => runAct("page-history") },
    { label: "Reverse image search", hint: "Where else a picture appears", icon: "search", run: () => runAct("image-search") },
    { label: "Read a document", hint: "Passages that mention someone, with page and section", icon: "report", run: () => runAct("read-document") },
    { label: "Search a time window", hint: "What the web said between two dates", icon: "search", run: () => runAct("window-search") },
    { label: "Check coverage", hint: "Who held a role then: what the sources cover, and the gap", icon: "search", run: () => runAct("coverage") },
    { label: "Ready to rely on?", hint: "What must be cleared before a report goes out or the case is closed", icon: "shield", run: () => runAct("readiness") },
    { label: "Second reviews", hint: "Findings a second analyst reviews before the case relies on them", icon: "check", run: () => runAct("reviews") },
    { label: "Director on a date", hint: "Was someone a company director when a contract was awarded?", icon: "organization", run: () => runAct("director-check") },
    { label: "Safety", hint: "How this case reaches the internet", icon: "shield", run: () => runAct("safety") },
    { label: "Lawful basis", hint: "The legal ground for processing people's data in this case", icon: "shield", hidden: !canEdit(), run: () => runAct("basis") },
    { label: "Impact assessment", hint: "A draft DPIA: the screening criteria answered from this case", icon: "shield", run: () => runAct("dpia") },
    { label: "Evidence bundle", hint: "Everything, verifiable, in one zip", icon: "download", run: () => runAct("export") },
    { separator: true, hidden: !admin && !canEdit() },
    { label: c.legal_hold ? "Release legal hold" : "Legal hold", hint: c.legal_hold ? "Allow deleting again" : "Protect from deletion", icon: "shield", hidden: !admin, run: () => runAct("legal-hold") },
    { label: "Delete case", icon: "trash", danger: true, hidden: !canEdit() || c.legal_hold, run: () => runAct("delete-case") },
  ];
}

const TABS = [["overview", t("Overview"), "layout"], ["timeline", t("Timeline"), "history"], ["chart", t("Link chart"), "graph"], ["map", t("Map"), "location"], ["table", t("Table"), "table"],
  ["board", t("Board"), "check"], ["report", t("Report"), "report"], ["activity", t("Activity"), "bell"], ["people", t("People"), "persona"], ["data", t("Data"), "download"], ["playbooks", t("Playbooks"), "paths"], ["analyst", t("AI analyst"), "sparkle"]];
const STATUS_TONE = { open: "ok", closed: "", archived: "" };
// Tabs that share the case's one filter and selection (1.234.0); the Overview marks the selection too.
const LINKED_TABS = new Set(["timeline", "chart", "map", "table"]);
// Tabs with the comments panel for the selection (1.235.0).
const COMMENT_TABS = new Set(["overview", ...LINKED_TABS]);

/** In the Overview, mark the selected entity or piece of evidence, and bring it into view when asked. */
function markSelected(scroll) {
  if (!root || caseTab !== "overview") return;
  const sel = selection().selected;
  const key = sel ? `${sel.type}:${sel.id}` : "";
  for (const el of root.querySelectorAll("[data-ref]")) el.classList.toggle("is-selected", el.dataset.ref === key);
  if (scroll && key) root.querySelector(`[data-ref="${CSS.escape(key)}"]`)?.scrollIntoView({ block: "center" });
}

const BASES = { consent: () => t("Consent"), contract: () => t("Contract"), legal_obligation: () => t("Legal obligation"),
  vital_interests: () => t("Vital interests"), public_task: () => t("Public task"), legitimate_interests: () => t("Legitimate interests"),
  journalism: () => t("Journalism"), law_enforcement: () => t("Law enforcement"), legal_claims: () => t("Legal claims"), other: () => t("Other") };
const basisLabel = (code) => BASES[code]?.() ?? code;

/** Break-glass (1.241.0): the admin's own read-only access, or the live openings the case's people can end. */
function glassBanner(c) {
  if (c.access === "break_glass") {
    return html`<div class="callout warn" role="status">${ico("shield")}<span>${t("You opened this case by break-glass: read only, until {time}. Its owner and members have been told.", { time: formatDate(c.break_glass.expires_at) })}</span>
      <button class="btn sm" data-act="end-glass" data-id="${c.break_glass.id}">${t("End now")}</button></div>`;
  }
  const live = glass.filter((g) => g.active);
  return live.map((g) => html`<div class="callout warn" role="status">${ico("shield")}<span>${t("{name} opened this case by break-glass until {time}: “{reason}”", { name: g.who, time: formatDate(g.expires_at), reason: g.reason })}</span>
    <button class="btn sm" data-act="end-glass" data-id="${g.id}">${t("End it")}</button></div>`);
}

/** Fill a lawful-basis list from the workspace's policy; returns the policy. */
async function fillBasis(select, chosen = "") {
  const policy = await api.get("/api/case-access/policy");
  setHTML(select, html`<option value="">${t("Not recorded")}</option>${policy.lawful_bases.map((b) => html`<option value="${b.code}" ${b.code === chosen ? "selected" : ""}>${basisLabel(b.code)}</option>`)}`);
  return policy;
}

/** From Settings: open a restricted case by break-glass (asks for the reason). */
export function openBreakGlass(caseId) {
  glassCase = caseId;
  const form = $("#glass-modal form");
  form.reset();
  form.querySelector(".error-text").textContent = "";
  openModal("glass-modal");
}

function caseHero(c) {
  const count = (kind) => c.items.filter((i) => i.kind === kind).length;
  const stats = [["eye", c.captures.length, t("Evidence")], ["persona", count("entity"), t("Entities")], ["report", count("note"), t("Notes")],
    ["search", count("scan"), t("Scans")], ["bell", watches.length, t("Watched")]];
  const back = document.documentElement.dir === "rtl" ? "→" : "←";
  return html`<section class="case-hero" aria-label="${t("Case")}">
    <a href="#" data-act="back" class="back">${back} ${t("All cases")}</a>
    <div class="case-hero-top">
      <div class="case-id"><span class="case-mark">${ico("report")}</span>
        <div style="min-width:0"><h1>${c.title}</h1>
          <div class="case-chips"><span class="pill ${STATUS_TONE[c.status] || ""}">${CASE_STATUS[c.status]?.() ?? c.status}</span>${safetyPills(c)}
            ${c.restricted ? html`<span class="pill" title="${t("Only the owner and members can open it")}">${ico("shield")}${t("Restricted")}</span>` : ""}
            ${c.legal_hold ? html`<span class="pill high" title="${c.legal_hold_note || "On legal hold"}${c.legal_hold_by ? ` (by ${c.legal_hold_by})` : ""}">${t("Legal hold")}</span>` : ""}
            ${c.tags.map((t) => html`<span class="pill accent" style="text-transform:none">#${t}</span>`)}</div></div></div>
      ${canEdit() ? html`<div class="case-actions">
        <button class="btn sm primary" data-act="capture">${ico("eye")}${t("Capture a page")}</button>
        <button class="btn sm" data-act="upload">${ico("plus")}${t("Add evidence file")}</button>
        <button class="btn sm" data-act="case-report" title="${t("The whole case in one HTML file that opens offline in any browser")}">${ico("report")}${t("Case report")}</button>
        <button class="btn sm" id="case-more" type="button">${t("More")}${ico("chevron")}</button>
        ${c.legal_hold ? "" : html`<button class="btn sm danger" data-act="delete-case" title="${t("Delete this case for good")}">${ico("trash")}${t("Delete")}</button>`}
        <select class="select" data-act-select="status" aria-label="${t("Case status")}">${["open", "closed", "archived"].map((s) => html`<option value="${s}" ${c.status === s ? "selected" : ""}>${CASE_STATUS[s]()}</option>`)}</select>
      </div>` : ""}
    </div>
    ${glassBanner(c)}
    <p class="case-purpose">${c.purpose}</p>
    <div class="case-meta">${c.lawful_basis ? html`<span>${ico("shield")}${t("Lawful basis: {basis}", { basis: basisLabel(c.lawful_basis) })}</span>` : html`<span class="muted">${ico("shield")}${t("No lawful basis recorded")}</span>`}
      ${c.authorization ? html`<span>${ico("shield")}${t("Authorisation: {text}", { text: c.authorization })}</span>` : ""}
      <span>${ico("person")}${t("Opened by {name}", { name: c.created_by })}</span><span>${ico("history")}${timeAgo(c.created_at)}</span>
      ${c.restricted ? html`<span>${ico("eye")}${t("Visible to {names}", { names: list([c.created_by, ...c.members]) })}</span>` : ""}</div>
    <div id="case-live" class="case-live-slot"></div>
    <div class="case-stats">${stats.map(([icon, n, label]) => html`<div class="case-stat">${ico(icon)}<div><b>${n}</b><span>${label}</span></div></div>`)}</div>
  </section>`;
}

const ENTITY_ICON = { person: "person", organisation: "organization", username: "username", account: "persona", email: "email", phone: "phone",
  domain: "domain", ip: "asn", address: "location", location: "location", document: "report", wallet: "generic", vehicle: "generic", other: "generic" };

function renderCase() {
  const c = current;
  const notes = c.items.filter((i) => i.kind === "note");
  const scans = c.items.filter((i) => i.kind === "scan");
  const head = (icon, title, n, actions = "") => html`<div class="card-head"><h2>${ico(icon)}${title}${n ? html` <span class="count">${n}</span>` : ""}</h2>${actions}</div>`;
  setHTML(root, html`<div class="page">
    ${caseHero(c)}
    <div class="case-tabs" role="tablist" aria-label="${t("Case views")}">${TABS.map(([k, label, icon]) => html`<button class="${caseTab === k ? "active" : ""}" role="tab" aria-selected="${caseTab === k}" data-case-tab="${k}">${ico(icon)}${label}</button>`)}</div>
    ${LINKED_TABS.has(caseTab) ? html`<div id="case-linkbar"></div>` : ""}
    ${COMMENT_TABS.has(caseTab) ? html`<div id="case-comments"></div>` : ""}
    ${caseTab !== "overview" ? html`<div id="case-view"><p class="muted">Loading…</p></div>` : html`
    <div class="grid" style="grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:16px;align-items:start" id="case-layout">
      <div>
        <div class="card card-pad">${head("eye", "Evidence", c.captures.length)}
          ${c.captures.length ? c.captures.slice().reverse().map(evidenceCard) : html`<div class="empty-hint">${ico("info")}<span>Capture a page before it changes or disappears: Argus keeps the response, a full-page screenshot, the text and a fingerprint of each, and records who handled it.</span></div>`}</div>
        <div class="card card-pad" style="margin-top:16px">${head("report", "Notes", notes.length, canEdit() ? html`<button class="btn sm ghost" data-act="note">${ico("plus")}Note</button>` : "")}
          ${notes.length ? notes.slice().reverse().map((n) => html`<div class="note"><div style="display:flex;justify-content:space-between"><b>${n.title}${n.data?.ai ? html` <span class="pill" title="Drafted by the AI analyst. It leaves Argus (case report, evidence bundle) only when every sentence cites the case.">${ico("sparkle")}AI draft</span>` : ""}</b>${canEdit() ? html`<span style="white-space:nowrap">${n.data?.ai ? html`<button class="btn sm ghost icon" data-act="edit-ai" data-id="${n.id}" aria-label="Edit this AI draft and check its citations" title="Edit and check its citations">${ico("report")}</button>` : ""}<button class="btn sm ghost icon" data-act="del-item" data-id="${n.id}" aria-label="Delete note">${ico("trash")}</button></span>` : ""}</div>
            <p style="white-space:pre-wrap;margin:4px 0">${n.body}</p><div class="muted small">${n.created_by} · ${timeAgo(n.created_at)}</div></div>`) : html`<div class="empty-hint">${ico("info")}<span>Leads, hypotheses, what was checked and what is still open.</span></div>`}</div>
      </div>
      <div>
        <div class="card card-pad">${head("persona", "People & entities", c.items.filter((i) => i.kind === "entity").length, canEdit() ? html`<span><button class="btn sm ghost" data-act="entity">${ico("plus")}Entity</button><button class="btn sm ghost" data-act="link">Link</button><button class="btn sm ghost" data-act="import-people" title="People and accounts found by this case's scans">From scans</button></span>` : "")}${entities()}</div>
        <div class="card card-pad" style="margin-top:16px">${head("history", "Timeline", 0, canEdit() ? html`<button class="btn sm ghost" data-act="event">${ico("plus")}Event</button>` : "")}${timeline()}</div>
        <div class="card card-pad" style="margin-top:16px">${head("search", "Scans", scans.length, canEdit() ? html`<button class="btn sm ghost" data-act="scan">${ico("plus")}Link a scan</button>` : "")}
          ${scans.length ? scans.map((s) => html`<div class="scan-row" role="link" tabindex="0" data-open-scan="${s.data.investigation_id}"><span class="ent-icon">${ico(/^https?:/.test(s.data.target) ? "url" : s.data.target.includes("@") ? "email" : /^[\w.-]+\.[a-z]{2,}$/i.test(s.data.target) ? "domain" : "username")}</span><div class="list-main"><div class="list-title">${s.data.target}</div><div class="list-sub">linked ${timeAgo(s.created_at)}</div></div>${ico("external")}</div>`) : html`<div class="empty-hint">${ico("info")}<span>Link investigations that belong to this case.</span></div>`}</div>
        <div class="card card-pad" style="margin-top:16px" id="watch-card">${head("bell", "Watched accounts", watches.length, canEdit() ? html`<button class="btn sm ghost" data-act="watch">${ico("eye")}Watch</button>` : "")}
          ${watches.length ? html`<div class="list">${watches.map(watchRow)}</div>` : html`<div class="empty-hint">${ico("info")}<span>Watch the subject's accounts: every change to their name, bio, links or picture lands on the timeline, and the profile can be captured as evidence each time.</span></div>`}</div>
      </div>
    </div>`}
  </div>`);
  const more = $("#case-more");
  if (more) attachMenu(more, caseMenu, { label: "More case actions" });
  openSelectionCase(c.id);
  mountLive($("#case-live"), c, caseTab, () => refresh());
  if (COMMENT_TABS.has(caseTab)) mountComments($("#case-comments"), c);
  else teardownComments();
  if (caseTab !== "activity") teardownActivity();
  if (caseTab !== "board") teardownBoard();
  if (caseTab !== "report") teardownStudio();
  if (caseTab !== "table") teardownTable();
  if (LINKED_TABS.has(caseTab)) mountLinkBar($("#case-linkbar"), c, caseTab);
  else teardownLinkBar();
  if (caseTab === "overview") { teardownMap(); loadThumbs(); markSelected(true); return; }
  const view = $("#case-view");
  if (caseTab !== "map") teardownMap();
  const render = { timeline: renderTimeline, map: renderMap, table: renderTable, chart: renderChart, activity: renderActivity, board: renderBoard, report: renderStudio, people: renderSubjects, data: renderImports, playbooks: renderPlaybooks, analyst: renderAnalyst }[caseTab];
  render(view, c).catch((err) => setHTML(view, html`<p class="error-text">${err.message}</p>`));
}

async function loadThumbs() {
  for (const img of root.querySelectorAll("img[data-thumb]")) {
    const key = `${img.dataset.thumb}/${img.dataset.file}`;
    if (!thumbs.has(key)) {
      try {
        const res = await request(`/api/evidence/${enc(img.dataset.thumb)}/files/${enc(img.dataset.file)}`, { raw: true });
        thumbs.set(key, URL.createObjectURL(await res.blob()));
      } catch { continue; }
    }
    img.src = thumbs.get(key);
  }
}

async function loadCase(id) {
  const [c, w] = await Promise.all([api.get(`/api/cases/${enc(id)}`), api.get(`/api/cases/${enc(id)}/watches`).catch(() => [])]);
  watches = w;
  glass = c.restricted && c.access !== "break_glass" ? await api.get(`/api/cases/${enc(id)}/break-glass`).catch(() => []) : [];
  return c;
}

/** Open a case from another page (e.g. a lookalike's case from Monitoring). */
export function showCase(id) {
  return openCase(id);
}

async function openCasePeople(id) {
  current = await loadCase(id);
  caseTab = "people";
  if (location.hash !== "#/cases") location.hash = "#/cases";
  renderCase();
}

async function openCase(id) {
  caseTab = "overview";
  current = await loadCase(id);
  location.hash = `#/cases`;
  renderCase();
}

// ---------------------------------------------------------------------------- the Argus Index (1.216.0)
const day = (iso) => formatDay(iso);

function indexCard() {
  const st = idx.status || {};
  const r = idx.result;
  return html`<section class="card card-pad index-card" aria-labelledby="index-title">
    <h2 id="index-title" class="section-title">Search captured pages</h2>
    <form data-index-form class="index-form" role="search">
      <input class="input" type="search" name="q" value="${idx.q}" aria-label="Search captured pages" placeholder='Words, "an exact phrase", -left out' maxlength="500">
      <button class="btn" type="submit" ${idx.busy ? "disabled" : ""}>${ico("search")}Search</button>
    </form>
    <p class="muted small">${st.indexed ?? 0} of ${st.captures ?? 0} captures searchable${st.waiting ? ` · ${st.waiting} waiting to be read` : ""}. Pages in restricted cases you aren't on are left out.</p>
    ${idx.error ? html`<p class="error-text">${idx.error}</p>` : ""}
    ${r ? html`<div class="index-results">${r.items.length ? r.items.map((i) => html`<div class="index-hit">
        <div class="index-hit-head"><button class="link-btn" data-index-open="${i.case.id}">${i.title || i.url}</button>
          <span class="muted small">${i.case.restricted ? html`${ico("shield")} ` : ""}${i.case.title} · ${day(i.captured_at)}</span></div>
        ${i.url ? html`<div class="muted small index-url">${i.url}</div>` : ""}
        <p class="small index-snippet">${i.snippet}</p>
        ${i.kind === "web" && i.url ? html`<button class="btn sm ghost" data-index-history="${i.url}">${ico("history")}History of this address</button>` : ""}
      </div>`) : html`<p class="muted small">No captured page has all of these words.</p>`}
      ${r.total > r.items.length ? html`<p class="muted small">Showing ${r.items.length} of ${r.total}.</p>` : ""}</div>` : ""}
    ${idx.history ? historyBlock(idx.history) : ""}
  </section>`;
}

function historyBlock({ url, items }) {
  return html`<div class="index-history"><h3 class="section-title">History of ${url}</h3>
    <ol class="index-timeline">${items.map((h) => html`<li><b>${day(h.captured_at)}</b> <span class="muted small">${h.case.title}</span>
      ${h.changed === undefined ? html`<span class="muted small">· first capture</span>` : h.changed
        ? html`<span class="small">· changed: ${h.changes.added} line(s) added, ${h.changes.removed} removed</span>
          ${h.changes.removed_lines.length || h.changes.added_lines.length ? html`<ul class="index-diff">${h.changes.removed_lines.map((l) => html`<li class="removed"><span class="sr-only">Removed: </span>− ${l}</li>`)}${h.changes.added_lines.map((l) => html`<li class="added"><span class="sr-only">Added: </span>+ ${l}</li>`)}</ul>` : ""}`
        : html`<span class="muted small">· unchanged</span>`}</li>`)}</ol>
    ${canEdit() ? html`<button class="btn sm" data-index-export="${url}">${ico("download")}Export as WARC</button>` : ""}</div>`;
}

async function loadIndexStatus() {
  try {
    idx.status = await api.get("/api/v2/index/status");
    idx.on = !!idx.status.enabled;
  } catch { idx.on = false; }
}

async function searchIndex(q) {
  idx.q = q.trim();
  if (!idx.q) return;
  idx.busy = true; idx.error = ""; idx.history = null; renderList();
  try {
    const found = await api.get(`/api/v2/index?q=${enc(idx.q)}&limit=50`);
    idx.result = found; idx.status = { enabled: true, ...found.status };
  } catch (err) { idx.error = err.message; }
  idx.busy = false; renderList();
}

export async function refresh() {
  if (!root) return;
  try {
    if (current) {
      current = await loadCase(current.id);
      renderCase();
    } else {
      if (idx.on === null) await loadIndexStatus();
      cases = await api.get("/api/cases");
      renderList();
    }
  } catch (err) {
    if (current) { current = null; return refresh(); }
    setHTML(root, html`<div class="page"><p class="error-text">${err.message}</p></div>`);
  }
}

/** From the graph: put an entity into a case (the dialog asks which). */
export async function addEntityToCase(entity, investigationId) {
  pendingEntity = {
    type: FROM_GRAPH[entity.type] || "other", value: entity.value,
    attributes: Object.fromEntries(Object.entries(entity.metadata || {}).filter(([, v]) => ["string", "number"].includes(typeof v)).slice(0, 20).map(([k, v]) => [k, String(v)])),
    source_investigation_id: investigationId, source_entity_id: entity.id,
  };
  const list = await api.get("/api/cases");
  const open = list.filter((c) => c.status === "open");
  if (!open.length) return toast("Open a case first (Cases → New case)", "error", 5000);
  setHTML($("#tocase-select"), html`${open.map((c) => html`<option value="${c.id}">${c.title}</option>`)}`);
  $("#tocase-value").textContent = `${pendingEntity.type}: ${pendingEntity.value}`;
  openModal("tocase-modal");
}

// ---------------------------------------------------------------------------- people from scans
let importOffer = null;
const TYPE_ORDER = ["person", "organisation", "account", "username", "email", "phone", "wallet", "location"];

async function loadImport() {
  const scanId = $("#import-scan").value;
  setHTML($("#import-list"), html`<p class="muted small">Loading…</p>`);
  importOffer = await api.get(`/api/cases/${enc(current.id)}/scan-people?investigation_id=${enc(scanId)}`);
  const fresh = importOffer.entities.filter((p) => !p.existing);
  if (!fresh.length) {
    setHTML($("#import-list"), html`<p class="muted small">Everything this scan found is already in the case.</p>`);
    return;
  }
  setHTML($("#import-list"), html`${TYPE_ORDER.filter((t) => fresh.some((p) => p.type === t)).map((t) => html`<h3 style="margin:10px 0 4px">${t}</h3>
    ${fresh.filter((p) => p.type === t).map((p) => html`<label class="list-row" style="cursor:pointer;align-items:flex-start"><input type="checkbox" value="${p.key}" data-import ${p.confidence >= 0.8 ? "checked" : ""}>
      <div class="list-main"><div class="list-title">${p.label}</div><div class="list-sub">${Math.round(p.confidence * 100)}% sure · found by ${p.found_by}${Object.keys(p.attributes).length ? ` · ${Object.entries(p.attributes).slice(0, 3).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" · ")}` : ""}</div></div></label>`)}`)}`);
}

async function openImport() {
  const { scans } = await api.get(`/api/cases/${enc(current.id)}/scan-people`);
  if (!scans.length) return toast("Link or run a scan for this case first", "error");
  setHTML($("#import-scan"), html`${scans.map((s) => html`<option value="${s.investigation_id}">${s.target} (${s.status})</option>`)}`);
  openModal("import-modal");
  await loadImport();
}

// ---------------------------------------------------------------------------- dialogs
function item(kind, body) {
  return api.post(`/api/cases/${enc(current.id)}/items`, { kind, ...body });
}

function attributes(text) {
  return Object.fromEntries(text.split("\n").map((l) => l.split(/:(.*)/s)).filter(([k, v]) => k?.trim() && v?.trim()).map(([k, v]) => [k.trim(), v.trim()]));
}

const FORMS = {
  "investigate-form": async () => {
    if (!$("#inv-confirmed").checked) throw new Error("Confirm there is a legitimate purpose.");
    const identifier = $("#inv-identifier").value.trim();
    if (!identifier) throw new Error("Type something to investigate.");
    const r = await api.post("/api/investigate", { identifier, name: $("#inv-name").value.trim(),
      purpose: $("#inv-purpose").value.trim(), authorization: $("#inv-authorization").value.trim(), lawful_basis: $("#inv-basis").value,
      rounds: Number($("#inv-rounds").value), confirmed: true });
    closeModal("investigate-modal");
    if (r.started) toast("Investigation started: searching from what you typed", "success");
    else toast(`Case opened, but the search did not start: ${r.problem}. Start it from the People tab.`, "error", 8000);
    openCasePeople(r.case_id);
  },
  "case-form": async () => {
    if (!$("#case-confirmed").checked) throw new Error("Confirm there is a legitimate purpose for this investigation.");
    const created = await api.post("/api/cases", { title: $("#case-title").value.trim(), purpose: $("#case-purpose").value.trim(),
      restricted: $("#case-restricted").checked, members: $("#case-members").value.split(",").map((m) => m.trim()).filter(Boolean),
      tags: $("#case-tags").value.split(",").map((t) => t.trim()).filter(Boolean), egress: $("#case-egress").value,
      opsec_mode: $("#case-anonymous").checked ? "anonymous" : "standard", authorization: $("#case-authorization").value.trim(),
      lawful_basis: $("#case-basis").value, confirmed: true });
    closeModal("case-modal");
    await openCase(created.id);
  },
  "capture-form": async () => {
    const btn = $("#capture-form button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Capturing…";
    try {
      const ev = await api.post(`/api/cases/${enc(current.id)}/captures`, { url: $("#capture-url").value.trim(), note: $("#capture-note").value.trim(), egress: $("#capture-egress").value || "direct" });
      closeModal("capture-modal");
      toast(`Captured: fingerprint ${short(ev.digest)}${ev.timestamped ? " (timestamped)" : ""}`, "success", 6000);
    } finally {
      btn.disabled = false;
      btn.textContent = "Capture now";
    }
  },
  "basis-form": async () => {
    await api.patch(`/api/cases/${enc(current.id)}`, { lawful_basis: $("#basis-select").value, authorization: $("#basis-authorization").value.trim() });
    closeModal("basis-modal");
    toast("Lawful basis saved (recorded in the audit log)", "success");
  },
  "glass-form": async () => {
    const id = glassCase;
    await api.post(`/api/cases/${enc(id)}/break-glass`, { reason: $("#glass-reason").value.trim() });
    closeModal("glass-modal");
    toast("Opened by break-glass: read only. Its owner and members have been told.", "info", 6000);
    await openCase(id);
  },
  "safety-form": async () => {
    await api.patch(`/api/cases/${enc(current.id)}`, { egress: $("#safety-egress").value, opsec_mode: $("#safety-anonymous").checked ? "anonymous" : "standard" });
    closeModal("safety-modal");
    toast("Safety settings saved (recorded in the audit log)", "success");
  },
  "upload-form": async () => {
    const file = $("#upload-file").files[0];
    if (!file) throw new Error("Choose a file.");
    const form = new FormData();
    form.append("file", file);
    form.append("note", $("#upload-note").value.trim());
    await request(`/api/cases/${enc(current.id)}/uploads`, { method: "POST", body: form });
    closeModal("upload-modal");
    toast("Evidence added with its fingerprint", "success");
  },
  "import-form": async () => {
    const keys = [...document.querySelectorAll("[data-import]:checked")].map((b) => b.value);
    if (!keys.length) throw new Error("Tick at least one to add.");
    const r = await api.post(`/api/cases/${enc(current.id)}/scan-people`, { investigation_id: $("#import-scan").value, keys, relationships: $("#import-rels").checked });
    closeModal("import-modal");
    toast(`Added ${r.entities} and ${r.relationships} relationship${r.relationships === 1 ? "" : "s"}`, "success");
  },
  "entity-form": async () => {
    await item("entity", { body: $("#entity-notes").value.trim(), data: { type: $("#entity-type").value, value: $("#entity-value").value.trim(), attributes: attributes($("#entity-attrs").value), ...($("#entity-protected").checked ? { protected: true } : {}) } });
    closeModal("entity-modal");
  },
  "link-form": async () => {
    await item("link", { data: { from: $("#link-from").value, to: $("#link-to").value, relation: $("#link-kind").value, label: $("#link-label").value.trim(),
      confidence: $("#link-confidence").value, ...($("#link-since").value.trim() ? { since: $("#link-since").value.trim() } : {}), ...($("#link-until").value.trim() ? { until: $("#link-until").value.trim() } : {}) } });
    closeModal("link-modal");
  },
  "event-form": async () => {
    const when = $("#event-at").value;
    if (!when) throw new Error("Give the event a date and time.");
    await item("event", { title: $("#event-title").value.trim(), body: $("#event-body").value.trim(), occurred_at: new Date(when).toISOString() });
    closeModal("event-modal");
  },
  "note-form": async () => {
    await item("note", { title: $("#note-title").value.trim() || "Note", body: $("#note-body").value.trim() });
    closeModal("note-modal");
  },
  "scan-form": async () => {
    await item("scan", { data: { investigation_id: $("#scan-select").value } });
    closeModal("scan-modal");
  },
  "watch-form": async () => {
    const handle = $("#watch-handle").value.trim();
    if (!handle) throw new Error("Enter the username to watch.");
    await api.post(`/api/cases/${enc(current.id)}/watches`, { platform: $("#watch-platform").value, handle,
      interval_hours: Number($("#watch-interval").value), capture_on_change: $("#watch-capture").checked });
    closeModal("watch-modal");
    toast("Watching: the first check runs within a minute", "success");
  },
  "tocase-form": async () => {
    const caseId = $("#tocase-select").value;
    await api.post(`/api/cases/${enc(caseId)}/items`, { kind: "entity", data: pendingEntity });
    closeModal("tocase-modal");
    toast("Added to the case", "success");
    pendingEntity = null;
  },
};

export async function openDialog(act) {
  const ids = { watch: "watch-modal", safety: "safety-modal", capture: "capture-modal", upload: "upload-modal", entity: "entity-modal", link: "link-modal", event: "event-modal", note: "note-modal", scan: "scan-modal", "new-case": "case-modal", investigate: "investigate-modal", basis: "basis-modal" };
  const modal = ids[act];
  const form = $(`#${modal} form`);
  form.reset();
  form.querySelector(".error-text").textContent = "";
  if (act === "link") {
    const people = current.items.filter((i) => i.kind === "entity");
    if (people.length < 2) return toast("Add at least two entities to link", "error");
    const options = html`${people.map((p) => html`<option value="${p.id}">${p.data.type}: ${p.data.value}</option>`)}`;
    setHTML($("#link-from"), options);
    setHTML($("#link-to"), options);
    $("#link-to").selectedIndex = 1;
    kinds ??= await api.get("/api/relationship-kinds");
    const GROUP_NAMES = { family: "Family", work: "Work", business: "Business & money", social: "Social", shared: "Shared details", other: "Other" };
    setHTML($("#link-kind"), html`${kinds.groups.map((g) => html`<optgroup label="${GROUP_NAMES[g] || g}">${kinds.kinds.filter((k) => k.group === g).map((k) => html`<option value="${k.kind}" ${k.kind === "associate" ? "selected" : ""}>${k.label}</option>`)}</optgroup>`)}`);
  }
  if (["capture", "safety", "new-case"].includes(act)) routes = await loadRoutes();
  if (act === "new-case" || act === "investigate") {
    const policy = await fillBasis($(act === "new-case" ? "#case-basis" : "#inv-basis"));
    const needed = policy.require_basis === "all" || (act === "investigate" && policy.require_basis === "people");
    $(act === "new-case" ? "#case-basis-hint" : "#inv-basis-hint").textContent = needed ? t("Needed in this workspace") : t("optional");
  }
  if (act === "basis") {
    await fillBasis($("#basis-select"), current.lawful_basis);
    $("#basis-authorization").value = current.authorization || "";
  }
  if (act === "watch") {
    watchable ||= await api.get("/api/watchable-platforms");
    setHTML($("#watch-platform"), html`<optgroup label="Full profile (name, bio, links, picture)">${watchable.detailed.map((p) => html`<option value="${p}">${p}</option>`)}</optgroup>
      <optgroup label="Whether the account exists">${watchable.presence.map((p) => html`<option value="${p}">${p}</option>`)}</optgroup>`);
    syncWatch();
  }
  if (act === "capture") {
    setHTML($("#capture-egress"), routeOptions(routes, current.egress, { anonymousOnly: anonymous(current) }));
    if (anonymous(current) && !routes.some((r) => r.anonymous)) return toast("This case is anonymous but no anonymous route is set up", "error");
    syncCapture();
  }
  if (act === "safety") {
    setHTML($("#safety-egress"), routeOptions(routes, current.egress));
    $("#safety-anonymous").checked = anonymous(current);
    syncSafety("safety");
  }
  if (act === "new-case") {
    setHTML($("#case-egress"), routeOptions(routes, routes.find((r) => r.anonymous)?.name || ""));
    syncSafety("case");
  }
  if (act === "entity") setHTML($("#entity-type"), html`${ENTITY_TYPES.map((t) => html`<option value="${t}">${t}</option>`)}`);
  if (act === "scan") {
    const recent = await api.get("/api/investigations?limit=50&status=completed");
    if (!recent.length) return toast("No completed scans yet", "error");
    setHTML($("#scan-select"), html`${recent.map((r) => html`<option value="${r.id}">${r.target} · ${formatDate(r.created_at)}</option>`)}`);
  }
  openModal(modal);
}

function syncWatch() {
  const full = watchable?.detailed.includes($("#watch-platform").value);
  $("#watch-detail").textContent = full ? "Read through the platform's official public API: every profile field is compared."
    : "On this site Argus can tell whether the account exists, deleted or not, but cannot read its profile.";
}

async function showHistory(id) {
  const w = watches.find((x) => x.id === id);
  const rows = await api.get(`/api/cases/${enc(current.id)}/watches/${enc(id)}/history`);
  $("#history-sub").textContent = w ? `${w.platform} @${w.handle} · ${w.profile_url}` : "";
  const fmt = (v) => (v == null || v === "" || (Array.isArray(v) && !v.length) ? "(none)" : Array.isArray(v) ? v.join(", ") : String(v));
  const change = (c) => c.field === "exists" ? html`<div>${c.after}</div>`
    : c.field === "avatar_hash" ? html`<div>Profile picture ${c.before && c.after ? "changed" : c.after ? "added" : "removed"}</div>`
    : html`<div><b>${c.label}:</b> <s class="muted">${fmt(c.before)}</s> → ${fmt(c.after)}</div>`;
  const facts = (r) => Object.entries(r.facts).filter(([k]) => !["exists", "avatar_hash"].includes(k)).map(([k, v]) => `${k.replace("_", " ")}: ${fmt(v)}`).join(" · ");
  setHTML($("#history-body"), rows.length ? html`${rows.map((r, i) => html`<div class="note" style="${i ? "border-top:1px solid var(--border);padding-top:12px;margin-top:12px" : ""}">
      <div style="display:flex;gap:8px;align-items:center"><b>${formatDate(r.taken_at)}</b>${r.changes.length ? "" : html`<span class="pill">first seen</span>`}${r.capture_id ? html`<span class="pill ok">${ico("report")}captured</span>` : ""}</div>
      <div class="small" style="margin-top:6px;display:grid;gap:4px">${r.changes.length ? r.changes.map(change) : html`<div class="muted">${facts(r) || (r.exists === false ? "not found" : "exists")}</div>`}</div>
    </div>`)}`
    : html`<p class="muted">Not checked yet.</p>`);
  openModal("history-modal");
}

function syncCapture() {
  showWarning("#capture-warning", routeWarning(routes, $("#capture-egress").value));
}

/** Anonymous needs an anonymous route: offer only those, and say why. */
function syncSafety(prefix) {
  const select = $(`#${prefix}-egress`);
  const anon = $(`#${prefix}-anonymous`).checked;
  const chosen = select.value;
  setHTML(select, routeOptions(routes, chosen, { anonymousOnly: anon }));
  if (anon && !routes.some((r) => r.anonymous)) {
    $(`#${prefix}-anonymous`).checked = false;
    setHTML(select, routeOptions(routes, chosen));
    toast("No anonymous route (such as Tor) is set up yet: ask your administrator", "error", 6000);
  }
  if (prefix === "safety") showWarning("#safety-warning", routeWarning(routes, select.value));
}

/** Open a scan on its graph and select one entity once the scan's graph has arrived. */
async function showEntity(actions, investigationId, entityId) {
  await actions.open(investigationId, { view: "graph" });
  const { selectEntity } = await import("./graphview.js");
  for (let waited = 0; waited < 20000; waited += 200) {
    if (state.investigation?.id === investigationId && state.entities.has(entityId)) {
      if (!selectEntity(entityId)) toast("That entity is no longer in this scan's graph");
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  toast("The scan is taking a while to open: find the entity with the search box");
}

/** Pick a case report file and check its signature (on this server, against this server's key). */
function verifyReport() {
  const input = document.createElement("input");
  input.type = "file";
  input.accept = ".html,text/html";
  input.addEventListener("change", async () => {
    const file = input.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    try {
      const r = await api.post("/api/reports/verify", form);
      if (!r.valid) toast(`NOT genuine: ${r.problem}`, "error", 12000);
      else if (r.trusted) toast(`Genuine: signed by this Argus (key ${r.key_id}) and unaltered since`, "success", 10000);
      else toast(`Unaltered since it was signed, but by another key (${r.key_id}); this server's is ${r.this_server_key_id}`, "error", 12000);
    } catch (err) { toast(err.message, "error"); }
  });
  input.click();
}

export function initCases(el, actions) {
  root = el;
  actionsRef = actions;
  initInspector(() => refresh());
  initCaseViews(root);
  initAnalyst(root, () => refresh());
  initPlaybooks(root, () => refresh());
  initSubjects(root, () => refresh());
  initImports(root);
  initChart(root);
  on(root, "click", "[data-case-tab]", (_e, btn) => { caseTab = btn.dataset.caseTab; refresh(); });
  // "Show in …" from the bar above the linked views, or from a view itself: switch tab, keeping the selection.
  root.addEventListener(TAB_EVENT, (e) => {
    if (!current || !TABS.some(([k]) => k === e.detail?.tab)) return;
    caseTab = e.detail.tab;
    refresh();
  });
  onSelection(() => markSelected(false));
  $("#capture-egress").addEventListener("change", syncCapture);
  $("#import-scan").addEventListener("change", () => loadImport().catch((err) => toast(err.message, "error")));
  $("#watch-platform").addEventListener("change", syncWatch);
  ["case", "safety"].forEach((prefix) => {
    $(`#${prefix}-anonymous`).addEventListener("change", () => syncSafety(prefix));
    $(`#${prefix}-egress`).addEventListener("change", () => prefix === "safety" && syncSafety(prefix));
  });
  onState("workspace", () => { cases = null; current = null; Object.assign(idx, { on: null, result: null, history: null, q: "" }); });
  root.addEventListener("submit", (e) => {
    if (!e.target.matches("[data-index-form]")) return;
    e.preventDefault();
    searchIndex(String(new FormData(e.target).get("q") || ""));
  });
  on(root, "click", "[data-index-open]", (_e, btn) => openCase(btn.dataset.indexOpen).catch((err) => toast(err.message, "error")));
  on(root, "click", "[data-index-history]", async (_e, btn) => {
    try {
      const url = btn.dataset.indexHistory;
      idx.history = { url, items: (await api.get(`/api/v2/index/history?url=${enc(url)}`)).items };
      renderList();
      root.querySelector(".index-history")?.scrollIntoView({ block: "nearest" });
    } catch (err) { toast(err.message, "error"); }
  });
  on(root, "click", "[data-index-export]", (_e, btn) => download(`/api/v2/index/export?url=${enc(btn.dataset.indexExport)}`, "argus-captures.warc").catch((err) => toast(err.message, "error")));
  on(root, "click", "[data-del-case]", async (e, btn) => {
    e.preventDefault();
    const c = cases.find((x) => x.id === btn.dataset.delCase);
    try { if (c && (await deleteCase(c))) refresh(); } catch (err) { toast(err.message, "error"); }
  });
  on(root, "click", "[data-open-case]", (_e, btn) => openCase(btn.dataset.openCase).catch((err) => toast(err.message, "error")));
  on(root, "click", "[data-open-scan]", (e, row) => { e.preventDefault(); actions.open(row.dataset.openScan); });
  on(root, "keydown", "[data-open-scan]", (e, row) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); actions.open(row.dataset.openScan); } });
  on(root, "click", "[data-open-entity]", (e, link) => { e.preventDefault(); showEntity(actions, link.dataset.inv, link.dataset.openEntity); });
  root.addEventListener("change", async (e) => {
    if (e.target.dataset?.actSelect !== "status") return;
    const sel = e.target;
    try { await api.patch(`/api/cases/${enc(current.id)}`, { status: sel.value }); toast(`Case ${sel.value}`, "success"); } catch (err) {
      if (err.status === 409 && err.detail?.readiness) {
        sel.value = current.status;
        return openReadiness(current.id, { closing: true, ...readinessHooks() });
      }
      toast(err.message, "error");
    }
  });
  on(root, "click", "[data-act]", async (e, btn) => {
    e.preventDefault();
    const { act, id } = btn.dataset;
    try {
      if (act === "back") { current = null; return refresh(); }
      if (act === "delete-case") {
        if (!(await deleteCase(current))) return;
        current = null;
        return refresh();
      }
      if (act === "watch-history") return showHistory(id);
      if (act === "inspect") return openInspector(current, id, btn.dataset.file);
      if (act === "profile") return openProfile(current, id);
      if (act === "import-people") return openImport();
      if (act === "page-history") return openPageHistory(current.id, () => refresh());
      if (act === "image-search") return openImageSearch(current.id);
      if (act === "director-check") return openDirectorCheck(current.id, () => refresh());
      if (act === "readiness") return openReadiness(current.id, readinessHooks());
      if (act === "reviews") return openReviews(current.id, () => refresh());
      if (act === "coverage") return openCoverage(current.id, () => refresh(), { person: (await peopleNames())[0] || "" });
      if (act === "window-search") return openWindowSearch(current.id, () => refresh(), { terms: await peopleNames() });
      if (act === "read-document") return openDocumentReader(current.id, () => refresh(), { terms: await peopleNames() });
      if (act === "read-evidence") return openDocumentReader(current.id, () => refresh(), { captureId: id, terms: await peopleNames() });
      if (act === "watch-check") {
        btn.disabled = true;
        const r = await api.post(`/api/cases/${enc(current.id)}/watches/${enc(id)}/check`).finally(() => { btn.disabled = false; });
        const found = r.changes_count - (watches.find((w) => w.id === id)?.changes_count || 0);
        toast(r.status === "error" ? r.message : found > 0 ? `${found} change${found === 1 ? "" : "s"} recorded on the timeline` : r.message || "Checked: no changes",
          r.status === "error" ? "error" : "success", 6000);
        return refresh();
      }
      if (act === "watch-remove") {
        if (!(await confirmDialog({ title: "Stop watching this account?", message: "Its history is deleted; changes already on the timeline and evidence captured are kept.", confirm: "Stop watching", danger: true }))) return;
        await api.del(`/api/cases/${enc(current.id)}/watches/${enc(id)}`);
        return refresh();
      }
      if (act === "case-scan") return actionsRef.newInvestigation({ caseId: current.id, caseTitle: current.title, egress: current.egress, anonymous: anonymous(current) });
      if (act === "verify-report") return verifyReport();
      if (act === "case-report") return download(`/api/cases/${enc(current.id)}/report.html`, `argus-case-${current.id}-report.html`);
      if (act === "end-glass") {
        const mine = current.access === "break_glass";
        if (!(await confirmDialog({ title: mine ? t("End your break-glass access?") : t("End this break-glass access?"), message: mine ? t("You will no longer be able to open this case.") : t("The administrator will no longer be able to open this case."), confirm: t("End it"), danger: true }))) return;
        try {
          await api.del(`/api/cases/${enc(current.id)}/break-glass/${enc(btn.dataset.id)}`);
          toast(t("Break-glass access ended"), "success");
          if (mine) { current = null; return refresh(); }
        } catch (err) { toast(err.message, "error"); }
        return refresh();
      }
      if (act === "legal-hold") {
        const holding = !current.legal_hold;
        const ok = await confirmDialog(holding
          ? { title: "Put this case on legal hold?", message: "It can then not be deleted, by anyone or by the retention policy, until the hold is released.", confirm: "Hold" }
          : { title: "Release the legal hold?", message: "The case can then be deleted again, including by the retention policy.", confirm: "Release", danger: true });
        if (!ok) return;
        try {
          await api.put(`/api/cases/${enc(current.id)}/legal-hold`, { hold: holding });
          toast(holding ? "Case on legal hold" : "Legal hold released", "success");
        } catch (err) { toast(err.message, err.status === 202 ? "info" : "error", 6000); }
        return refresh();
      }
      if (act === "export") return download(`/api/cases/${enc(current.id)}/export`, `argus-case-${current.id}.zip`);
      if (act === "dpia") return download(`/api/cases/${enc(current.id)}/dpia?format=md`, `dpia-${current.id}.md`);
      if (act === "file") return download(`/api/evidence/${enc(id)}/files/${enc(btn.dataset.file)}?download=true`, btn.dataset.file);
      if (act === "tsr") return download(`/api/evidence/${enc(id)}/timestamp.tsr`, `${id}.tsr`);
      if (act === "verify") {
        const r = await api.post(`/api/evidence/${enc(id)}/verify`);
        return r.intact ? toast(`Intact: ${r.files} file(s) match their fingerprints and the custody chain is unbroken`, "success", 6000)
          : toast(`NOT intact: ${r.problems.join("; ")}`, "error", 10000);
      }
      if (act === "edit-ai") {
        const note = current.items.find((i) => i.id === id);
        if (!note) return;
        await editDraft(current.id, note);
        caseTab = "analyst";
        return refresh();
      }
      if (act === "del-item") {
        if (!(await confirmDialog({ title: "Remove this item?", message: "Links to it are removed too. This is recorded in the audit log.", confirm: "Remove", danger: true }))) return;
        await api.del(`/api/cases/${enc(current.id)}/items/${enc(id)}`);
        return refresh();
      }
      return openDialog(act);
    } catch (err) {
      toast(err.message, "error");
    }
  });
  Object.entries(FORMS).forEach(([formId, submit]) => {
    $(`#${formId}`).addEventListener("submit", async (e) => {
      e.preventDefault();
      const error = e.target.querySelector(".error-text");
      error.textContent = "";
      try {
        await submit();
        if (formId !== "case-form" && formId !== "tocase-form") await refresh();
      } catch (err) {
        error.textContent = err.message;
      }
    });
  });
}
