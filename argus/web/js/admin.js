// The owner console: set-up, sign-in with password + authenticator code, and the console itself
// (health, settings, plans, security, activity). Only the owner's own session reaches its API.

import { $, escape, formatDate, html, on, setHTML, timeAgo, toast, trusted } from "./dom.js";

const root = $("#owner-root");
let state = null;
let tab = "overview";
let cache = {};
let retry = null; // an action waiting for a fresh authenticator code
let reveal = null; // recovery codes or a QR code to show once

// ------------------------------------------------------------------ talking to the server
class Problem extends Error {
  constructor(status, detail, confirm) { super(detail); this.status = status; this.confirm = confirm; }
}

async function call(method, path, body) {
  const res = await fetch(path, {
    method, credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof data.detail === "string" ? data.detail : "Something went wrong";
    throw new Problem(res.status, detail, res.headers.get("x-argus-confirm") === "code");
  }
  return data;
}

// A change that needs a fresh code asks for it, then runs again.
async function guarded(action) {
  try {
    return await action();
  } catch (err) {
    if (err instanceof Problem && err.confirm) {
      retry = action;
      renderConfirm();
      return null;
    }
    if (err instanceof Problem && err.status === 401) return start();
    toast(err.message, "error", 6000);
    return null;
  }
}

// ------------------------------------------------------------------ the screens before the console
function frame(content) {
  setHTML(root, html`<div class="signin-root"><div class="card signin owner-card">
    <div class="owner-badge">Argus · Owner console</div>${content}</div></div>`);
}

function screenNotConfigured() {
  frame(html`<h1>Not set up yet</h1>
    <p>The owner console opens only for the email set as this server's owner. Ask whoever deployed Argus to set <code>ARGUS_OWNER_EMAIL</code> to your email address (Helm: <code>config.ownerEmail</code>) and restart it.</p>`);
}

function screenSetup() {
  if (!state.encryption) {
    return frame(html`<h1>One more thing</h1><p>This server needs an encryption key to protect your secrets. Set <code>ARGUS_ENCRYPTION_KEY</code> (Helm: <code>secrets.encryptionKey</code>) to a long random value and restart it.</p>`);
  }
  if (reveal?.qr) {
    return frame(html`<h1>Set up your authenticator</h1>
      <p>Scan this with an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, 1Password…).</p>
      <div class="owner-qr">${trusted(reveal.qr)}</div>
      <details class="small"><summary>Can't scan? Type this key instead</summary><p class="mono" style="word-break:break-all">${reveal.secret}</p></details>
      <form id="setup-finish" style="display:grid;gap:10px;margin-top:12px">
        <div class="field"><label class="label" for="s-pass">Choose a password</label><input id="s-pass" class="input" type="password" autocomplete="new-password" minlength="12" required></div>
        <div class="field"><label class="label" for="s-pass2">Password again</label><input id="s-pass2" class="input" type="password" autocomplete="new-password" minlength="12" required></div>
        <div class="field"><label class="label" for="s-code">The 6-digit code your app shows</label><input id="s-code" class="input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required></div>
        <p class="error-text" role="alert"></p>
        <button class="btn primary" type="submit">Finish set-up</button>
      </form>`);
  }
  frame(html`<h1>Set up your owner console</h1>
    <p>This is done once. Prove you control this server with its administrator key (the <code>ARGUS_BOOTSTRAP_ADMIN_KEY</code> it was deployed with). After this, only you can sign in here.</p>
    <form id="setup-start" style="display:grid;gap:10px">
      <div class="field"><label class="label" for="s-email">Your email</label><input id="s-email" class="input" type="email" autocomplete="username" required></div>
      <div class="field"><label class="label" for="s-key">Server administrator key</label><input id="s-key" class="input mono" type="password" autocomplete="off" required></div>
      <p class="error-text" role="alert"></p>
      <button class="btn primary" type="submit">Continue</button>
    </form>`);
}

function screenRecoveryCodes() {
  frame(html`<h1>Save your recovery codes</h1>
    <p>If you lose your phone, each of these lets you in once instead of an authenticator code. Keep them somewhere safe, like a password manager. They won't be shown again.</p>
    <ol class="owner-codes mono">${reveal.codes.map((c) => html`<li>${c}</li>`)}</ol>
    <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" data-act="copy-codes">Copy</button><button class="btn primary" data-act="codes-saved">I've saved them</button></div>`);
}

function screenLogin() {
  frame(html`<h1>Sign in</h1>
    <form id="login" style="display:grid;gap:10px">
      <div class="field"><label class="label" for="l-email">Email</label><input id="l-email" class="input" type="email" autocomplete="username" required></div>
      <div class="field"><label class="label" for="l-pass">Password</label><input id="l-pass" class="input" type="password" autocomplete="current-password" required></div>
      <p class="error-text" role="alert"></p>
      <button class="btn primary" type="submit">Continue</button>
    </form>
    <p class="muted small" style="margin-top:12px">Five wrong attempts lock this console for 15 minutes, and every sign-in is emailed to you.</p>`);
  $("#l-email")?.focus();
}

function screenCode() {
  frame(html`<h1>Authenticator code</h1>
    <form id="verify" style="display:grid;gap:10px">
      <div class="field"><label class="label" for="v-code">The 6-digit code from your authenticator app</label><input id="v-code" class="input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required></div>
      <p class="muted small">Lost your phone? Enter one of your recovery codes instead.</p>
      <p class="error-text" role="alert"></p>
      <button class="btn primary" type="submit">Sign in</button>
    </form>`);
  $("#v-code")?.focus();
}

function renderConfirm() {
  const box = document.createElement("div");
  box.className = "modal-root open owner-confirm";
  setHTML(box, html`<div class="modal-backdrop"></div><div class="modal card card-pad" role="dialog" aria-modal="true" aria-labelledby="c-title" style="max-width:380px">
    <h2 id="c-title">Confirm it's you</h2>
    <p class="muted small">Enter a fresh code from your authenticator app. It covers changes for the next 10 minutes.</p>
    <form id="confirm" style="display:grid;gap:10px;margin-top:10px">
      <input id="c-code" class="input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required aria-label="Authenticator code">
      <p class="error-text" role="alert"></p>
      <div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn ghost" type="button" data-act="confirm-cancel">Cancel</button><button class="btn primary" type="submit">Confirm</button></div>
    </form></div>`);
  document.body.append(box);
  $("#c-code").focus();
}

// ------------------------------------------------------------------ the console
const TABS = [["overview", "Overview"], ["payments", "Payments"], ["email", "Email"], ["accounts", "Accounts & plans"],
  ["sources", "Data sources"], ["ai", "AI analyst"], ["jobs", "Background work"], ["legal", "Legal"], ["status", "Status page"], ["alerts", "Alerts"], ["security", "Security"], ["activity", "Activity"]];
const STATUS = { ok: ["ok", "Working"], warn: ["warn", "Check"], error: ["critical", "Problem"], off: ["", "Off"] };

function shell(content) {
  setHTML(root, html`<div class="owner-shell">
    <header class="owner-head"><div><b>Argus</b> <span class="muted">· Owner console</span></div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><span class="muted small">${state.email}</span>
        <a class="btn sm" href="/" target="_blank" rel="noopener">Open Argus</a><button class="btn sm ghost" data-act="logout">Sign out</button></div></header>
    <nav class="owner-tabs" aria-label="Sections">${TABS.map(([k, l]) => html`<button class="${tab === k ? "active" : ""}" data-tab="${k}" aria-current="${tab === k ? "page" : "false"}">${l}</button>`)}</nav>
    <section class="owner-body">${content}</section></div>`);
}

function healthList(items) {
  return html`<table class="table"><tbody>${items.map((h) => html`<tr>
    <td style="width:190px"><b>${h.name}</b></td>
    <td><span class="pill ${STATUS[h.status][0]}">${STATUS[h.status][1]}</span></td>
    <td>${h.detail}${h.fix && h.status !== "ok" ? html`<div class="muted small">${h.fix}</div>` : ""}</td></tr>`)}</tbody></table>`;
}

function activityTable(events) {
  return html`<table class="table"><thead><tr><th>When</th><th>What</th><th>Who</th><th>Outcome</th></tr></thead><tbody>
    ${events.map((e) => html`<tr><td class="small">${formatDate(e.ts)}</td><td>${e.action}</td>
      <td class="small">${e.actor_name || e.actor_id || ""}${e.ip ? html`<div class="muted">${e.ip}</div>` : ""}</td><td><span class="pill ${e.outcome === "success" ? "" : "warn"}">${e.outcome || ""}</span></td></tr>`)}</tbody></table>`;
}

// 1.252.0: what upgrading to Argus 2.0 changes on this server, and what to do first (argus --check-upgrade).
const UPGRADE_PILL = { action: ["critical", "To do"], changes: ["warn", "Changes"], ok: ["ok", "OK"] };
function upgradeCard(u) {
  if (!u || !u.items) return "";
  const pill = (s) => { const [cls, label] = UPGRADE_PILL[s] || ["", s]; return html`<span class="pill ${cls}">${label}</span>`; };
  const summary = u.ready ? `Ready: ${plural(u.changes, "change")} to know about.` : `${plural(u.actions, "thing")} to do before upgrading.`;
  return html`<div class="card card-pad" style="grid-column:1/-1"><h2>Upgrading to Argus ${u.target}</h2>
    <p class="muted small">Argus ${u.version}. ${summary} The same check runs from the command line: <code>argus --check-upgrade</code>. Nothing is changed by it.</p>
    <ul class="plain-list" style="gap:10px;margin-top:8px">${u.items.map((i) => html`<li>${pill(i.status)} <strong>${i.title}</strong>
      <div class="small">${i.detail}</div>${i.fix && i.status !== "ok" ? html`<div class="muted small">${i.fix}</div>` : ""}</li>`)}</ul></div>`;
}

async function viewOverview() {
  const [d, upgrade] = await Promise.all([call("GET", "/api/owner/console/overview"), call("GET", "/api/owner/console/upgrade-check").catch(() => null)]);
  cache.overview = d;
  const problems = d.health.filter((h) => h.status === "error" || h.status === "warn").length;
  const b = d.business;
  shell(html`<div class="owner-grid">
    <div class="card card-pad" style="grid-column:1/-1"><div class="card-head"><div><h2>System health</h2><p class="muted small">Argus ${d.version}. ${problems ? `${problems} thing${problems === 1 ? "" : "s"} to look at.` : "Everything is working."}</p></div>
      <button class="btn sm" data-act="refresh">Check again</button></div>${healthList(d.health)}</div>
    ${b ? html`<div class="card card-pad"><h2>Your business</h2>
      <dl class="kv"><dt>Accounts</dt><dd>${b.customers.accounts}</dd><dt>Paying</dt><dd>${b.customers.paying}</dd><dt>On trial</dt><dd>${b.customers.trialing}</dd>
        <dt>Payment due</dt><dd>${b.customers.past_due}</dd><dt>Need attention</dt><dd>${b.attention}</dd></dl>
      <a class="btn sm" href="/#/business" target="_blank" rel="noopener" style="margin-top:10px">Open the Business page</a></div>` : ""}
    ${upgradeCard(upgrade)}
    <div class="card card-pad" style="grid-column:1/-1"><h2>Recent activity</h2>${activityTable(d.activity)}</div></div>`);
}

async function loadConfig() {
  cache.config = await call("GET", "/api/owner/console/config");
  return cache.config;
}

function sourceNote(s) {
  if (s.source === "console") return html`<span class="pill accent" title="Set here; it overrides the deployment">set here</span> <button class="btn sm ghost" type="button" data-reset="${s.name}">Use deployment value</button>`;
  if (s.source === "deployment") return html`<span class="pill" title="From the deployment's configuration">from deployment</span>`;
  return html`<span class="muted small">default</span>`;
}

function fieldInput(s) {
  const id = `f-${s.name}`;
  if (s.kind === "bool") return html`<label class="check"><input type="checkbox" id="${id}" data-name="${s.name}" data-kind="bool" ${s.value ? "checked" : ""}> On</label>`;
  if (s.kind === "choice") return html`<select class="select" id="${id}" data-name="${s.name}" data-kind="choice">${s.choices.map((c) => html`<option value="${c}" ${c === s.value ? "selected" : ""}>${(s.labels || {})[c] || c}</option>`)}</select>`;
  if (s.kind === "secret") return html`<input class="input mono" type="password" id="${id}" data-name="${s.name}" data-kind="secret" autocomplete="off" placeholder="${s.set ? `Saved (…${s.ends_with}): type to replace` : "Not set"}">`;
  return html`<input class="input" id="${id}" data-name="${s.name}" data-kind="${s.kind}" type="${s.kind === "int" ? "number" : s.kind === "email" ? "email" : s.kind === "url" ? "url" : "text"}" value="${s.value ?? ""}" placeholder="${s.placeholder || ""}" autocomplete="off">`;
}

function settingsForm(section, extra = "") {
  const fields = cache.config.settings.filter((s) => s.section === section);
  return html`<form class="owner-settings" data-section="${section}">
    ${fields.map((s) => html`<div class="owner-field"><label class="label" for="f-${s.name}">${s.label}</label>${fieldInput(s)}
      <div class="owner-field-meta">${s.help ? html`<span class="muted small">${s.help}</span>` : ""}${sourceNote(s)}</div></div>`)}
    ${cache.config.encryption ? "" : html`<p class="callout warn">Secrets can't be saved: this server has no encryption key.</p>`}
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px"><button class="btn primary" type="submit">Save</button>${extra}</div></form>`;
}

async function viewSection(section, title, intro, extra = "") {
  await loadConfig();
  shell(html`<div class="card card-pad"><h2>${title}</h2><p class="muted small">${intro}</p>${settingsForm(section, extra)}</div>`);
}

// 1.193.0: what each source answered at its daily check against a known public record.
const SOURCE_STATUS = { working: ["ok", "Working"], quiet: ["warn", "Quiet"], failing: ["critical", "Failing"], off: ["", "Off"] };

function sourceHealthCard(h) {
  const when = h.last_run ? `Last checked ${timeAgo(h.last_run)}.` : "Not checked yet.";
  const every = h.every_hours ? `Checked every ${h.every_hours} hours against a public figure's known records; a source that is quiet or failing twice in a row is emailed to you as a problem.${h.pausing ? " A source failing twice in a row is also paused: scans skip it until a check passes." : ""}` : "Daily checks are off (ARGUS_SOURCE_HEALTH_HOURS=0).";
  const rows = h.sources.length ? html`<div class="table-scroll"><table class="table"><thead><tr><th>Source</th><th>Status</th><th>What it answered</th><th>Last worked</th></tr></thead><tbody>
    ${h.sources.map((r) => html`<tr><td><b>${r.name}</b><div class="muted small">asked about ${r.probe}</div></td>
      <td><span class="pill ${(SOURCE_STATUS[r.status] || ["", r.status])[0]}">${(SOURCE_STATUS[r.status] || ["", r.status])[1]}</span>${r.streak > 1 ? html`<div class="muted small">${r.streak} checks in a row</div>` : ""}${r.paused ? html`<div><span class="pill warn">Paused in scans</span></div><div class="muted small">checked again every hour</div>` : ""}</td>
      <td class="small">${r.detail}</td><td class="small">${r.last_ok_at ? timeAgo(r.last_ok_at) : "—"}</td></tr>`)}</tbody></table></div>`
    : html`<p class="muted small">No results yet: the first check runs about ten minutes after the server starts.</p>`;
  return html`<div class="card card-pad" style="margin-bottom:16px"><div class="card-head wrap"><div><h2>Source health</h2>
    <p class="muted small">${when} ${every}</p></div><button class="btn sm" type="button" data-act="check-sources">Check now</button></div>${rows}</div>`;
}

// 1.198.0: every source that charges per request, with each one's monthly limit per workspace.
function paidUsageCard(u) {
  const sources = u.sources || [];
  if (!sources.length) return "";
  const unit = (p) => (p.provider === "people_data" ? "matches" : p.setting.endsWith("searches") ? "searches" : "lookups");
  const most = (p) => {
    if (!p.workspaces.length) return html`<span class="muted">None yet</span>`;
    const [top, ...rest] = p.workspaces;
    const reached = (w) => (p.limit && w.lookups >= p.limit ? html` <span class="pill warn">Limit reached</span>` : "");
    return html`${top.name}: ${top.lookups}${reached(top)}${rest.length ? html`<details class="small"><summary>${rest.length} more</summary>${rest.map((w) => html`<div>${w.name}: ${w.lookups}${reached(w)}</div>`)}</details>` : ""}`;
  };
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Paid sources this month</h2>
    <p class="muted small">Requests charged to your accounts with these sources since ${formatDate(sources[0].since)}. Each workspace has a monthly limit for each source (change it below); a workspace that reaches it is not sent to that source again until the next month. A request the source refused or that failed is not counted, and People Data Labs counts only matches.</p>
    <div class="table-scroll"><table class="table"><thead><tr><th>Source</th><th>This month</th><th>Limit per workspace</th><th>Workspace that used most</th></tr></thead><tbody>
    ${sources.map((p) => html`<tr><td>${p.name}${p.configured ? "" : html` <span class="muted small">(no key now)</span>`}</td><td>${p.total} ${unit(p)}</td><td>${p.limit ? p.limit : html`<span class="muted">No limit</span>`}</td><td>${most(p)}</td></tr>`)}</tbody></table></div></div>`;
}

// 1.221.0: cost per search: requests to outside sources, paid lookups and lookups answered by local copies.
const SOURCE_NAMES = { companies_house: "Companies House", companies_house_psc: "Companies House PSC", gleif: "GLEIF", sec: "SEC EDGAR", geonames: "GeoNames", people_data: "People Data Labs", web_search: "Brave Search", serper: "Serper (Google)", serpapi: "SerpApi", tineye: "TinEye", whoxy: "Whoxy", socialfetch: "SocialFetch", crtsh: "crt.sh", certspotter: "Cert Spotter", dns_history: "DNS history" };
function costsCard(c) {
  if (!c) return "";
  const cur = c.current, prev = c.previous;
  const share = (v) => (v === null || v === undefined ? "—" : `${Math.round(v * 100)}%`);
  const change = (k) => {
    const v = c.change?.[k];
    if (v === null || v === undefined) return html`<span class="muted">—</span>`;
    const pct = Math.round(Math.abs(v) * 100);
    if (!pct) return "No change";
    return html`<span class="pill ${v < 0 ? "ok" : "warn"}">${v < 0 ? `${pct}% lower` : `${pct}% higher`}</span>`;
  };
  if (!cur.searches) return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Cost per search</h2><p class="muted small">No search has finished in the last ${c.days} days.</p></div>`;
  const names = [...new Set([...Object.keys(c.by_source.local), ...Object.keys(c.by_source.api), ...Object.keys(c.by_source.paid)])];
  const sources = names.length ? html`<div class="table-scroll" style="margin-top:12px"><table class="table"><thead><tr><th>Source</th><th>Answered by Argus's copy</th><th>Went to the live source</th><th>Paid lookups</th></tr></thead><tbody>
    ${names.map((n) => html`<tr><td>${SOURCE_NAMES[n] || n}</td><td>${(c.by_source.local[n] || 0).toLocaleString()}</td><td>${(c.by_source.api[n] || 0).toLocaleString()}</td><td>${(c.by_source.paid[n] || 0).toLocaleString()}</td></tr>`)}</tbody></table></div>` : "";
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Cost per search</h2>
    <p class="muted small">What each search cost in the last ${c.days} days, against the ${c.days} days before: requests to other people's services (retries included), lookups a paid source charged for, and lookups answered by the copies Argus keeps itself. Every finished scan counts as one search.${c.sampled ? " Many searches: the latest 100,000 are counted." : ""}</p>
    <div class="table-scroll"><table class="table"><thead><tr><th>Per search</th><th>Last ${c.days} days</th><th>The ${c.days} days before</th><th>Change</th></tr></thead><tbody>
      <tr><td>Searches</td><td>${cur.searches.toLocaleString()}</td><td>${prev.searches.toLocaleString()}</td><td></td></tr>
      <tr><td>Requests to outside sources</td><td>${cur.requests_per_search}<div class="muted small">median ${cur.requests_median}, 90% under ${cur.requests_p90}</div></td><td>${prev.searches ? prev.requests_per_search : "—"}</td><td>${change("requests_per_search")}</td></tr>
      <tr><td>Paid lookups</td><td>${cur.paid_per_search}</td><td>${prev.searches ? prev.paid_per_search : "—"}</td><td>${change("paid_per_search")}</td></tr>
      <tr><td>Answered by Argus's own copies</td><td>${share(cur.local_share)}</td><td>${share(prev.local_share)}</td><td></td></tr>
      <tr><td>Rate limits hit</td><td>${cur.throttled_per_search}</td><td>${prev.searches ? prev.throttled_per_search : "—"}</td><td></td></tr>
    </tbody></table></div>${sources}</div>`;
}

// 1.225.0: how well candidate scores match analysts' decisions, scoring v1 against v2 (numbers only).
function scoringCard(q) {
  if (!q) return "";
  const pct = (v) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(1)}%`);
  const row = (label, k, f) => html`<tr><td>${label}</td><td>${f(q.v1, k)}</td><td>${f(q.v2, k)}</td></tr>`;
  const head = html`<h2>Scoring quality</h2><p class="muted small">How well person-search scores match what analysts decided, from every candidate marked theirs or not theirs (restricted cases left out). Scoring ${q.scoring} is in use (ARGUS_SCORING); both are measured on the same decisions. Targets for v2: at least ${Math.round(q.targets.precision * 100)}% of "likely" candidates are the person, and scores within ${Math.round(q.targets.calibration_error * 100)}% of how often they turn out right.</p>`;
  if (!q.enough) return html`<div class="card card-pad" style="margin-bottom:16px">${head}<p class="small">Not enough decisions yet: ${q.examples} so far, and the numbers mean something from 30.</p></div>`;
  const precision = (m) => html`${pct(m.likely.precision)}<div class="muted small">${m.likely.count} called likely (${Math.round(m.likely.threshold * 100)}+)</div>`;
  return html`<div class="card card-pad" style="margin-bottom:16px">${head}
    <div class="table-scroll"><table class="table"><thead><tr><th>${q.examples.toLocaleString()} decisions</th><th>v1</th><th>v2</th></tr></thead><tbody>
      ${row("Likely candidates that were the person", "", precision)}
      ${row("Of the people found, called likely", "", (m) => pct(m.likely.recall))}
      ${row("Calibration error (lower is better)", "", (m) => pct(m.calibration_error))}
      ${row("Brier score (lower is better)", "", (m) => (m.brier === null ? "—" : m.brier.toFixed(3)))}
    </tbody></table></div>
    ${q.misses.length ? html`<p class="small"><span class="pill warn">Below target</span> v2: ${q.misses.join("; ")}.</p>` : html`<p class="small"><span class="pill ok">On target</span> v2 meets both targets on these decisions.</p>`}</div>`;
}

// 1.218.0: local copies of open registers, imported on a schedule and compared at each refresh.
const IMPORT_STATUS = { ok: ["ok", "Imported"], unchanged: ["ok", "No new file"], running: ["", "Importing"], requested: ["", "Asked for"], failed: ["critical", "Failed"], interrupted: ["warn", "Interrupted"] };
function registersCard(r) {
  if (!r || !r.enabled) return "";
  const on = r.registers.filter((x) => x.enabled);
  const last = (x) => {
    const i = x.last_import;
    if (!i) return html`<span class="muted">Not yet</span>`;
    const [cls, label] = IMPORT_STATUS[i.status] || ["", i.status];
    const counts = i.status === "ok" ? html`<div class="muted small">${i.records.toLocaleString()} read: ${i.added.toLocaleString()} added, ${i.changed.toLocaleString()} changed, ${i.removed.toLocaleString()} removed</div>` : "";
    return html`<span class="pill ${cls}">${label}</span> <span class="small">${timeAgo(i.finished_at || i.started_at)}</span>${counts}${i.error ? html`<div class="small">${i.error}</div>` : ""}`;
  };
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Register copies</h2>
    <p class="muted small">Argus keeps its own copy of these registers' free bulk files${r.folder ? " (read from the saved-copies folder)" : ""}, checks for a new file regularly and keeps what changed between files. Scans read the copy first and use the register's API only for what the copy doesn't have.</p>
    <div class="table-scroll"><table class="table"><thead><tr><th>Register</th><th>Records</th><th>As of</th><th>Last import</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>
    ${on.map((x) => html`<tr><td><b>${x.title}</b><div class="muted small">${x.publisher}, ${x.licence}</div></td><td>${x.records.toLocaleString()}</td>
      <td class="small">${x.as_of ? x.as_of.slice(0, 10) : "—"}</td><td>${last(x)}</td>
      <td class="actions"><button class="btn sm" type="button" data-act="register-refresh" data-id="${x.register}">Import again</button></td></tr>`)}</tbody></table></div></div>`;
}

async function viewSources() {
  const [health, usage, registers, costs, scoring] = await Promise.all([call("GET", "/api/owner/console/sources/health"), call("GET", "/api/owner/console/sources/usage"), call("GET", "/api/owner/console/registers"), call("GET", "/api/owner/console/costs"), call("GET", "/api/owner/console/scoring"), loadConfig()]);
  shell(html`${sourceHealthCard(health)}${costsCard(costs)}${scoringCard(scoring)}${paidUsageCard(usage)}${registersCard(registers)}<div class="card card-pad"><h2>Data sources</h2><p class="muted small">The data sources this server's scans use: their API keys, and the addresses of the ones you choose. Each source is off until it is set up here; a change applies from the next scan. Keys are encrypted and never shown again.</p>${settingsForm("sources")}</div>`);
}

// 1.201.0: the durable job queue: what is waiting, running and failed, and the workers taking the work.
const JOB_KINDS = { "source_health.check": "Data source check", "scan.run": "Scan", "evidence.move": "Evidence move", "knowledge.ingest": "Knowledge graph", "knowledge.backfill": "Knowledge graph: add and check" };
const JOB_STATUS = { queued: ["", "Waiting"], running: ["ok", "Running"], done: ["ok", "Done"], failed: ["critical", "Failed"], dead: ["critical", "Gave up"], cancelled: ["", "Cancelled"] };
const jobKind = (k) => JOB_KINDS[k] || k;
const jobPill = (s) => { const [cls, label] = JOB_STATUS[s] || ["", s]; return html`<span class="pill ${cls}">${label}</span>`; };

async function viewJobs() {
  const [d, ev, kg, enc] = await Promise.all([call("GET", "/api/owner/console/jobs"), call("GET", "/api/owner/console/evidence-storage"),
    call("GET", "/api/owner/console/knowledge-graph"), call("GET", "/api/owner/console/encryption")]);
  const c = d.counts;
  const roleNote = d.role === "api" ? " This server runs no jobs itself (ARGUS_ROLE=api): workers started with argus --worker run them." : "";
  const workers = d.workers.length ? html`<div class="table-scroll"><table class="table"><thead><tr><th>Worker</th><th>Runs</th><th>Busy</th><th>Last seen</th></tr></thead><tbody>
    ${d.workers.map((w) => html`<tr><td>${w.id}<div class="muted small">${w.role === "all" ? "Web server and worker" : "Worker"}</div></td><td class="small">${w.kinds.map(jobKind).join(", ") || "—"}</td>
      <td>${w.running} of ${w.concurrency}</td><td class="small">${w.live ? timeAgo(w.seen_at) : html`<span class="pill warn">Stopped</span> ${timeAgo(w.seen_at)}`}</td></tr>`)}</tbody></table></div>`
    : html`<p class="muted small">No worker has started yet.</p>`;
  const jobRow = (j, actions) => html`<tr><td>${jobKind(j.kind)}<div class="muted small">${j.id}</div></td><td>${jobPill(j.status)}${j.cancel_requested ? html` <span class="muted small">stopping…</span>` : ""}</td>
    <td class="small">${j.attempts} of ${j.max_attempts}</td><td class="small">${formatDate(j.finished_at || j.started_at || j.created_at)}</td>
    <td class="small">${j.last_error || "—"}</td><td class="actions">${actions}</td></tr>`;
  const head = html`<thead><tr><th>Job</th><th>Status</th><th>Attempts</th><th>When</th><th>Last error</th><th><span class="sr-only">Actions</span></th></tr></thead>`;
  const running = d.running.length ? html`<div class="table-scroll"><table class="table">${head}<tbody>${d.running.map((j) => jobRow(j, j.cancel_requested ? "" : html`<button class="btn sm ghost danger" data-act="job-cancel" data-id="${j.id}">Stop</button>`))}</tbody></table></div>`
    : html`<p class="muted small">Nothing is running.</p>`;
  const failures = d.failures.length ? html`<div class="table-scroll"><table class="table">${head}<tbody>${d.failures.map((j) => jobRow(j, html`<button class="btn sm" data-act="job-retry" data-id="${j.id}">Retry</button>`))}</tbody></table></div>`
    : html`<p class="muted small">No failed jobs. That's good news.</p>`;
  shell(html`<div class="card card-pad" style="margin-bottom:16px"><div class="card-head wrap"><div><h2>Background work</h2>
    <p class="muted small">Work that runs in the background (scans, data source checks, evidence moves, the knowledge graph) waits in a queue in the database, so it is not lost if a server restarts. A job that fails is tried again after a short wait, then shown below.${roleNote}</p></div>
    <button class="btn sm" type="button" data-act="refresh-jobs">Refresh</button></div>
    <dl class="kv"><dt>Waiting</dt><dd>${c.queued}${c.queued && d.oldest_wait_seconds > 60 ? html` <span class="muted small">(oldest for ${Math.round(d.oldest_wait_seconds / 60)} min)</span>` : ""}</dd>
      <dt>Running</dt><dd>${c.running}</dd><dt>Done (last 7 days)</dt><dd>${c.done}</dd><dt>Failed</dt><dd>${c.failed + c.dead}</dd><dt>Cancelled</dt><dd>${c.cancelled}</dd></dl></div>
    <div class="card card-pad" style="margin-bottom:16px"><h2>Workers</h2>${workers}</div>
    ${scheduledCard(d.scheduler, d.signals)}
    ${evidenceCard(ev)}
    ${encryptionCard(enc)}
    ${knowledgeCard(kg)}
    <div class="card card-pad" style="margin-bottom:16px"><h2>Running now</h2>${running}</div>
    <div class="card card-pad"><h2>Failed</h2>${failures}</div>`);
}

// 1.203.0: one server at a time is elected to run the scheduled checks (monitors, reports, alerts...).
const LOOP_NAMES = { "monitor-scheduler": "Scheduled scans", "notification-dispatcher": "Notifications", "report-scheduler": "Scheduled reports", "owner-alerts": "Owner alerts", "retention": "Data retention", "source-health": "Data source checks", "backups": "Backups", "crashed-scan-janitor": "Stopped-scan cleanup", "account-watcher": "Account watches", "subject-watch": "Person watches", "brand-watcher": "Brand watches", "fingerprint-watcher": "Fingerprint watches", "exposure-monitor": "Exposure checks", "audit-streams": "Audit log streaming", "closed-workspaces": "Closed workspaces", "customer-emails": "Customer emails", "integrity-check": "Data integrity check", "key-expiry": "API key expiry", "remediation-clock": "Remediation deadlines", "evidence-sweep": "Evidence clean-up" };
const SIGNALS = (g) => !g ? "" : g.mode === "local" ? "One server: no need" : g.connected ? html`<span class="pill ok">Pushed at once</span>` : html`<span class="pill warn">Not connected</span> Servers find out about each other's work every few seconds instead. It reconnects by itself.`;
function scheduledCard(sc, signals) {
  if (!sc) return "";
  const who = !sc.live ? html`<span class="pill critical">Not running</span> No server is running the scheduled checks. Start a web server or <code>argus --scheduler</code>: one is elected to run them.`
    : sc.leader ? html`<span class="pill ok">This server</span> ${sc.holder}${sc.since ? html` <span class="muted small">since ${timeAgo(sc.since)}</span>` : ""}`
    : html`<span class="pill ok">Another server</span> ${sc.holder}${sc.since ? html` <span class="muted small">since ${timeAgo(sc.since)}</span>` : ""}${sc.standby ? html`<div class="muted small">This server (${sc.this}) stands by and takes over within about half a minute if it stops.</div>` : ""}`;
  const loops = sc.loops.length ? sc.loops.map((n) => LOOP_NAMES[n] || n).join(", ") : "—";
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Scheduled checks</h2>
    <p class="muted small">Monitors, scheduled reports, alerts and the other regular checks run on one server at a time, chosen automatically. If it stops, another takes over.</p>
    <dl class="kv"><dt>Run by</dt><dd>${who}</dd><dt>Checks</dt><dd class="small">${loops}</dd>
      <dt>Updates between servers</dt><dd class="small">${SIGNALS(signals)}</dd></dl></div>`;
}

// 1.206.0: evidence files in the database or in an S3-compatible bucket, and moving them between the two.
const size = (n) => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.round(n / 1e3)} kB`;
function evidenceCard(ev) {
  if (!ev) return "";
  const db = ev.counts.database, obj = ev.counts.objects;
  const toObjects = ev.store === "s3";
  const left = toObjects ? db.files : obj.files;
  const files = (c) => `${c.files} file${c.files === 1 ? "" : "s"}${c.files ? `, ${size(c.bytes)}` : ""}`;
  const action = ev.moving ? html`<span class="pill">Moving</span> <span class="muted small">See Running now.</span>`
    : left && ev.where ? html`<button class="btn sm" type="button" data-act="evidence-move">Move ${left} file${left === 1 ? "" : "s"} to ${toObjects ? "object storage" : "the database"}</button>`
    : "";
  const sweep = ev.sweep && ev.sweep.at ? html`<dt>Last clean-up</dt><dd class="small">${ev.sweep.error ? html`<span class="pill warn">Failed</span> ` : ""}${timeAgo(ev.sweep.at)}${ev.sweep.deleted ? `: ${ev.sweep.deleted} leftover object(s) deleted` : ""}</dd>` : "";
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Evidence storage</h2>
    <p class="muted small">Captured pages and uploaded files. In object storage each file is encrypted before it leaves Argus, under a name that says nothing about it.</p>
    <dl class="kv"><dt>New files go to</dt><dd>${toObjects ? `Object storage: ${ev.where}` : "The database"}</dd>
      <dt>In the database</dt><dd>${files(db)}</dd><dt>In object storage</dt><dd>${ev.where ? files(obj) : "Not set up"}</dd>${sweep}</dl>
    ${action ? html`<div style="margin-top:8px">${action}</div>` : ""}</div>`;
}

// 1.243.0: field encryption: the key service holding the key that wraps the field keys, the keys, and the pass.
const KEY_STATES = { pending: ["", "Waiting to start"], active: ["ok", "Active"], retiring: ["warn", "Being replaced"], retired: ["", "Retired"] };
const KMS_NAMES = { local: "Local key (from ARGUS_ENCRYPTION_KEY)", aws: "AWS KMS", gcp: "Google Cloud KMS", azure: "Azure Key Vault", vault: "HashiCorp Vault" };
function encryptionCard(enc) {
  if (!enc || (!enc.enabled && !enc.keys.length)) return "";
  const state = (s) => { const [cls, label] = KEY_STATES[s] || ["", s]; return html`<span class="pill ${cls}">${label}</span>`; };
  const rows = enc.keys.map((k) => html`<tr><td><code>${k.id}</code></td><td>${state(k.state)}${k.in_memory ? "" : html` <span class="pill critical">Not unwrapped</span>`}</td>
    <td class="small">${KMS_NAMES[k.provider] || k.provider}<div class="muted small">${k.kek}</div></td><td>${k.values.toLocaleString()}</td>
    <td class="small">${formatDate(k.created_at)}${k.active_from ? html`<div class="muted small">active from ${formatDate(k.active_from)}</div>` : ""}</td>
    <td class="actions">${k.state === "retired" && !k.values ? html`<button class="btn sm ghost danger" type="button" data-act="key-destroy" data-id="${k.id}">Destroy</button>` : ""}</td></tr>`);
  const pass = enc.pass.complete ? html`<span class="pill ok">Every value is under the active key</span>`
    : html`<span class="pill">In progress</span> <span class="muted small">Values move a batch at a time; Argus keeps working meanwhile.</span>`;
  return html`<div class="card card-pad" style="margin-bottom:16px"><div class="card-head wrap"><div><h2>Field encryption</h2>
    <p class="muted small">Case data in the database is encrypted with field keys. They are stored only wrapped by a key in your key service, which never leaves it: each server unwraps them when it starts. Rotating makes a new key; values move onto it in the background. A retired key is kept so older backups can be read, until you destroy it.</p></div>
    ${enc.enabled && !enc.waiting ? html`<div class="actions"><button class="btn sm" type="button" data-act="key-rotate">Rotate key</button> <button class="btn sm ghost" type="button" data-act="key-rewrap">Wrap again</button></div>` : ""}</div>
    ${enc.waiting ? html`<p><span class="pill critical">Waiting for the key service</span> ${enc.problem}</p>` : ""}
    <dl class="kv"><dt>Status</dt><dd>${enc.enabled ? "On" : html`<span class="pill warn">Turned off</span> values are being decrypted`}</dd><dt>Key service</dt><dd class="small">${enc.key_service}</dd>
      <dt>Values</dt><dd>${pass}${enc.pass.plain_values && enc.enabled ? html` <span class="muted small">(${enc.pass.plain_values.toLocaleString()} still unencrypted)</span>` : ""}</dd>
      <dt>Case keys</dt><dd class="small">${enc.case_keys.toLocaleString()}: each seals one case's evidence files, and is deleted with the case</dd></dl>
    <div class="table-scroll"><table class="table"><thead><tr><th>Key</th><th>State</th><th>Wrapped by</th><th>Values</th><th>Made</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

// 1.209.0: the workspace knowledge graph, and adding the scans from before it was on.
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
function knowledgeCard(kg) {
  if (!kg) return "";
  const g = kg.graph, sc = kg.scans, last = kg.last && kg.last.result;
  const off = html`<p class="small"><span class="pill">Off</span> Set <code>ARGUS_KNOWLEDGE_GRAPH=true</code> to start it.</p>`;
  let outcome = "";
  if (kg.last && kg.last.status !== "done") outcome = html`<span class="pill warn">Didn't finish</span> ${kg.last.last_error || kg.last.status}`;
  else if (last && !last.skipped) {
    outcome = last.incomplete
      ? html`<span class="pill warn">${plural(last.incomplete, "scan")} still incomplete</span> ${last.incomplete_scans.join(", ")}`
      : html`<span class="pill ok">All complete</span> ${plural(last.checked, "scan")} checked${last.filled ? `, ${plural(last.filled, "scan")} filled in (${plural(last.claims_added, "claim")})` : ""}`;
    outcome = html`${outcome} <span class="muted small">${timeAgo(kg.last.finished_at)}</span>`;
  }
  const action = kg.running ? html`<span class="pill">Running</span> <span class="muted small">See Running now.</span>`
    : sc.scans ? html`<button class="btn sm" type="button" data-act="kg-backfill">${sc.left ? `Add ${plural(sc.left, "scan")} and check the rest` : "Check every scan"}</button>` : "";
  return html`<div class="card card-pad" style="margin-bottom:16px"><h2>Knowledge graph</h2>
    <p class="muted small">One graph per workspace, built from all its scans: what each source found, when, and when it was true. On by default from Argus 2.0.</p>
    ${kg.enabled ? html`<dl class="kv"><dt>In the graph</dt><dd>${plural(g.entities, "entity", "entities")}, ${plural(g.claims, "claim")}</dd>
      <dt>Completed scans</dt><dd>${plural(sc.scans, "scan")}, ${sc.left ? `${sc.left.toLocaleString()} not in the graph yet` : "all in the graph"}</dd>
      ${outcome ? html`<dt>Last check</dt><dd class="small">${outcome}</dd>` : ""}</dl>
      ${action ? html`<div style="margin-top:8px">${action}</div>` : ""}` : off}</div>`;
}

// Wait for a queued job to finish. The server answers as soon as the job finishes (1.204.0), or after 20 s.
async function waitForJob(id, { limit = 15 * 60 * 1000 } = {}) {
  const until = Date.now() + limit;
  for (;;) {
    const j = await call("GET", `/api/owner/console/jobs/${encodeURIComponent(id)}?wait=20`);
    if (!["queued", "running"].includes(j.status) || Date.now() > until) return j;
  }
}

async function viewAlerts() {
  const a = await call("GET", "/api/owner/console/alerts");
  const recent = a.history.length ? html`<table class="table"><tbody>${a.history.map((h) => html`<tr><td class="small" style="white-space:nowrap">${formatDate(h.at)}<div class="muted">${timeAgo(h.at)}</div></td>
      <td><b>${h.subject}</b><details class="small"><summary>What it said</summary><pre style="white-space:pre-wrap;font:inherit">${h.lines.join("\n")}</pre></details></td></tr>`)}</tbody></table>`
    : html`<p class="muted small">No alerts yet. That's good news.</p>`;
  await viewSection("alerts", "Alerts", "Argus checks itself every few minutes and emails you when something needs attention (and again when it's fixed): payments, email, the database, backups, disk space and background work. Warnings stay here in the console.",
    html`<button class="btn" type="button" data-act="test-alert" ${a.email_ready ? "" : "disabled"}>Send a test alert</button>
      <p class="muted small" style="margin-top:6px">${a.email_ready ? `Alerts go to ${a.to || "your owner email"}.` : "Set up Email first: alerts are sent through your mail server."}</p>`);
  const box = document.createElement("div");
  box.className = "card card-pad";
  box.style.marginTop = "16px";
  setHTML(box, html`<h2>Recent alerts</h2>${recent}`);
  $(".owner-shell .card")?.after(box);
}

// 1.143.0: the public status page (/status) and its incidents.
const STAGE_LABELS = { investigating: "Investigating", identified: "Identified", monitoring: "Monitoring", resolved: "Resolved", scheduled: "Scheduled" };
const STATE_PILL = { operational: ["ok", "Working"], maintenance: ["", "Maintenance"], degraded: ["warn", "Degraded"], outage: ["critical", "Outage"] };

function incidentCard(i) {
  const open = i.status !== "resolved";
  return html`<article class="card card-pad" style="margin-top:12px">
    <div class="card-head wrap"><div><h3>${i.title}</h3><p class="muted small">${i.impact === "maintenance" ? "Planned maintenance" : `${i.impact} incident`} · ${STAGE_LABELS[i.status]} · opened ${formatDate(i.created_at)}</p></div>
      <button class="btn sm ghost danger" data-act="incident-delete" data-id="${i.id}">Delete</button></div>
    <ol class="small" style="margin:0;padding-inline-start:18px">${[...i.updates].reverse().map((u) => html`<li><b>${STAGE_LABELS[u.status]}</b> <span class="muted">${formatDate(u.at)}</span><br>${u.message}</li>`)}</ol>
    ${open ? html`<form class="incident-update" data-id="${i.id}" style="margin-top:10px">
      <div class="field-row"><div class="field"><label class="label" for="iu-status-${i.id}">Now</label>
        <select class="select" id="iu-status-${i.id}" name="status">${["investigating", "identified", "monitoring", "resolved"].map((s) => html`<option value="${s}" ${s === i.status ? "selected" : ""}>${STAGE_LABELS[s]}</option>`)}</select></div>
      <div class="field" style="flex:3"><label class="label" for="iu-message-${i.id}">Update for customers</label><input class="input" id="iu-message-${i.id}" name="message" maxlength="1000" required></div></div>
      <button class="btn sm" type="submit">Post update</button><span class="error-text" role="alert"></span></form>` : ""}
  </article>`;
}

async function viewStatus() {
  const d = await call("GET", "/api/owner/console/incidents");
  const s = d.status;
  shell(html`<div class="card card-pad"><div class="card-head wrap"><div><h2>Status page</h2><p class="muted small">Customers see how Argus is doing at <a href="/status" target="_blank" rel="noopener" style="text-decoration:underline">/status ↗</a>, and open incidents as a notice inside Argus. The components are checked live; post an incident to tell customers about a problem or planned maintenance, and update it until it's resolved. For when the whole server is down, also use an external uptime monitor.</p></div></div>
    <p><b>${s.summary}</b></p>
    <table class="table"><tbody>${s.components.map((c) => html`<tr><td>${c.name}</td><td class="actions"><span class="pill ${STATE_PILL[c.status][0]}">${STATE_PILL[c.status][1]}</span></td></tr>`)}</tbody></table></div>
    <div class="card card-pad" style="margin-top:16px"><h2>New incident</h2>
      <form id="incident-new">
        <div class="field"><label class="label" for="in-title">Title</label><input class="input" id="in-title" maxlength="200" required placeholder="Scans are slow"></div>
        <div class="field-row"><div class="field"><label class="label" for="in-impact">Impact</label><select class="select" id="in-impact"><option value="minor">Minor: slow or partly failing</option><option value="major">Major: not working</option><option value="maintenance">Planned maintenance</option></select></div>
          <div class="field"><label class="label" for="in-status">Stage</label><select class="select" id="in-status"><option value="investigating">Investigating</option><option value="identified">Identified</option><option value="scheduled">Scheduled (maintenance)</option></select></div></div>
        <fieldset class="choice"><legend class="label">Affects</legend>${Object.entries(d.components).map(([id, name]) => html`<label class="check"><input type="checkbox" name="in-comp" value="${id}"> ${name}</label>`)}</fieldset>
        <div class="field"><label class="label" for="in-message">What customers should know</label><input class="input" id="in-message" maxlength="1000" required></div>
        <button class="btn primary" type="submit">Post incident</button><span class="error-text" role="alert"></span></form></div>
    ${d.incidents.length ? html`<h2 style="margin-top:20px">Incidents</h2>${d.incidents.map(incidentCard)}` : ""}`);
}

const TASK_LABELS = { brief: "Case briefs", extract: "Entities from documents", report: "Report drafts", dossier: "Person dossiers", learn: "Accounts read" };
const usd = (n) => (n == null ? "—" : `$${n < 1 ? n.toFixed(3) : n.toFixed(2)}`);

async function viewAi() {
  const u = await call("GET", "/api/owner/console/ai-usage");
  await viewSection("ai", "AI analyst", "Claude writes briefs, dossiers and report drafts, and reads confirmed accounts and documents. The model is pinned so a new release can't change results or cost without you choosing it. Customers' requests use their plan's credits when you charge for Argus.");
  const rows = Object.entries(u.by_task);
  const box = document.createElement("div");
  box.className = "card card-pad";
  box.style.marginTop = "16px";
  setHTML(box, html`<h2>AI usage this month</h2>
    <p class="muted small">Cost is estimated from the tokens each request used, at Anthropic's list prices for ${u.model}${u.reading_model ? ` and ${u.reading_model}` : ""}. Anthropic's invoice is what counts.</p>
    <dl class="kv"><dt>Requests</dt><dd>${u.requests}</dd><dt>Estimated cost</dt><dd><b>${usd(u.cost_usd)}</b></dd>
      <dt>Credits charged</dt><dd>${u.credits}${u.charging ? "" : " (not charging for Argus)"}</dd>
      <dt>Cost per credit charged</dt><dd>${usd(u.cost_per_credit_usd)}${u.credit_values.length ? html`<div class="muted small">A credit earns ${u.credit_values.map((v) => `${usd(v.per_credit_usd)} on ${v.plan}`).join(", ")}. If the cost comes close to that, raise the credits per request above.</div>` : ""}</dd></dl>
    ${rows.length ? html`<table class="table" style="margin-top:10px"><thead><tr><th>What</th><th>Requests</th><th>Tokens in / out</th><th>Cost</th><th>Credits</th></tr></thead><tbody>
      ${rows.map(([k, t]) => html`<tr><td>${TASK_LABELS[k] || k}</td><td>${t.requests}</td><td class="small">${t.input_tokens.toLocaleString()} / ${t.output_tokens.toLocaleString()}</td><td>${usd(t.cost_usd)}</td><td>${t.credits}</td></tr>`)}</tbody></table>`
      : html`<p class="muted small">No AI requests yet this month.</p>`}`);
  $(".owner-shell .card")?.after(box);
}

async function viewPayments() {
  const hook = `${location.origin}/api/billing/webhook`;
  await viewSection("payments", "Payments (Stripe)", trusted(`Customers pay on Stripe's own pages. In Stripe, add a webhook endpoint <code>${escape(hook)}</code> for the events <code>checkout.session.completed</code>, <code>checkout.session.async_payment_succeeded</code>, <code>customer.subscription.created</code>, <code>.updated</code>, <code>.deleted</code>, <code>charge.refunded</code>, <code>charge.dispute.created</code> and <code>charge.dispute.closed</code>.`),
    html`<button class="btn" type="button" data-act="test-stripe">Test connection</button>`);
}

async function viewAccounts() {
  await loadConfig();
  const plans = (cache.plans = await call("GET", "/api/owner/console/plans")).plans;
  shell(html`<div class="card card-pad"><h2>Accounts and trials</h2><p class="muted small">Who can join and for how long trials last.</p>${settingsForm("accounts")}</div>
    <div class="card card-pad" style="margin-top:16px"><h2>Plans</h2><p class="muted small">The price shown on the home page and plans page, and the credits each plan includes a month (spent on AI analyst requests). Changes apply at once. What customers are charged is the Stripe price (Payments); set the shown price to match it.</p>
      <form id="plans-form"><table class="table"><thead><tr><th>Plan</th><th>Price a month</th><th>Monthly credits</th></tr></thead><tbody>
        ${plans.map((p) => html`<tr><td><b>${p.label}</b>${p.per_seat ? html`<div class="muted small">per seat</div>` : ""}</td>
          <td><input class="input" type="number" min="0" max="100000" data-plan="${p.plan}" data-key="price_monthly" value="${p.price_monthly}" style="max-width:110px" aria-label="${p.label} price a month"></td>
          <td><input class="input" type="number" min="0" max="1000000" data-plan="${p.plan}" data-key="monthly_credits" value="${p.monthly_credits}" style="max-width:130px" aria-label="${p.label} monthly credits"></td></tr>`)}
      </tbody></table><button class="btn primary" type="submit" style="margin-top:8px">Save plans</button></form></div>`);
}

async function viewSecurity() {
  await loadConfig();
  const [sec, keys] = await Promise.all([call("GET", "/api/owner/security"), call("GET", "/api/owner/console/keys")]);
  shell(html`<div class="owner-grid">
    <div class="card card-pad"><h2>You</h2><dl class="kv"><dt>Email</dt><dd>${sec.email}</dd><dt>Owner since</dt><dd>${formatDate(sec.created_at)}</dd><dt>Recovery codes left</dt><dd>${sec.recovery_left}</dd></dl>
      ${sec.account ? html`<p class="muted small" style="margin-top:10px">Your password, authenticator app and recovery codes are those of your Argus account: change them in Argus under Settings → Your account.</p>`
        : html`<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px"><button class="btn sm" data-act="new-codes">New recovery codes</button><button class="btn sm" data-act="new-phone">Move to a new phone</button></div>
      <form id="password-form" style="display:grid;gap:8px;margin-top:14px;max-width:360px"><b class="small">Change password</b>
        <input class="input" type="password" id="p-current" placeholder="Current password" autocomplete="current-password" required>
        <input class="input" type="password" id="p-new" placeholder="New password (12+ characters)" autocomplete="new-password" minlength="12" required>
        <button class="btn sm" type="submit">Change password</button></form>`}</div>
    <div class="card card-pad"><h2>Signed-in sessions</h2><table class="table"><tbody>${sec.sessions.map((x) => html`<tr>
      <td>${x.ip}<div class="muted small">${(x.user_agent || "").slice(0, 60)}</div></td><td class="small">active ${timeAgo(x.last_seen_at)}</td>
      <td class="actions">${x.current ? html`<span class="pill accent">this one</span>` : html`<button class="btn sm ghost danger" data-act="end-session" data-id="${x.id}">Sign out</button>`}</td></tr>`)}</tbody></table>
      <button class="btn sm ghost" data-act="end-others" style="margin-top:8px">Sign out every other session</button></div>
    <div class="card card-pad" style="grid-column:1/-1"><h2>Who can administer this server</h2>${settingsForm("security")}
      <h3 style="margin-top:16px">API keys</h3><p class="muted small">Keys let programs (and people with a key) use Argus's API. Revoke any you don't recognise.</p>
      <table class="table"><thead><tr><th>Name</th><th>Role</th><th>Key</th><th>Last used</th><th></th></tr></thead><tbody>${keys.keys.map((k) => html`<tr style="${k.revoked ? "opacity:.5" : ""}">
        <td><b>${k.name}</b></td><td>${k.role}${k.workspace_id ? "" : " · whole server"}</td><td class="mono">${k.prefix}…</td><td>${k.last_used_at ? timeAgo(k.last_used_at) : "never"}</td>
        <td class="actions">${k.revoked ? html`<span class="pill">revoked</span>` : html`<button class="btn sm ghost danger" data-act="revoke-key" data-id="${k.id}">Revoke</button>`}</td></tr>`)}</tbody></table></div></div>`);
}

async function viewActivity() {
  const filter = cache.activityFilter || "";
  const d = await call("GET", `/api/owner/console/activity?limit=200${filter ? `&action=${encodeURIComponent(filter)}` : ""}`);
  shell(html`<div class="card card-pad"><div class="card-head wrap"><div><h2>Activity</h2><p class="muted small">Everything done on this server, newest first. The log is tamper-evident.</p></div>
    <select class="select" id="activity-filter" style="max-width:240px" aria-label="Filter"><option value="">Everything</option>${["owner.sign_in", "owner.sign_in_failed", "owner.config", "account.signup", "billing.subscription", "billing.dispute_opened", "key.revoke"].map((a) => html`<option ${a === filter ? "selected" : ""}>${a}</option>`)}</select></div>
    ${activityTable(d.events)}</div>`);
}

const VIEWS = {
  overview: viewOverview,
  payments: viewPayments,
  email: () => viewSection("email", "Email", "The mail server Argus sends customer emails and your security alerts through. Ask your email provider for these details.", html`<button class="btn" type="button" data-act="test-email">Send test email</button>`),
  accounts: viewAccounts,
  sources: viewSources,
  ai: viewAi,
  jobs: viewJobs,
  status: viewStatus,
  legal: () => viewSection("legal", "Legal documents", "Your Terms of Service, Privacy Policy, Acceptable Use Policy, Refunds, Data Processing Agreement and Subprocessors, written for how Argus works and filled in with your details. They're a starting point, not legal advice: have a lawyer review them before you rely on them. Publish them by setting a version date, and change the date whenever they change.",
    html`<div class="small" style="display:flex;gap:10px;flex-wrap:wrap">${["terms", "privacy", "acceptable-use", "refunds", "dpa", "subprocessors"].map((d) => html`<a href="/legal/${d}" target="_blank" rel="noopener">${d.replace("-", " ")} ↗</a>`)}</div>`),
  alerts: viewAlerts,
  security: viewSecurity,
  activity: viewActivity,
};

async function show(name) {
  tab = name;
  try {
    await VIEWS[name]();
  } catch (err) {
    if (err instanceof Problem && err.status === 401) return start();
    toast(err.message, "error", 6000);
  }
}

// ------------------------------------------------------------------ start
async function start() {
  state = await call("GET", "/api/owner/state").catch((err) => ({ error: err.message }));
  if (state.error) return frame(html`<h1>Not available</h1><p>${state.error}</p>`);
  if (reveal?.codes) return screenRecoveryCodes();
  if (!state.configured) return screenNotConfigured();
  if (state.stage === "full") { await loadConfig().catch(() => null); return show(tab); }
  if (state.account) { location.href = "/"; return; } // the owner's account opens the console: sign in there
  if (!state.owner_exists) return screenSetup();
  if (state.stage === "code") return screenCode();
  return screenLogin();
}

async function submitForm(form, fn) {
  const error = form.querySelector(".error-text");
  const button = form.querySelector("button[type=submit]");
  if (error) error.textContent = "";
  button.disabled = true;
  try {
    await fn();
  } catch (err) {
    if (error) error.textContent = err.message;
    else toast(err.message, "error", 6000);
  } finally {
    button.disabled = false;
  }
}

root.addEventListener("submit", (e) => {
  e.preventDefault();
  const form = e.target;
  const v = (id) => $(`#${id}`).value;
  if (form.id === "setup-start") return submitForm(form, async () => {
    const r = await call("POST", "/api/owner/setup/start", { email: v("s-email").trim(), setup_key: v("s-key").trim() });
    reveal = { qr: r.qr_svg, secret: r.secret, email: v("s-email").trim(), key: v("s-key").trim() };
    screenSetup();
  });
  if (form.id === "setup-finish") return submitForm(form, async () => {
    if (v("s-pass") !== v("s-pass2")) throw new Error("The two passwords are different");
    const r = await call("POST", "/api/owner/setup/finish", { email: reveal.email, setup_key: reveal.key, password: v("s-pass"), code: v("s-code").trim() });
    reveal = { codes: r.recovery_codes };
    await start();
  });
  if (form.id === "login") return submitForm(form, async () => {
    await call("POST", "/api/owner/login", { email: v("l-email").trim(), password: v("l-pass") });
    screenCode();
  });
  if (form.id === "verify") return submitForm(form, async () => {
    const r = await call("POST", "/api/owner/verify", { code: v("v-code").trim() });
    if (r.used_recovery_code) toast("You used a recovery code. If you've lost your phone, use Security → Move to a new phone.", "info", 8000);
    await start();
  });
  if (form.id === "plans-form") return guarded(async () => {
    const plans = {};
    form.querySelectorAll("input[data-plan]").forEach((i) => { (plans[i.dataset.plan] ||= {})[i.dataset.key] = Number(i.value); });
    await call("PUT", "/api/owner/console/plans", { plans });
    toast("Plans saved", "success");
  });
  if (form.id === "password-form") return guarded(async () => {
    await call("POST", "/api/owner/password", { current: v("p-current"), new: v("p-new") });
    toast("Password changed; every other session was signed out", "success", 6000);
    form.reset();
  });
  if (form.classList.contains("owner-settings")) return guarded(async () => {
    const values = {};
    const byName = Object.fromEntries(cache.config.settings.map((s) => [s.name, s]));
    form.querySelectorAll("[data-name]").forEach((i) => {
      const s = byName[i.dataset.name];
      if (i.dataset.kind === "bool") { if (i.checked !== !!s.value) values[s.name] = i.checked; return; }
      if (i.dataset.kind === "secret") { if (i.value.trim()) values[s.name] = i.value.trim(); return; }
      const value = i.dataset.kind === "int" ? Number(i.value) : i.value.trim();
      if (String(value) !== String(s.value ?? "")) values[s.name] = value;
    });
    if (!Object.keys(values).length) return toast("Nothing changed", "info");
    await call("PUT", "/api/owner/console/config", { values });
    toast("Saved: it applies straight away", "success");
    await show(tab);
  });
});

document.addEventListener("submit", (e) => {
  if (e.target.id === "incident-new") {
    e.preventDefault();
    return submitForm(e.target, async () => {
      const components = [...document.querySelectorAll("input[name=in-comp]:checked")].map((c) => c.value);
      const body = { title: $("#in-title").value.trim(), impact: $("#in-impact").value, status: $("#in-status").value, components, message: $("#in-message").value.trim() };
      await guarded(async () => { await call("POST", "/api/owner/console/incidents", body); toast("Posted: customers can see it now", "success"); await show("status"); });
    });
  }
  if (e.target.classList.contains("incident-update")) {
    e.preventDefault();
    const form = e.target;
    return submitForm(form, async () => {
      const body = { status: form.elements.status.value, message: form.elements.message.value.trim() };
      await guarded(async () => { await call("POST", `/api/owner/console/incidents/${encodeURIComponent(form.dataset.id)}`, body); toast("Update posted", "success"); await show("status"); });
    });
  }
  if (e.target.id !== "confirm") return;
  e.preventDefault();
  submitForm(e.target, async () => {
    await call("POST", "/api/owner/confirm", { code: $("#c-code").value.trim() });
    document.querySelector(".owner-confirm")?.remove();
    const again = retry;
    retry = null;
    if (again) await guarded(again);
  });
});

document.addEventListener("click", (e) => {
  if (e.target.closest("[data-act='confirm-cancel']")) { document.querySelector(".owner-confirm")?.remove(); retry = null; }
});

on(root, "click", "[data-tab]", (_e, b) => show(b.dataset.tab));
on(root, "change", "#activity-filter", (e) => { cache.activityFilter = e.target.value; show("activity"); });
on(root, "click", "[data-reset]", (_e, b) => guarded(async () => {
  await call("PUT", "/api/owner/console/config", { values: { [b.dataset.reset]: null } });
  toast("Back to the deployment's value", "success");
  await show(tab);
}));
on(root, "click", "[data-act]", async (_e, b) => {
  const act = b.dataset.act;
  if (act === "logout") { await call("POST", "/api/owner/logout").catch(() => null); cache = {}; return start(); }
  if (act === "refresh") return show("overview");
  if (act === "check-sources") return guarded(async () => {
    b.disabled = true;
    b.textContent = "Checking…";
    try {
      const { job } = await call("POST", "/api/owner/console/sources/health/check");
      const done = await waitForJob(job.id);
      if (done.status === "done") toast("Every source was checked", "success");
      else if (["queued", "running"].includes(done.status)) toast("The check is still running: see Background work", "info", 6000);
      else toast(`The check did not finish: ${done.last_error || done.status}`, "error", 8000);
    } finally {
      await show("sources");
    }
  });
  if (act === "refresh-jobs") return show("jobs");
  if (act === "evidence-move") return guarded(async () => {
    b.disabled = true;
    b.textContent = "Moving…";
    try {
      const { job } = await call("POST", "/api/owner/console/evidence-storage/move");
      const done = await waitForJob(job.id, { limit: 60 * 1000 });
      if (done.status === "done") toast("Every evidence file was moved", "success");
      else if (["queued", "running"].includes(done.status)) toast("Still moving: it carries on in the background", "info", 6000);
      else toast(`The move did not finish: ${done.last_error || done.status}`, "error", 8000);
    } finally {
      await show("jobs");
    }
  });
  if (act === "key-rotate") return guarded(async () => {
    if (!window.confirm("Make a new field key? It becomes active within about a minute and values move onto it in the background.")) return;
    const made = await call("POST", "/api/owner/console/encryption/rotate");
    toast(`New key ${made.id}: active from ${formatDate(made.active_from)}`, "success", 6000);
    await show("jobs");
  });
  if (act === "key-rewrap") return guarded(async () => {
    const done = await call("POST", "/api/owner/console/encryption/rewrap");
    toast(`${done.rewrapped} key(s) wrapped again with the configured key${done.skipped ? `; ${done.skipped} could not be` : ""}`, done.skipped ? "error" : "success", 6000);
    await show("jobs");
  });
  if (act === "key-destroy") return guarded(async () => {
    const typed = window.prompt(`Destroying key ${b.dataset.id} cannot be undone: backups taken while it was in use can no longer be read. Type the key's id to confirm.`);
    if (typed === null) return;
    await call("DELETE", `/api/owner/console/encryption/keys/${encodeURIComponent(b.dataset.id)}`, { confirm: typed.trim() });
    toast("The key was destroyed", "success");
    await show("jobs");
  });
  if (act === "register-refresh") return guarded(async () => {
    await call("POST", `/api/owner/console/registers/${encodeURIComponent(b.dataset.id)}/refresh`);
    toast("Asked for: it is imported at the scheduler's next pass, within the hour", "success", 6000);
    await show("sources");
  });
  if (act === "kg-backfill") return guarded(async () => {
    b.disabled = true;
    b.textContent = "Checking…";
    try {
      const { job } = await call("POST", "/api/owner/console/knowledge-graph/backfill");
      const done = await waitForJob(job.id, { limit: 60 * 1000 });
      if (done.status === "done") toast(done.result && done.result.incomplete ? "Checked: some scans are still incomplete" : "Every scan is in the knowledge graph", done.result && done.result.incomplete ? "error" : "success", 6000);
      else if (["queued", "running"].includes(done.status)) toast("Still going: it carries on in the background", "info", 6000);
      else toast(`It did not finish: ${done.last_error || done.status}`, "error", 8000);
    } finally {
      await show("jobs");
    }
  });
  if (act === "job-retry") return guarded(async () => { await call("POST", `/api/owner/console/jobs/${encodeURIComponent(b.dataset.id)}/retry`); toast("Queued again", "success"); await show("jobs"); });
  if (act === "job-cancel") {
    if (!window.confirm("Stop this job? It is stopped where it has got to and not tried again.")) return;
    return guarded(async () => { await call("POST", `/api/owner/console/jobs/${encodeURIComponent(b.dataset.id)}/cancel`); await show("jobs"); });
  }
  if (act === "copy-codes") { await navigator.clipboard?.writeText(reveal.codes.join("\n")); return toast("Copied", "success"); }
  if (act === "codes-saved") { reveal = null; return start(); }
  if (act === "test-alert") return guarded(async () => toast((await call("POST", "/api/owner/console/alerts/test")).detail, "success", 6000));
  if (act === "incident-delete") {
    if (!window.confirm("Delete this incident? It disappears from the status page. To close an incident, post a Resolved update instead.")) return;
    return guarded(async () => { await call("DELETE", `/api/owner/console/incidents/${encodeURIComponent(b.dataset.id)}`); await show("status"); });
  }
  if (act === "test-email") return guarded(async () => toast(`Test email sent to ${(await call("POST", "/api/owner/console/test-email", {})).to}`, "success", 6000));
  if (act === "test-stripe") return guarded(async () => {
    const r = await call("POST", "/api/owner/console/test-stripe");
    toast(r.ok ? `Stripe works${r.plans_found.length ? `: prices found for ${r.plans_found.join(", ")}` : ""}` : `Stripe works, but these prices weren't found: ${r.plans_missing.join(", ")}`, r.ok ? "success" : "error", 8000);
  });
  if (act === "end-session") return guarded(async () => { await call("POST", "/api/owner/sessions/end", { id: b.dataset.id }); await show("security"); });
  if (act === "end-others") return guarded(async () => { const r = await call("POST", "/api/owner/sessions/end-others"); toast(`${r.ended} other session(s) signed out`, "success"); await show("security"); });
  if (act === "revoke-key") {
    if (!confirm("Revoke this key? Anything using it stops working.")) return;
    return guarded(async () => { await call("POST", `/api/owner/console/keys/${encodeURIComponent(b.dataset.id)}/revoke`); toast("Key revoked", "success"); await show("security"); });
  }
  if (act === "new-codes") return guarded(async () => { reveal = { codes: (await call("POST", "/api/owner/recovery-codes")).recovery_codes }; screenRecoveryCodes(); });
  if (act === "new-phone") return guarded(async () => {
    const r = await call("POST", "/api/owner/authenticator/start");
    shell(html`<div class="card card-pad" style="max-width:460px"><h2>Move to a new phone</h2><p class="muted small">Scan this with the authenticator app on your new phone, then enter the code it shows. Your old phone stops working.</p>
      <div class="owner-qr">${trusted(r.qr_svg)}</div><details class="small"><summary>Can't scan? Type this key</summary><p class="mono" style="word-break:break-all">${r.secret}</p></details>
      <form id="phone-form" style="display:grid;gap:8px;margin-top:10px"><input class="input mono" id="np-code" inputmode="numeric" maxlength="6" required aria-label="Code from the new phone"><button class="btn primary" type="submit">Use this phone</button></form></div>`);
    $("#phone-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      guarded(async () => { await call("POST", "/api/owner/authenticator/finish", { code: $("#np-code").value.trim() }); toast("Your new phone is set up", "success"); await show("security"); });
    });
  });
});

start();
