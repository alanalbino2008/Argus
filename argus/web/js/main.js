// Argus web app entry point: sign-in, routing, top bar, shortcuts and cross-view actions.

import { activeWorkspace, api, authConfig, clearKey, download, enc, endSession, setActiveWorkspace, storeKey, whoAmI } from "./api.js";
import { $, $$, closeModal, closeTopModal, confirmDialog, html, on as onDom, openModal, setHTML, setupModals, toast, trusted } from "./dom.js";
import * as graph from "./graph.js";
import { icon, installSprite } from "./icons.js";
import { closeInvestigation, openInvestigation, startScan, stopScan } from "./live.js";
import { emit, isRunning, on, state } from "./state.js";
import { initGraphView } from "./views/graphview.js";
import { initHistory, refresh as refreshHistory } from "./views/history.js";
import { initModals, openDiff, openNewInvestigation, startTour } from "./views/modals.js";
import { initReports, openReport } from "./views/reports.js";
import { initGuide, markPathsReviewed, openGuide } from "./views/guide.js";
import { initRatings, refresh as refreshRatings } from "./views/ratings.js";
import { initSuppliers, refresh as refreshSuppliers } from "./views/suppliers.js";
import { initExposure, refresh as refreshExposure } from "./views/exposure.js";
import { initRansomware, refresh as refreshRansomware } from "./views/ransomware.js";
import { initRemediation, refresh as refreshRemediation } from "./views/remediation.js";
import { initExecutive, refresh as refreshExecutive } from "./views/executive.js";
import { initCompliance, refresh as refreshCompliance } from "./views/compliance.js";
import { initCases, refresh as refreshCases, showCase } from "./views/cases.js";
import { initInbox, updateInbox } from "./app/collab.js";
import { initReview, refreshReview } from "./app/review.js";
import { initMonitoring, refresh as refreshMonitoring } from "./views/monitoring.js";
import { initOverview } from "./views/overview.js";
import { initPaths } from "./views/paths.js";
import { initPeople, refresh as refreshPeople } from "./views/people.js";
import { initSettings, refresh as refreshSettings } from "./views/settings.js";
import { initBusiness, refreshBusiness } from "./views/business.js";
import { initVault, refreshVault } from "./vault.js";
import { SHORTCUT, initPalette, openPalette } from "./palette.js";
import { attachMenu } from "./menu.js";
import { hideAccountSignIn, startAccountSignIn } from "./signin.js";
import { needsOnboarding, runOnboarding } from "./onboarding.js";
import { openDialog as openCaseDialog } from "./views/cases.js";
import { t, translateTree } from "./app/i18n.js";

const VIEWS = ["executive", "cases", "review", "overview", "graph", "paths", "people", "monitoring", "suppliers", "exposure", "ransomware", "remediation", "compliance", "ratings", "history", "business", "settings"];
let currentView = null;
let pollTimer = null;
const VIEW_TITLES = {
  executive: t("Executive overview"), cases: t("Cases"), overview: t("Overview"), graph: t("Graph"), paths: t("Attack paths"),
  people: t("People"), history: t("History"), monitoring: t("Monitoring"), exposure: t("Exposure"), ransomware: t("Ransomware"),
  suppliers: t("Supplier risk"), remediation: t("Fixes"), review: t("Review"), compliance: t("Compliance"), ratings: t("Security ratings"),
  business: t("Business"), settings: t("Settings"),
};
const INVESTIGATION_VIEWS = new Set(["overview", "graph", "paths", "people"]);
const pageTitle = () => VIEW_TITLES[currentView] || "Argus";

/** The browser tab says where you are (and which investigation, on its views), so tabs and history differ. */
function updateTitle() {
  const target = state.investigation?.target;
  const parts = [pageTitle()];
  if (target && INVESTIGATION_VIEWS.has(currentView)) parts.unshift(target);
  document.title = `${parts.join(" · ")} · Argus`;
}

// ------------------------------------------------------------------ routing
function go(view) {
  if (location.hash !== `#/${view}`) location.hash = `#/${view}`;
  else route();
}

function route() {
  const view = VIEWS.find((v) => location.hash === `#/${v}`) || "overview";
  if (view === currentView) return;
  currentView = view;
  $$(".view").forEach((el) => el.classList.toggle("active", el.id === `view-${view}`));
  $$(".nav-item[data-view]").forEach((el) => {
    const here = el.dataset.view === view;
    el.classList.toggle("active", here);
    if (here) el.setAttribute("aria-current", "page");
    else el.removeAttribute("aria-current");
  });
  syncMoreButton();
  renderContext();
  if (view === "graph") setTimeout(graph.resizeCanvas, 50);
  if (view === "people") refreshPeople();
  if (view === "history") refreshHistory();
  if (view === "monitoring") refreshMonitoring();
  if (view === "settings") refreshSettings();
  if (view === "paths") markPathsReviewed();
  if (view === "ratings") refreshRatings();
  if (view === "suppliers") refreshSuppliers();
  if (view === "exposure") refreshExposure();
  if (view === "ransomware") refreshRansomware();
  if (view === "remediation") refreshRemediation();
  if (view === "review") refreshReview();
  if (view === "executive") refreshExecutive();
  if (view === "compliance") refreshCompliance();
  if (view === "cases") refreshCases();
  if (view === "business") refreshBusiness();
}

// ------------------------------------------------------------------ actions shared by views
const actions = {
  toast,
  async open(id, { view = "overview" } = {}) {
    await openInvestigation(id);
    go(view);
  },
  close() {
    closeInvestigation();
    go("overview");
  },
  newInvestigation: (opts) => openNewInvestigation(opts),
  guide: (target) => openGuide(actions, typeof target === "string" ? target : target?.target || ""),
  goMonitoring: () => go("monitoring"),
  async loadDemo() {
    try {
      const { investigation_id: id } = await api.post("/api/demo");
      toast("Demo loaded: a fictional company with a realistic attack surface", "success");
      emit("history-changed");
      emit("demo-loaded");
      await actions.open(id);
    } catch (err) {
      toast(err.status === 403 ? "Only administrators can load the demo" : err.message, "error");
    }
  },
  async startScan(body) {
    try {
      await startScan(body);
      go("graph");
    } catch (err) {
      toast(`Couldn't start: ${err.message}`, "error", 6000);
    }
  },
  showPath(path) {
    if (!path) return;
    go("graph");
    setTimeout(() => graph.highlightPath(path), 260);
    toast("Showing the attack path — press Esc to clear", "info", 2600);
  },
  openDiff: (inv, prev) => openDiff(inv, prev),
  compare: () => state.investigation && openDiff(state.investigation.id),
  watch: () => state.investigation && openNewInvestigation({ target: state.investigation.target, type: state.investigation.target_type, watch: true }),
  report: () => openReport(),
  goGraph: () => go("graph"),
  goPaths: () => go("paths"),
  goPeople: () => go("people"),
  goHistory: () => go("history"),
  exportStix: () => exportAs("stix", "stix.json"),
  exportNavigator: () => exportAs("navigator", "attack_layer.json"),
  exportCsv: () => exportAs("csv", "maltego.csv"),
  exportJson: () => exportAs("json", "graph.json"),
};

async function exportAs(kind, suffix) {
  const id = state.investigation?.id;
  if (!id) return;
  try {
    await download(`/api/investigation/${enc(id)}/export/${kind}`, `argus_${id}_${suffix}`);
  } catch (err) {
    toast(`Export failed: ${err.message}`, "error");
  }
}

// ------------------------------------------------------------------ top bar
function renderContext() {
  const inv = state.investigation;
  const status = $("#context-status");
  if (!inv || (!INVESTIGATION_VIEWS.has(currentView) && !isRunning())) {
    status.hidden = true;
    $("#context-title").textContent = pageTitle();
    $("#context-meta").textContent = "";
  } else {
    status.hidden = false;
    const cls = inv.status === "initializing" ? "running" : inv.status;
    status.className = `status ${cls}`;
    status.lastElementChild.textContent = { initializing: t("Starting"), running: t("Scanning"), completed: t("Complete"), failed: t("Failed"), cancelled: t("Stopped") }[inv.status] || inv.status;
    $("#context-title").textContent = inv.target || t("Loading…");
    $("#context-meta").textContent = t("{assets} assets · {links} connections", { assets: state.entities.size, links: state.relations.size });
  }
  updateTitle();
  const running = isRunning();
  $("#btn-stop").hidden = !running;
  $("#scan-progress").hidden = !running;
}

function renderBadges() {
  const alerts = $("#alerts-dot");
  alerts.textContent = state.alertsOpen;
  alerts.hidden = !state.alertsOpen;
  const urgent = state.paths ? state.paths.summary.by_severity.critical + state.paths.summary.by_severity.high : 0;
  const paths = $("#paths-dot");
  paths.textContent = urgent;
  paths.hidden = !urgent;
  renderMoreDot();
}

function syncMoreButton() {
  const current = $(".nav-item[data-view].active");
  $("#nav-more").classList.toggle("active", Boolean(current && !current.offsetParent));
  renderMoreDot();
}

// A count on a page that sits behind "More" (e.g. urgent attack paths) shows on "More" itself.
function renderMoreDot() {
  const more = $("#more-dot");
  if (!more) return;
  const behind = $$(".nav-item[data-view] .nav-dot").filter((d) => !d.hidden && !d.closest(".nav-item").offsetParent);
  const total = behind.reduce((n, d) => n + (Number(d.textContent) || 0), 0);
  more.textContent = total || "";
  more.hidden = !behind.length;
}

function renderThemeButton() {
  const dark = window.argusTheme.current() === "dark";
  setHTML($("#btn-theme"), trusted(icon(dark ? "sun" : "moon")));
}

// ------------------------------------------------------------------ "More" (every page, grouped, for phones)
function setupNavSheet() {
  const body = $("#nav-sheet-body");
  const build = () => {
    const groups = [{ label: "Summary", items: [] }];
    for (const el of $$(".nav > *")) {
      if (el.classList.contains("nav-group")) groups.push({ label: el.textContent.trim(), items: [] });
      else if (el.classList.contains("nav-spacer")) groups.push({ label: "Workspace", items: [] });
      else if (el.matches(".nav-item[data-view]") && !el.hidden) groups.at(-1).items.push(el);
    }
    const item = (el) => {
      const here = el.dataset.view === currentView;
      return html`<button type="button" class="nav-sheet-item ${here ? "active" : ""}" data-sheet-view="${el.dataset.view}" aria-current="${here ? "page" : "false"}">${trusted(el.querySelector("svg").outerHTML)}${VIEW_TITLES[el.dataset.view] || el.textContent.trim()}</button>`;
    };
    setHTML(body, html`${groups.filter((g) => g.items.length).map((g) => html`<div class="nav-sheet-group"><h3>${g.label}</h3><div class="nav-sheet-grid">${g.items.map(item)}</div></div>`)}`);
  };
  $("#nav-more").addEventListener("click", () => { build(); body.scrollTop = 0; openModal("nav-sheet"); });
  onDom(body, "click", "[data-sheet-view]", (_e, btn) => { closeModal("nav-sheet"); go(btn.dataset.sheetView); });
}

// ------------------------------------------------------------------ keyboard
function setupShortcuts() {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!closeTopModal()) graph.clearHighlight();
      return;
    }
    if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
      if (!signingIn()) { e.preventDefault(); openPalette(); }
      return;
    }
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);
    if (typing || e.metaKey || e.ctrlKey || e.altKey || signingIn() || $(".modal-root.open")) return;
    const map = { x: "executive", k: "cases", v: "review", o: "overview", g: "graph", p: "paths", u: "people", m: "monitoring", s: "suppliers", e: "exposure", a: "ransomware", w: "remediation", c: "compliance", r: "ratings", h: "history" };
    if (map[e.key]) go(map[e.key]);
    else if (e.key === "n") { e.preventDefault(); actions.newInvestigation(); }
    else if (e.key === "/") { e.preventDefault(); go("graph"); setTimeout(() => $("#graph-search").focus(), 120); }
    else if (e.key === "f") graph.fit();
    else if (e.key === "t") window.argusTheme.toggle();
    else if (e.key === "?") openModal("shortcuts-modal");
  });
}

// ------------------------------------------------------------------ auth & boot
const SSO_ERRORS = {
  expired: "That sign-in link expired or was already used. Please try again.",
  provider_denied: "Sign-in was cancelled or refused by your identity provider.",
  unverified_email: "Your provider did not confirm your email address, and this server can't email you a code to confirm it.",
  domain_not_allowed: "Your account's email domain is not allowed to use this Argus.",
  no_role: "Your account has no Argus role yet — ask an administrator to grant access.",
  disabled: "Your Argus account has been disabled by an administrator.",
  invalid_token: "The identity provider's response could not be verified. Please try again.",
  token_exchange_failed: "Sign-in could not be completed with the identity provider.",
  provider_unreachable: "The identity provider could not be reached. Try again shortly.",
  provider_misconfigured: "Single sign-on is misconfigured. Contact your administrator.",
  signup_closed: "There's no Argus account for that sign-in, and sign-up is by invitation on this server.",
  account_exists: "An Argus account already uses that email. Sign in with your password, then link this sign-in in Settings → Your account.",
  no_email: "That sign-in didn't share an email address, so no account could be found or made.",
  use_single_sign_on: "This account signs in with your organisation's single sign-on.",
  already_linked: "That sign-in is already linked to another Argus account.",
  one_per_provider: "Your account already has a sign-in from that provider. Remove it first to link a different one.",
  // SAML (1.244.0)
  bad_signature: "The identity provider's answer wasn't signed with its known certificate. Contact your administrator.",
  invalid_assertion: "The identity provider's answer didn't match this sign-in. Please try again; if it keeps happening, contact your administrator.",
  malformed: "The identity provider's answer couldn't be read. Please try again.",
  encrypted_assertion: "Single sign-on is misconfigured (encrypted assertions). Contact your administrator.",
  transient_nameid: "Single sign-on is misconfigured (the user id changes at every sign-in). Contact your administrator.",
};

// The fictional demo organisation stays until removed; say so wherever it shows, and offer to remove it.
async function refreshDemoBanner() {
  const demo = await api.get("/api/demo").catch(() => null);
  $("#demo-banner").hidden = !demo?.loaded;
  if (!demo?.loaded) return;
  $("#demo-target").textContent = demo.target;
  $("#demo-remove").hidden = state.workspace?.role !== "admin";
}

let statusTimer = null;
// 1.143.0: an incident the owner posted on the status page shows here until it's resolved (or hidden).
async function refreshStatusBanner() {
  const status = await fetch("/api/status", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const incident = status?.active?.[0];
  let hidden = "";
  try { hidden = sessionStorage.getItem("argus-status-hidden") || ""; } catch { /* private mode */ }
  const show = !!incident && hidden !== `${incident.id}:${incident.updates.length}`;
  $("#status-banner").hidden = !show;
  if (!show) return;
  const latest = incident.updates[incident.updates.length - 1];
  setHTML($("#status-banner-text"), html`<b>${incident.title}</b> ${latest.message}`);
  $("#status-banner-close").onclick = () => {
    try { sessionStorage.setItem("argus-status-hidden", `${incident.id}:${incident.updates.length}`); } catch { /* private mode */ }
    $("#status-banner").hidden = true;
  };
}

function showReadOnly(text) {
  $("#readonly-text").textContent = text;
  $("#readonly-banner").hidden = !text;
}

let charging = false;
let accountConfig = null; // set when the server signs people in with Argus accounts (no API key in the browser)

async function setupSignInOptions() {
  const config = await authConfig();
  charging = !!config.charging;
  if (config.accounts?.enabled) {
    accountConfig = config;
    return;
  }
  if (!config.sso?.enabled && !config.saml?.enabled) return;
  $("#signin-sso").hidden = false;
  $("#signin-key-hint").textContent = "For automation and break-glass access.";
  const returnTo = location.pathname + location.search.replace(/[?&]sso_error=[^&]*/, "") + location.hash;
  const back = `?return_to=${encodeURIComponent(returnTo || "/")}`;
  $("#signin-sso-link").hidden = !config.sso?.enabled;
  $("#signin-sso-name").textContent = `Continue with ${config.sso?.name || "single sign-on"}`;
  $("#signin-sso-link").href = `/auth/oidc/login${back}`;
  // 1.244.0: SAML, alongside OIDC or on its own
  $("#signin-saml-link").hidden = !config.saml?.enabled;
  $("#signin-saml-name").textContent = `Continue with ${config.saml?.name || "single sign-on"}`;
  $("#signin-saml-link").href = `/auth/saml/login${back}`;
}

function takeSsoError() {
  const url = new URL(location.href);
  const code = url.searchParams.get("sso_error");
  if (!code) return "";
  url.searchParams.delete("sso_error");
  history.replaceState(null, "", url);
  return SSO_ERRORS[code] || "Single sign-on failed. Please try again.";
}

let signInReady = null; // which sign-in this server uses, asked once; a 401 during start-up waits for it

function signingIn() {
  return !$("#signin").hidden || !$("#account-signin").hidden;
}

async function showSignIn(message = "") {
  signInReady ||= setupSignInOptions();
  await signInReady;
  if (accountConfig) {
    startAccountSignIn(accountConfig, signedIn, message);
    return;
  }
  $("#signin").hidden = false;
  $("#signin-error").textContent = message;
  const first = [$("#signin-sso-link"), $("#signin-saml-link")].find((a) => !$("#signin-sso").hidden && !a.hidden);
  setTimeout(() => (first || $("#signin-key")).focus(), 50);
}

function chooseWorkspace(me) {
  const list = me.workspaces || [];
  const stored = activeWorkspace();
  const pick = list.find((w) => w.id === stored) || list.find((w) => w.default) || list[0];
  setActiveWorkspace(pick ? pick.id : "");
  state.workspace = pick || null;
  const sw = $("#workspace-switch");
  sw.hidden = list.length < 2;
  setHTML($("#workspace-select"), html`${list.map((w) => html`<option value="${w.id}" ${pick && w.id === pick.id ? "selected" : ""}>${w.name}</option>`)}`);
}

async function switchWorkspace(id) {
  setActiveWorkspace(id);
  state.workspace = (state.me?.workspaces || []).find((w) => w.id === id) || null;
  closeInvestigation(); // an investigation belongs to exactly one workspace
  emit("history-changed");
  emit("workspace", state.workspace);
  refreshMonitoring();
  go("overview");
  toast(`Switched to ${state.workspace?.name || "workspace"}`, "success", 2200);
}

// An account finished signing in (password or single sign-on, then the authenticator): into the app.
async function signedIn() {
  let me = await whoAmI();
  if (!me) return showSignIn("Signing in didn't finish. Please try again.");
  if (needsOnboarding(me)) {
    await runOnboarding(me.onboarding); // your details, then a plan
    me = (await whoAmI()) || me;
  }
  hideAccountSignIn();
  if (sessionStorage.getItem("argus.recoveryUsed")) {
    sessionStorage.removeItem("argus.recoveryUsed");
    toast("You signed in with a recovery code. Make new ones in Settings → Your account if you're running low.", "info", 9000);
  }
  await enterApp(me);
}

let inboxReady = false;

async function enterApp(me) {
  state.me = me;
  const linkedWs = new URLSearchParams(location.search).get("ws"); // links in notifications name their workspace
  if (linkedWs && (me.workspaces || []).some((w) => w.id === linkedWs)) setActiveWorkspace(linkedWs);
  chooseWorkspace(me);
  emit("onboarding-changed"); // signed in: load this workspace's getting-started progress
  if (!inboxReady) { // 1.235.0: mentions and replies
    inboxReady = true;
    initInbox($("#btn-inbox"), $("#inbox-count"), $("#inbox-panel"), (id) => { go("cases"); showCase(id); });
    on("workspace", () => updateInbox());
  } else updateInbox();
  $("#signin").hidden = true;
  $(".nav-item[data-view=\"business\"]").hidden = !(charging && me.platform_admin);
  const shown = me.display_name || me.name;
  $("#user-name").textContent = shown;
  $("#btn-user").setAttribute("aria-label", `Account for ${shown}`);
  $("#user-initial").textContent = (shown || "?").trim().charAt(0).toUpperCase();
  await refreshVault();
  $("#btn-user").title = `Signed in as ${me.name} (${me.role})`;
  refreshDemoBanner();
  refreshStatusBanner();
  statusTimer ??= setInterval(refreshStatusBanner, 120000);
  refreshMonitoring();
  clearInterval(pollTimer);
  pollTimer = setInterval(refreshMonitoring, 60000);
  const deepLink = new URLSearchParams(location.search).get("inv");
  if (deepLink && state.investigation?.id !== deepLink) await openInvestigation(deepLink);
  route();
  startTour();
}

function setupAuth() {
  $("#signin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const key = $("#signin-key").value.trim();
    const me = key ? await whoAmI(key) : null;
    if (!me) {
      $("#signin-error").textContent = "That key wasn't accepted. Check it and try again.";
      return;
    }
    storeKey(key);
    $("#signin-key").value = "";
    await enterApp(me);
  });
  attachMenu($("#btn-user"), () => [
    { header: state.me?.display_name || state.me?.name || "Signed in", sub: [state.me?.name !== state.me?.display_name ? state.me?.name : "", state.workspace?.role || state.me?.role].filter(Boolean).join(" · ") },
    { label: "Settings", icon: "settings", run: () => go("settings") },
    { label: "Owner console", icon: "shield", hint: "Your server's owner settings", hidden: !state.me?.platform_admin, run: openOwnerConsole },
    { label: "Keyboard shortcuts", icon: "keyboard", kbd: "?", run: () => openModal("shortcuts-modal") },
    { separator: true },
    { label: "Sign out", icon: "logout", run: signOut },
  ], { label: "Your account" });
  async function openOwnerConsole() {
    try {
      const { url } = await api.post("/api/owner-gate");
      location.href = url;
    } catch (err) {
      toast(err.message || "The owner console could not be opened", "error");
    }
  }
  async function signOut() {
    const viaSession = state.me?.auth === "session";
    state.me = null;
    clearKey();
    clearInterval(pollTimer);
    closeInvestigation();
    if (viaSession) {
      const providerSignOut = await endSession();
      if (providerSignOut) {
        location.href = providerSignOut; // single logout at the identity provider
        return;
      }
    }
    showSignIn("You've been signed out.");
  }
  window.addEventListener("argus:read-only", (e) => showReadOnly(e.detail));
  window.addEventListener("argus:auth-required", () => {
    // Only someone who was signed in can have their session end. Before that (the page still loading, or
    // the sign-in screen already up), background requests answered 401 are expected: say nothing.
    if (!state.me) return;
    state.me = null;
    clearKey();
    clearInterval(pollTimer);
    showSignIn("Your session ended or the key was revoked. Please sign in again.");
  });
}

async function boot() {
  translateTree(document.body); // the page's fixed words, in the analyst's language (1.239.0)
  installSprite();
  setupModals();
  setupAuth();
  initVault();
  setupShortcuts();
  setupNavSheet();
  $("#skip-navigation").addEventListener("click", () => $(".main").focus());
  $("#palette-shortcut").textContent = SHORTCUT;
  $("[data-open-palette]").setAttribute("aria-label", `${t("Search…")} ${SHORTCUT}. ${t("Search pages, investigations and cases")}`);
  initPalette({
    go, actions, titles: VIEW_TITLES, showCase,
    hints: { executive: "X", cases: "K", review: "V", overview: "O", graph: "G", paths: "P", people: "U", monitoring: "M", suppliers: "S",
             exposure: "E", ransomware: "A", remediation: "W", compliance: "C", ratings: "R", history: "H" },
    canEdit: () => ["analyst", "admin"].includes(state.workspace?.role),
  });
  initModals(actions);
  initGuide(actions);
  initReports();
  initGraphView(actions);
  initOverview($("#view-overview"), actions);
  initPaths($("#view-paths"), actions);
  initPeople($("#view-people"), actions);
  initMonitoring($("#view-monitoring"), actions);
  initHistory($("#view-history"), actions);
  initRatings($("#view-ratings"), actions);
  initSuppliers($("#view-suppliers"), actions);
  initExposure($("#view-exposure"));
  initRansomware($("#view-ransomware"));
  initRemediation($("#view-remediation"));
  initReview($("#view-review"), (id) => { go("cases"); showCase(id); });
  initExecutive($("#view-executive"));
  initCompliance($("#view-compliance"));
  initCases($("#view-cases"), actions);
  initSettings($("#view-settings"));
  initBusiness($("#view-business"));

  $$(".nav-item[data-view]").forEach((el) => el.addEventListener("click", () => go(el.dataset.view)));
  matchMedia("(max-width: 760px)").addEventListener("change", syncMoreButton);
  const editor = () => ["analyst", "admin"].includes(state.workspace?.role);
  const openForm = (formId) => {
    const form = document.getElementById(formId);
    form.reset();
    const error = form.querySelector(".error-text");
    if (error) error.textContent = "";
    openModal(form.closest(".modal-root").id);
  };
  attachMenu($("#btn-new"), () => editor() ? [
    { label: "Investigate a domain or IP", hint: "Map an organisation's attack surface", icon: "domain", kbd: "N", run: () => actions.newInvestigation() },
    { label: "Investigate a person", hint: "From a name, username, email, phone or profile link", icon: "person", run: () => openForm("investigate-form") },
    { label: "New case", hint: "An empty case to collect evidence in", icon: "report", run: async () => { go("cases"); await openCaseDialog("new-case"); } },
    { separator: true },
    { label: "Watch a term on the dark web", hint: "A brand, codename, email or username", icon: "eye", run: () => openForm("selector-form") },
    { label: "Watch a domain for exposure", hint: "Breaches, infostealers, ransomware leak sites", icon: "shield", run: () => openForm("exposure-form") },
  ] : [{ header: "You can view, not create", sub: "Ask an admin for the analyst role" }], { label: "New" });
  $("#workspace-select").addEventListener("change", (e) => switchWorkspace(e.target.value));
  on("workspaces-changed", async () => { const me = await whoAmI(); if (me) { state.me = me; chooseWorkspace(me); } });
  $("#btn-stop").addEventListener("click", stopScan);
  $("#demo-remove").addEventListener("click", async () => {
    if (!(await confirmDialog({ title: "Remove the demo data?", message: "The fictional organisation and its made-up findings are removed from this workspace. Your own investigations, cases and watches are not touched.", confirm: "Remove demo data", danger: true }))) return;
    try {
      await api.del("/api/demo");
      toast("Demo data removed", "success");
      if (state.investigation?.id?.startsWith("inv_demo")) closeInvestigation();
      await refreshDemoBanner();
      emit("onboarding-changed");
      route();
    } catch (err) { toast(err.message, "error"); }
  });
  on("demo-loaded", refreshDemoBanner);
  $("#btn-theme").addEventListener("click", () => window.argusTheme.toggle());
  $("#btn-shortcuts").addEventListener("click", () => openModal("shortcuts-modal"));
  window.addEventListener("hashchange", route);
  document.addEventListener("argus:theme", renderThemeButton);

  ["investigation", "graph", "reset", "progress"].forEach((e) => on(e, renderContext));
  ["paths", "alerts", "reset"].forEach((e) => on(e, renderBadges));
  on("monitors-changed", refreshMonitoring);
  renderThemeButton();
  renderContext();

  const ssoError = takeSsoError();
  signInReady ||= setupSignInOptions();
  await signInReady;
  let me = await whoAmI();
  if (me && needsOnboarding(me) && !new URLSearchParams(location.search).has("billing")) {
    await runOnboarding(me.onboarding);
    me = (await whoAmI()) || me;
  }
  if (me) {
    await enterApp(me);
    await billingReturn();
    linkReturn(ssoError);
  } else showSignIn(ssoError);
}

// Back from linking Google or Microsoft in Settings → Your account.
function linkReturn(ssoError) {
  const url = new URL(location.href);
  const linked = url.searchParams.get("linked");
  if (linked) {
    url.searchParams.delete("linked");
    history.replaceState(null, "", url);
    toast(`${linked === "microsoft" ? "Microsoft" : "Google"} is linked: you can sign in with it (and your authenticator app)`, "success", 7000);
  } else if (ssoError) toast(ssoError, "error", 9000);
}

// Back from Stripe's payment page: check the subscription straight away and show the result.
async function billingReturn() {
  const params = new URLSearchParams(location.search);
  const outcome = params.get("billing");
  if (!outcome) return;
  const workspacePlan = params.has("plan");
  history.replaceState(null, "", location.pathname + "#/settings");
  route();
  if (outcome !== "done") return toast("Payment cancelled: nothing was charged", "info", 5000);
  if (!workspacePlan) return;
  toast("Thank you: your payment is being confirmed. Your plan shows below in a moment.", "success", 7000);
  for (const wait of [2000, 4000, 8000]) { // Stripe tells Argus within seconds
    await new Promise((r) => setTimeout(r, wait));
    window.dispatchEvent(new CustomEvent("argus:billing-updated"));
  }
}

boot();
