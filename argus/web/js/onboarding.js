// After signing up (with an email, Google or Microsoft): your details, then a plan for your workspace.
// Shown in the sign-in card, before the app. The server says what's still to do (/api/me → onboarding).
import { $, html, setHTML, trusted } from "./dom.js";

const COUNTRIES = "AD AE AF AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BN BO BR BS BT BW BY BZ CA CD CF CG CH CI CL CM CN CO CR CU CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FM FR GA GB GD GE GH GM GN GQ GR GT GW GY HK HN HR HT HU ID IE IL IN IQ IR IS IT JM JO JP KE KG KH KI KM KN KR KW KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MG MH MK ML MM MN MO MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NR NZ OM PA PE PG PH PK PL PR PS PT PW PY QA RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SY SZ TD TG TH TJ TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VN VU WS YE ZA ZM ZW".split(" ");
const FEATURES = { monitoring: "Monitoring and watches", branded_reports: "Branded reports", playbooks: "Playbooks", team: "A team: members and seats" };

let state = null; // { onboarding, done }

export function countryOptions(selected) {
  let names = null;
  try { names = new Intl.DisplayNames([navigator.language || "en"], { type: "region" }); } catch { /* old browser */ }
  const rows = COUNTRIES.map((c) => ({ c, name: names?.of(c) || c })).sort((a, b) => a.name.localeCompare(b.name));
  return html`<option value="">Choose…</option>${rows.map((r) => html`<option value="${r.c}" ${r.c === selected ? "selected" : ""}>${r.name}</option>`)}`;
}

const brand = html`<div class="brand"><svg fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-logo"/></svg></div>`;
const card = () => $("#account-card");
const input = (id, label, value = "", attrs = "", hint = "") => html`<div class="field"><label class="label" for="${id}">${label}${hint ? html` <span class="muted small">${hint}</span>` : ""}</label><input id="${id}" class="input" value="${value}" ${trusted(attrs)}></div>`;

async function call(method, path, body, workspace) {
  const headers = { "Content-Type": "application/json" };
  if (workspace) headers["X-Argus-Workspace"] = workspace;
  const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join("; ") : data.detail;
    throw new Error(detail || `Something went wrong (${res.status})`);
  }
  return data;
}

function show(content, focus) {
  setHTML(card(), html`${brand}${content}`);
  $("#account-signin").hidden = false;
  setTimeout(() => (focus ? $(focus) : card().querySelector("input, button"))?.focus(), 30);
}

function failed(err) {
  const box = $("#ob-error");
  if (box) box.textContent = err.message;
  card().querySelectorAll("button").forEach((b) => b.removeAttribute("disabled"));
}

// ---------------------------------------------------------------------------- your details
function details() {
  const o = state.onboarding;
  show(html`<h1>Your details</h1>
    <p class="muted small">${o.customer ? "Who you are, and who this account is for." : "How Argus should address you."}</p>
    <form novalidate id="ob-form">
      <div class="field-row">${input("ob-first", "First name", o.first_name, 'autocomplete="given-name" maxlength="80" required')}${input("ob-last", "Last name", o.last_name, 'autocomplete="family-name" maxlength="80"')}</div>
      ${input("ob-preferred", "Preferred name", o.preferred_name, 'autocomplete="nickname" maxlength="80"', "what Argus calls you (optional)")}
      ${o.customer ? html`<fieldset class="choice"><legend class="label">This account is for</legend>
        <label class="check"><input type="radio" name="ob-type" value="personal" checked> Me</label>
        <label class="check"><input type="radio" name="ob-type" value="business"> A business</label></fieldset>
        <div id="ob-business" hidden>
          ${input("ob-business-name", "Business name", "", 'autocomplete="organization" maxlength="200"')}
          ${input("ob-line1", "Address", "", 'autocomplete="address-line1" maxlength="200"')}
          ${input("ob-line2", "Address line 2", "", 'autocomplete="address-line2" maxlength="200"', "(optional)")}
          <div class="field-row">${input("ob-city", "Town or city", "", 'autocomplete="address-level2" maxlength="100"')}${input("ob-region", "County, state or region", "", 'autocomplete="address-level1" maxlength="100"', "(optional)")}</div>
          <div class="field-row">${input("ob-postcode", "Postcode or ZIP", "", 'autocomplete="postal-code" maxlength="20"')}
            <div class="field"><label class="label" for="ob-country">Country</label><select id="ob-country" class="input" autocomplete="country">${countryOptions("")}</select></div></div>
          ${input("ob-tax", "VAT or tax number", "", 'maxlength="64"', "(optional)")}
        </div>` : ""}
      <div class="error-text" id="ob-error" role="alert"></div>
      <button type="submit" class="btn primary wide">Continue</button>
    </form>`, "#ob-first");
  card().querySelectorAll("input[name=ob-type]").forEach((r) => r.addEventListener("change", () => { $("#ob-business").hidden = r.value !== "business" || !r.checked; }));
  $("#ob-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    card().querySelector("button[type=submit]").disabled = true;
    const business = card().querySelector("input[name=ob-type]:checked")?.value === "business";
    const v = (id) => ($(`#${id}`)?.value || "").trim();
    try {
      if (!v("ob-first")) throw new Error("Enter your first name.");
      const body = { first_name: v("ob-first"), last_name: v("ob-last"), preferred_name: v("ob-preferred"), account_type: business ? "business" : "personal" };
      if (business) {
        for (const [id, what] of [["ob-business-name", "the business name"], ["ob-line1", "the address"], ["ob-city", "the town or city"], ["ob-postcode", "the postcode"], ["ob-country", "the country"]]) {
          if (!v(id)) throw new Error(`Enter ${what}.`);
        }
        Object.assign(body, { business_name: v("ob-business-name"), tax_id: v("ob-tax"),
          address: { line1: v("ob-line1"), line2: v("ob-line2"), city: v("ob-city"), region: v("ob-region"), postcode: v("ob-postcode"), country: v("ob-country") } });
      }
      await call("POST", "/api/account/details", body);
      state.onboarding.details = false;
      await next();
    } catch (err) { failed(err); }
  });
}

// ---------------------------------------------------------------------------- choose a plan
export function money(price) {
  if (!price || price.amount == null) return "";
  const amount = price.amount / 100;
  try {
    return new Intl.NumberFormat(navigator.language || "en", { style: "currency", currency: price.currency || "USD", maximumFractionDigits: amount % 1 ? 2 : 0 }).format(amount);
  } catch { return `${amount} ${price.currency || ""}`; }
}

/** The plan cards (used here and in Settings → Plan and billing). */
/** How tax is shown next to a price: Stripe's prices say whether tax is added on top or included. */
export const taxNote = (price) => (price?.tax === "exclusive" ? " plus tax" : price?.tax === "inclusive" ? ", tax included" : "");

export function planCards(plan, current = null) {
  return html`<div class="plan-cards">${plan.plans.map((p) => html`<div class="plan-card ${current === p.plan ? "current" : ""}">
    <h2>${p.label}</h2>
    <div class="plan-price"><b>${money(p.price)}</b> <span class="muted small">a month${p.per_seat ? " per person" : ""}${taxNote(p.price)}</span></div>
    <ul class="small">${p.plan === "business" ? html`<li>Everything in Professional</li>` : html`<li>Investigations, cases, evidence and reports</li>`}
      ${p.features.map((f) => html`<li>${FEATURES[f] || f}</li>`)}<li>${p.monthly_credits.toLocaleString()} AI analyst credits a month${p.per_seat ? " per person" : ""}</li></ul>
    ${current === p.plan ? html`<span class="pill accent">Your plan</span>`
      : p.plan === "business" ? html`<div class="field-row seats"><label class="label" for="seats-${p.plan}">People</label><input id="seats-${p.plan}" class="input" type="number" min="2" max="100" value="2"></div><button type="button" class="btn ${current ? "" : "primary"} wide" data-plan="${p.plan}" ${p.on_sale ? "" : "disabled"}>Choose ${p.label}</button>`
      : html`<button type="button" class="btn wide" data-plan="${p.plan}" ${p.on_sale ? "" : "disabled"}>Choose ${p.label}</button>`}
  </div>`)}</div>
  ${plan.payments && plan.plans.some((p) => p.on_sale) ? "" : html`<p class="muted small">Paid plans aren't on sale on this server yet${plan.trial_available ? ": start with the free trial" : ""}.</p>`}`;
}

/** Wire the plan buttons: Stripe's payment page for the chosen plan. */
export function wirePlanButtons(root, workspace, onError) {
  root.querySelectorAll("button[data-plan]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      const seats = Number($(`#seats-${b.dataset.plan}`)?.value || 2);
      const r = await call("POST", "/api/plan/checkout", { plan: b.dataset.plan, seats }, workspace);
      if (r.url) { location.href = r.url; return; }
      window.dispatchEvent(new CustomEvent("argus:billing-updated", { detail: r })); // changed in place
    } catch (err) { b.disabled = false; onError(err); }
  }));
}

async function choosePlan() {
  const ws = state.onboarding.workspace_id;
  let plan;
  try { plan = await call("GET", "/api/plan", null, ws); } catch (err) { return finish(); }
  if (!plan.managed || plan.chosen) return finish();
  show(html`<h1>Choose a plan</h1>
    <p class="muted small">Change or cancel any time. Payments are handled by Stripe.</p>
    ${plan.trial_available ? html`<div class="trial-box"><div><b>Try everything free for ${plan.trial_days} days</b><div class="muted small">Every Professional feature. No card needed.</div></div><button type="button" class="btn primary" id="ob-trial">Start free trial</button></div>` : ""}
    ${planCards(plan)}
    <div class="error-text" id="ob-error" role="alert"></div>
    <p class="small muted signin-links"><a href="#" id="ob-later">Decide later</a></p>`);
  card().classList.add("wide-card");
  $("#ob-trial")?.addEventListener("click", async () => {
    $("#ob-trial").disabled = true;
    try {
      const r = await call("POST", "/api/plan/trial", null, ws);
      if (!r.started) throw new Error(r.detail);
      finish();
    } catch (err) { failed(err); }
  });
  wirePlanButtons(card(), ws, failed);
  $("#ob-later").addEventListener("click", (e) => { e.preventDefault(); finish(); });
}

function finish() {
  card().classList.remove("wide-card");
  $("#account-signin").hidden = true;
  const done = state.done;
  state = null;
  done();
}

async function next() {
  if (state.onboarding.details) return details();
  if (state.onboarding.plan) return choosePlan();
  return finish();
}

/** Resolves once the person has given their details (and chosen a plan, or chosen to decide later). */
export function runOnboarding(onboarding) {
  return new Promise((done) => {
    state = { onboarding: { ...onboarding }, done };
    next();
  });
}

export function needsOnboarding(me) {
  return Boolean(me?.onboarding && (me.onboarding.details || me.onboarding.plan));
}
