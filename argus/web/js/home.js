// The public home page: features, how it works, prices (from /api/pricing), Sign in / Get started.
import { icon, installSprite } from "./icons.js";
import { money } from "./onboarding.js";

installSprite();

const FEATURES = [
  ["graph", "One graph for everything", "Every person, company, domain, address and account Argus finds, linked and explorable. Search it with a query language, and save hunts that alert you."],
  ["person", "People and companies", "Company registers in about 140 countries, officers and filings, public profiles, mentions on the web, and which data breaches include an email."],
  ["domain", "Domains and infrastructure", "DNS, certificates, hosting, open ports and technologies, with Shodan, VirusTotal and Censys when you add their keys. Pivot on JARM, HASSH and favicon fingerprints."],
  ["shield", "Brand protection", "Watch certificate logs for lookalike domains, spot visual clones of your site, group them into campaigns and send takedown requests."],
  ["bell", "Monitoring and alerts", "Scheduled re-scans and watches tell you what changed, by email or to your security tools."],
  ["report", "Cases, evidence and reports", "Pin findings as evidence with source and time, fingerprinted so tampering shows. Export signed reports, STIX 2.1, TAXII feeds or a full evidence bundle."],
  ["sparkle", "An AI analyst", "A first draft of the dossier from what was found, which you check and edit, never a substitute for it."],
  ["eye", "Accountable by design", "Every investigation records its purpose. Roles, two-person approval, an audit log and data retention rules keep the work defensible."],
];

const FEATURE_PLANS = { monitoring: "Monitoring and watches", branded_reports: "Branded reports", playbooks: "Playbooks", team: "A team: members and seats" };

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

function features() {
  const grid = document.getElementById("feature-grid");
  for (const [ico, title, text] of FEATURES) {
    const badge = el("span", { class: "feature-icon" });
    badge.innerHTML = icon(ico); // internal constant names only
    grid.append(el("article", { class: "feature" }, badge, el("h3", {}, title), el("p", {}, text)));
  }
}

function pricing(info) {
  const cards = document.getElementById("pricing-cards");
  for (const p of info.plans) {
    const list = el("ul", { class: "small" });
    list.append(el("li", {}, p.plan === "business" ? "Everything in Professional" : "Investigations, cases, evidence and reports"));
    for (const f of p.features) list.append(el("li", {}, FEATURE_PLANS[f] || f));
    list.append(el("li", {}, `${p.monthly_credits.toLocaleString()} AI analyst credits a month${p.per_seat ? " per person" : ""}`));
    if (p.plan !== "business") list.append(el("li", {}, "One person"));
    else list.append(el("li", {}, "Add or remove people any time"));
    const price = el("div", { class: "plan-price" }, el("b", {}, money(p.price)), " ", el("span", { class: "muted small" }, `a month${p.per_seat ? " per person" : ""}${p.price?.tax === "exclusive" ? " plus tax" : p.price?.tax === "inclusive" ? ", tax included" : ""}`));
    const cta = el("a", { class: `btn wide ${p.plan === "professional" ? "primary" : ""}`, href: info.signup ? "/?signup=1" : "/?signin" }, info.signup ? `Start with ${p.label}` : "Sign in");
    const card = el("div", { class: `plan-card ${p.plan === "professional" ? "featured" : ""}` });
    if (p.plan === "professional") card.append(el("span", { class: "pill accent plan-tag" }, "Recommended"));
    card.append(el("h3", {}, p.label), price, list, cta);
    cards.append(card);
  }
  if (info.trial_days) {
    const trial = document.getElementById("pricing-trial");
    trial.append(el("div", {}, el("b", {}, `Try everything free for ${info.trial_days} days`), el("div", { class: "muted small" }, "Every Professional feature. No card needed.")));
    if (info.signup) trial.append(el("a", { class: "btn primary", href: "/?signup=1" }, "Start free trial"));
    trial.hidden = false;
  }
  for (const id of ["pricing", "nav-pricing", "faq-plans", "legal-refunds"]) document.getElementById(id).hidden = false;
}

async function load() {
  let info = null;
  try {
    const res = await fetch("/api/pricing");
    if (res.ok) info = await res.json();
  } catch { /* the page still works without it */ }
  if (!info) return;
  if (info.tagline) document.getElementById("tagline").textContent = info.tagline;
  if (!info.signup) { // invitation only: no "Get started"
    document.querySelectorAll("[data-signup]").forEach((a) => { a.href = "/?signin"; a.textContent = "Sign in"; });
    document.getElementById("final-note").textContent = "Accounts on this server are by invitation.";
  }
  const note = [];
  if (info.charging && info.trial_days && info.signup) note.push(`Free for ${info.trial_days} days, no card needed.`);
  if (info.providers?.length) note.push(`Continue with ${info.providers.map((p) => ({ google: "Google", microsoft: "Microsoft" })[p] || p).join(" or ")}, or your email.`);
  document.getElementById("hero-note").textContent = note.join(" ");
  if (info.charging && info.plans.length) pricing(info);
}

function theme() {
  const button = document.getElementById("theme-toggle");
  const label = () => { button.textContent = window.argusTheme.current() === "dark" ? "Light mode" : "Dark mode"; };
  button.addEventListener("click", () => { window.argusTheme.toggle(); label(); });
  label();
}

document.getElementById("year").textContent = String(new Date().getFullYear());
features();
theme();
load();
