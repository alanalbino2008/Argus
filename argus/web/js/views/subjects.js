// The People tab of a case: everything already known about a person, one search from all of it,
// and the accounts, addresses and records found, scored against what is known, to confirm or reject.

/* global cytoscape */
import { api, enc, request } from "../api.js";
import { ico } from "../components.js";
import { $, confirmDialog, dmy, formatDate, html, on, setHTML, timeAgo, toast } from "../dom.js";
import { state } from "../state.js";
import { challengePill, hypothesesPill, openChallenge, openDocumentReader, openGrading, openHypotheses, openClientEvidence, openExports, openLeads, openNextChecks, openReview, reviewPill } from "./research.js";

const canEdit = () => ["analyst", "admin"].includes(state.workspace?.role);
const safeUrl = (u) => /^https?:\/\//.test(u || "");
const VERDICT = { likely: ["ok", "Likely theirs"], possible: ["accent", "Possible"], weak: ["", "Weak"], unlikely: ["warn", "Probably not"] };
const STEP = { pending: ["", "Waiting"], running: ["accent", "Searching"], done: ["ok", "Done"], skipped: ["", "Skipped"], failed: ["warn", "Failed"] };
const RUN = { running: "accent", completed: "ok", failed: "warn", cancelled: "", interrupted: "warn" };
const KIND = { name: "Name", username: "Username", email: "Email", phone: "Phone", website: "Website", profile: "Account", record: "Record", page: "Page" };
const LISTS = [["names", "Full names", "Jane Doe, J. Doe"], ["usernames", "Usernames", "jdoe, jane_d"], ["emails", "Email addresses", "jane@example.org"],
  ["phones", "Phone numbers (with country code)", "+44 7700 900123"], ["profiles", "Links to their accounts", "https://github.com/jdoe"], ["websites", "Websites", "janedoe.dev"],
  ["wallets", "Cryptocurrency addresses (Bitcoin, Ethereum and others)", "bc1q…, 0x…"],
  ["schools", "Schools and universities (used to score what is found, not searched)", "University of Leeds"], ["past_employers", "Past employers (used to score what is found, not searched)", "Acme Ltd"]];
const VIA = { rules: "Found by Argus", claude: "Read by Claude", confirm: "On confirming", auto: "Added automatically", export: "Their data export", evidence: "Client evidence", guess: "Likely username" };
let el = null;
let caseRef = null;
let people = [];
let current = null; // the subject shown in full
let editing = false;
let filter = "open";
let timer = null;
let onChanged = () => {};
let timelineOpen = false;

const base = () => `/api/cases/${enc(caseRef.id)}/subjects`;

export async function renderSubjects(target, caseObj) {
  el = target;
  caseRef = caseObj;
  el.dataset.mode = "subjects";
  people = await api.get(base());
  if (current && !people.some((p) => p.id === current.id)) current = null;
  if (!current && people.length) current = await api.get(`${base()}/${enc(people[0].id)}`);
  editing = !people.length;
  draw();
  poll();
}

function poll() {
  clearTimeout(timer);
  if (current?.status !== "running") return;
  timer = setTimeout(async () => {
    if (!el?.isConnected || el.dataset.mode !== "subjects") return;
    try {
      current = await api.get(`${base()}/${enc(current.id)}`);
      people = await api.get(base());
      draw();
      if (current.status !== "running") onChanged({ quiet: true });
    } catch { /* try again next time */ }
    poll();
  }, 2500);
}

const BASES = [["", "None: don't use commercial people data"], ["fraud", "Preventing or detecting fraud"],
  ["legal_claim", "Establishing, exercising or defending a legal claim"], ["due_diligence", "Regulated due diligence (KYC, anti-money laundering)"],
  ["debt_recovery", "Tracing a debtor"], ["safeguarding", "Safeguarding or protecting someone from harm"], ["consent", "The person has consented"]];

function knownForm(s) {
  const k = s?.known || {};
  return html`<form id="sj-form" class="form-stack" style="max-width:640px">
    <label class="label" for="sj-name">How this person is referred to in the case</label>
    <input class="input" id="sj-name" required maxlength="300" value="${s?.name || ""}" placeholder="e.g. Jane Doe, or Suspect A" autocomplete="off">
    ${LISTS.map(([key, label, hint]) => html`<label class="label" for="sj-${key}" style="margin-bottom:-8px">${label} <span class="muted">(one per line)</span></label>
      <textarea class="input" id="sj-${key}" rows="2" placeholder="${hint}" autocomplete="off">${(k[key] || []).join("\n")}</textarea>`)}
    <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px">
      <div class="field"><label class="label" for="sj-city">Town or city</label><input class="input" id="sj-city" maxlength="200" value="${k.city || ""}"></div>
      <div class="field"><label class="label" for="sj-employer">Employer</label><input class="input" id="sj-employer" maxlength="200" value="${k.employer || ""}"></div>
      <div class="field"><label class="label" for="sj-born">Year of birth</label><input class="input" id="sj-born" inputmode="numeric" maxlength="4" value="${k.birth_year || ""}" placeholder="Only used to rule matches out"></div>
      <div class="field"><label class="label" for="sj-tz">Usual time zone</label><input class="input" id="sj-tz" maxlength="6" value="${k.utc_offset || ""}" placeholder="UTC offset, e.g. +01:00"></div>
    </div>
    <div class="field"><label class="label" for="sj-basis">Lawful basis for commercial people data</label>
      <select class="select" id="sj-basis" aria-describedby="sj-basis-help">${BASES.map(([v, t]) => html`<option value="${v}" ${(k.people_data_basis || "") === v ? "selected" : ""}>${t}</option>`)}</select>
      <div class="small muted" id="sj-basis-help">Data brokers (People Data Labs, if your administrator has set it up) are only asked about this person when you record why. Your choice is recorded in the audit log.</div></div>
    ${s ? "" : html`<label class="check-row"><input type="checkbox" id="sj-confirm" required><span>There is a legitimate purpose for researching this person (the case's: ${caseRef.purpose}). They are not a child.</span></label>`}
    <p class="error-text" id="sj-error"></p>
    <div><button class="btn primary" type="submit">${s ? "Save known details" : html`${ico("plus")}Add person`}</button>
      ${s ? html` <button class="btn ghost" type="button" data-sj="cancel-edit">Cancel</button>` : people.length ? html` <button class="btn ghost" type="button" data-sj="cancel-edit">Cancel</button>` : ""}</div>
  </form>`;
}

function readForm() {
  const lines = (id) => $(`#sj-${id}`).value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean);
  const born = $("#sj-born").value.trim();
  return { name: $("#sj-name").value.trim(),
    known: { ...Object.fromEntries(LISTS.map(([key]) => [key, lines(key)])), city: $("#sj-city").value.trim(),
      employer: $("#sj-employer").value.trim(), birth_year: born ? Number(born) : null,
      utc_offset: $("#sj-tz").value.trim() || null, people_data_basis: $("#sj-basis").value || null } };
}

const CHIP = { names: ["person", "Name"], usernames: ["username", "Username"], emails: ["email", "Email"], phones: ["phone", "Phone"],
  profiles: ["url", "Account"], websites: ["domain", "Website"], schools: ["organization", "School"], past_employers: ["organization", "Past employer"],
  city: ["location", "Town"], employer: ["organization", "Employer"], born: ["history", "Born"], "time zone": ["history", "Time zone"] };
const SITE_NAMES = { "x.com": "X", "twitter.com": "X", "linkedin.com": "LinkedIn", "instagram.com": "Instagram", "threads.net": "Threads",
  "facebook.com": "Facebook", "github.com": "GitHub", "tiktok.com": "TikTok", "youtube.com": "YouTube", "reddit.com": "Reddit", "t.me": "Telegram" };

/** "https://www.linkedin.com/in/jdoe/" -> ["LinkedIn", "jdoe"]: shorter to read than the address. */
export function accountName(url) {
  try {
    const u = new URL(url);
    const host = u.hostname.replace(/^(www|m|uk|[a-z]{2})\./, "");
    const site = SITE_NAMES[host] || host;
    const path = u.pathname.split("/").filter(Boolean).filter((p) => !["in", "company", "user", "u", "channel"].includes(p));
    return [site, (path[0] || "").replace(/^@/, "") || host];
  } catch { return ["", url]; }
}

function knownSummary(s) {
  const k = s.known;
  const chips = [...LISTS.flatMap(([key]) => (k[key] || []).map((v) => [key, v])),
    ...(k.city ? [["city", k.city]] : []), ...(k.employer ? [["employer", k.employer]] : []), ...(k.birth_year ? [["born", String(k.birth_year)]] : []), ...(k.utc_offset ? [["time zone", `UTC${k.utc_offset}`]] : []),
    ...(k.people_data_basis ? [["people data basis", (BASES.find(([v]) => v === k.people_data_basis) || [, k.people_data_basis])[1]]] : [])];
  const chip = ([key, v]) => {
    const [icon, label] = CHIP[key] || ["generic", key];
    if ((key === "profiles" || key === "websites") && safeUrl(v)) {
      const [site, handle] = accountName(v);
      return html`<a class="known-chip" href="${v}" target="_blank" rel="noopener noreferrer" title="${v}">${ico(icon)}<em>${site || label}</em><span>${handle}</span></a>`;
    }
    return html`<span class="known-chip" title="${label}">${ico(icon)}<em>${label}</em><span>${v}</span></span>`;
  };
  return html`<div class="known-chips">${chips.length ? chips.map(chip) : html`<span class="muted small">Nothing known yet.</span>`}
    ${k.photo_hash ? html`<span class="known-chip ok" title="Only a fingerprint of the photo is kept, to recognise the same picture on a profile">${ico("eye")}<span>Photo</span></span>` : ""}</div>`;
}

function runView(run) {
  if (!run) return "";
  const done = run.steps.filter((s) => !["pending", "running"].includes(s.status)).length;
  return html`<details class="fold ${run.status === "completed" ? "tone-ok" : run.status === "running" ? "" : "tone-warn"}" ${run.status === "running" ? "open" : ""}><summary>${ico(run.status === "running" ? "search" : "check")}
      <span class="fold-text"><b>${run.reason === "watch" ? "Weekly watch" : "Last search"}: ${run.new} new</b>
      <small>${run.by} · ${timeAgo(run.started_at)} · route: ${run.route}${run.passive_only ? " · passive only (anonymous case)" : ""}</small></span>
      <span class="pill ${RUN[run.status] || ""}">${run.status === "running" ? `Searching ${done}/${run.steps.length}…` : run.status}</span></summary><div>
    ${run.status === "interrupted" ? html`<p class="error-text">The server stopped while this ran. Search again to finish.</p>` : ""}
    ${run.error ? html`<p class="error-text">${run.error}</p>` : ""}
    <div class="list">${run.steps.map((st) => { const [cls, label] = STEP[st.status] || ["", st.status];
      return html`<div class="list-row"><div class="list-main"><div class="list-title">${KIND[st.kind] || st.kind}: ${st.value}</div>
        <div class="list-sub">${st.round > 1 ? `Round ${st.round}, ` : ""}${st.origin}${st.detail ? ` · ${st.detail}` : ""}</div></div><span class="pill ${cls}">${label}</span></div>`; })}</div>
  </div></details>`;
}

const ENGINE_NAMES = { brave: "Brave", google: "Google", bing: "Bing", duckduckgo: "DuckDuckGo", yandex: "Yandex", tineye: "TinEye",
  "google lens": "Google Lens", "yandex images": "Yandex Images", "brave news": "Brave News", "google news": "Google News" };

/** What the facts add to a candidate: where it came from, archived copies, a breach's details. */
function candidateNotes(c) {
  const f = c.facts || {};
  const notes = [];
  if (f.similar_picture) notes.push(html`<span class="why conflict">${ico("alert")}Only a similar picture: may be someone else</span>`);
  if (f.mention_kind === "news") notes.push(html`<span class="why">${ico("report")}News article</span>`);
  if (f.mention_kind === "paste site") notes.push(html`<span class="why">${ico("alert")}Paste that listed the address</span>`);
  if (f.mention_kind === "professional register") notes.push(html`<span class="why">${ico("check")}On a professional register</span>`);
  if (f.record === "Domain registration") notes.push(html`<span class="why">${ico("domain")}${f.registered?.found_by === "email" ? "Registered with a known email address" : "Registered in the same name: may be someone else"}${f.registrar ? ` · ${f.registrar}` : ""}</span>`);
  if (f.archive?.archive_url && safeUrl(f.archive.archive_url)) notes.push(html`<a class="why" href="${f.archive.archive_url}" target="_blank" rel="noopener noreferrer">${ico("history")}Archived ${f.archive.first_archived === f.archive.last_archived ? f.archive.last_archived : `${f.archive.first_archived} to ${f.archive.last_archived}`}${f.archive.versions > 1 ? ` (${f.archive.versions} versions)` : ""}</a>`);
  if (f.activity?.hours_utc) notes.push(html`<span class="why">${ico("history")}Posts most at ${(f.activity.busiest_utc || []).map(hh).join(", ")} UTC; quiet ${hh(f.activity.quiet_utc[0])} to ${hh(f.activity.quiet_utc[1])} (${f.activity.posts} posts)</span>`);
  if (f.engines?.length) notes.push(html`<span class="why">${ico("search")}Found by ${f.engines.map((e) => ENGINE_NAMES[e] || e).join(", ")}</span>`);
  const about = ["Data breach", "Domain registration", "US NPI Registry"].includes(f.record) || f.mention_kind ? f.bio : "";
  return notes.length || about ? html`${about ? html`<div class="cand-sub">${String(about).slice(0, 300)}</div>` : ""}${notes.length ? html`<div class="cand-why">${notes}</div>` : ""}` : "";
}

const RECHECK = { unchanged: "ok", changed: "warn", missing: "warn", gone: "critical", unknown: "" };

function recheckPill(r) {
  if (!r?.state || r.state === "unchanged" && !(r.history || []).length) return r?.state === "unchanged" ? html`<span class="pill ok" title="Re-checked ${dmy(r.at)}">Still the same</span>` : "";
  const last = (r.history || []).at(-1);
  const what = (r.changes || []).map((x) => x.text).join("; ") || (last?.changes || []).join("; ") || r.detail || "";
  return html`<span class="pill ${RECHECK[r.state] || ""}" title="Re-checked ${dmy(r.at)}${what ? `: ${what}` : ""}">${r.label}</span>`;
}

function recheckNote(c) {
  const r = c.recheck;
  if (!r || r.state === "unchanged" && !(r.changes || []).length) return "";
  const what = (r.changes || []).map((x) => x.text).join("; ");
  return html`<div class="cand-sub ${r.state === "gone" ? "error-text" : ""}">${ico("history")}Re-checked ${dmy(r.at)}: ${r.label.toLowerCase()}${what ? `: ${what}` : ""}${r.state === "gone" ? (c.capture?.status === "done" ? ". The preserved copy is what remains." : ". It was never preserved: nothing in the case shows what it said.") : r.detail ? `. ${r.detail}` : "."}</div>`;
}

const STRENGTH = { decisive: "decisive", strong: "strong", moderate: "moderate", weak: "weak" };

// Scoring v2 (1.223.0): each reason with how strongly it counts, and what would change the verdict.
function explainBlock(c) {
  const x = c.explain;
  const drivers = (x.drivers || []).map((d) => html`<span class="why ${d.against ? "conflict" : "agree"}" title="${d.against ? "Against" : "For"}: odds ×${d.factor}">${ico(d.against ? "alert" : "check")}${d.reason} <small>(${STRENGTH[d.strength] || d.strength}${d.against ? ", against" : ""}${d.note ? `: ${d.note}` : ""})</small></span>`);
  const once = (x.counted_once || []).map((r) => html`<span class="why" title="Says the same as a stronger reason, so it counts once">${ico("check")}${r} <small>(counted once)</small></span>`);
  const caveats = (c.caveats || []).map((a) => html`<span class="why">${ico("history")}${a}</span>`);
  const flips = x.flips || [];
  const next = flips.length ? (c.verdict === "likely"
    ? `Would drop to ${flips[0].verdict} (${flips[0].score}) with ${flips.map((f) => f.label).join(", or ")}.`
    : `Would be likely (${flips[0].score}+) with ${flips.map((f) => f.label).join(", or ")}.`) : "";
  return html`<div class="cand-why">${drivers}${once}${caveats}</div>
    <div class="cand-sub">${Math.round((c.probability ?? 0) * 100)}% likely theirs, from ${Math.round(x.prior * 100)}% for how it was found (${x.grade})${x.record_weight ? `; a record this old counts its town, employer and phone at ${x.record_weight * 100}%` : ""}.${x.calibration ? ` Weights adjusted to this workspace's ${x.calibration.decisions} decisions.` : ""}${next ? ` ${next}` : ""}</div>`;
}

function candidateRow(c) {
  const [, label] = VERDICT[c.verdict] || ["", c.verdict];
  const decided = c.status !== "open";
  const shownAs = decided ? (c.status === "confirmed" ? "Theirs" : "Not theirs") : label;
  // Whoever marked it theirs can't review it: they can only see where the review stands.
  const toReview = canEdit() && ["pending", "disputed"].includes(c.review?.state) && c.decided_by !== state.me?.name;
  return html`<div class="cand ${c.status}">
    <div class="score ${c.verdict || ""}" style="--v:${Math.max(0, Math.min(100, c.score ?? 0))}" role="img" aria-label="Score ${c.score ?? 0} out of 100: ${shownAs}"><span>${c.score ?? "–"}</span></div>
    <div style="min-width:0">
      <div class="cand-title">${c.label}<span class="pill ${decided ? (c.status === "confirmed" ? "ok" : "") : (VERDICT[c.verdict] || [""])[0]}">${shownAs}</span>${c.status !== "rejected" ? challengePill(c.challenge) : ""}${hypothesesPill(c.hypotheses?.last)}${c.status === "confirmed" ? reviewPill(c.review) : ""}${c.status === "confirmed" ? recheckPill(c.recheck) : ""}</div>
      <div class="cand-sub">${c.platform ? `${c.platform} · ` : ""}${KIND[c.kind] || c.kind} · ${c.grade} · found from ${(c.found_from || []).map((f) => f.value).join(", ")}</div>
      ${c.explain ? explainBlock(c) : c.agree?.length || c.conflict?.length || c.caveats?.length ? html`<div class="cand-why">${(c.agree || []).map((a) => html`<span class="why agree">${ico("check")}${a}</span>`)}${(c.conflict || []).map((a) => html`<span class="why conflict">${ico("alert")}${a}</span>`)}${(c.caveats || []).map((a) => html`<span class="why">${ico("history")}${a}</span>`)}</div>` : ""}
      ${(c.contact_evidence || []).map((e) => html`<div class="cand-sub">${e.field.replace("_", " ")}: <q>${e.quote}</q></div>`)}
      ${candidateNotes(c)}
      ${c.status === "confirmed" ? recheckNote(c) : ""}
      ${c.observations?.length ? html`<details><summary>Source observations (${c.observations.length})</summary>
        ${c.observations.map((o) => html`<div class="note"><b>${o.collector || "Unknown collector"}</b>
          · ${o.observed_at ? formatDate(o.observed_at) : "Date unrecorded"}
          ${safeUrl(o.url) ? html`<a href="${o.url}" target="_blank" rel="noopener noreferrer">Source</a>` : ""}
          ${Object.entries(o.facts).map(([field, value]) => html`<div>${field.replace("_", " ")}: ${value}</div>`)}
        </div>`)}
        ${c.observations_truncated ? html`<p>Showing the first observation and the latest changes.</p>` : ""}
      </details>` : ""}
      ${c.note ? (["pending", "disputed"].includes(c.review?.state) ? html`<div class="cand-sub muted">The note is shown once the review is settled, so the reviewer judges the evidence first.</div>` : html`<div class="cand-sub">Note: ${c.note}</div>`) : ""}
      ${c.capture ? html`<div class="small ${c.capture.status === "failed" ? "error-text" : "muted"}">${ico("shield")}${{ capturing: "Preserving the page as evidence…", done: "Page preserved as evidence (fingerprinted, in the case)", failed: `Page not preserved: ${c.capture.detail || "error"}` }[c.capture.status] || ""}</div>` : ""}
      ${c.read ? html`<div class="cand-sub">Read by Claude ${timeAgo(c.read.at)}: ${c.read.found} new detail${c.read.found === 1 ? "" : "s"}${c.read.dropped ? `, ${c.read.dropped} left out (not quoted exactly)` : ""}</div>` : ""}
    </div>
    <div class="cand-acts">${safeUrl(c.url) ? html`<a href="${c.url}" target="_blank" rel="noopener noreferrer" class="btn sm ghost">${ico("external")}Open</a>` : ""}
      ${canEdit() && c.status === "open" ? html`<button class="btn sm primary" data-sj="confirm" data-id="${c.id}" title="It is theirs: add it to the known details and the case">${ico("check")}Theirs</button>
        <button class="btn sm" data-sj="reject" data-id="${c.id}" title="Not theirs: never suggest it again">${ico("x")}Not theirs</button>` : ""}
      ${canEdit() && c.status === "confirmed" ? html`<button class="btn sm ghost" data-sj="withdraw" data-id="${c.id}">Withdraw attribution</button>` : ""}
      ${c.status === "confirmed" ? html`<button class="btn sm ghost" data-sj="grade" data-id="${c.id}" title="${c.graded ? `${c.graded.reliability_label}; ${c.graded.credibility_label.toLowerCase()} that it is theirs (${c.graded.set_by === "Argus" ? "suggested by Argus" : `set by ${c.graded.set_by}`})` : "How reliable the source is (A to F) and how credible it is that it is theirs (1 to 6)"}">${ico("check")}Grade ${c.graded?.code || ""}</button>` : ""}
      ${c.status === "confirmed" && c.review?.state ? html`<button class="btn sm ${toReview ? "" : "ghost"}" data-sj="review" data-id="${c.id}" title="${toReview ? "Another analyst marked it theirs: give your verdict before the case relies on it" : "A second analyst's review before the case relies on it"}">${ico("check")}${toReview ? "Review" : "See the review"}</button>` : ""}
      ${canEdit() && c.status === "confirmed" && !["pending", "disputed"].includes(c.review?.state) ? html`<button class="btn sm ghost" data-sj="ask-review" data-id="${c.id}" title="Ask another analyst to review it before the case relies on it">Ask for a review</button>` : ""}
      ${canEdit() && c.status !== "rejected" ? html`<button class="btn sm ghost" data-sj="challenge" data-id="${c.id}" title="Look for the evidence that would show this is wrong">${ico("alert")}Challenge</button>` : ""}
      ${canEdit() ? html`<button class="btn sm ghost" data-sj="hypotheses" data-id="${c.id}" title="Is it theirs, a namesake's, or can't it be told yet?">${ico("compare")}Same person?</button>` : ""}
      ${canEdit() && c.status === "rejected" ? html`<button class="btn sm ghost" data-sj="reopen" data-id="${c.id}">Undo</button>` : ""}
      ${canEdit() && c.status !== "rejected" && safeUrl(c.url) && (c.kind === "page" || c.facts?.mention_kind) ? html`<button class="btn sm ghost" data-sj="passage" data-id="${c.id}" title="Preserve the page or PDF and show the passages that mention them, with page and section">${ico("report")}Find the passage</button>` : ""}
      ${canEdit() && c.status === "confirmed" && ["profile", "record", "page"].includes(c.kind) ? html`<button class="btn sm ghost" data-sj="read" data-id="${c.id}" title="Claude reads this account and lists what it says about them, each with the exact words, for you to tick">${ico("sparkle")}${c.read ? "Read again" : "Read with Claude"}</button>` : ""}</div>
  </div>`;
}

const VARIANT = { standard: ["ok", "Standard spelling"], likely: ["", "Likely: check it"], possible: ["warn", "Possible: shared by others too"] };

function suggestionsView(s) {
  const list = (s.suggestions || []).filter((x) => x.status === "pending");
  if (!list.length) return "";
  return html`<div class="note" style="margin:12px 0" id="sj-suggestions">
    <b>${ico("sparkle")}${list.every((x) => x.via === "variants") ? "Their name in other scripts and spellings" : "Suggested details"} (${list.length})</b>
    <p class="muted small" style="margin:4px 0 8px">Not added yet: a bio can mention a friend's account or an old job, and a name variant can belong to other people too. Tick what is theirs; Argus adds it to the known details and searches from it.${list.some((x) => x.via === "guess") ? " A likely username is a guess, so none is ticked: what one finds is graded possible." : ""}</p>
    ${list.map((x) => html`<label class="list-row" style="cursor:pointer;align-items:flex-start">
      ${canEdit() ? html`<input type="checkbox" value="${x.id}" data-sugg ${(x.via === "variants" && x.confidence !== "standard") || x.via === "guess" ? "" : "checked"} style="margin-top:3px">` : ""}
      <div class="list-main"><div class="list-title"><span class="muted">${x.label}:</span> <span style="word-break:break-all">${x.value}</span></div>
      <div class="list-sub">${x.via === "claude" ? html`<span class="pill accent" style="text-transform:none">${ico("sparkle")}Read by Claude</span> ` : ""}${x.via === "export" ? html`<span class="pill ok" style="text-transform:none">Their data export</span> ` : ""}${x.via === "evidence" ? html`<span class="pill ok" style="text-transform:none">Client evidence</span> ` : ""}${x.via === "guess" ? html`<span class="pill warn" style="text-transform:none">Likely username</span> ` : ""}${x.via === "variants" ? html`<span class="pill ${VARIANT[x.confidence]?.[0] || ""}" style="text-transform:none">${VARIANT[x.confidence]?.[1] || x.confidence}</span> ${x.why}, from ${x.from.replace("the known name ", "")}` : x.via === "guess" ? html`${x.why}` : html`${x.why}, ${x.via === "export" || x.via === "evidence" ? "from" : "on"} ${x.from}`}</div></div></label>`)}
    ${canEdit() ? html`<div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
      <button class="btn sm primary" data-sj="accept-sugg">${ico("check")}Add ticked and search</button>
      <button class="btn sm ghost" data-sj="dismiss-sugg">Dismiss ticked</button></div>` : ""}
  </div>`;
}

const AUTO_TITLE = "When you confirm something, the email addresses, phone numbers, usernames and accounts it shows (up to 5) are added to the known details and searched straight away, without ticking them first. They are marked \u201cAdded automatically\u201d under What Argus learned: forget any that belong to someone else.";
const AUTO_OPTION = (s, row = false) => html`<label class="${row ? "check-row" : ""}" title="${AUTO_TITLE}"><input type="checkbox" data-sj-opt="auto_search_found" ${s.options?.auto_search_found ? "checked" : ""}>${row ? html`<span>Search what confirmed items show, automatically</span>` : " Search what confirmed items show, automatically"}</label>`;
const REVIEW_TITLE = "Every finding you mark theirs waits for a second analyst's review before the case relies on it. Otherwise only consequential ones do: contact details, findings new searches are made from, and findings the evidence doesn't yet show to be theirs.";
const REVIEW_OPTION = (s, row = false) => html`<label class="${row ? "check-row" : ""}" title="${REVIEW_TITLE}"><input type="checkbox" data-sj-opt="review_all" ${s.options?.review_all ? "checked" : ""}>${row ? html`<span>Second review for every finding marked theirs</span>` : " Second review for every finding"}</label>`;
const OPTION_TOASTS = {
  review_all: ["Every finding marked theirs will wait for a second analyst's review", "Only consequential findings will wait for a second review"],
  capture_likely: ["Likely candidates' pages will be preserved after each search", "Only confirmed accounts are preserved"],
  auto_search_found: ["Contact details and accounts shown on what you confirm will be searched straight away", "Details shown on what you confirm will wait for you to tick them"],
};

function learnedView(s) {
  const list = [...(s.learned || [])].reverse();
  if (!list.length) return "";
  return html`<details class="fold tone-ok" id="sj-learned"><summary>${ico("sparkle")}<span class="fold-text"><b>What Argus learned</b><small>Details added from accounts you confirmed</small></span><span class="count">${list.length}</span></summary><div>
    <p class="muted small" style="margin:4px 0 8px">Details added from accounts you confirmed. They score what is found and, apart from schools and past employers, start new searches. Forget one that is wrong: it is taken out of the known details and not suggested again.</p>
    <div class="list">${list.map((x) => html`<div class="list-row" style="align-items:flex-start"><div class="list-main">
      <div class="list-title"><span class="muted">${x.label}:</span> <span style="word-break:break-all">${x.value}</span></div>
      <div class="list-sub"><span class="pill ${x.via === "claude" ? "accent" : x.via === "auto" ? "warn" : ""}" style="text-transform:none">${VIA[x.via] || x.via}</span> ${x.why}${x.from ? `, from ${x.from}` : ""} · ${x.by}, ${timeAgo(x.at)}</div></div>
      ${canEdit() ? html`<button class="btn sm ghost" data-sj="forget" data-id="${x.id}" aria-label="Forget ${x.label}: ${x.value}">Forget</button>` : ""}</div>`)}</div>
  </div></details>`;
}

const DOSSIER_SECTIONS = [["established", "Established"], ["likely", "Likely, not confirmed"], ["conflicts", "Conflicts"], ["review", "Needs source review"]];

const DEEPER = [["coverage", "search", "What has been searched, and what is missing", "Each detail's searches and results; what more details would add", ""],
  ["wallets", "crypto_wallet", "Wallets", "Balance, history, counterparties and sanctions of known wallet addresses", ""],
  ["graph", "graph", "Graph", "Everything known and found, and how it connects", ""],
  ["groups", "persona", "Groups", "Accounts that seem to share an owner", ""],
  ["timeline", "history", "Timeline of their online life", "Dated accounts, records and when they are active", ""],
  ["associates", "person", "Other people connected", "Co-authors, fellow officers, people their accounts mention", ""],
  ["breaches", "breach", "Breaches & reused passwords", "Where their addresses and usernames leaked", "tone-warn"],
  ["dossier", "sparkle", "AI dossier", "A cited draft written by the AI analyst", "tone-ai"]];

function deeperView() {
  return html`${DEEPER.map(([key, icon, title, sub, tone]) => html`<details class="fold ${tone}" data-sj-load="${key}"><summary>${ico(icon)}<span class="fold-text"><b>${title}</b><small>${sub}</small></span></summary><div data-sj-panel="${key}"><p class="muted small">Loading…</p></div></details>`)}`;
}

function timelinePanel(t) {
  return html`${t.contradictions.length ? html`<div class="note" style="margin:8px 0"><b class="error-text">Contradictions</b>
      ${t.contradictions.map((c) => html`<div class="small"><b>${c.what}:</b> ${c.detail}</div>`)}
      <div class="muted small">Either one finding is wrong, or one of them is not this person.</div></div>` : ""}
    ${t.events.length ? html`<div class="list">${t.events.map((e) => html`<div class="list-row"><div class="list-main">
      <div class="list-title">${e.title}</div><div class="list-sub">${dmy(e.date)}${e.status === "open" ? " · not confirmed" : ""}</div></div>
      ${safeUrl(e.url) ? html`<a href="${e.url}" target="_blank" rel="noopener noreferrer" class="small">${ico("external")}Open</a>` : ""}</div>`)}</div>`
      : html`<p class="muted small">Nothing dated yet. Dates come from confirmed accounts (when created, first and last archived, renamed), documents and records.</p>`}
    <label class="small"><input type="checkbox" data-sj-open ${timelineOpen ? "checked" : ""}> Include candidates not yet confirmed</label>
    ${activityPanel(t.activity)}`;
}

const hh = (h) => `${String(h).padStart(2, "0")}:00`;
const utcName = (o) => (o ? `UTC${o > 0 ? "+" : ""}${o}` : "UTC");

function activityPanel(a) {
  if (!a) return "";
  const max = Math.max(1, ...Object.values(a.hours_utc || {}));
  const bars = Array.from({ length: 24 }, (_, h) => (a.hours_utc || {})[String(h)] || 0);
  return html`<div style="margin-top:12px"><b class="small">When they are active</b>
    ${a.samples ? html`<div role="img" aria-label="Activity by hour (UTC)" style="display:flex;align-items:flex-end;gap:2px;height:60px;margin:6px 0">
        ${bars.map((n, h) => html`<div title="${String(h).padStart(2, "0")}:00 UTC: ${n}" style="flex:1;background:${a.busiest_utc.includes(h) ? "var(--accent)" : "var(--border)"};height:${Math.round((n / max) * 100)}%;min-height:2px"></div>`)}</div>
      <div class="muted small" style="display:flex;justify-content:space-between"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>23:00 UTC</span></div>
      <div class="small">Busiest: ${a.busiest_utc.map((h) => `${String(h).padStart(2, "0")}:00`).join(", ")} UTC, from ${a.samples} dated posts and account dates${a.utc_offset ? ` (their usual time zone: UTC${a.utc_offset})` : ""}.${a.quiet_utc ? ` Quietest ${hh(a.quiet_utc[0])} to ${hh(a.quiet_utc[1])} UTC (often when they sleep), which fits roughly ${utcName(a.likely_utc_offset)}, give or take two hours.` : ""}</div>`
      : html`<p class="muted small">Not enough dated posts yet (a public Telegram channel or account creation times give them).</p>`}
    ${a.gaps.length ? html`<b class="small">Gaps of a year or more with nothing found</b>${a.gaps.map((g) => html`<div class="small">${g.from} → ${g.to} (${Math.round(g.days / 365)} year${g.days >= 730 ? "s" : ""}): after “${g.after}”</div>`)}` : ""}
    <p class="muted small">${a.note}</p></div>`;
}

const COV_STATE = { current: ["ok", "Searched"], stale: ["warn", "Search again: sources or details changed"], never: ["", "Not searched yet"] };

function coveragePanel(v) {
  const m = v.summary;
  return html`<p class="small">${m.details} detail${m.details === 1 ? "" : "s"} to search from; ${m.with_results} turned something up${m.to_search ? html`; <b>${m.to_search} still to search</b> (Search from what is known)` : ""}.</p>
    ${v.details.length ? html`<div class="list">${v.details.map((d) => html`<div class="list-row" style="align-items:flex-start"><div class="list-main">
      <div class="list-title"><span class="muted">${d.label}:</span> <span style="word-break:break-all">${d.value}</span></div>
      <div class="list-sub"><span class="pill ${COV_STATE[d.state][0]}" style="text-transform:none">${COV_STATE[d.state][1]}</span> ${d.sources} of ${d.sources_total} source${d.sources_total === 1 ? "" : "s"} set up · ${d.found ? `${d.found} found from it (${d.theirs} theirs, ${d.open} to review)` : d.state === "never" ? "nothing yet" : "nothing found"}${d.origin !== "known" ? ` · ${d.origin}` : ""}</div></div></div>`)}</div>` : ""}
    ${v.missing.length ? html`<h4 class="small" style="margin:12px 0 4px">Not known yet</h4><div class="list">${v.missing.map((x) => html`<div class="list-row"><div class="list-main">
      <div class="list-title">${x.label}</div><div class="list-sub">Would add ${x.sources} source${x.sources === 1 ? "" : "s"}: ${x.adds}</div></div></div>`)}</div>` : ""}
    <h4 class="small" style="margin:12px 0 4px">Background</h4>
    <ul class="small" style="padding-inline-start:18px;margin:0">${v.background.map((b) => html`<li><b>${b.label}</b>: ${b.known ? b.values.join(", ") : html`<span class="muted">not known</span>`} <span class="muted">· ${b.use}</span></li>`)}</ul>
    ${v.unavailable.length ? html`<p class="muted small">Not set up here, so not searched: ${v.unavailable.join(", ")}. An administrator can add their keys in Settings.</p>` : ""}
    ${canEdit() && v.prompts.length ? html`<form id="sj-prompts" style="margin-top:12px;display:grid;gap:8px">
      <h4 class="small" style="margin:0">Details people forget they have</h4>
      <p class="muted small" style="margin:0">Ask the person, or the client who knows them. Each answer is added to the known details; search afterwards.</p>
      ${v.prompts.map((p) => html`<label class="small"><b>${p.question}</b><span class="muted" style="display:block">${p.hint}</span>
        <input class="input" name="${p.id}" data-field="${p.field}" maxlength="300" placeholder="${p.placeholder}" autocomplete="off" inputmode="${p.field === "birth_year" ? "numeric" : "text"}"></label>`)}
      <div><button class="btn sm primary" type="submit">${ico("plus")}Add to the known details</button></div>
      <p class="error-text small" id="sj-prompts-error" role="alert"></p></form>` : ""}`;
}

const amount = (n, asset) => `${Number(n || 0).toLocaleString(undefined, { maximumFractionDigits: 8 })} ${asset || ""}`.trim();

function walletsPanel(v) {
  if (!v.wallets.length) return html`<p class="muted small">No wallet address is known. Add one under Edit known details, or from client evidence: it is searched with the other details.</p>`;
  return html`${v.available.length ? "" : html`<p class="muted small">No wallet source is set up here, so wallets aren't searched.</p>`}
    ${v.wallets.map((w) => html`<section style="border-top:1px solid var(--border, #ddd);padding-top:8px;margin-top:8px">
      <h4 class="small mono" style="word-break:break-all;margin:0">${w.address}${w.chain ? html` <span class="pill" style="text-transform:none">${w.chain}</span>` : ""}</h4>
      ${w.found === null ? html`<p class="muted small">Not searched yet: Search from what is known.</p>`
        : !w.found ? html`<p class="muted small">The wallet sources had nothing for it (checked ${dmy(w.at)}).</p>`
        : html`${w.sanctions?.length || w.sanctioned_counterparties?.length ? html`<div class="callout warn" role="note"><div class="small"><b>Sanctions:</b> ${w.sanctions?.length ? `the address itself is listed (${w.sanctions.map((x) => x.name).join(", ")})` : ""}${w.sanctioned_counterparties?.length ? ` it paid or was paid by listed addresses (${w.sanctioned_counterparties.map((x) => x.name).join(", ")})` : ""}</div></div>` : ""}
          <p class="small" style="margin:4px 0">Balance ${amount(w.balance, w.asset)} · received ${amount(w.total_received, w.asset)} · sent ${amount(w.total_sent, w.asset)} · ${w.transactions ?? "?"} transactions${w.first_seen ? ` · ${dmy(w.first_seen)} to ${dmy(w.last_seen)}` : ""} · checked ${dmy(w.at)}${w.service ? " · an exchange or service (many people's money: counterparties not followed)" : ""}</p>
          ${w.explorer_url && safeUrl(w.explorer_url) ? html`<a class="small" href="${w.explorer_url}" target="_blank" rel="noopener noreferrer">${ico("external")}Open in a block explorer</a>` : ""}
          ${w.same_wallet?.length ? html`<p class="small" style="margin:6px 0 2px"><b>Spent together with it</b> (most likely the same owner; suggested as theirs): <span class="mono" style="word-break:break-all">${w.same_wallet.join(", ")}</span></p>` : ""}
          ${w.counterparties?.length ? html`<table class="table small" style="width:100%"><caption class="muted" style="text-align:start">Largest counterparties</caption><thead><tr><th scope="col">Address</th><th scope="col">They sent it</th><th scope="col">It sent them</th></tr></thead>
            <tbody>${w.counterparties.map((c) => html`<tr><td class="mono" style="word-break:break-all">${c.label ? html`<b>${c.label}</b> ` : ""}${c.address}${c.service ? " (service)" : ""}${c.sanctions?.length ? html` <span class="pill warn">sanctioned</span>` : ""}</td><td>${amount(c.sent, w.asset)}</td><td>${amount(c.received, w.asset)}</td></tr>`)}</tbody></table>` : ""}`}
    </section>`)}`;
}

function associatesPanel(a) {
  return html`<p class="muted small">${a.note}</p>
    ${a.associates.length ? html`<div class="list">${a.associates.map((p) => html`<div class="list-row"><div class="list-main">
      <div class="list-title">${p.name}</div><div class="list-sub">${p.relations.join(", ")} · via ${p.via.join(", ")}</div></div></div>`)}</div>`
      : html`<p class="muted small">None yet. Co-authors, fellow company officers and accounts their Telegram channel mentions appear here once the accounts they come from are confirmed.</p>`}`;
}

function dossierPanel(d) {
  const r = d?.result;
  const findings = (list) => html`<ul class="small" style="margin:4px 0 8px">${list.map((f) => html`<li>${f.finding}
    <span class="pill ${f.confidence === "confirmed" ? "ok" : f.confidence === "likely" ? "accent" : ""}" style="text-transform:none">${f.confidence}${f.downgraded ? " (only open candidates behind it)" : ""}</span>
    ${f.unsupported ? html`<span class="error-text">no source given</span>` : html`<span class="muted">${f.sources.map((x) => `[${x.ref}] ${x.label}`).join("; ")}</span>`}</li>`)}</ul>`;
  return html`<p class="muted small">Written by the AI analyst from what is known and found about this person, each line citing its sources: known details [K], confirmed findings [C], open candidates [P] and the timeline [T]. It is a draft to check, not a finding.</p>
    ${canEdit() ? html`<label class="small"><input type="checkbox" id="sj-ai-ok"> Send this person's material to Anthropic, the company that makes Claude${caseRef.opsec_mode === "anonymous" ? html`, <b>including what you know about the subject of this anonymous case</b>` : ""}</label>
      <div style="margin:6px 0"><button class="btn sm" data-sj="dossier">${ico("sparkle")}${r ? "Write it again" : "Write the dossier"}</button></div>` : ""}
    ${r ? html`<div class="note">${d.stale ? html`<p role="status"><b>Verify this draft against the current evidence before using it.</b></p>` : ""}<p>${r.summary}</p>
      ${DOSSIER_SECTIONS.filter(([k]) => r[k]?.length).map(([k, label]) => html`<b class="small">${label}</b>${findings(r[k])}`)}
      ${r.gaps?.length ? html`<b class="small">Gaps</b><ul class="small">${r.gaps.map((g) => html`<li>${g}</li>`)}</ul>` : ""}
      ${r.next_steps?.length ? html`<b class="small">Next steps</b><ul class="small">${r.next_steps.map((x) => html`<li><b>${x.action}</b>: ${x.why} <span class="muted">(${x.how})</span></li>`)}</ul>` : ""}
      <div class="muted small">By ${d.by}, ${formatDate(d.generated_at)}${d.model ? ` · ${d.model}` : ""}</div></div>` : ""}`;
}

const NODE_COLOR = { subject: "#4f5bd5", known: "#0d74ce", confirmed: "#30a46c", open: "#ad7f00", rejected: "#9ca3af", shared: "#8e4ec6", associate: "#e54666", import: "#ef5f00" };
let personCy = null;

function drawGraph(target, g) {
  setHTML(target, html`<div class="muted small" style="display:flex;gap:12px;flex-wrap:wrap;margin:4px 0">${Object.entries({ subject: "The person", known: "Known", confirmed: "Theirs", open: "To review", shared: "Shared website", associate: "Other people", import: "In imported data" }).map(([k, label]) => html`<span><i style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${NODE_COLOR[k]}"></i> ${label}</span>`)}</div>
    <div data-sj-cy style="height:460px;border:1px solid var(--border);border-radius:8px"></div>
    <p class="muted small">Dashed lines: what two accounts share (picture, links, website, name, bio). Click an account to open it.</p>`);
  if (typeof cytoscape === "undefined") return;
  personCy?.destroy();
  const box = target.querySelector("[data-sj-cy]");
  personCy = cytoscape({ container: box, wheelSensitivity: 0.2,
    elements: [...g.nodes.map((n) => ({ data: { ...n, color: NODE_COLOR[n.status] || "#6b7280" } })),
      ...g.edges.map((e, i) => ({ data: { id: `e${i}`, ...e } }))],
    style: [
      { selector: "node", style: { "background-color": "data(color)", label: "data(label)", "font-size": 9, color: "#555", "text-wrap": "ellipsis", "text-max-width": 120, width: 16, height: 16 } },
      { selector: 'node[status = "subject"]', style: { width: 30, height: 30, "font-size": 12, "font-weight": 700 } },
      { selector: "edge", style: { width: 1, "line-color": "#c7c7cf", "curve-style": "bezier" } },
      { selector: 'edge[label = "confirmed"]', style: { width: 2, "line-color": "#30a46c" } },
      { selector: 'edge[kind = "shared"]', style: { "line-style": "dashed", "line-color": "#8e4ec6" } },
      { selector: 'edge[kind = "associate"]', style: { "line-color": "#e54666" } },
    ],
    layout: { name: "cose", animate: false, nodeRepulsion: 9000, idealEdgeLength: 70 } });
  personCy.on("tap", "node", (ev) => { const url = ev.target.data("url"); if (url && /^https?:\/\//.test(url)) window.open(url, "_blank", "noopener,noreferrer"); });
}

function groupsPanel(g) {
  return g.groups.length ? html`${g.groups.map((grp) => html`<div class="note" style="margin:6px 0">
      <b class="small">${grp.includes_confirmed ? "Includes an account you confirmed" : "Accounts that seem to share an owner"} (${grp.members.length})</b>
      <div class="small">${grp.members.map((m) => html`<span class="pill ${m.status === "confirmed" ? "ok" : ""}" style="text-transform:none;margin:2px">${m.label}</span>`)}</div>
      ${grp.links.slice(0, 8).map((l) => html`<div class="muted small">${grp.members.find((m) => m.id === l.a)?.label} ↔ ${grp.members.find((m) => m.id === l.b)?.label}: ${l.reasons.join("; ")}</div>`)}</div>`)}
    <p class="muted small">A shared picture or a link between two accounts groups them; a shared website, name or similar bio alone is shown but not enough. Open candidates that share a picture or a link with an account you confirmed score higher.</p>`
    : html`<p class="muted small">No groups yet: no two accounts share a picture, links, a website, a name or bio wording.</p>`;
}

function breachesPanel(b) {
  const s = b.summary;
  return html`<p class="muted small">Where the person's email addresses, usernames and phone numbers appear in data breaches, and whether the same password was reused across them. Argus keeps a masked password and a one-way hash only — never the plaintext. Reused passwords are strong evidence two accounts are one person.</p>
    ${canEdit() ? html`<button class="btn sm" data-sj="run-breaches">${ico("search")}Look up breaches</button>` : ""}
    ${s.reuse?.length ? html`<h3 style="margin-top:12px">Reused passwords (${s.reuse.length})</h3>${s.reuse.map((g) => html`<div class="note"><b class="small">${g.masked || "same password"}</b>
      <div class="small">${g.identifiers.join(" ↔ ")}</div><div class="muted small">in ${g.breaches.join(", ")}</div></div>`)}` : ""}
    ${s.stealer?.infections ? html`<h3 style="margin-top:12px">${ico("alert")}Infostealer infections (${s.stealer.infections})</h3>
      <div class="guide-warning info" style="margin:6px 0"><div class="small">Malware captured this person's saved logins. The <b>sites below are accounts they hold</b> — often ones you did not know about (banks, email, work portals). Metadata only; no passwords are stored.${s.stealer.families?.length ? html` Stealer: ${s.stealer.families.join(", ")}.` : ""}${s.stealer.latest ? ` Most recent: ${s.stealer.latest}.` : ""}</div></div>
      <div style="display:flex;flex-wrap:wrap;gap:6px">${(s.stealer.sites || []).map((site) => html`<span class="pill mono">${site}</span>`)}</div>
      ${s.stealer.site_count > (s.stealer.sites || []).length ? html`<div class="muted small">and more</div>` : ""}` : ""}
    ${b.exposures.length ? html`<h3 style="margin-top:12px">Exposures (${b.exposures.length})</h3><div style="overflow-x:auto"><table class="table"><thead><tr><th>Identifier</th><th>Breach</th><th>When</th><th>Password</th><th></th></tr></thead><tbody>
      ${b.exposures.map((e) => html`<tr><td style="word-break:break-all">${e.identifier}</td><td>${e.breach}</td><td>${dmy(e.date) || "—"}</td>
        <td>${e.password_masked || (e.has_password ? (e.hash_only ? "hashed" : "yes") : "—")}</td>
        <td>${canEdit() && e.password_sha256 && !e.hash_only ? html`<button class="btn sm ghost" data-sj="reveal" data-id="${e.identifier}|${e.breach}|${e.password_sha256}" title="Reveal the plaintext (records the reason, needs the case's legal authorisation and, where set, a second approver)">Reveal</button>` : ""}</td></tr>`)}</tbody></table></div>`
      : html`<p class="muted small">No exposures loaded. ${s.breaches?.length ? "" : "Run a look-up, with a breach provider configured."}</p>`}`;
}

async function loadPanel(kind, target) {
  const path = `${base()}/${enc(current.id)}`;
  try {
    if (kind === "wallets") return setHTML(target, walletsPanel(await api.get(`${path}/wallets`)));
    if (kind === "coverage") return setHTML(target, coveragePanel(await api.get(`${path}/coverage`)));
    if (kind === "graph") return drawGraph(target, await api.get(`${path}/graph`));
    if (kind === "breaches") return setHTML(target, breachesPanel(await api.get(`${path}/breaches`)));
    if (kind === "groups") setHTML(target, groupsPanel(await api.get(`${path}/clusters`)));
    if (kind === "timeline") setHTML(target, timelinePanel(await api.get(`${path}/timeline?include_open=${timelineOpen}`)));
    if (kind === "associates") setHTML(target, associatesPanel(await api.get(`${path}/associates`)));
    if (kind === "dossier") setHTML(target, dossierPanel(await api.get(`${path}/dossier`)));
  } catch (err) { setHTML(target, html`<p class="error-text">${err.message}</p>`); }
}

function subjectCard(s) {
  const running = s.status === "running";
  const shown = s.candidates.filter((c) => filter === "all" || c.status === filter);
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><h2>${ico("persona")}${s.name}</h2>
      ${canEdit() ? html`<span style="display:flex;gap:6px;flex-wrap:wrap">
        ${running ? html`<button class="btn sm ghost" data-sj="stop">Stop</button>` : html`<button class="btn sm primary" data-sj="run">${ico("search")}Search from what is known</button>`}
        <button class="btn sm ghost" data-sj="edit">Edit known details</button>
        ${(s.known.names || []).length ? html`<button class="btn sm ghost" data-sj="variants" title="Their name in other scripts and spellings: Cyrillic, Greek, Arabic, passport spellings, other orders">${ico("search")}Name in other languages</button>` : ""}
        <button class="btn sm ghost" data-sj="guess-usernames" title="Handles they probably use and that are not searched yet: one handle on several accounts found, the name of their website, their name with the year of birth. Offered to accept, never searched by themselves">${ico("search")}Likely usernames</button>
        ${s.kept_leads || (s.candidates || []).some((c) => c.status === "confirmed" && /^https?:/.test(c.url || "") && !c.confirmed_from_known) ? html`<button class="btn sm ghost" data-sj="recheck" title="Read every finding marked theirs again (gone, renamed, a new picture, other links or different text since it was confirmed), and the records kept leads rest on">${ico("history")}Re-check findings</button>` : ""}
        ${(s.candidates || []).some((c) => c.status === "confirmed" && /^https?:/.test(c.url || "")) ? html`<button class="btn sm ghost" data-sj="leads" title="Use their profiles as starting documents: a publication, an ORCID iD or their website, looked up where it was published">${ico("search")}Leads from profiles</button>` : ""}
        ${(s.candidates || []).some((c) => c.status !== "rejected") ? html`<button class="btn sm ghost" data-sj="next-checks" title="The findings still in question, and the checks that could settle them, ranked">${ico("compare")}Next checks</button>` : ""}
        <button class="btn sm ghost" data-sj="client-evidence" title="An email from them, a chat with them, or a file they sent: what it says about them, and its hidden details">${ico("plus")}Client evidence${(s.client_evidence || []).length ? ` (${s.client_evidence.length})` : ""}</button>
        <button class="btn sm ghost" data-sj="exports" title="Their own data export (Google Takeout, Facebook, Instagram, LinkedIn, X, TikTok, Snapchat): the details the account holds about its owner">${ico("plus")}Data export${(s.exports || []).length ? ` (${s.exports.length})` : ""}</button>
        <label class="btn sm ghost" style="cursor:pointer">${ico("plus")}Photo<input type="file" accept="image/*" data-sj-photo hidden></label>
        <button class="btn sm ghost" data-sj="watch" title="Search again every week and raise an alert when new candidates turn up">${ico("eye")}${s.watch ? "Stop watching" : "Watch weekly"}</button>
        <button class="btn sm ghost icon" data-sj="delete" aria-label="Remove this person">${ico("trash")}</button></span>` : ""}</div>
    ${knownSummary(s)}
    ${s.watch ? html`<p class="muted small">${ico("eye")}Watched: next search ${formatDate(s.next_watch_at)}.${s.last_watch ? ` Last: ${s.last_watch.outcome}${s.last_watch.detail ? ` (${s.last_watch.detail})` : ""}.` : ""}</p>` : ""}
    ${canEdit() && !running ? html`<div class="search-bar" role="group" aria-label="Search options">
      <label><input type="checkbox" id="sj-run-confirm"> Legitimate purpose (${caseRef.purpose})</label>
      <label>Follow what is found <select class="select" id="sj-rounds"><option value="1">known details only</option><option value="2" selected>one step further</option><option value="3">two steps further</option></select></label>
      <label><input type="checkbox" id="sj-fresh"> Search everything again</label>
      <label title="After each search, the pages of new likely candidates (up to 10) are preserved as evidence, before anyone confirms them"><input type="checkbox" data-sj-opt="capture_likely" ${s.options?.capture_likely ? "checked" : ""}> Preserve likely candidates' pages</label>
      ${AUTO_OPTION(s)}${REVIEW_OPTION(s)}</div>`
      : canEdit() ? html`<label class="check-row" title="After each search, the pages of new likely candidates (up to 10) are preserved as evidence, before anyone confirms them"><input type="checkbox" data-sj-opt="capture_likely" ${s.options?.capture_likely ? "checked" : ""}><span>Preserve likely candidates' pages after each search</span></label>${AUTO_OPTION(s, true)}${REVIEW_OPTION(s, true)}` : ""}
    ${suggestionsView(s)}
    <div class="folds">${runView(s.run)}${learnedView(s)}${deeperView(s)}</div>
    <div class="card-head" style="margin-top:20px;flex-wrap:wrap"><h3>Candidates</h3>
      <div class="segmented" role="group" aria-label="Candidates shown">${[["open", `To review (${s.counts.open})`], ["confirmed", `Theirs (${s.counts.confirmed})`], ["rejected", `Not theirs (${s.counts.rejected})`], ["all", "All"]].map(([k, label]) => html`<button class="${filter === k ? "active" : ""}" aria-pressed="${filter === k}" data-sj="filter" data-id="${k}">${label}</button>`)}</div></div>
    <p class="intro">Each is scored against what is known: the same name, photo, town or employer, links to a known account, a known address shown on it. These are possibilities, never identifications: confirm only what you have checked.</p>
    ${shown.length ? html`<div class="cands">${shown.map(candidateRow)}</div>`
      : html`<p class="muted small">${s.run ? "Nothing here." : "Search from what is known to find candidates."} Sources are incomplete, so this is not proof of absence.</p>`}
  </div>`;
}

function draw() {
  if (!el) return;
  setHTML(el, html`<div class="card card-pad">
    <div class="card-head"><h2>${ico("persona")}People</h2>${canEdit() && !editing ? html`<button class="btn sm ghost" data-sj="new">${ico("plus")}Person</button>` : ""}</div>
    <p class="intro">Enter everything already known about a person (names, usernames, email addresses, phone numbers, account links, town, employer) and Argus searches from all of it at once, through this case's route${caseRef.opsec_mode === "anonymous" ? ", using passive sources only (anonymous case)" : ""}. What it finds is scored against what you know, for you to confirm or reject.</p>
    ${people.length > 1 ? html`<div class="segmented" role="group" aria-label="Person">${people.map((p) => html`<button class="${current?.id === p.id ? "active" : ""}" aria-pressed="${current?.id === p.id}" data-sj="pick" data-id="${p.id}">${p.name}${p.counts.open ? ` (${p.counts.open})` : ""}</button>`)}</div>` : ""}
    ${editing && canEdit() ? html`<div style="margin-top:12px">${knownForm(current && people.length && editing === "edit" ? current : null)}</div>` : ""}
  </div>${current && editing !== true ? subjectCard(current) : ""}`);
}

async function reload(id = current?.id) {
  people = await api.get(base());
  current = id ? await api.get(`${base()}/${enc(id)}`) : null;
  draw();
  poll();
}

export function initSubjects(root, changed) {
  onChanged = changed;
  on(root, "click", "[data-sj]", async (e, btn) => {
    e.preventDefault();
    const { sj, id } = btn.dataset;
    try {
      if (sj === "new") { editing = true; return draw(); }
      if (sj === "edit") { editing = "edit"; return draw(); }
      if (sj === "cancel-edit") { editing = false; return draw(); }
      if (sj === "filter") { filter = id; return draw(); }
      if (sj === "pick") return await reload(id);
      if (sj === "passage") {
        const cand = current.candidates.find((x) => x.id === id);
        const k = current.known || {};
        const terms = [current.name, ...(k.emails || []), ...(k.phones || []), ...(k.usernames || [])].filter(Boolean).slice(0, 10);
        return openDocumentReader(caseRef.id, () => onChanged?.(), { url: cand?.url || "", terms });
      }
      const path = `${base()}/${enc(current.id)}`;
      if (sj === "run") {
        if (!$("#sj-run-confirm")?.checked) return toast("Confirm there is a legitimate purpose first", "error");
        const body = { confirmed: true, rounds: Number($("#sj-rounds").value), fresh: $("#sj-fresh").checked };
        try {
          current = await api.post(`${path}/run`, body);
        } catch (err) {
          // Nothing new to search: offer to search everything again (new sources and techniques run too).
          if (err.status !== 409 || body.fresh || !/already been searched/.test(err.message)) throw err;
          if (!(await confirmDialog({ title: "Search everything again?", message: "Everything known about this person has already been searched with every source set up. Search it all again from the start? Pages change, so new results can turn up.", confirm: "Search everything again" }))) return;
          current = await api.post(`${path}/run`, { ...body, fresh: true });
        }
        toast("Searching from everything known: candidates appear below as they are found", "success");
        draw();
        return poll();
      }
      if (sj === "stop") { current = await api.post(`${path}/run/cancel`); return draw(); }
      if (sj === "watch") { current = await api.put(`${path}/watch`, { on: !current.watch }); return draw(); }
      if (sj === "delete") {
        if (!window.confirm(`Remove ${current.name} and everything found for them from this case?`)) return;
        await api.del(path);
        current = null;
        return await renderSubjects(el, caseRef);
      }
      if (sj === "confirm") {
        current = await api.post(`${path}/candidates/${enc(id)}/confirm`, { search: true });
        const found = (current.suggestions || []).filter((x) => x.candidate === id && x.status === "pending").length;
        const auto = (current.learned || []).filter((x) => x.candidate === id && x.via === "auto").length;
        toast(`Added to the known details and the case.${auto ? ` ${auto} detail${auto === 1 ? "" : "s"} it shows added automatically.` : ""}${current.search_refused ? ` ${current.search_refused}` : current.status === "running" ? " Searching from it." : ""}${found ? ` ${found} more detail${found === 1 ? "" : "s"} found on it to review.` : ""}`, "success", 7000);
        onChanged({ quiet: true });
        draw();
        return poll();
      }
      if (sj === "withdraw" && !(await confirmDialog({title: "Withdraw this attribution?", message: "The original case decision will be retained as a withdrawn note.", confirm: "Withdraw", danger: true}))) return;
      if (sj === "reject" || sj === "withdraw") { current = await api.post(`${path}/candidates/${enc(id)}/reject`, {}); return draw(); }
      if (sj === "accept-sugg" || sj === "dismiss-sugg") {
        const ids = [...el.querySelectorAll("[data-sugg]:checked")].map((b) => b.value);
        if (!ids.length) return toast("Tick the details first", "error");
        current = await api.post(`${path}/suggestions/${sj === "accept-sugg" ? "accept" : "dismiss"}`, { ids, search: true });
        if (sj === "accept-sugg") toast(current.search_refused || current.search_note || (current.status === "running" ? "Added to the known details; searching from them" : "Added to the known details"), current.search_refused ? "error" : "success", 6000);
        draw();
        return poll();
      }
      if (sj === "run-breaches") {
        const r = await api.post(`${path}/breaches`);
        const stealer = r.summary.stealer?.infections ? `, ${r.summary.stealer.site_count} site(s) from infostealer logs` : "";
        toast(`${r.summary.exposures} exposure(s), ${r.summary.reuse.length} reused password group(s)${stealer}${r.scored ? `, ${r.scored} candidate(s) scored up` : ""}`, "success", 7000);
        return loadPanel("breaches", el.querySelector('[data-sj-panel="breaches"]'));
      }
      if (sj === "reveal") {
        const [identifier, breach, hash] = id.split("|");
        const reason = window.prompt("This reveals a leaked password in clear. Why is it needed? (recorded in the audit log)");
        if (!reason) return;
        try {
          const r = await api.post(`${path}/breaches/reveal`, { identifier, breach, hash, reason });
          window.alert(`${identifier} — ${breach}\n\nPassword: ${r.password}\n\n${r.warning}`);
        } catch (err) {
          toast(err.detail?.summary ? "A second administrator must approve this reveal" : err.message, "error", 8000);
        }
        return;
      }
      if (sj === "dossier") {
        if (!$("#sj-ai-ok")?.checked) return toast("Confirm that the material may be sent to Anthropic first", "error");
        const label = btn.textContent;
        btn.disabled = true;
        btn.textContent = "Writing… (up to a minute)";
        try {
          const d = await api.post(`${path}/dossier`, { ai_acknowledged: true });
          const panel = el.querySelector('[data-sj-panel="dossier"]');
          if (panel) setHTML(panel, dossierPanel(d));
        } finally {
          if (btn.isConnected) { btn.disabled = false; btn.textContent = label; }
        }
        return;
      }
      if (sj === "read") {
        const cand = current.candidates.find((c) => c.id === id);
        const ai = await api.get("/api/analyst").catch(() => ({}));
        if (ai.enabled === false) return toast("The AI analyst is off in this workspace: an administrator can turn it on under Settings → Workspace → AI analyst", "info", 8000);
        const cost = ai.charged && ai.credits ? ai.credits.learn : null;
        if (!(await confirmDialog({ title: "Read this account with Claude?", message: `Claude reads the public text Argus saved from ${cand?.label || "this account"} (name, bio, jobs, schools, links) and lists what it says about them, each with the exact words. Nothing is added until you tick it. The text is sent to Anthropic, the company that makes Claude${caseRef.opsec_mode === "anonymous" ? ", including for this anonymous case" : ""}.${cost ? ` It uses ${cost} credits (refunded if it fails).` : ""}`, confirm: cost ? `Read it (${cost} credits)` : "Read it" }))) return;
        const label = btn.textContent;
        btn.disabled = true;
        btn.textContent = "Reading…";
        try {
          current = await api.post(`${path}/candidates/${enc(id)}/read`, { ai_acknowledged: true });
          const r = current.read;
          toast(r.found ? `${r.found} new detail${r.found === 1 ? "" : "s"} to review, at the top` : "Nothing new: everything it states is already known", "success", 6000);
          return draw();
        } finally {
          if (btn.isConnected) { btn.disabled = false; btn.textContent = label; }
        }
      }
      if (sj === "forget") {
        const entry = (current.learned || []).find((x) => x.id === id);
        if (!(await confirmDialog({ title: "Forget this detail?", message: `${entry?.label}: ${entry?.value}. It is taken out of the known details, candidates are scored again without it, and it is not suggested again. Searches already made from it stay.`, confirm: "Forget", danger: true }))) return;
        current = await api.post(`${path}/learned/forget`, { ids: [id] });
        toast("Forgotten", "success");
        return draw();
      }
      if (sj === "variants") {
        current = await api.post(`${path}/name-variants`);
        toast(current.variants_added ? `${current.variants_added} variant${current.variants_added === 1 ? "" : "s"} of their name to review, at the top` : "No new variants: every one is already known or dismissed", current.variants_added ? "success" : "info", 6000);
        return draw();
      }
      if (sj === "guess-usernames") {
        current = await api.post(`${path}/usernames/guess`);
        toast(current.usernames_guessed ? `${current.usernames_guessed} likely username${current.usernames_guessed === 1 ? "" : "s"} to review, at the top. Accepted ones are searched, and what they find is graded possible` : "No new likely usernames: every one is already known, searched or dismissed", current.usernames_guessed ? "success" : "info", 7000);
        return draw();
      }
      if (sj === "next-checks") return openNextChecks(path, current.candidates, () => reload(current.id));
      if (sj === "client-evidence") return openClientEvidence(path, current, canEdit(), () => reload(current.id));
      if (sj === "exports") return openExports(path, current, canEdit(), () => reload(current.id));
      if (sj === "leads") return openLeads(path, canEdit(), () => reload(current.id));
      if (sj === "recheck") {
        btn.disabled = true;
        toast("Re-checking what is marked theirs…", "info");
        const r = await api.post(`${path}/recheck`).finally(() => { btn.disabled = false; });
        toast(`${r.summary}${r.reopened.length ? `. ${r.reopened.length} sent back for a second review` : ""}`, r.reopened.length ? "info" : "success", 8000);
        return reload(current.id);
      }
      if (sj === "grade") return openGrading(path, current.candidates.find((c) => c.id === id), canEdit(), () => reload(current.id));
      if (sj === "review") return openReview(path, current.candidates.find((c) => c.id === id), () => reload(current.id));
      if (sj === "ask-review") {
        await api.post(`${path}/candidates/${enc(id)}/review/ask`, {});
        toast("Review asked for: another analyst is told", "success");
        return reload(current.id);
      }
      if (sj === "hypotheses") return openHypotheses(path, current.candidates.find((c) => c.id === id), () => reload(current.id));
      if (sj === "challenge") return openChallenge(path, current.candidates.find((c) => c.id === id), () => reload(current.id));
      if (sj === "reopen") { current = await api.post(`${path}/candidates/${enc(id)}/reopen`); return draw(); }
    } catch (err) { toast(err.message, "error", 8000); }
  });
  root.addEventListener("toggle", (e) => {
    const box = e.target;
    if (!(box instanceof HTMLDetailsElement) || !box.open || !box.dataset.sjLoad || !current) return;
    loadPanel(box.dataset.sjLoad, box.querySelector("[data-sj-panel]"));
  }, true);
  root.addEventListener("change", async (e) => {
    if (e.target.matches("[data-sj-opt]") && current) {
      try {
        current = await api.put(`${base()}/${enc(current.id)}/options`, { [e.target.dataset.sjOpt]: e.target.checked });
        const [on, off] = OPTION_TOASTS[e.target.dataset.sjOpt] || ["Saved", "Saved"];
        toast(e.target.checked ? on : off, "success");
      } catch (err) { toast(err.message, "error", 8000); }
      return;
    }
    if (e.target.matches("[data-sj-open]")) {
      timelineOpen = e.target.checked;
      return loadPanel("timeline", el.querySelector('[data-sj-panel="timeline"]'));
    }
    if (!e.target.matches("[data-sj-photo]") || !current) return;
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    try {
      current = await request(`${base()}/${enc(current.id)}/photo`, { method: "POST", body: form });
      toast("Photo fingerprint kept (not the photo itself); candidates scored again", "success");
      draw();
    } catch (err) { toast(err.message, "error", 8000); }
  });
  root.addEventListener("submit", async (e) => {
    if (e.target.id === "sj-prompts" && current) {
      e.preventDefault();
      const answers = [...e.target.querySelectorAll("input[data-field]")].filter((i) => i.value.trim())
        .flatMap((i) => i.value.split(/[;\n]/).map((v) => ({ field: i.dataset.field, value: v.trim() })).filter((a) => a.value));
      if (!answers.length) return toast("Fill in at least one answer", "error");
      try {
        const r = await api.post(`${base()}/${enc(current.id)}/coverage/answers`, { answers });
        current = r.subject;
        toast(`${r.added.length} detail${r.added.length === 1 ? "" : "s"} added. Search from what is known to use them.`, "success", 7000);
        draw();
      } catch (err) { $("#sj-prompts-error").textContent = err.message; }
      return;
    }
    if (e.target.id !== "sj-form") return;
    e.preventDefault();
    const body = readForm();
    try {
      if (editing === "edit" && current) {
        current = await api.put(`${base()}/${enc(current.id)}`, body);
      } else {
        current = await api.post(base(), { ...body, confirmed: $("#sj-confirm").checked });
      }
      editing = false;
      await reload(current.id);
    } catch (err) { $("#sj-error").textContent = err.message; }
  });
}
