// The Link chart tab of a case: the people and organisations in the case, how they are related,
// and what the network's shape says. Relationships the material shows can be added from the
// suggestions; the chain between any two people can be traced.

import { api, enc, request } from "../api.js";
import { ico } from "../components.js";
import { $, dmy, html, on, setHTML, toast } from "../dom.js";
import { nodeGlyph, typeInfo } from "../icons.js";
import { state } from "../state.js";
import { openProfile } from "./profile.js";
import { current as selection, filtering, passes, select as selectRef, subscribe as onSelection } from "../app/selection.js";

/* global cytoscape */

const GROUP_COLOR = { family: "#e11d48", work: "#2563eb", business: "#d97706", social: "#7c3aed", shared: "#059669", other: "#6b7280" };
const GROUP_LABEL = { family: "Family", work: "Work", business: "Business & money", social: "Social", shared: "Shared details", other: "Other" };
const CLUSTER_COLORS = ["#4f5bd5", "#e54666", "#12a594", "#ef5f00", "#8e4ec6", "#ad7f00", "#0d8a7d", "#d6409f"];
const TYPE_MAP = { person: "person", organisation: "organization", username: "username", account: "social_profile", email: "email",
  phone: "phone", domain: "domain", ip: "ip_address", address: "location", location: "location", wallet: "crypto_wallet", document: "url" };
const canEdit = () => ["analyst", "admin"].includes(state.workspace?.role);

let el = null;
let caseRef = null;
let net = null;
let cy = null;
let selected = null;
let suggestions = null;
let routeResult = null;
const filters = { groups: new Set(Object.keys(GROUP_COLOR)), min: "possible", colour: "type", when: null, undated: true };
let playing = null;

// Relationships over time: which held at some point during a year (as the server's edges_at).
const yearOf = (d) => (d ? Number(String(d).slice(0, 4)) : null);
function heldIn(e, year) {
  if (!e.since && !e.until) return filters.undated;
  return (!e.since || yearOf(e.since) <= year) && (!e.until || yearOf(e.until) >= year);
}
function yearRange() {
  const years = net.edges.flatMap((e) => [yearOf(e.since), yearOf(e.until)]).filter(Boolean);
  return years.length ? [Math.min(...years), Math.max(...years, new Date().getFullYear())] : null;
}

export async function renderChart(target, caseObj) {
  el = target;
  caseRef = caseObj;
  el.dataset.mode = "chart";
  net = await api.get(`/api/cases/${enc(caseObj.id)}/network`);
  selected = null;
  routeResult = null;
  draw();
  followCaseSelection();
  following?.();
  following = onSelection((snap) => {
    if (!el?.isConnected || el.dataset.mode !== "chart") { following?.(); following = null; return; }
    if (snap.origin !== "chart") followCaseSelection();
  });
}

// ---------------------------------------------------------------------------- the case's one selection (1.234.0)
let following = null;
let selectedEdge = null; // a link of the case selected elsewhere: both ends and the line are highlighted

/** Show the case's selection here: an entity is selected as its node, a link as its line and both ends. */
function followCaseSelection() {
  const sel = selection().selected;
  const id = sel?.type === "item" ? sel.id : null;
  selected = id && nodeById(id) ? id : null;
  selectedEdge = id && !selected && net.edges.some((e) => e.id === id) ? id : null;
  routeResult = null;
  if (cy) {
    cy.$(":selected").unselect();
    if (selected) cy.getElementById(selected).select();
    const focus = selected || selectedEdge;
    if (focus && cy.getElementById(focus).nonempty()) cy.animate({ center: { eles: cy.getElementById(focus) }, duration: 250 });
  }
  drawSide();
  highlight();
}

/** Choosing a person here selects them for the case's other views too. */
function choose(id) {
  selected = id;
  selectedEdge = null;
  selectRef(id ? { type: "item", id } : null, "chart");
}

/** Nodes and lines the case's filter doesn't match are faded (they stay, so the shape of the network is kept). */
function filterFaded() {
  const f = selection().filters;
  if (!filtering(f)) return null;
  const want = (kind) => !f.kinds.length || f.kinds.includes(kind);
  const words = { text: f.text, kinds: [] };
  const keep = new Set();
  for (const n of net.nodes) if (want("entity") && passes(words, "", `${n.label} ${n.type}`)) keep.add(n.id);
  for (const e of net.edges) {
    const ends = `${nodeById(e.from)?.label || ""} ${nodeById(e.to)?.label || ""}`;
    if (want("link") && passes(words, "", `${e.text} ${ends}`)) keep.add(e.id);
  }
  return keep;
}

const rank = { confirmed: 0, likely: 1, possible: 2 };
const nodeById = (id) => net.nodes.find((n) => n.id === id);

function elements() {
  const maxDegree = Math.max(1, ...net.nodes.map((n) => n.degree || 0));
  const nodes = net.nodes.map((n) => {
    const info = typeInfo(TYPE_MAP[n.type] || "generic");
    const color = n.protected ? "#9ca3af" : filters.colour === "group" && n.cluster != null ? CLUSTER_COLORS[n.cluster % CLUSTER_COLORS.length] : info.color;
    return { data: { id: n.id, label: n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label, color,
      icon: nodeGlyph(n.protected ? "shield" : TYPE_MAP[n.type] || "generic"), size: 30 + 26 * ((n.degree || 0) / maxDegree) } };
  });
  const edges = net.edges.filter((e) => filters.groups.has(e.group) && rank[e.confidence] <= rank[filters.min]
    && (filters.when == null || heldIn(e, filters.when))).map((e) => ({
    data: { id: e.id, source: e.from, target: e.to, label: e.text, color: GROUP_COLOR[e.group], width: e.confidence === "confirmed" ? 3 : e.confidence === "likely" ? 2 : 1.5,
      style: e.confidence === "possible" ? "dashed" : "solid", arrow: e.symmetric ? "none" : "triangle" },
  }));
  return [...nodes, ...edges];
}

function mountGraph() {
  const box = $("#chart-canvas");
  if (!box) return;
  cy?.destroy();
  cy = cytoscape({
    container: box, elements: elements(), minZoom: 0.2, maxZoom: 3, wheelSensitivity: 0.25,
    style: [
      { selector: "node", style: { width: "data(size)", height: "data(size)", "background-color": "data(color)", "background-image": "data(icon)",
        "background-width": "55%", "background-height": "55%", label: "data(label)", "font-size": 11, "text-valign": "bottom", "text-margin-y": 5,
        color: getComputedStyle(document.documentElement).getPropertyValue("--text").trim() || "#111" } },
      { selector: "node:selected", style: { "border-width": 4, "border-color": "#111827" } },
      { selector: "edge", style: { width: "data(width)", "line-color": "data(color)", "line-style": "data(style)", "target-arrow-shape": "data(arrow)",
        "target-arrow-color": "data(color)", "curve-style": "bezier", opacity: 0.85, label: "", "font-size": 9, "text-rotation": "autorotate" } },
      { selector: "edge.show", style: { label: "data(label)", opacity: 1 } },
      { selector: ".faded", style: { opacity: 0.15 } },
      { selector: "node.on-route", style: { opacity: 1, "border-width": 4, "border-color": "#dc2626" } },
      { selector: "edge.on-route", style: { opacity: 1, "line-color": "#dc2626", "target-arrow-color": "#dc2626", width: 4, label: "data(label)" } },
    ],
    layout: { name: "cose", animate: false, padding: 30, nodeRepulsion: 9000, idealEdgeLength: 110 },
  });
  fadeIdle();
  cy.on("tap", "node", (e) => { choose(e.target.id()); routeResult = null; drawSide(); highlight(); });
  cy.on("tap", "edge", (e) => { selected = null; selectedEdge = e.target.id(); selectRef({ type: "item", id: selectedEdge }, "chart"); drawSide(); highlight(); });
  cy.on("tap", (e) => { if (e.target === cy) { choose(null); selectedEdge = null; drawSide(); highlight(); } });
  cy.on("mouseover", "node", (e) => { if (!routeResult) e.target.connectedEdges().addClass("show"); });
  cy.on("mouseout", "node", () => { if (!routeResult) cy.edges().removeClass("show"); });
  highlight();
}

function highlight() {
  if (!cy) return;
  cy.elements().removeClass("faded on-route show");
  if (routeResult?.found) {
    const ids = new Set(routeResult.steps.flatMap((s) => [s.from, s.to, s.edge]));
    cy.elements().forEach((x) => (ids.has(x.id()) ? x.addClass("on-route") : x.addClass("faded")));
  } else if (selected) {
    const hood = cy.getElementById(selected).closedNeighborhood();
    cy.elements().not(hood).addClass("faded");
    hood.edges().addClass("show");
  } else if (selectedEdge && cy.getElementById(selectedEdge).nonempty()) {
    const edge = cy.getElementById(selectedEdge);
    const hood = edge.union(edge.connectedNodes());
    cy.elements().not(hood).addClass("faded");
    edge.addClass("show");
  } else {
    const keep = filterFaded();
    if (keep) cy.elements().forEach((x) => { if (!keep.has(x.id())) x.addClass("faded"); });
  }
}

function personLink(id) {
  const n = nodeById(id);
  return n ? html`<a href="#" data-chart="select" data-id="${id}">${n.label}</a>` : "?";
}

function overview() {
  const a = net.analysis;
  return html`
    ${a.key_people.length ? html`<h3>Most connected</h3>${a.key_people.map((p) => html`<div class="small">${personLink(p.id)} <span class="muted">· ${p.connections} links</span></div>`)}` : ""}
    ${a.bridges.length ? html`<h3 style="margin-top:12px">Go-betweens</h3><p class="muted small">They connect groups that are otherwise apart.</p>${a.bridges.map((p) => html`<div class="small">${personLink(p.id)} <span class="muted">· links groups ${p.groups.map((g) => g + 1).join(" and ")}</span></div>`)}` : ""}
    ${a.clusters.length ? html`<h3 style="margin-top:12px">Groups (${a.clusters.length})</h3>${a.clusters.map((c) => html`<div class="small"><span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${CLUSTER_COLORS[c.id % CLUSTER_COLORS.length]}"></span> Group ${c.id + 1}: ${c.members.slice(0, 4).map((m) => nodeById(m)?.label).join(", ")}${c.size > 4 ? ` and ${c.size - 4} more` : ""}</div>`)}` : ""}
    ${a.isolated.length ? html`<h3 style="margin-top:12px">Not connected yet (${a.isolated.length})</h3><div class="small">${a.isolated.map((p, i) => html`${i ? ", " : ""}${personLink(p.id)}`)}</div>` : ""}
    ${!net.edges.length ? html`<p class="muted small">No links yet. Link people in the Overview tab, or look at the suggestions.</p>` : ""}`;
}

function details(id) {
  const n = nodeById(id);
  if (!n) return "";
  const mine = net.edges.filter((e) => e.from === id || e.to === id);
  return html`<h3>${n.label}</h3>
    <p class="muted small">${n.type}${n.protected ? " · protected: not named here, never profiled" : ""} · ${n.degree || 0} link${n.degree === 1 ? "" : "s"}${n.cluster != null ? ` · group ${n.cluster + 1}` : ""}</p>
    ${Object.keys(n.attributes || {}).length ? html`<dl class="kv">${Object.entries(n.attributes).map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>` : ""}
    ${mine.length ? html`<h3 style="margin-top:10px">Relationships</h3>${mine.map((e) => {
      const out = e.from === id;
      const other = out ? e.to : e.from;
      return html`<div class="small" style="margin-bottom:4px"><span style="color:${GROUP_COLOR[e.group]}">●</span> ${out || e.symmetric ? e.text : `${e.text} (from)`} ${personLink(other)} <span class="muted">· ${e.confidence}${e.since ? ` · since ${dmy(e.since)}` : ""}${e.until ? ` · until ${dmy(e.until)}` : ""}</span></div>`;
    })}` : ""}
    ${n.protected ? "" : html`<button class="btn sm" data-chart="profile" style="margin-top:8px">${ico("person")}Open full profile</button>`}
    <h3 style="margin-top:12px">How are they connected to…</h3>
    <div style="display:flex;gap:6px"><select class="select" id="chart-route-to" aria-label="Connected to">${net.nodes.filter((x) => x.id !== id).map((x) => html`<option value="${x.id}">${x.label}</option>`)}</select>
      <button class="btn sm" data-chart="route">Trace</button></div>
    ${routeResult ? routeView() : ""}`;
}

function edgeDetails(id) {
  const e = net.edges.find((x) => x.id === id);
  if (!e) return overview();
  return html`<h3>${personLink(e.from)} ${e.text} ${personLink(e.to)}</h3>
    <p class="muted small"><span style="color:${GROUP_COLOR[e.group]}">●</span> ${GROUP_LABEL[e.group] || e.group} · ${e.confidence}${e.since ? ` · since ${dmy(e.since)}` : ""}${e.until ? ` · until ${dmy(e.until)}` : ""}</p>
    ${e.why ? html`<p class="small">${e.why}</p>` : ""}`;
}

function routeView() {
  if (!routeResult.found) {
    return html`<p class="small" style="margin-top:8px">No chain of links joins them yet.${routeResult.common.length ? "" : " They share no connections."}</p>`;
  }
  return html`<div class="note" style="margin-top:8px"><b>${routeResult.hops} step${routeResult.hops === 1 ? "" : "s"}</b>, as strong as its weakest link: <span class="pill ${routeResult.strength === "confirmed" ? "ok" : routeResult.strength === "likely" ? "accent" : "warn"}">${routeResult.strength}</span>
    <ol class="small" style="margin:6px 0 0 18px">${routeResult.steps.map((s) => html`<li>${s.reversed ? html`<b>${s.to_label}</b> ${s.relationship} <b>${s.from_label}</b>` : html`<b>${s.from_label}</b> ${s.relationship} <b>${s.to_label}</b>`} <span class="muted">(${s.confidence})</span></li>`)}</ol>
    ${routeResult.common.length ? html`<p class="small" style="margin-top:6px">Connections in common: ${routeResult.common.map((c) => c.label).join(", ")}</p>` : ""}</div>`;
}

function suggestionsView() {
  if (!suggestions) return html`<button class="btn sm" data-chart="suggest">${ico("sparkle")}Find relationships in the material</button>`;
  if (!suggestions.suggestions.length) return html`<p class="muted small">No new relationships found in ${suggestions.documents_read} notes and documents and ${suggestions.scans_read} linked scans.</p>`;
  return html`<p class="muted small">From ${suggestions.documents_read} notes and documents and ${suggestions.scans_read} linked scans. Nothing is added until you choose.</p>
    ${suggestions.suggestions.map((s, i) => html`<div class="note" style="margin-bottom:6px">
      <div class="small"><span style="color:${GROUP_COLOR[s.group]}">●</span> <b>${s.from_label}</b> ${s.text} <b>${s.to_label}</b> <span class="pill ${s.confidence === "confirmed" ? "ok" : s.confidence === "likely" ? "accent" : "warn"}">${s.confidence}</span></div>
      <div class="muted small">${s.why}</div>
      ${canEdit() ? html`<button class="btn sm ghost" data-chart="accept" data-i="${i}" style="margin-top:4px">${ico("plus")}Add</button>` : ""}</div>`)}`;
}

function timeBar() {
  const range = yearRange();
  if (!range) return html`<p class="muted small" style="margin:0 0 8px">Give relationships start and end dates to watch the network change over time.</p>`;
  const [lo, hi] = range;
  return html`<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px" role="group" aria-label="Relationships over time">
    <button class="btn sm ghost" data-chart="play" aria-label="${playing ? "Pause" : "Play through the years"}">${playing ? "❚❚" : "▶"}</button>
    <input type="range" data-chart-time min="${lo}" max="${hi}" step="1" value="${filters.when ?? hi}" aria-label="Year" style="flex:1;min-width:160px">
    <b id="chart-when" style="min-width:70px">${filters.when ?? "All time"}</b>
    ${filters.when != null ? html`<button class="btn sm ghost" data-chart="alltime">All time</button>` : ""}
    <label class="small"><input type="checkbox" data-chart-undated ${filters.undated ? "checked" : ""}> Show undated links</label></div>`;
}

function fadeIdle() {
  if (!cy || filters.when == null) return;
  cy.nodes().forEach((n) => { if (!n.connectedEdges().length) n.style("opacity", 0.25); });
}

async function downloadBlob(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function chartPng() {
  return cy ? cy.png({ full: true, scale: 2, bg: "#ffffff", maxWidth: 4000, maxHeight: 4000 }) : null;
}

function drawSide() {
  const side = $("#chart-side");
  if (!side) return;
  setHTML(side, html`${selected ? details(selected) : selectedEdge ? edgeDetails(selectedEdge) : overview()}
    <h3 style="margin-top:16px">${ico("sparkle")}Suggested relationships</h3>${suggestionsView()}`);
}

function draw() {
  if (!el) return;
  setHTML(el, html`<div class="card card-pad">
    <div class="card-head"><h2>${ico("graph")}Link chart</h2>
      <span style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
        <select class="select sm" data-chart-filter="min" aria-label="How sure"><option value="possible" ${filters.min === "possible" ? "selected" : ""}>All links</option><option value="likely" ${filters.min === "likely" ? "selected" : ""}>Likely and confirmed</option><option value="confirmed" ${filters.min === "confirmed" ? "selected" : ""}>Confirmed only</option></select>
        <select class="select sm" data-chart-filter="colour" aria-label="Colour people by"><option value="type" ${filters.colour === "type" ? "selected" : ""}>Colour by type</option><option value="group" ${filters.colour === "group" ? "selected" : ""}>Colour by group</option></select>
        <button class="btn sm ghost" data-chart="fit">${ico("fit")}Fit</button>
        <button class="btn sm ghost" data-chart="png" title="Download the chart as a picture">${ico("download")}Picture</button>
        <button class="btn sm" data-chart="pdf" title="The chart, key people, groups and every relationship, as a PDF">${ico("report")}PDF report</button></span></div>
    ${timeBar()}
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px" role="group" aria-label="Kinds of relationship">${Object.entries(GROUP_LABEL).map(([g, label]) => html`<label class="pill" style="cursor:pointer;border:1px solid ${GROUP_COLOR[g]}"><input type="checkbox" data-chart-group="${g}" ${filters.groups.has(g) ? "checked" : ""}> <span style="color:${GROUP_COLOR[g]}">●</span> ${label}</label>`)}
      <span class="muted small" style="align-self:center">Solid: confirmed · thinner: likely · dashed: possible. Bigger: more connected.</span></div>
    <div class="chart-layout">
      <div id="chart-canvas" style="height:560px;border:1px solid var(--border);border-radius:10px;background:var(--bg)" role="img" aria-label="Network of people and organisations in this case"></div>
      <div id="chart-side" style="max-height:560px;overflow:auto"></div>
    </div>
  </div>`);
  mountGraph();
  drawSide();
}

function stopPlay() {
  clearInterval(playing);
  playing = null;
}

export function initChart(root) {
  root.addEventListener("input", (e) => {  // the slider follows the finger, not just the release
    if (e.target.dataset?.chartTime === undefined || !el?.contains(e.target)) return;
    filters.when = Number(e.target.value);
    $("#chart-when").textContent = filters.when;
    mountGraph();
  });
  root.addEventListener("change", (e) => {
    const t = e.target;
    if (!el || !el.contains(t)) return;
    if (t.dataset.chartGroup) {
      if (t.checked) filters.groups.add(t.dataset.chartGroup); else filters.groups.delete(t.dataset.chartGroup);
      mountGraph();
    } else if (t.dataset.chartTime !== undefined) {
      filters.when = Number(t.value);
      $("#chart-when").textContent = filters.when;
      mountGraph();
    } else if (t.hasAttribute("data-chart-undated")) {
      filters.undated = t.checked;
      mountGraph();
    } else if (t.dataset.chartFilter) {
      filters[t.dataset.chartFilter] = t.value;
      mountGraph();
    }
  });
  on(root, "click", "[data-chart]", async (e, btn) => {
    e.preventDefault();
    try {
      const act = btn.dataset.chart;
      if (act === "fit") return cy?.fit(undefined, 30);
      if (act === "png") return cy && downloadBlob(cy.png({ full: true, scale: 2, bg: "#ffffff", maxWidth: 4000, maxHeight: 4000, output: "blob" }), `argus-network-${caseRef.id}.png`);
      if (act === "pdf") {
        btn.disabled = true;
        try {
          const res = await request(`/api/cases/${enc(caseRef.id)}/network.pdf`, { method: "POST", raw: true,
            body: { chart_png: chartPng(), ...(filters.when != null ? { as_of: String(filters.when) } : {}) } });
          return downloadBlob(await res.blob(), `argus-network-${caseRef.id}.pdf`);
        } finally { btn.disabled = false; }
      }
      if (act === "alltime") { stopPlay(); filters.when = null; return draw(); }
      if (act === "play") {
        if (playing) { stopPlay(); return draw(); }
        const [lo, hi] = yearRange();
        filters.when = filters.when == null || filters.when >= hi ? lo : filters.when;
        playing = setInterval(() => {
          if (!el?.isConnected || filters.when >= hi) { stopPlay(); return draw(); }
          filters.when += 1;
          $("#chart-when").textContent = filters.when;
          const slider = el.querySelector("[data-chart-time]");
          if (slider) slider.value = filters.when;
          mountGraph();
        }, 1100);
        return draw();
      }
      if (act === "profile") return openProfile(caseRef, selected);
      if (act === "select") { choose(btn.dataset.id); routeResult = null; cy?.$(":selected").unselect(); cy?.getElementById(selected).select(); drawSide(); return highlight(); }
      if (act === "route") {
        routeResult = await api.get(`/api/cases/${enc(caseRef.id)}/network/path?source=${enc(selected)}&target=${enc($("#chart-route-to").value)}`);
        drawSide();
        return highlight();
      }
      if (act === "suggest") {
        btn.disabled = true;
        suggestions = await api.get(`/api/cases/${enc(caseRef.id)}/network/suggestions`);
        return drawSide();
      }
      if (act === "accept") {
        const s = suggestions.suggestions[Number(btn.dataset.i)];
        await api.post(`/api/cases/${enc(caseRef.id)}/items`, { kind: "link", data: { from: s.from, to: s.to, relation: s.kind, confidence: s.confidence, label: s.text, why: s.why } });
        suggestions.suggestions.splice(Number(btn.dataset.i), 1);
        toast("Relationship added", "success");
        net = await api.get(`/api/cases/${enc(caseRef.id)}/network`);
        mountGraph();
        drawSide();
      }
    } catch (err) {
      toast(err.message, "error", 8000);
    }
  });
}
