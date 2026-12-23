// Research tools in a case: a page's history in the Internet Archive (any version can be captured
// as evidence), and where else an image appears (TinEye inside Argus; other engines in the browser).

import { api, enc, request } from "../api.js";
import { ico } from "../components.js";
import { $, dmy, formatDate, html, on, parseDmy, setHTML, toast } from "../dom.js";

const safe = (u) => /^https?:\/\//i.test(u || "");
const ext = (url, text) => html`<a href="${url}" style="text-decoration:underline" target="_blank" rel="noopener noreferrer nofollow" referrerpolicy="no-referrer">${text} ↗</a>`;

/** One-click searches on other engines for an image's address (they open in the browser). */
export function imageSearchLinks(url) {
  if (!safe(url)) return "";
  const u = encodeURIComponent(url);
  const engines = [["Google Lens", `https://lens.google.com/uploadbyurl?url=${u}`], ["Bing", `https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:${u}`],
    ["Yandex", `https://yandex.com/images/search?rpt=imageview&url=${u}`], ["TinEye", `https://tineye.com/search?url=${u}`]];
  return html`<div class="small" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">${ico("search")} Search this picture elsewhere:
    ${engines.map(([name, link]) => ext(link, name))}</div>
    <p class="muted small" style="margin:4px 0 0">These open the search engine in your browser: it sees the picture's address and your connection. In a case, Reverse image search goes through the case's route instead.</p>`;
}

function modal(title, intro, body) {
  document.querySelector(".research-modal")?.remove();
  const root = document.createElement("div");
  root.className = "modal-root open research-modal";
  setHTML(root, html`<div class="modal-backdrop" data-close-research></div>
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="research-title" style="max-width:760px;width:calc(100vw - 32px)">
      <div class="modal-head"><div><h2 id="research-title">${title}</h2><p class="muted small">${intro}</p></div>
        <button type="button" class="btn ghost sm icon" data-close-research aria-label="Close">${ico("x")}</button></div>
      <div class="modal-body" style="max-height:65vh;overflow:auto">${body}</div></div>`);
  document.body.append(root);
  root.addEventListener("click", (e) => { if (e.target.closest("[data-close-research]")) root.remove(); });
  root.addEventListener("keydown", (e) => { if (e.key === "Escape") root.remove(); });
  return root;
}

// ------------------------------------------------------------------ page history
export function openPageHistory(caseId, onCaptured, preset = "") {
  const root = modal("Page history", "Every different version of a web page that the Internet Archive holds. Open one to read it, or capture it into this case as evidence (with a fingerprint and a record of who handled it).",
    html`<form id="history-form" class="filters"><input class="input" id="history-url" placeholder="https://example.com/about" value="${preset}" style="flex:1;min-width:220px" aria-label="Web address" required>
      <button class="btn primary" type="submit">${ico("search")}Look up</button></form><div id="history-out" style="margin-top:12px"></div>`);
  const out = $("#history-out", root);
  $("#history-url", root).focus();
  $("#history-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = $("#history-url", root).value.trim();
    setHTML(out, html`<p class="muted small">Asking the Internet Archive…</p>`);
    try {
      const h = await api.get(`/api/cases/${enc(caseId)}/page-history?url=${encodeURIComponent(url)}`);
      if (!h.versions.length) return setHTML(out, html`<p class="muted">The archive holds no copy of ${h.url}. Capture it now (Capture a page) to keep today's version.</p>`);
      setHTML(out, html`<p class="small"><b>${h.versions.length} different version${h.versions.length === 1 ? "" : "s"}</b> of ${h.url}, from ${formatDate(h.first_seen)} to ${formatDate(h.last_seen)}.</p>
        <table class="table"><tbody>${h.versions.slice().reverse().map((v) => html`<tr>
          <td>${formatDate(v.date)}${v.status && v.status !== "200" ? html` <span class="pill warn">${v.status}</span>` : ""}</td>
          <td class="small">${ext(v.archive_url, "Open")}</td>
          <td class="actions"><button class="btn sm" data-capture="${v.archive_url}" data-date="${v.date}">${ico("eye")}Capture as evidence</button></td></tr>`)}</tbody></table>`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
  on(root, "click", "[data-capture]", async (_e, btn) => {
    btn.disabled = true;
    btn.textContent = "Capturing…";
    try {
      await api.post(`/api/cases/${enc(caseId)}/captures`, { url: btn.dataset.capture, note: `Archived copy (Internet Archive) from ${formatDate(btn.dataset.date)} of ${$("#history-url", root).value.trim()}` });
      btn.textContent = "Captured";
      toast("The archived version is in the case's evidence", "success");
      onCaptured?.();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Capture as evidence";
      toast(err.message, "error", 6000);
    }
  });
}

// ------------------------------------------------------------------ reverse image search
export async function openImageSearch(caseId, preset = "") {
  const status = await api.get("/api/image-search").catch(() => ({ tineye: false }));
  const root = modal("Reverse image search", "Where else a picture appears on the web: other profiles using the same photo, the site it was first published on, older copies.",
    html`<form id="image-form" class="filters"><input class="input" id="image-url" placeholder="The picture's web address: https://…/photo.jpg" value="${preset}" style="flex:1;min-width:220px" aria-label="Picture address" required>
      <button class="btn primary" type="submit">${ico("search")}${status.tineye ? "Search with TinEye" : "Show search links"}</button></form>
      ${status.tineye ? "" : html`<p class="muted small" style="margin-top:6px">TinEye results inside Argus need the server's TinEye key, which its owner adds. The links below work without one.</p>`}
      <div id="image-links" style="margin-top:10px"></div><div id="image-out" style="margin-top:12px"></div>`);
  const out = $("#image-out", root);
  $("#image-url", root).focus();
  $("#image-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = $("#image-url", root).value.trim();
    if (!safe(url)) return setHTML(out, html`<p class="error-text">Give the picture's web address, starting with https://</p>`);
    setHTML($("#image-links", root), imageSearchLinks(url));
    if (!status.tineye) return setHTML(out, html``);
    setHTML(out, html`<p class="muted small">Asking TinEye…</p>`);
    try {
      const r = await api.post(`/api/cases/${enc(caseId)}/image-search`, { image_url: url });
      if (!r.matches.length) return setHTML(out, html`<p class="muted">TinEye has not seen this picture anywhere else. That can mean it's original, or only that it isn't indexed: try the other engines too.</p>`);
      setHTML(out, html`<p class="small"><b>Found on ${r.total} page${r.total === 1 ? "" : "s"}</b>${r.matches.length < r.total ? `; the ${r.matches.length} best matches below` : ""}. Capture any page as evidence with Capture a page.</p>
        <table class="table"><tbody>${r.matches.map((m) => html`<tr><td><b>${m.domain || "?"}</b>${m.size ? html`<div class="muted small">${m.size}</div>` : ""}</td>
          <td class="small">${m.pages.map((p) => html`<div>${safe(p.url) ? ext(p.url, p.url.length > 70 ? `${p.url.slice(0, 70)}…` : p.url) : p.url}${p.crawled ? html` <span class="muted">· seen ${dmy(p.crawled)}</span>` : ""}</div>`)}</td>
          <td class="small">${m.first_seen ? `first seen ${dmy(m.first_seen)}` : ""}</td></tr>`)}</tbody></table>`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
  if (preset) $("#image-form", root).requestSubmit();
}

// ------------------------------------------------------------------ director on a date
const VERDICT = {
  director: ["ok", "Director on that date"],
  not_director: ["warn", "Not a director on that date"],
  ambiguous: ["warn", "More than one person of this name"],
  not_found: ["", "Not on the register"],
};

export function openDirectorCheck(caseId, onSaved) {
  const root = modal("Director on a date", "Was this person a director of this company on a given date, for example when a contract was awarded? Answered from the Companies House register, with the sources and the checks that could overturn it.",
    html`<form id="director-form" class="form-grid" style="display:grid;gap:8px">
      <label>Person's name<input class="input" id="dc-name" placeholder="John Smith" required minlength="3" maxlength="120"></label>
      <label>Award notice on Find a Tender <span class="muted small">(optional: gives the date and the supplier)</span><input class="input" id="dc-notice" placeholder="012345-2026 or https://www.find-tender.service.gov.uk/Notice/…"></label>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <label style="flex:1;min-width:160px">Company number<input class="input" id="dc-number" placeholder="From the notice, or 01234567" maxlength="10"></label>
        <label style="flex:1;min-width:160px">Date<input class="input" id="dc-date" inputmode="numeric" placeholder="DD/MM/YYYY" autocomplete="off"></label>
        <label style="flex:1;min-width:160px">Notice date to check<select class="input" id="dc-basis"><option value="">Award (else signature)</option><option value="award">Award decision</option><option value="signed">Contract signed</option><option value="published">Notice published</option></select></label>
      </div>
      <label class="check-row"><input type="checkbox" id="dc-save" checked> Keep the answer as a note in this case</label>
      <div><button class="btn primary" type="submit">${ico("search")}Check</button></div></form>
      <div id="director-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#director-out", root);
  $("#dc-name", root).focus();
  $("#director-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { name: $("#dc-name", root).value.trim(), notice: $("#dc-notice", root).value.trim(), company_number: $("#dc-number", root).value.trim(),
      date: parseDmy($("#dc-date", root).value), save: $("#dc-save", root).checked };
    if (body.date === null) return toast("Give the date as DD/MM/YYYY", "error");
    if ($("#dc-basis", root).value) body.basis = $("#dc-basis", root).value;
    setHTML(out, html`<p class="muted small">Reading the register…</p>`);
    try {
      const r = await api.post(`/api/cases/${enc(caseId)}/checks/director`, body);
      const [tone, label] = VERDICT[r.verdict] || ["", r.verdict];
      const n = r.notice;
      setHTML(out, html`<p><span class="pill ${tone}">${label}</span> ${r.summary}</p>
        <p class="muted small">Date checked: <b>${dmy(r.question.date)}</b>, ${r.question.basis_text}.${n ? html` Notice: ${ext(n.url, n.title || n.id)}${n.buyer ? `, buyer ${n.buyer}` : ""}.` : ""}</p>
        ${r.officers.length ? html`<h3 class="small">On the register</h3><table class="table"><thead><tr><th>Officer</th><th>Appointed</th><th>Resigned</th><th>Born</th></tr></thead><tbody>
          ${r.officers.map((m) => html`<tr><td>${ext(m.url, m.name)} <span class="muted small">${m.role}</span>${m.in_post ? html` <span class="pill ok">in post</span>` : ""}</td>
            <td>${dmy(m.appointed_on) || "?"}</td><td>${dmy(m.resigned_on) || "-"}</td><td>${dmy(m.born) || "not given"}</td></tr>`)}</tbody></table>` : ""}
        ${r.filings.length ? html`<h3 class="small">When it happened, and when it was filed</h3><table class="table"><thead><tr><th>Form</th><th>Took effect</th><th>Filed</th><th></th></tr></thead><tbody>
          ${r.filings.map((f) => html`<tr><td>${f.type} <span class="muted small">${f.what}</span></td><td>${dmy(f.effective) || "?"}</td>
            <td>${dmy(f.filed) || "?"}${f.days_late > 14 ? html` <span class="pill warn">${f.days_late} days later</span>` : ""}</td>
            <td class="small">${ext(f.url, "Filing")}${f.document ? html` · ${ext(f.document, "Form")}` : ""}</td></tr>`)}</tbody></table>` : ""}
        <h3 class="small">Checks that could overturn this</h3><ul class="small">${r.overturn.map((x) => html`<li>${x}</li>`)}</ul>
        <h3 class="small">Sources</h3><ul class="small">${r.sources.map((s) => html`<li>${ext(s.url, s.title)}</li>`)}</ul>
        ${r.item_id ? html`<p class="muted small">Kept in the case as a note.</p>` : ""}`);
      if (r.item_id) onSaved?.();
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
}

// ------------------------------------------------------------------ reading a document
/** Read a web page or PDF (or evidence already in the case) for names: each passage with its page,
 *  section and paragraph, a link straight to it, and a button to keep it in the case as a cited quote. */
const ANSWER = { names_person: "ok", names_initials: "warn", names_other: "critical", role_only: "warn", person_only: "", neither: "" };

export function openDocumentReader(caseId, onSaved, { url = "", captureId = "", terms = [], question = null } = {}) {
  const root = modal("Read a document", "The passages of a web page or PDF that mention someone, each with its page, section and paragraph. The document is preserved as evidence first, so every quote can be checked against the exact copy.",
    html`<form id="doc-form" style="display:grid;gap:8px">
      ${question ? html`<p class="small">Each passage is checked against the question: who was ${question.role} of ${question.organisation} in ${question.when}${question.person ? ` (named so far: ${question.person})` : ""}?</p>` : ""}
      ${captureId ? html`<p class="small">Reading evidence already in the case.</p>` : html`<label>Web page or PDF<input class="input" id="doc-url" placeholder="https://…/report.pdf" value="${url}" required></label>`}
      <label>Names and identifiers to find <span class="muted small">(one per line, up to 10)</span><textarea class="input" id="doc-terms" rows="3" required>${terms.join("\n")}</textarea></label>
      <div><button class="btn primary" type="submit">${ico("search")}Read it</button></div></form>
      <div id="doc-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#doc-out", root);
  let result = null;
  ($("#doc-url", root) || $("#doc-terms", root)).focus();
  $("#doc-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { terms: $("#doc-terms", root).value.split("\n").map((t) => t.trim()).filter(Boolean).slice(0, 10) };
    if (question) body.question = question;
    if (captureId) body.capture_id = captureId; else body.url = $("#doc-url", root).value.trim();
    setHTML(out, html`<p class="muted small">${captureId ? "Reading…" : "Preserving and reading the document…"}</p>`);
    try {
      result = await api.post(`/api/cases/${enc(caseId)}/documents/read`, body);
      captureId = result.capture.id;
      onSaved?.();
      const d = result.document;
      const dates = Object.entries(d.dates || {}).map(([k, v]) => `${k} ${dmy(v)}`).join(", ");
      setHTML(out, html`<p class="small"><b>${d.title || result.capture.url || "The document"}</b>: ${d.kind === "pdf" ? `PDF, ${d.pages} page${d.pages === 1 ? "" : "s"}` : "web page"}, ${d.paragraphs} paragraphs${d.author ? `, by ${d.author}` : ""}.
          ${dates ? html`<br><span class="muted">The document's own dates (when it was written, not when what it describes happened): ${dates}.</span>` : ""}</p>
        ${d.notes.map((n) => html`<p class="small error-text">${n}</p>`)}
        <p class="small"><b>${result.passages.length} passage${result.passages.length === 1 ? "" : "s"}</b> mention${result.passages.length === 1 ? "s" : ""} ${result.terms.join(", ")}.</p>
        <ol class="small" style="display:grid;gap:10px;padding-inline-start:20px">${result.passages.map((p, i) => html`<li>
          <blockquote style="margin:0 0 4px;padding-inline-start:10px;border-inline-start:3px solid var(--border)">${p.quote}</blockquote>
          ${p.answer ? html`<div style="margin:2px 0 4px"><span class="pill ${ANSWER[p.answer.verdict] ?? ""}">${p.answer.summary}</span></div>` : ""}
          <span class="muted">${p.where}</span> · ${ext(p.link, "Open at the passage")}
          ${p.links.length ? html`<div class="muted">Cites: ${p.links.slice(0, 5).map((l, j) => html`${j ? ", " : ""}${ext(l.url, l.text || new URL(l.url).hostname)}`)}</div>` : ""}
          <div style="margin-top:4px;display:flex;gap:6px;flex-wrap:wrap"><button class="btn sm" data-keep="${i}">${ico("plus")}Keep in the case</button>
            <button class="btn sm ghost" data-trace="${i}" title="Follow what this passage cites, step by step, to the original record">${ico("paths")}Trace citations</button></div>
          <div data-trace-out="${i}" aria-live="polite"></div></li>`)}</ol>`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
  on(root, "click", "[data-trace]", async (_e, btn) => {
    const i = btn.dataset.trace;
    const p = result?.passages[Number(i)];
    if (!p) return;
    const box = $(`[data-trace-out="${i}"]`, root);
    btn.disabled = true;
    setHTML(box, html`<p class="muted small">Following the citations: each source is preserved and read. This can take a minute…</p>`);
    try {
      let item = await api.post(`/api/cases/${enc(caseId)}/citations/trace`, { capture_id: captureId, index: p.index, quote: p.quote, terms: result.terms });
      for (let n = 0; item.data.trace.status === "running" && n < 120 && root.isConnected; n++) {
        await new Promise((r) => setTimeout(r, 2000));
        item = await api.get(`/api/cases/${enc(caseId)}/citations/${enc(item.id)}`);
      }
      setHTML(box, traceView(item.data.trace));
      onSaved?.();
    } catch (err) {
      setHTML(box, html`<p class="error-text small">${err.message}</p>`);
    } finally {
      btn.disabled = false;
    }
  });
  on(root, "click", "[data-keep]", async (_e, btn) => {
    const p = result?.passages[Number(btn.dataset.keep)];
    if (!p) return;
    btn.disabled = true;
    try {
      await api.post(`/api/cases/${enc(caseId)}/documents/${enc(captureId)}/passages`, { index: p.index, quote: p.quote });
      btn.textContent = "Kept";
      toast("The passage is in the case, with where it is and the preserved copy", "success");
      onSaved?.();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, "error", 6000);
    }
  });
}

const SUPPORT = { states: ["ok", "states it"], partly: ["warn", "states part of it"], silent: ["", "does not state it"], nothing_to_check: ["", "nothing to check"] };
const TRACE_LABEL = {
  original_states: ["ok", "Original record states it"], original_partly: ["warn", "Original record states part"],
  original_silent: ["warn", "Original record does not state it"], secondary_only: ["warn", "No original record reached"],
  not_supported: ["warn", "Sources do not state it"], no_citations: ["", "Nothing cited"], unreachable: ["warn", "Sources unreadable"],
  failed: ["warn", "Stopped"],
};

/** A citation trace: the answer, the facts checked, and every source at every step. */
export function traceView(t) {
  if (t.status === "running") return html`<p class="muted small">Still tracing: the result will be in the case as a note.</p>`;
  return html`<div class="small" style="margin-top:6px;padding:8px;border:1px solid var(--border);border-radius:8px">
    <p style="margin:0 0 4px"><span class="pill ${(TRACE_LABEL[t.verdict] || [""])[0]}">${(TRACE_LABEL[t.verdict] || ["", t.verdict])[1]}</span> ${t.verdict_text}</p>
    <p class="muted" style="margin:0 0 6px">Facts checked: ${t.facts.length ? t.facts.map((f) => f.text).join(", ") : "none (no names, dates or numbers in the passage)"}.</p>
    ${t.steps.map((st) => html`<div style="margin-top:6px"><b>Step ${st.depth}</b><ul style="margin:4px 0;padding-inline-start:18px">${st.checked.map((c) => {
      const [tone, label] = c.support ? SUPPORT[c.support.level] || ["", c.support.level] : ["warn", "could not be read"];
      return html`<li>${ext(c.url, c.title || new URL(c.url).hostname)} <span class="muted">(${c.via}${c.original ? `, ${c.original}` : ""}${c.archived ? `, Internet Archive copy of ${dmy(c.archived.slice(0, 10))}` : ""})</span>
        <span class="pill ${tone}">${label}</span>
        ${c.support?.missing?.length ? html`<span class="muted"> does not state: ${c.support.missing.map((f) => f.text).join(", ")}</span>` : ""}
        ${c.support?.passage ? html`<div>${ext(c.support.passage.link, c.support.passage.where)}</div>` : ""}
        ${c.detail ? html`<div class="muted">${c.detail}</div>` : ""}</li>`;
    })}</ul></div>`)}
    <p class="muted" style="margin:6px 0 0">Every source read is preserved in the case's evidence; the trace is a note in the case.</p></div>`;
}

// ------------------------------------------------------------------ a time-window search
const WINDOW = { inside: ["ok", "Dated inside the window"], undated: ["", "No date given"], outside: ["warn", "Dated outside the window"] };

export function openWindowSearch(caseId, onSaved, { terms = [], fill = null } = {}) {
  const query = fill?.query ?? (terms[0] ? `"${terms[0]}"` : "");
  const root = modal("Search a time window", "What the web or the news said between two dates, from every search engine that can limit its results to dates. Each result is dated again from what the engine says of it: read the page itself before relying on its date. Give a site too to list its pages the Internet Archive copied in the window.",
    html`<form id="window-form" style="display:grid;gap:8px">
      <label>Search for <span class="muted small">(a name in quotes, words, site:example.com…; or leave empty and give a site)</span><input class="input" id="tw-query" value="${query}" maxlength="300"></label>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <label style="flex:1;min-width:150px">From<input class="input" id="tw-since" inputmode="numeric" placeholder="DD/MM/YYYY" autocomplete="off" required></label>
        <label style="flex:1;min-width:150px">To <span class="muted small">(empty: today)</span><input class="input" id="tw-until" inputmode="numeric" placeholder="DD/MM/YYYY" autocomplete="off"></label>
        <label style="flex:2;min-width:200px">Site's archived pages <span class="muted small">(optional)</span><input class="input" id="tw-site" placeholder="example.com" maxlength="300"></label>
      </div>
      <label class="check-row"><input type="checkbox" id="tw-news"> News only</label>
      <label class="check-row"><input type="checkbox" id="tw-save" checked> Keep the results as a note in this case</label>
      <div><button class="btn primary" type="submit">${ico("search")}Search</button></div></form>
      <div id="window-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#window-out", root);
  if (fill) {
    $("#tw-since", root).value = fill.since ? dmy(fill.since) : "";
    $("#tw-until", root).value = fill.until ? dmy(fill.until) : "";
    $("#tw-news", root).checked = !!fill.news;
  }
  $(query ? "#tw-since" : "#tw-query", root).focus();
  $("#window-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const since = parseDmy($("#tw-since", root).value);
    const until = parseDmy($("#tw-until", root).value);
    if (!since) return toast("Give the From date as DD/MM/YYYY", "error");
    if (until === null) return toast("Give the To date as DD/MM/YYYY", "error");
    const body = { query: $("#tw-query", root).value.trim(), since, until, site: $("#tw-site", root).value.trim(),
      news: $("#tw-news", root).checked, save: $("#tw-save", root).checked };
    if (!body.query && !body.site) return toast("Give something to search for, or a site", "error");
    setHTML(out, html`<p class="muted small">Searching…</p>`);
    try {
      const r = await api.post(`/api/cases/${enc(caseId)}/search/window`, body);
      if (r.item_id) onSaved?.();
      const span = `${dmy(r.since)} to ${dmy(r.until)}`;
      const engines = Object.keys(r.engines);
      setHTML(out, html`${r.query ? html`<p class="small"><b>${r.results.length} result${r.results.length === 1 ? "" : "s"}</b> for ${r.query}, ${span}:
          ${r.counts.inside} dated inside the window, ${r.counts.undated} undated, ${r.counts.outside} outside it.
          <span class="muted">Engines: ${engines.join(", ") || "none"}.${Object.keys(r.skipped).length ? ` Not asked (no date filter): ${Object.keys(r.skipped).join(", ")}.` : ""}${Object.keys(r.errors).length ? ` Failed: ${Object.keys(r.errors).join(", ")}.` : ""}</span>${r.item_id ? html` <span class="pill ok">Kept as a case note</span>` : ""}</p>
        <table class="table"><tbody>${r.results.map((x) => { const [tone, label] = WINDOW[x.window]; return html`<tr>
          <td style="white-space:nowrap"><span class="pill ${tone}" title="${label}${x.date_text ? ` (the engine says “${x.date_text}”)` : ""}">${x.date ? dmy(x.date) : "no date"}</span></td>
          <td style="word-break:break-word">${safe(x.url) ? ext(x.url, x.title || x.url) : x.url}<div class="muted small">${x.description}</div><div class="muted small">${x.engines.join(", ")}</div>
            ${safe(x.url) ? html`<div style="display:flex;gap:6px;margin-top:4px"><button class="btn sm" data-tw-read="${x.url}">${ico("report")}Read</button><button class="btn sm" data-tw-capture="${x.url}">${ico("eye")}Capture</button></div>` : ""}</td></tr>`; })}</tbody></table>` : ""}
        ${r.archive ? html`<h3 class="small">Pages of ${r.archive.site} the Internet Archive copied, ${span}: ${r.archive.pages.length}</h3>
          ${r.archive.pages.length ? html`<table class="table"><tbody>${r.archive.pages.map((p) => html`<tr><td style="white-space:nowrap">${formatDate(p.date)}</td>
            <td style="word-break:break-all">${ext(p.archive_url, p.url)}</td>
            <td class="actions"><button class="btn sm" data-tw-capture="${p.archive_url}" data-tw-date="${p.date}" data-tw-of="${p.url}">${ico("eye")}Capture</button></td></tr>`)}</tbody></table>` : html`<p class="muted small">The archive has no copies from the window.</p>`}` : ""}`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
  on(root, "click", "[data-tw-read]", (_e, btn) => openDocumentReader(caseId, onSaved, { url: btn.dataset.twRead, terms }));
  on(root, "click", "[data-tw-capture]", async (_e, btn) => {
    btn.disabled = true;
    btn.textContent = "Capturing…";
    const note = btn.dataset.twDate ? `Archived copy (Internet Archive) from ${formatDate(btn.dataset.twDate)} of ${btn.dataset.twOf}` : "Found by a time-window search";
    try {
      await api.post(`/api/cases/${enc(caseId)}/captures`, { url: btn.dataset.twCapture, note });
      btn.textContent = "Captured";
      toast("Captured into the case's evidence", "success");
      onSaved?.();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Capture";
      toast(err.message, "error", 6000);
    }
  });
}

// ------------------------------------------------------------------ challenging a finding
const CHALLENGE = { contradicted: ["critical", "Contradicted"], weak_basis: ["warn", "Weak basis"], holds_up: ["ok", "Holds up"] };

export function challengePill(ch) {
  if (!ch) return "";
  const [tone, label] = CHALLENGE[ch.verdict] || ["", ch.verdict];
  return html`<span class="pill ${tone}" title="${ch.summary} (challenged ${dmy(ch.at)} by ${ch.by})">Challenged: ${label}</span>`;
}

export function openChallenge(path, cand, onDone) {
  const profile = cand.kind === "profile";
  const root = modal("Challenge this finding", "Look for the evidence that would show it is wrong: what it rests on (scored without it, so it cannot vouch for itself), what contradicts it among the known details and the other confirmed findings, whether its dates are possible, and the tests that would settle it.",
    html`<form id="challenge-form" style="display:grid;gap:8px">
      <p class="small"><b>${cand.label}</b> <span class="muted">(${cand.status === "confirmed" ? "marked theirs" : "to review"})</span></p>
      ${profile ? html`<label class="check-row"><input type="checkbox" id="ch-namesakes"> Count other accounts on the same site under the same name <span class="muted small">(one web search)</span></label>` : ""}
      <label class="check-row"><input type="checkbox" id="ch-save" checked> Keep the answer as a note in this case</label>
      <div><button class="btn primary" type="submit">${ico("search")}Challenge it</button></div></form>
      <div id="challenge-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#challenge-out", root);
  $("#challenge-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    setHTML(out, html`<p class="muted small">Looking for what would prove it wrong…</p>`);
    try {
      const r = await api.post(`${path}/candidates/${enc(cand.id)}/challenge`, { namesakes: !!$("#ch-namesakes", root)?.checked, save: $("#ch-save", root).checked });
      const [tone, label] = CHALLENGE[r.verdict] || ["", r.verdict];
      const list = (title, items) => (items.length ? html`<h3 class="small">${title}</h3><ul class="small">${items.map((x) => html`<li>${x}</li>`)}</ul>` : "");
      setHTML(out, html`<p><span class="pill ${tone}">${label}</span> ${r.summary}${r.item_id ? html` <span class="pill ok">Kept as a case note</span>` : ""}</p>
        ${list("Against it", r.against.map((a) => html`<b>${a.check}:</b> ${a.detail}`))}
        ${list("Weaknesses", r.weak)}
        ${list("What it rests on (without itself)", r.rests_on.length ? r.rests_on : ["nothing beyond the search that found it"])}
        ${r.namesakes?.examples?.length ? list(`Others under the name (${r.namesakes.count})`, r.namesakes.examples.map((x) => (safe(x.url) ? ext(x.url, x.title || x.url) : x.url))) : ""}
        ${list("Checked", r.checked)}
        ${list("Tests that would settle it", r.tests)}`);
      onDone?.();
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
}

// ------------------------------------------------------------------ coverage
const STATUS = { answered: ["ok", "Answered"], no_results: ["", "No results"], failed: ["critical", "Did not answer"], not_asked: ["", "Not asked"] };
const PLACE = { inside: ["ok", "in the period"], before: ["", "before"], after: ["warn", "after"], undated: ["", "undated"] };

export function openCoverage(caseId, onSaved, { person = "", role = "", organisation = "" } = {}) {
  const root = modal("Check coverage", "Who held a role in a period, and what the sources can actually tell you. For each source: what it covers, whether it answered, and the years its results span. Results that repeat one account are grouped, and the gap the sources leave is named, with where to look next. A gap is not a negative finding.",
    html`<form id="cov-form" style="display:grid;gap:8px">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <label style="flex:1;min-width:140px">Role<input class="input" id="cov-role" placeholder="chair" maxlength="60" required></label>
        <label style="flex:3;min-width:200px">Organisation<input class="input" id="cov-org" placeholder="Northfield Health Board" maxlength="150" required></label>
        <label style="flex:1;min-width:140px">When <span class="muted small">(a year, or DD/MM/YYYY)</span><input class="input" id="cov-when" inputmode="numeric" placeholder="2019" maxlength="10" autocomplete="off" required></label>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <label style="flex:1;min-width:200px">Person named so far <span class="muted small">(optional)</span><input class="input" id="cov-person" value="${person}" maxlength="120"></label>
        <label style="flex:1;min-width:200px">The organisation's website <span class="muted small">(optional: its archived copies)</span><input class="input" id="cov-site" placeholder="example.org" maxlength="300"></label>
      </div>
      <label class="check-row"><input type="checkbox" id="cov-save" checked> Keep the check as a note in this case</label>
      <div><button class="btn primary" type="submit">${ico("search")}Check coverage</button></div></form>
      <div id="cov-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#cov-out", root);
  let result = null;
  $("#cov-role", root).value = role;
  $("#cov-org", root).value = organisation;
  $(role && organisation ? "#cov-when" : "#cov-role", root).focus();
  $("#cov-form", root).addEventListener("submit", async (e) => {
    e.preventDefault();
    const when = $("#cov-when", root).value.trim();
    const body = { role: $("#cov-role", root).value.trim(), organisation: $("#cov-org", root).value.trim(), when: /^\d{4}$/.test(when) ? when : parseDmy(when),
      person: $("#cov-person", root).value.trim(), site: $("#cov-site", root).value.trim(), save: $("#cov-save", root).checked };
    if (!body.when) return toast("Give When as a year (2019) or a day (DD/MM/YYYY)", "error");
    setHTML(out, html`<p class="muted small">Asking every source…</p>`);
    try {
      result = await api.post(`/api/cases/${enc(caseId)}/coverage`, body);
      if (result.item_id) onSaved?.();
      const r = result;
      const q = r.question;
      setHTML(out, html`${r.gap ? html`<div class="callout warn" role="note"><div><b>The gap.</b> ${r.gap.summary}${r.gap.years ? ` About ${r.gap.years} year${r.gap.years === 1 ? "" : "s"} that the sources do not reach.` : ""} More searches of the current web will probably repeat the same accounts: look in the records of ${q.period} itself.</div></div>` : ""}
        <ul class="small">${r.findings.filter((f) => !r.gap || f !== r.gap.summary).map((f) => html`<li>${f}</li>`)}</ul>
        ${r.item_id ? html`<p><span class="pill ok">Kept as a case note</span></p>` : ""}
        <h3 class="small">Where to look next</h3>
        <ol class="small" style="display:grid;gap:8px;padding-inline-start:20px">${r.next.map((n, i) => html`<li><b>${n.title}</b><div class="muted">${n.why}</div>
          <div style="margin-top:4px;display:flex;gap:6px;flex-wrap:wrap">${n.kind === "read" ? html`<button class="btn sm" data-cov-read="${i}">${ico("report")}Read it against the question</button>${ext(n.archive_url, "Open the archived copy")}`
            : n.kind === "archive" ? ext(n.url, "Browse the copies") : html`<button class="btn sm" data-cov-search="${i}">${ico("search")}Search ${n.news ? "the news" : "the web"}, ${dmy(n.since)} to ${dmy(n.until)}</button><span class="muted">${n.query}</span>`}</div></li>`)}</ol>
        <h3 class="small">What was searched</h3>
        <div style="overflow-x:auto"><table class="table small"><thead><tr><th scope="col">Source</th><th scope="col">Searching</th><th scope="col">Covers</th><th scope="col">Answer</th></tr></thead><tbody>${r.sources.map((s) => { const [tone, label] = STATUS[s.status]; return html`<tr>
          <td><b>${s.label}</b></td><td>${s.searching}</td><td>${s.records}${s.where ? `, ${s.where}` : ""}<div class="muted">${s.years ? `Results dated ${s.years[0] === s.years[1] ? s.years[0] : `${s.years[0]}–${s.years[1]}`}. ` : ""}${s.holds ? s.holds[0].toUpperCase() + s.holds.slice(1) + "." : ""}</div></td>
          <td><span class="pill ${tone}">${label}${s.status === "answered" ? `: ${s.results}` : ""}</span>${s.detail ? html`<div class="muted">${s.detail}</div>` : ""}</td></tr>`; })}</tbody></table></div>
        <h3 class="small">Accounts <span class="muted">(results repeating one account are grouped, dated by the earliest copy)</span></h3>
        ${r.accounts.length ? html`<ul class="small" style="display:grid;gap:8px">${r.accounts.map((a) => html`<li><b>${a.id}</b> · ${a.size} result${a.size === 1 ? "" : "s"} · ${a.date ? `earliest ${dmy(a.date)}` : "undated"}${a.names_person ? ` · names ${q.person}` : ""}
          <div>${safe(a.first) ? ext(a.first, a.title || a.first) : a.first}</div>${a.size > 1 ? html`<div class="muted" style="word-break:break-all">Also: ${a.urls.filter((u) => u !== a.first).join(", ")}</div>` : ""}</li>`)}</ul>` : html`<p class="muted small">No results.</p>`}
        <h3 class="small">Results</h3>
        <div style="overflow-x:auto"><table class="table small"><tbody>${r.results.map((x) => { const [tone, label] = PLACE[x.period]; return html`<tr>
          <td style="white-space:nowrap"><span class="pill ${tone}" title="${label}">${x.date ? dmy(x.date) : "no date"}</span></td>
          <td style="word-break:break-word">${safe(x.url) ? ext(x.url, x.title || x.url) : x.url}<div class="muted">${x.description}</div><div class="muted">${x.account} · ${x.searches.join(", ")} · ${x.engines.join(", ")}</div></td></tr>`; })}</tbody></table></div>`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  });
  const question = () => ({ role: result.question.role, organisation: result.question.organisation, when: result.question.period.length === 4 ? result.question.period : result.question.since, person: result.question.person, site: result.question.site });
  on(root, "click", "[data-cov-read]", (_e, btn) => {
    const n = result?.next[Number(btn.dataset.covRead)];
    if (n) openDocumentReader(caseId, onSaved, { url: n.url, terms: [result.question.person].filter(Boolean), question: question() });
  });
  on(root, "click", "[data-cov-search]", (_e, btn) => {
    const n = result?.next[Number(btn.dataset.covSearch)];
    if (n) openWindowSearch(caseId, onSaved, { fill: { query: n.query, since: n.since, until: n.until, news: !!n.news } });
  });
}

// ------------------------------------------------------------------ competing identity hypotheses
const LEAD = { same: ["ok", "Same person"], namesake: ["critical", "A namesake"], unresolved: ["warn", "Unresolved"] };
const STANDING = { leading: ["ok", "Leading"], open: ["", "Open"], weakened: ["critical", "Weakened"] };

const VALUE = { decisive: "ok", one_way: "warn", little: "" };
const ACTION = { coverage: "Check coverage", read: "Read the page", image_search: "Reverse image search", challenge: "Count namesakes (Challenge)" };

// One ranked check: what it could show, what each answer would lead to, and what it costs.
function checkView(c, i, record) {
  return html`<li><b>${c.title}</b> <span class="pill ${VALUE[c.value.level]}">${c.value.label}</span> <div class="muted">Cost: ${c.cost.label.charAt(0).toLowerCase() + c.cost.label.slice(1)}.</div>
    <div class="muted">${c.record}</div>
    <div>${c.value.explain}</div>
    ${record ? html`<ul style="margin:4px 0;padding-inline-start:18px">${c.outcomes.map((o, j) => html`<li>If ${o.if}: <b>${o.effect}</b>${o.supports ? html` <button class="btn sm ghost" data-hy-showed="${i}:${j}" aria-label="Record that it showed: ${o.if}">${ico("check")}It showed this</button>` : ""}</li>`)}</ul>` : ""}
    ${record && c.action ? html`<div style="margin-top:4px"><button class="btn sm" data-hy-act="${i}">${ico("search")}${ACTION[c.action.kind] || "Run it"}</button></div>` : ""}</li>`;
}

export function hypothesesPill(last) {
  if (!last) return "";
  const [tone, label] = LEAD[last.leading] || ["", last.leading];
  return html`<span class="pill ${tone}" title="${last.why} (weighed ${dmy(last.at)} by ${last.by})">Hypotheses: ${label}</span>`;
}

export function openHypotheses(path, cand, onDone) {
  const caseId = decodeURIComponent(path.split("/")[3]);
  const hpath = `${path}/candidates/${enc(cand.id)}/hypotheses`;
  const root = modal("Same person or a namesake?", "Three possibilities, side by side: the finding is theirs, it belongs to someone else with the same name, or it can't be told yet. Details a namesake could share (the name, the town, the employer) fit both and single out neither. Only what the person alone would have, or what differs from them, tells them apart.",
    html`<p class="small"><b>${cand.label}</b> <span class="muted">(${cand.status === "confirmed" ? "marked theirs" : cand.status === "rejected" ? "marked not theirs" : "to review"})</span></p>
      <form id="hy-form" style="display:grid;gap:8px">
        <label>Who the namesake might be <span class="muted small">(optional, if you know of one)</span><input class="input" id="hy-other" maxlength="200" placeholder="Jane Doe, the nurse in Bristol" value="${cand.hypotheses?.other || ""}"></label>
        <label class="check-row"><input type="checkbox" id="hy-save"> Keep the weighing as a note in this case</label>
        <div><button class="btn primary" type="submit">${ico("search")}Weigh it</button></div></form>
      <div id="hy-out" style="margin-top:12px" aria-live="polite"></div>`);
  const out = $("#hy-out", root);
  let r = null;
  const list = (sign, label, items) => (items.length ? html`<div class="small"><b>${label}</b><ul style="margin:2px 0 6px;padding-inline-start:18px">${items.map((x) => html`<li><span aria-hidden="true">${sign} </span>${x}</li>`)}</ul></div>` : "");
  const draw = () => {
    const [, label] = LEAD[r.leading];
    const mine = r.evidence.filter((e) => e.kind === "analyst");
    setHTML(out, html`<div class="callout ${r.leading === "same" ? "safe" : "warn"}" role="note"><div><b>Leading: ${label}.</b> ${r.why}${r.item_id ? html` <span class="pill ok">Kept as a case note</span>` : ""}</div></div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-top:10px">${r.hypotheses.map((h) => { const [t, l] = STANDING[h.standing]; return html`<section class="card" style="padding:10px" aria-label="${h.label}">
        <h3 class="small" style="margin:0 0 6px">${h.label} <span class="pill ${t}">${l}</span></h3>
        ${list("+", "For it", h.for)}${list("=", "Fits it, and the other too", h.fits)}${list("−", "Against it", h.against)}
        ${!h.for.length && !h.fits.length && !h.against.length ? html`<p class="muted small">Nothing yet.</p>` : ""}</section>`; })}</div>
      ${r.checks?.length ? html`<h3 class="small">Next checks, by what they could resolve</h3>
        <p class="muted small">Nothing is fetched until you choose. When you have done a check, record what it showed: it is added to the evidence.</p>
        <ol class="small" style="display:grid;gap:10px;padding-inline-start:20px">${r.checks.map((c, i) => checkView(c, i, true))}</ol>` : ""}
      <h3 class="small">Your evidence</h3>
      ${mine.length ? html`<ul class="small" style="display:grid;gap:6px">${mine.map((e) => html`<li><span class="pill">${e.supports[0] === "same" ? "Same person" : e.supports[0] === "namesake" ? "Namesake" : "Unresolved"}, ${e.strength}${e.reliability ? `, source ${e.reliability}` : ""}</span> ${e.what}
        ${e.source && safe(e.source) ? html` · ${ext(e.source, "source")}` : e.source ? html` · <span class="muted">${e.source}</span>` : ""} <span class="muted">(${e.from})</span>
        <button class="btn sm ghost" data-hy-remove="${e.id}" aria-label="Remove: ${e.what}">${ico("trash")}Remove</button></li>`)}</ul>` : html`<p class="muted small">None yet: add what you found yourself, such as a register entry, a document or a conversation.</p>`}
      <form id="hy-add" style="display:grid;gap:8px;margin-top:6px">
        <label>Evidence<input class="input" id="hy-text" maxlength="500" placeholder="The 2019 staff page lists one Jane Doe, the chief nurse" required></label>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <label style="flex:1;min-width:150px">It supports<select class="input" id="hy-supports"><option value="same">Same person</option><option value="namesake">A namesake</option><option value="unresolved">Can't tell yet</option></select></label>
          <label style="flex:1;min-width:120px">Strength<select class="input" id="hy-strength"><option value="strong">Strong</option><option value="moderate" selected>Moderate</option><option value="weak">Weak</option></select></label>
          <label style="flex:2;min-width:200px">Source <span class="muted small">(optional)</span><input class="input" id="hy-source" maxlength="2000" placeholder="https://… or an evidence id"></label>
          <label style="flex:1;min-width:150px">Source reliability <span class="muted small">(optional)</span><select class="input" id="hy-reliability" title="A source graded D or E counts for one step less"><option value="">Not graded</option>${Object.entries(RELIABILITY).map(([k, l]) => html`<option value="${k}">${k}: ${l}</option>`)}</select></label>
        </div>
        <div><button class="btn" type="submit">${ico("plus")}Add evidence</button></div></form>`);
  };
  const run = async (body) => {
    setHTML(out, html`<p class="muted small">Weighing…</p>`);
    try {
      r = await api.post(hpath, body);
      draw();
      onDone?.();
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  };
  $("#hy-form", root).addEventListener("submit", (e) => {
    e.preventDefault();
    run({ other: $("#hy-other", root).value.trim(), save: $("#hy-save", root).checked });
  });
  on(root, "submit", "#hy-add", async (e) => {
    e.preventDefault();
    try {
      r = await api.post(`${hpath}/evidence`, { text: $("#hy-text", root).value.trim(), supports: $("#hy-supports", root).value,
        strength: $("#hy-strength", root).value, source: $("#hy-source", root).value.trim(),
        reliability: $("#hy-reliability", root).value });
      draw();
      toast("Evidence added", "success");
      onDone?.();
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "click", "[data-hy-remove]", async (_e, btn) => {
    try {
      r = await api.del(`${hpath}/evidence/${enc(btn.dataset.hyRemove)}`);
      draw();
      onDone?.();
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "click", "[data-hy-act]", (_e, btn) => {
    const a = r?.checks[Number(btn.dataset.hyAct)]?.action;
    if (!a) return;
    if (a.kind === "coverage") return openCoverage(caseId, onDone, { person: r.person, role: a.role, organisation: a.organisation });
    if (a.kind === "read") return openDocumentReader(caseId, onDone, { url: a.url, terms: [r.person] });
    if (a.kind === "image_search") return openImageSearch(caseId, a.url);
    if (a.kind === "challenge") return openChallenge(path, cand, onDone);
  });
  on(root, "click", "[data-hy-showed]", async (_e, btn) => {
    const [i, j] = btn.dataset.hyShowed.split(":").map(Number);
    const c = r?.checks[i];
    const o = c?.outcomes[j];
    if (!o?.supports) return;
    try {
      r = await api.post(`${hpath}/evidence`, { text: `${c.title}: ${o.if}`, supports: o.supports, strength: o.strength });
      draw();
      toast("Recorded as evidence", "success");
      onDone?.();
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  run({});
}

// ------------------------------------------------------------------ the next checks for a person
export async function openNextChecks(path, candidates, onDone) {
  const root = modal("Next checks", "The findings still in question (marked theirs but not shown to be, or still to review), each with the checks that could settle it: those that settle it either way first, then the cheapest. Another copy of the same story adds little. Nothing is fetched until you choose.",
    html`<div id="nc-out" aria-live="polite"><p class="muted small">Weighing every finding…</p></div>`);
  const out = $("#nc-out", root);
  try {
    const r = await api.get(`${path}/next-checks`);
    setHTML(out, r.questions.length ? html`<p class="small">${r.open} finding${r.open === 1 ? "" : "s"} still in question${r.open > r.questions.length ? `, the first ${r.questions.length} shown` : ""}.</p>
      ${r.best.length ? html`<h3 class="small">The best checks overall</h3><ol class="small" style="display:grid;gap:8px;padding-inline-start:20px">${r.best.slice(0, 5).map((c) => html`<li><b>${c.title}</b> <span class="muted">for ${c.label}</span> <span class="pill ${VALUE[c.value.level]}">${c.value.label}</span> <div class="muted">Cost: ${c.cost.label.charAt(0).toLowerCase() + c.cost.label.slice(1)}.</div><div>${c.value.explain}</div></li>`)}</ol>` : ""}
      <h3 class="small">By finding</h3>
      <ul class="small" style="display:grid;gap:12px;list-style:none;padding:0">${r.questions.map((q) => { const [tone, label] = LEAD[q.leading]; return html`<li class="card" style="padding:10px">
        <div><b style="word-break:break-all">${q.question}</b> <span class="pill ${tone}">${label}</span> <span class="muted">(${q.status === "confirmed" ? "marked theirs" : "to review"})</span></div>
        <div class="muted">${q.why}</div>
        <ol style="display:grid;gap:6px;padding-inline-start:20px;margin:6px 0">${q.checks.slice(0, 3).map((c, i) => checkView(c, i, false))}</ol>
        <button class="btn sm" data-nc-open="${q.candidate}">${ico("compare")}Weigh it and record checks</button></li>`; })}</ul>` : html`<p class="muted small">No finding is in question: every one is marked not theirs, or shown to be theirs.</p>`);
  } catch (err) {
    setHTML(out, html`<p class="error-text">${err.message}</p>`);
  }
  on(root, "click", "[data-nc-open]", (_e, btn) => {
    const cand = candidates.find((c) => c.id === btn.dataset.ncOpen);
    if (cand) openHypotheses(path, cand, onDone);
  });
}

// ------------------------------------------------------------------ a second analyst's review
const REVIEW = { pending: ["warn", "Awaiting another analyst"], agreed: ["ok", "Reviewed"], disputed: ["critical", "Disputed"], upheld: ["ok", "Upheld on review"], overturned: ["critical", "Overturned"] };

const RELIABILITY = { A: "Completely reliable", B: "Usually reliable", C: "Fairly reliable", D: "Not usually reliable", E: "Unreliable", F: "Can't be judged" };
const CREDIBILITY = { 1: "Confirmed by other sources", 2: "Probably true", 3: "Possibly true", 4: "Doubtful", 5: "Improbable", 6: "Can't be judged" };

export function openGrading(path, cand, canEditGrade, onDone) {
  const gpath = `${path}/candidates/${enc(cand.id)}/grading`;
  const root = modal("Grade", "Two separate questions, as intelligence reports grade them: how reliable the source is (A to F), and how credible it is that the finding is theirs (1 to 6). A reliable register can still list a namesake.",
    html`<div id="gr-out" aria-live="polite"><p class="muted small">Loading…</p></div>`);
  const out = $("#gr-out", root);
  const draw = (g) => {
    const s = g.suggested;
    setHTML(out, html`<p class="small"><b style="word-break:break-all">${cand.label}</b></p>
      <p class="small">Grade <b class="mono">${g.code}</b>: ${g.reliability_label}; ${g.credibility_label.toLowerCase()}. <span class="muted">${g.set_by === "Argus" ? "Suggested by Argus." : html`Set by ${g.set_by}, ${dmy(g.at)}: ${g.why}`}</span></p>
      <div class="callout" role="note"><div class="small"><b>Argus suggests ${s.code}.</b> ${s.reliability}: ${s.why_reliability} ${s.credibility}: ${s.why_credibility}</div></div>
      ${canEditGrade ? html`<form id="gr-form" style="display:grid;gap:8px;margin-top:10px">
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <label style="flex:1;min-width:180px">Source reliability<select class="input" id="gr-rel">${Object.entries(RELIABILITY).map(([k, l]) => html`<option value="${k}" ${k === g.reliability ? "selected" : ""}>${k}: ${l}</option>`)}</select></label>
          <label style="flex:1;min-width:180px">That it is theirs<select class="input" id="gr-cred">${Object.entries(CREDIBILITY).map(([k, l]) => html`<option value="${k}" ${k === g.credibility ? "selected" : ""}>${k}: ${l}</option>`)}</select></label>
        </div>
        <label>Why <span class="muted small">(shown in the report)</span><textarea class="input" id="gr-why" rows="2" maxlength="500" required minlength="10" placeholder="The register is the regulator's own; the entry gives the known year of birth.">${g.set_by === "Argus" ? "" : g.why}</textarea></label>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn primary" type="submit">${ico("check")}Set this grade</button>${g.set_by !== "Argus" ? html`<button class="btn ghost" type="button" id="gr-clear">Use Argus's suggestion</button>` : ""}</div></form>` : ""}`);
  };
  const done = (g, msg) => {
    draw(g);
    toast(msg, "success");
    onDone?.();
  };
  on(root, "submit", "#gr-form", async (e) => {
    e.preventDefault();
    try {
      done(await api.put(gpath, { reliability: $("#gr-rel", root).value, credibility: $("#gr-cred", root).value, why: $("#gr-why", root).value.trim() }), "Grade set");
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "click", "#gr-clear", async () => {
    try {
      done(await api.del(gpath), "Back to Argus's suggestion");
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  (async () => {
    try {
      const g = await api.get(gpath);
      draw(g);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  })();
}

export function reviewPill(r) {
  if (!r?.state) return "";
  const [tone, label] = REVIEW[r.state] || ["", r.state];
  return html`<span class="pill ${tone}" title="${(r.reasons || []).map((x) => x.why || x).join(" ")}">${label}</span>`;
}

const verdictsView = (r, verdicts) => html`<ul class="small" style="display:grid;gap:6px;padding-inline-start:18px">${r.reviews.map((v) => html`<li><b>${v.by}</b> (${v.round} analyst, ${dmy(v.at)}): <b>${verdicts[v.verdict]}</b>. ${v.reasons}</li>`)}</ul>`;

export function openReview(path, cand, onDone) {
  const rpath = `${path}/candidates/${enc(cand.id)}/review`;
  const root = modal("Second review", "A finding one analyst marked theirs, reviewed by another before the case relies on it. Give your own verdict from the evidence first: the first analyst's reasons are shown after.",
    html`<div id="rv-out" aria-live="polite"><p class="muted small">Loading…</p></div>`);
  const out = $("#rv-out", root);
  const list = (label, items) => (items?.length ? html`<div class="small"><b>${label}</b><ul style="margin:2px 0 6px;padding-inline-start:18px">${items.map((x) => html`<li>${x}</li>`)}</ul></div>` : "");
  const draw = (p) => {
    const [tone, label] = LEAD[p.hypotheses.leading];
    const facts = Object.entries(p.facts || {});
    setHTML(out, html`<p class="small"><b style="word-break:break-all">${p.label}</b> <span class="muted">${p.platform || p.kind}</span> ${safe(p.url) ? ext(p.url, "open") : ""}</p>
      <p class="small"><b>Is it ${p.person}'s?</b> Review: <b>${p.state_label}</b>.${p.changed ? html` <span class="error-text">The evidence changed after the review.</span>` : ""}</p>
      ${p.reasons.length ? html`<div class="callout warn" role="note"><div><b>Why it is reviewed.</b> ${p.reasons.map((r) => r.why).join(" ")}</div></div>` : ""}
      <h3 class="small">The evidence</h3>
      ${facts.length ? html`<dl class="small" style="display:grid;grid-template-columns:max-content 1fr;gap:2px 10px;margin:0">${facts.map(([k, v]) => html`<dt class="muted">${k.replace("_", " ")}</dt><dd style="margin:0;word-break:break-word">${String(v).slice(0, 300)}</dd>`)}</dl>` : ""}
      ${list("What matches what is known", p.agree)}${list("What contradicts it", p.conflict)}
      ${list("The challenge: what it rests on", p.challenge?.rests_on)}${list("The challenge: against it", p.challenge?.against)}
      <p class="small">Weighed: <span class="pill ${tone}">${label}</span> ${p.hypotheses.why}</p>
      ${list("Still missing to tell them from a namesake", p.hypotheses.missing)}
      ${p.can_review ? html`<form id="rv-form" style="display:grid;gap:8px;margin-top:10px">
          <fieldset style="border:0;padding:0;margin:0;display:grid;gap:4px"><legend class="small"><b>Your verdict</b></legend>
            ${Object.entries(p.verdicts).map(([k, l], i) => html`<label class="check-row"><input type="radio" name="rv-verdict" value="${k}" ${i === 0 ? "required" : ""}> ${l}</label>`)}</fieldset>
          <label>Why <span class="muted small">(what in the evidence decided it)</span><textarea class="input" id="rv-reasons" rows="3" maxlength="1000" required placeholder="Only the name, town and employer match: a namesake at Acme would fit as well."></textarea></label>
          <div><button class="btn primary" type="submit">${ico("check")}Give my verdict</button></div></form>`
        : html`<p class="muted small">${p.why_not}</p>
          ${p.first ? html`<h3 class="small">Marked theirs</h3><p class="small">By <b>${p.first.by}</b>, ${dmy(p.first.at)}${p.first.note ? html`: ${p.first.note}` : "."}</p>` : ""}
          ${p.reviews?.length ? html`<h3 class="small">Verdicts</h3>${verdictsView(p, p.verdicts)}` : ""}
          ${p.state === "disputed" || p.state === "overturned" ? html`<p class="small">The case doesn't rely on it${p.state === "disputed" ? " until a third analyst settles it" : ""}. The analyst who marked it can withdraw the attribution.</p>` : ""}`}`);
  };
  const load = async () => {
    try {
      draw(await api.get(rpath));
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  };
  on(root, "submit", "#rv-form", async (e) => {
    e.preventDefault();
    const verdict = root.querySelector("input[name=rv-verdict]:checked")?.value;
    try {
      const p = await api.post(rpath, { verdict, reasons: $("#rv-reasons", root).value.trim() });
      draw(p);
      toast(`Verdict recorded: ${p.state_label}`, "success", 6000);
      onDone?.();
    } catch (err) {
      toast(err.message, "error", 8000);
    }
  });
  load();
}

export async function openReviews(caseId, onDone) {
  const root = modal("Second reviews", "Findings marked theirs that a second analyst reviews before the case relies on them: those awaited first. You can't review a finding you marked yourself.",
    html`<div id="rq-out" aria-live="polite"><p class="muted small">Loading…</p></div>`);
  const out = $("#rq-out", root);
  let rows = [];
  const load = async () => {
    try {
      const r = await api.get(`/api/cases/${enc(caseId)}/reviews`);
      rows = r.reviews;
      setHTML(out, rows.length ? html`<p class="small">${r.awaiting} awaiting a review; ${r.yours} you can review.</p>
        <ul class="small" style="display:grid;gap:10px;list-style:none;padding:0">${rows.map((x, i) => { const [tone, label] = REVIEW[x.state] || ["", x.state]; return html`<li class="card" style="padding:10px">
          <div><b style="word-break:break-all">${x.label}</b> <span class="muted">as ${x.person}'s, marked by ${x.marked_by}</span> <span class="pill ${tone}">${label}</span>${x.changed ? html` <span class="error-text">Evidence changed since</span>` : ""}</div>
          ${x.reviews.length ? "" : html`<div class="muted">${x.reasons.join(" ")}</div>`}
          <button class="btn sm ${x.can_review ? "primary" : "ghost"}" data-rq-open="${i}" style="margin-top:6px">${ico("check")}${x.can_review ? "Review it" : "See the review"}</button></li>`; })}</ul>`
        : html`<p class="muted small">No finding in this case is under review. Consequential findings are sent for review when they are marked theirs, and anyone can ask for a review of a finding marked theirs.</p>`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  };
  on(root, "click", "[data-rq-open]", (_e, btn) => {
    const x = rows[Number(btn.dataset.rqOpen)];
    if (x) openReview(`/api/cases/${enc(caseId)}/subjects/${enc(x.subject)}`, { id: x.candidate }, onDone);
  });
  load();
}

// ------------------------------------------------------------------ is the case ready to rely on?
const FIX_BUTTON = { review: "Open the review", capture: "Capture the page", coverage: "Check coverage", history: "Page history", grade: "See the grade" };

export async function openReadiness(caseId, { closing = false, onClosed, onCapture, onDone } = {}) {
  const root = modal(closing ? "Close the case?" : "Ready to rely on?", "One check before a report goes out or the case is closed: second reviews of consequential findings, preserved pages, the evidence's fingerprints, findings not shown to be theirs, and coverage gaps.",
    html`<div id="rd-out" aria-live="polite"><p class="muted small">Checking…</p></div>`);
  const out = $("#rd-out", root);
  let issues = [];
  const item = (x, i) => html`<li><div>${x.text}</div><div class="muted">${x.fix}</div>
    ${FIX_BUTTON[x.action] ? html`<button class="btn sm ghost" data-rd-fix="${i}" style="margin-top:4px">${ico(x.action === "review" ? "check" : "search")}${FIX_BUTTON[x.action]}</button>` : ""}</li>`;
  const load = async () => {
    try {
      const r = await api.get(`/api/cases/${enc(caseId)}/readiness`);
      issues = r.issues;
      const block = issues.map((x, i) => [x, i]).filter(([x]) => x.severity === "blocking");
      const warn = issues.map((x, i) => [x, i]).filter(([x]) => x.severity === "warning");
      setHTML(out, html`<div class="callout ${r.ready ? "safe" : "warn"}" role="note"><div><b>${r.summary}</b> ${r.relied_on} finding${r.relied_on === 1 ? "" : "s"} marked theirs ${r.relied_on === 1 ? "is" : "are"} relied on.</div></div>
        ${r.closed_before_ready && !r.ready ? html`<p class="small">Closed before it was ready by <b>${r.closed_before_ready.by}</b>, ${dmy(r.closed_before_ready.at)}: ${r.closed_before_ready.reason}</p>` : ""}
        ${block.length ? html`<h3 class="small">Must be cleared (${block.length})</h3><ul class="small" style="display:grid;gap:8px;padding-inline-start:18px">${block.map(([x, i]) => item(x, i))}</ul>` : ""}
        ${warn.length ? html`<h3 class="small">A reader should know (${warn.length})</h3><ul class="small" style="display:grid;gap:8px;padding-inline-start:18px">${warn.map(([x, i]) => item(x, i))}</ul>` : ""}
        ${closing && !r.ready ? html`<form id="rd-close" style="display:grid;gap:8px;margin-top:10px">
            <label>Why close it anyway <span class="muted small">(kept as a case note, and stated in the report)</span><textarea class="input" id="rd-reason" rows="2" maxlength="1000" minlength="10" required placeholder="The client withdrew the instruction; no report goes out."></textarea></label>
            <div><button class="btn" type="submit">Close it anyway</button></div></form>`
        : closing ? html`<div style="margin-top:10px"><button class="btn primary" data-rd-close-ready>${ico("check")}Close the case</button></div>` : ""}`);
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  };
  const close = async (body) => {
    try {
      await api.patch(`/api/cases/${enc(caseId)}`, { status: "closed", ...body });
      toast("Case closed", "success");
      root.remove();
      onClosed?.();
    } catch (err) {
      toast(err.message, "error", 8000);
    }
  };
  on(root, "submit", "#rd-close", (e) => { e.preventDefault(); close({ close_reason: $("#rd-reason", root).value.trim() }); });
  on(root, "click", "[data-rd-close-ready]", () => close({}));
  on(root, "click", "[data-rd-fix]", (_e, btn) => {
    const x = issues[Number(btn.dataset.rdFix)];
    if (!x) return;
    if (x.action === "review") return openReview(`/api/cases/${enc(caseId)}/subjects/${enc(x.subject)}`, { id: x.candidate }, () => { load(); onDone?.(); });
    if (x.action === "grade") return openGrading(`/api/cases/${enc(caseId)}/subjects/${enc(x.subject)}`, { id: x.candidate, label: x.label }, true, () => { load(); onDone?.(); });
    if (x.action === "coverage") return openCoverage(caseId, onDone, { person: x.person || "" });
    if (x.action === "capture") { root.remove(); return onCapture?.(x.url); }
    if (x.action === "history") return openPageHistory(caseId, onDone, x.url || "");
  });
  load();
}

// ------------------------------------------------------------------ leads from a profile
const LEAD_KIND = { doi: "Publication (DOI)", orcid: "ORCID iD", site: "Website", work: "Title", grant: "Funding at" };

export function openLeads(path, canEditLeads, onDone) {
  const lpath = `${path}/leads`;
  const root = modal("Leads from profiles", "What their profiles name (a publication, an ORCID iD, their website and what it links to), looked up where it was published. Argus looks for the work, then for them in it. Nothing is fetched until you choose.",
    html`<div id="ld-out" aria-live="polite"><p class="muted small">Loading…</p></div>`);
  const out = $("#ld-out", root);
  let view = null;
  const chain = (p, c, r) => html`<ol class="small" style="margin:6px 0;padding-inline-start:18px;display:grid;gap:2px">
      <li>Profile: <span style="word-break:break-all">${p.label}</span></li>
      <li>Clue (${c.field}${c.where ? `, ${c.where}` : ""}): <q>${c.quote}</q></li>
      ${r.record?.query ? html`<li>Searched: <span class="mono">${r.record.query}</span></li>` : ""}
      <li>Record: ${r.record?.url && safe(r.record.url) ? ext(r.record.url, r.record.source || r.record.url) : r.record?.source || "-"}${r.record?.title ? html` — ${r.record.title}` : ""}</li>
      <li>${r.detail}</li></ol>
    <div class="small"><span class="pill ${r.independent ? "ok" : ""}">${r.independent ? "Independent" : "Self-reported"}</span> <span class="pill">Source ${r.reliability}</span> <span class="muted">${r.independence}</span></div>
    ${r.passage ? html`<blockquote class="small" style="margin:6px 0;padding-inline-start:10px;border-inline-start:3px solid var(--border, #ccc);word-break:break-word">${r.passage.quote}<div class="muted">${r.passage.where} · read ${dmy(r.at)}</div></blockquote>` : ""}`;
  const clueView = (p, c) => {
    const r = c.result;
    const tone = r ? (r.supported ? "ok" : r.outcome === "unreadable" ? "warn" : "") : "";
    return html`<li style="display:grid;gap:4px"><div><span class="pill">${LEAD_KIND[c.kind] || c.kind}</span> <b style="word-break:break-all">${c.value}</b>${c.org ? html` <span class="muted small">with ${c.org}</span>` : ""}${r ? html` <span class="pill ${tone}">${r.outcome_label}</span>` : ""}</div>
      ${r ? chain(p, c, r) : html`<div class="muted small" style="word-break:break-word">From ${c.field}${c.where ? `, ${c.where}` : ""}: <q>${c.quote}</q></div>`}
      ${canEditLeads ? html`<div style="display:flex;gap:6px;flex-wrap:wrap">
        <button class="btn sm ${r ? "ghost" : ""}" data-ld-follow="${c.id}" data-ld-cand="${p.candidate}">${ico("search")}${r ? "Look it up again" : "Look it up"}</button>
        ${(r?.supported || r?.outcome === "org_only") && !r.kept ? html`<button class="btn sm ${r.supported ? "primary" : "ghost"}" data-ld-keep="${c.id}" data-ld-cand="${p.candidate}">${ico("check")}${r.supported ? "Keep as a finding" : "Keep as a note"}</button>` : ""}
        ${r?.kept ? html`<span class="small muted">Kept by ${r.kept.by}, ${dmy(r.kept.at)}</span>` : ""}</div>` : ""}
      ${r?.recheck ? html`<div class="small"><span class="pill ${r.recheck.state === "changed" ? "warn" : r.recheck.state === "unknown" ? "" : "ok"}">${r.recheck.label}</span> <span class="muted">re-checked ${dmy(r.recheck.at)}: ${r.recheck.detail}</span></div>` : ""}</li>`;
  };
  const draw = () => {
    setHTML(out, html`<p class="small">${view.followed} looked up, ${view.requests} request${view.requests === 1 ? "" : "s"}; ${view.supported} supported finding${view.supported === 1 ? "" : "s"}, ${view.independent} from an independent publisher.</p>
      ${view.profiles.map((p) => html`<section style="border-top:1px solid var(--border, #ddd);padding-top:8px;margin-top:8px">
        <h3 class="small" style="word-break:break-all">${p.platform ? html`${p.platform}: ` : ""}${p.label}</h3>
        ${p.limitation ? html`<div class="callout warn" role="note"><div class="small">${p.limitation}</div></div>` : ""}
        ${p.page ? html`<div class="small" style="margin:6px 0">Saved copy: <b style="word-break:break-all">${p.page.filename}</b> (${p.page.kind.toUpperCase()}${p.page.saved_on ? `, saved ${dmy(p.page.saved_on)}` : ""}), uploaded by ${p.page.by} · kept as evidence, SHA-256 <span class="mono" style="word-break:break-all">${p.page.digest.slice(0, 16)}…</span>
          ${canEditLeads ? html` <button class="btn sm ghost" data-ld-unpage="${p.candidate}">Stop using it</button>` : ""}
          ${p.page.warnings.map((w) => html`<div class="callout warn" role="note" style="margin-top:4px"><div class="small">${w}</div></div>`)}</div>` : ""}
        ${p.question ? html`<p class="small"><b>${p.question}</b></p>` : ""}
        ${p.clues.length ? html`<ul style="list-style:none;padding:0;display:grid;gap:10px">${p.clues.map((c) => clueView(p, c))}</ul>` : ""}
        ${canEditLeads ? html`<form data-ld-answer="${p.candidate}" style="display:flex;gap:6px;flex-wrap:wrap;align-items:flex-end;margin:6px 0">
            <label class="small" style="flex:1;min-width:200px">A project, publication or event of theirs<input class="input" name="text" maxlength="300" minlength="3" required placeholder="Harbour Lights festival"></label>
            <button class="btn sm" type="submit">${ico("plus")}Add</button></form>` : ""}
        ${canEditLeads ? html`<details ${p.limitation ? "open" : ""}><summary class="small">${p.page ? "Replace the saved copy" : "Upload a copy of the profile you saved"}</summary>
          <form data-ld-page="${p.candidate}" style="display:grid;gap:6px;margin-top:6px">
            <p class="small muted" style="margin:0">Open the profile while signed in, then save it (Save page as… "Web page, HTML only") or print it to PDF. Argus keeps the file as evidence and takes the clues from the whole page. Only upload what you are allowed to use.</p>
            <label class="small">The saved page (.html or .pdf)<input class="input" type="file" name="file" accept=".html,.htm,.pdf,text/html,application/pdf" required></label>
            <label class="small">Date you saved it <span class="muted">(optional)</span><input class="input" name="saved_on" inputmode="numeric" placeholder="DD/MM/YYYY" autocomplete="off"></label>
            <div><button class="btn sm" type="submit">${ico("plus")}Upload</button></div></form></details>` : ""}
        ${canEditLeads ? html`<details><summary class="small">${p.excerpt ? "The excerpt you pasted" : "Paste an excerpt of the profile"}</summary>
          <form data-ld-excerpt="${p.candidate}" style="display:grid;gap:6px;margin-top:6px">
            <label class="small">What the profile says, or what you know <span class="muted">(only what you are allowed to use)</span><textarea class="input" rows="3" maxlength="5000" name="text" placeholder="Paper: https://doi.org/10.… · ORCID 0000-… · https://their-site.example">${p.excerpt?.text || ""}</textarea></label>
            <div><button class="btn sm" type="submit">Use this</button></div></form></details>` : ""}
      </section>`)}
      ${view.profiles.length ? "" : html`<p class="muted small">Mark a profile theirs first: its clues are listed here.</p>`}`);
  };
  const load = async () => {
    try {
      view = await api.get(lpath);
      draw();
    } catch (err) {
      setHTML(out, html`<p class="error-text">${err.message}</p>`);
    }
  };
  on(root, "click", "[data-ld-follow]", async (_e, btn) => {
    btn.disabled = true;
    try {
      const r = await api.post(`${lpath}/follow`, { candidate: btn.dataset.ldCand, clue: btn.dataset.ldFollow });
      view = r;
      draw();
      toast(`${r.result.outcome_label}${r.result.next.length ? `: ${r.result.next.length} new clue${r.result.next.length === 1 ? "" : "s"}` : ""}`, r.result.supported ? "success" : "info", 6000);
      onDone?.();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, "error", 6000);
    }
  });
  on(root, "click", "[data-ld-keep]", async (_e, btn) => {
    try {
      const r = await api.post(`${lpath}/${enc(btn.dataset.ldKeep)}/keep`, { candidate: btn.dataset.ldCand });
      toast(r.evidence ? "Kept: a case note, and evidence that the profile is theirs" : "Kept as a case note", "success");
      await load();
      onDone?.();
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "submit", "[data-ld-answer]", async (e, form) => {
    e.preventDefault();
    try {
      view = await api.post(`${lpath}/answer`, { candidate: form.dataset.ldAnswer, text: form.elements.text.value.trim() });
      draw();
      toast("Added: look it up when you are ready", "success");
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "submit", "[data-ld-page]", async (e, form) => {
    e.preventDefault();
    const file = form.elements.file.files[0];
    if (!file) return;
    const body = new FormData();
    body.append("candidate", form.dataset.ldPage);
    const savedOn = parseDmy(form.elements.saved_on.value);
    if (savedOn === null) return toast("Type the date as DD/MM/YYYY", "error");
    body.append("saved_on", savedOn || "");
    body.append("file", file);
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      view = await request(`${lpath}/page`, { method: "POST", body });
      draw();
      toast("Saved copy kept as evidence; clues taken from it", "success");
      onDone?.();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, "error", 8000);
    }
  });
  on(root, "click", "[data-ld-unpage]", async (_e, btn) => {
    try {
      view = await api.del(`${lpath}/page/${enc(btn.dataset.ldUnpage)}`);
      draw();
      toast("No longer taking clues from the saved copy (it stays in the case's evidence)", "success");
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  on(root, "submit", "[data-ld-excerpt]", async (e, form) => {
    e.preventDefault();
    try {
      view = await api.post(`${lpath}/excerpt`, { candidate: form.dataset.ldExcerpt, text: form.elements.text.value.trim() });
      draw();
      toast("Clues taken from the excerpt", "success");
    } catch (err) {
      toast(err.message, "error", 6000);
    }
  });
  load();
}

const EXPORT_HOWTO = [
  ["Google", "takeout.google.com: choose Profile, Google Account and YouTube, then Export once as a .zip."],
  ["Facebook", "Settings, Accounts Centre, Your information and permissions, Download your information: choose JSON, Personal information, Apps and websites, Security and login information."],
  ["Instagram", "Accounts Centre, Download your information: choose JSON and Personal information."],
  ["LinkedIn", "Settings, Data privacy, Get a copy of your data: the larger archive includes profile, positions and education."],
  ["X", "Settings, Your account, Download an archive of your data."],
  ["TikTok", "Settings, Account, Download your data: choose JSON."],
  ["Snapchat", "accounts.snapchat.com, My Data: choose JSON."],
];

// Their own data export (Takeout, or the download of a social account): what the account holds about its owner.
export function openExports(path, subject, canEditExports, onDone) {
  const epath = `${path}/exports`;
  const root = modal("Import their data export", "Every major platform lets people download what it holds about them. Upload the .zip and Argus reads the owner's own details (names, addresses, phone numbers, usernames, jobs, schools, the town given) as suggestions to tick. Contacts, friends, followers and messages are never read.",
    html`<div id="ex-out" aria-live="polite"></div>`);
  const out = $("#ex-out", root);
  let list = subject.exports || [];
  let last = null;
  const summary = (x) => html`<div class="small" style="display:grid;gap:4px">
      <div><b>${x.platforms.join(", ")}</b> · <span style="word-break:break-all">${x.filename || "export"}</span> · ${x.details} detail${x.details === 1 ? "" : "s"} found, ${x.suggested} new to review · ${x.files_read} file${x.files_read === 1 ? "" : "s"} read</div>
      <div class="muted">${x.whose === "own" ? "Their own export" : html`Given with consent: <q>${x.consent}</q>`} · imported by ${x.by}, ${dmy(x.at)} · SHA-256 <span class="mono">${x.sha256.slice(0, 16)}…</span></div>
      ${x.positions?.length ? html`<div>Jobs and studies: ${x.positions.slice(0, 8).map((p) => `${p.title ? `${p.title}, ` : ""}${p.org}${p.from ? ` (${p.from}${p.to ? `–${p.to}` : ""})` : ""}`).join("; ")}</div>` : ""}
      ${x.places?.length ? html`<div>Places the account was used from: ${x.places.slice(0, 8).map((p) => `${p.place} (${p.count})`).join("; ")}</div>` : ""}
      ${x.apps?.length ? html`<div>Apps and sites it was connected to (${x.apps.length}): ${x.apps.slice(0, 15).map((a) => a.name).join(", ")}${x.apps.length > 15 ? "…" : ""}</div>` : ""}
    </div>`;
  const draw = () => {
    setHTML(out, html`
      ${last ? html`<div class="callout ok" role="status"><div>${summary(last)}<p class="small" style="margin:6px 0 0">${last.suggested ? "The new details are under Suggested details: tick what is theirs." : "Nothing new: everything in it is already known."}</p></div></div>` : ""}
      ${canEditExports ? html`<form id="ex-form" style="display:grid;gap:8px;margin:8px 0">
        <fieldset style="border:0;padding:0;margin:0;display:grid;gap:4px"><legend class="small"><b>Whose export is it?</b></legend>
          <label class="check-row"><input type="radio" name="whose" value="own" required><span>Their own, and they gave it to you for this case (or it's yours)</span></label>
          <label class="check-row"><input type="radio" name="whose" value="consent"><span>The account owner consented to you using it</span></label></fieldset>
        <label class="small">How they consented <span class="muted">(needed when consented; recorded in the audit log)</span><input class="input" name="consent" maxlength="500" placeholder="Signed consent form, 12/03/2026"></label>
        <label class="small">The export (.zip, up to 100 MB: leave out photos and videos)<input class="input" type="file" name="file" accept=".zip,application/zip" required></label>
        <p class="small muted" style="margin:0">Only upload an export of an account that is theirs and that you are allowed to use. Argus keeps a record of the file (name, size, SHA-256, files read) and the details it found, not the file itself.</p>
        <div><button class="btn sm primary" type="submit">${ico("plus")}Read the export</button></div></form>
        <details><summary class="small">How to download each platform's export</summary>
          <ul class="small" style="padding-inline-start:18px;display:grid;gap:4px">${EXPORT_HOWTO.map(([p, how]) => html`<li><b>${p}</b>: ${how}</li>`)}</ul></details>` : ""}
      <h3 class="small" style="margin-top:12px">Exports imported (${list.length})</h3>
      ${list.length ? html`<ul style="list-style:none;padding:0;display:grid;gap:10px">${[...list].reverse().map((x) => html`<li style="border-top:1px solid var(--border, #ddd);padding-top:8px">${summary(x)}
        ${canEditExports ? html`<button class="btn sm ghost" data-ex-remove="${x.id}" style="margin-top:4px">Remove it and its suggestions</button>` : ""}</li>`)}</ul>`
        : html`<p class="muted small">None yet.</p>`}`);
  };
  draw();
  root.addEventListener("submit", async (e) => {
    if (e.target.id !== "ex-form") return;
    e.preventDefault();
    const form = new FormData(e.target);
    const btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Reading…";
    try {
      const r = await request(epath, { method: "POST", body: form });
      last = r.export;
      list = r.subject.exports || [];
      toast(r.suggested ? `${r.suggested} new detail${r.suggested === 1 ? "" : "s"} to review` : "Nothing new in it", "success", 6000);
      draw();
      onDone?.();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Read the export";
      toast(err.message, "error", 8000);
    }
  });
  on(root, "click", "[data-ex-remove]", async (_e, btn) => {
    try {
      const s = await api.del(`${epath}/${enc(btn.dataset.exRemove)}`);
      list = s.exports || [];
      last = null;
      toast("Removed, with its suggestions not yet accepted", "success");
      draw();
      onDone?.();
    } catch (err) { toast(err.message, "error", 6000); }
  });
}

const EV_KIND = { ip: "IP address", domain: "Domain", software: "Software", utc_offset: "Time zone", wallet: "Wallet", payment: "Payment detail",
  gps: "GPS position", camera: "Camera or phone", taken: "Date", telegram_id: "Telegram user number", activity: "When they write" };

// Evidence the client holds: an email from the person, a chat export, a file they sent.
export function openClientEvidence(path, subject, canEditEvidence, onDone) {
  const epath = `${path}/evidence`;
  const root = modal("Evidence from the client", "An email the person sent (.eml), the export of a chat with them (WhatsApp, Telegram, Instagram, Messenger), or a file they sent (photo, PDF, Office document). The file is kept in the case as evidence. What it says about them becomes suggestions to tick; the rest is listed below. Only their side of a chat is read.",
    html`<div id="ev-out" aria-live="polite"></div>`);
  const out = $("#ev-out", root);
  let list = subject.client_evidence || [];
  let last = null;
  let participants = null;
  const facts = (x) => {
    const f = x.facts || {};
    const bits = [];
    if (f.their_messages != null) bits.push(`${f.their_messages} of ${f.messages} messages are theirs${f.first ? `, ${f.first} to ${f.last}` : ""}`);
    if (f.subject) bits.push(`subject “${f.subject}”`);
    if (f.spf || f.dkim || f.dmarc || f.signed_by) bits.push(`checks: ${["spf", "dmarc"].filter((k) => f[k]).map((k) => `${k.toUpperCase()} ${f[k]}`).join(", ")}${f.dkim ? `, DKIM ${f.dkim}` : ""}${f.signed_by ? `, signed by ${f.signed_by.join(", ")}` : ""}`);
    if (f.attachments?.length) bits.push(`attachments: ${f.attachments.join(", ")}`);
    if (f.size) bits.push(`${f.size} ${f.format || ""}`.trim());
    return bits.join(" · ");
  };
  const summary = (x) => html`<div class="small" style="display:grid;gap:4px">
      <div><b>${x.label}</b>${x.other ? html` with <b>${x.other}</b>` : ""} · <span style="word-break:break-all">${x.filename}</span> · ${x.details} detail${x.details === 1 ? "" : "s"}, ${x.suggested} new to review</div>
      <div class="muted">From: <q>${x.source}</q> · added by ${x.by}, ${dmy(x.at)} · kept as case evidence, SHA-256 <span class="mono">${x.sha256.slice(0, 16)}…</span></div>
      ${facts(x) ? html`<div class="muted">${facts(x)}</div>` : ""}
      ${x.warnings.map((w) => html`<div class="callout warn" role="note"><div class="small">${w}</div></div>`)}
      ${x.indicators.length ? html`<table class="table small" style="width:100%"><caption class="muted" style="text-align:start">Also in it</caption><thead><tr><th scope="col">What</th><th scope="col">Value</th><th scope="col">Where</th></tr></thead>
        <tbody>${x.indicators.map((i) => html`<tr><td>${EV_KIND[i.kind] || i.kind}</td><td class="mono" style="word-break:break-all">${i.value}</td><td>${i.where}${i.note ? html`<div class="muted">${i.note}</div>` : ""}</td></tr>`)}</tbody></table>` : ""}
      ${x.facts?.hours?.some((n) => n) ? html`<div class="muted">Their messages by hour: ${x.facts.hours.map((n, h) => (n ? `${String(h).padStart(2, "0")}h ${n}` : "")).filter(Boolean).join(" · ")}</div>` : ""}
    </div>`;
  const draw = () => {
    setHTML(out, html`
      ${last ? html`<div class="callout ok" role="status"><div>${summary(last)}<p class="small" style="margin:6px 0 0">${last.suggested ? "The new details are under Suggested details: tick what is theirs." : "No new details to suggest."}</p></div></div>` : ""}
      ${canEditEvidence ? html`<form id="ev-form" style="display:grid;gap:8px;margin:8px 0">
        <label class="small">Where it comes from <span class="muted">(recorded with the evidence and in the audit log)</span><input class="input" name="source" required minlength="10" maxlength="500" placeholder="Email the client received on 03/11/2026, forwarded as .eml"></label>
        <label class="small">The file (.eml, chat export .txt/.zip/.json, photo, PDF or Office document)<input class="input" type="file" name="file" required></label>
        ${participants ? html`<fieldset style="border:0;padding:0;margin:0;display:grid;gap:4px"><legend class="small"><b>Which of these is the person?</b> <span class="muted">Only their messages are read.</span></legend>
          ${participants.map((p, i) => html`<label class="check-row"><input type="radio" name="other" value="${p}" ${i === 0 ? "required" : ""}><span>${p}</span></label>`)}</fieldset>` : ""}
        <p class="small muted" style="margin:0">Add only what the client may share with you. From WhatsApp: open the chat, More, Export chat. From Telegram Desktop: Export chat history, format JSON. From Gmail: the message's menu, Download message.</p>
        <div><button class="btn sm primary" type="submit">${ico("plus")}${participants ? "Read their messages" : "Add and read"}</button></div></form>` : ""}
      <h3 class="small" style="margin-top:12px">Files added (${list.length})</h3>
      ${list.length ? html`<ul style="list-style:none;padding:0;display:grid;gap:12px">${[...list].reverse().map((x) => html`<li style="border-top:1px solid var(--border, #ddd);padding-top:8px">${summary(x)}
        ${canEditEvidence ? html`<button class="btn sm ghost" data-ev-remove="${x.id}" style="margin-top:4px">Stop using it</button>` : ""}</li>`)}</ul>`
        : html`<p class="muted small">None yet.</p>`}`);
  };
  draw();
  root.addEventListener("submit", async (e) => {
    if (e.target.id !== "ev-form") return;
    e.preventDefault();
    const form = new FormData(e.target);
    const btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      const r = await request(epath, { method: "POST", body: form });
      if (r.needs_participant) {
        participants = r.needs_participant;
        const keep = { source: form.get("source"), file: form.get("file") };
        draw();
        const f = $("#ev-form", root);
        f.source.value = keep.source;
        const dt = new DataTransfer();
        dt.items.add(keep.file);
        f.file.files = dt.files;
        toast("Choose which participant is the person", "info");
        return;
      }
      participants = null;
      last = r.evidence;
      list = r.subject.client_evidence || [];
      toast(r.suggested ? `${r.suggested} new detail${r.suggested === 1 ? "" : "s"} to review` : "Read: nothing new to suggest", "success", 6000);
      draw();
      onDone?.();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, "error", 8000);
    }
  });
  on(root, "click", "[data-ev-remove]", async (_e, btn) => {
    try {
      const s = await api.del(`${epath}/${enc(btn.dataset.evRemove)}`);
      list = s.client_evidence || [];
      last = null;
      toast("No longer used; the file stays in the case's evidence", "success");
      draw();
      onDone?.();
    } catch (err) { toast(err.message, "error", 6000); }
  });
}
