// Accessibility audit: axe-core (WCAG 2.2 A + AA) over every page of a running Argus — desktop in light and
// dark, a phone, the command palette, the New and account menus, the phone's "More" sheet, and a case's
// linked views (Table, Link chart, Map, Timeline) with something selected (1.233.0, 1.234.0). Prints every violation and exits 1 if
// there is any. Driven by tests/test_accessibility.py; CI runs it in the "Accessibility" job.
//
//   node tests/a11y/axe_audit.mjs <base-url> <api-key>
//
// axe-core comes from ARGUS_AXE_JS, or is resolved from the working directory (npm install axe-core).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(`${process.cwd()}/`);
const { chromium } = require("playwright");
const AXE = readFileSync(process.env.ARGUS_AXE_JS || require.resolve("axe-core/axe.min.js"), "utf8");
const [base, key] = process.argv.slice(2);
const VIEWS = ["executive", "cases", "review", "overview", "graph", "paths", "people", "monitoring", "suppliers", "exposure",
  "ransomware", "remediation", "compliance", "ratings", "history", "settings"];
const CONTEXTS = [
  ["desktop-light", { viewport: { width: 1440, height: 900 } }],
  ["desktop-dark", { viewport: { width: 1440, height: 900 }, colorScheme: "dark" }],
  ["phone", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }],
];

async function audit(page) {
  await page.addScriptTag({ content: AXE });
  return page.evaluate(async () => {
    const r = await window.axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }, resultTypes: ["violations"],
    });
    return r.violations.map((v) => ({ rule: v.id, impact: v.impact, help: v.help, url: v.helpUrl,
      nodes: v.nodes.slice(0, 5).map((n) => ({ target: n.target.join(" "), why: (n.failureSummary || "").replace(/\s+/g, " ").slice(0, 240) })) }));
  });
}

async function settle(page) {
  await page.waitForLoadState("networkidle").catch(() => {});
  await page.waitForTimeout(600);
}

// Open a case from the list and wait for its tabs.
async function openCase(page, caseId) {
  await page.locator(`[data-open-case="${caseId}"]`).click();
  await page.waitForSelector("[data-case-tab]");
}

/** A small case to open: the case tabs written in TypeScript are audited with real rows in them. */
async function seedCase() {
  const call = async (path, body, method = "POST") => {
    const res = await fetch(`${base}${path}`, { method, body: JSON.stringify(body),
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" } });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
    return res.json();
  };
  const c = await call("/api/cases", { title: "Accessibility case", purpose: "Checking every case view is accessible", confirmed: true });
  const add = (body) => call(`/api/cases/${c.id}/items`, body);
  const mara = await add({ kind: "entity", title: "Mara Quist", data: { type: "person", value: "Mara Quist", attributes: { born: "1980" } } });
  const firm = await add({ kind: "entity", title: "Quist Shipping", data: { type: "organisation", value: "Quist Shipping" } });
  await add({ kind: "entity", title: "A child", data: { type: "person", value: "A child", protected: true } });
  await add({ kind: "link", data: { from: mara.id, to: firm.id, relation: "director", label: "since the merger", since: "2019" } });
  await add({ kind: "event", title: "Board meeting", body: "Minutes mention the sale", occurred_at: "2019-05-04T10:00:00Z" });
  await add({ kind: "note", title: "Lead", body: "Check the harbour register" });
  // A thread on Mara (1.235.0): a comment, a reply, one resolved thread
  const comments = `/api/cases/${c.id}/comments`;
  const first = await call(comments, { target_type: "item", target_id: mara.id, body: "Is this the same Mara Quist as in the register?" });
  await call(comments, { parent_id: first.id, body: "Yes: same date of birth and address." });
  const done = await call(comments, { target_type: "item", target_id: mara.id, body: "Check her other directorships" });
  await fetch(`${base}${comments}/${done.id}`, { method: "PATCH", body: JSON.stringify({ resolved: true }),
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" } });
  // The board (1.236.0): an overdue task, a lead about Mara in progress, a finished one and a dropped one
  const board = `/api/cases/${c.id}/board`;
  await call(board, { title: "Pull the company accounts", body: "Filed accounts for 2019 to 2023", due_on: "2020-01-01" });
  await call(board, { kind: "lead", title: "Her other directorships", status: "doing", target_type: "item", target_id: mara.id });
  await call(board, { title: "Capture the register page", status: "done" });
  await call(board, { kind: "lead", title: "A second lease", status: "dropped" });
  // Competing hypotheses (1.237.0): a question with a rated matrix, one row that tells nothing apart
  const q = await call(`/api/cases/${c.id}/questions`, {
    question: "Who controls the shell company?",
    hypotheses: [{ id: "h1", text: "Mara herself" }, { id: "h2", text: "A nominee for someone else" }, { id: "h3", text: "Her former partner" }],
    evidence: [{ id: "e1", text: "She signs every filing", credibility: "high", ref: { type: "item", id: mara.id } },
      { id: "e2", text: "The registered office is a formation agent", relevance: "low" }],
  });
  // The report studio (1.238.0): a draft with a finding, a cited text and a redaction
  const rep = await call(`/api/cases/${c.id}/reports`, { template: "brief", title: "Mara Quist: brief" });
  await call(`/api/cases/${c.id}/reports/${rep.id}`, { version: 1, redactions: ["Mara Quist"], blocks: [
    ...rep.blocks.slice(0, 2).map((b) => ({ ...b, text: b.type === "text" ? "Mara Quist controls the company, probably." : b.text, cites: b.type === "text" ? [{ type: "item", id: mara.id }] : undefined })),
    { id: "f1", type: "finding", ref: { type: "item", id: mara.id }, text: "Signs every filing." },
    { id: "f2", type: "finding", ref: { type: "question", id: q.id } }, ...rep.blocks.slice(2)] }, "PATCH");
  await call(`/api/cases/${c.id}/questions/${q.id}`, { cells: { "e1:h1": "CC", "e1:h2": "C", "e1:h3": "II", "e2:h1": "N", "e2:h2": "N", "e2:h3": "N" } }, "PATCH");
  // Something to review (1.240.0): a second administrator asks to delete a spare case, which this workspace protects.
  const second = await call("/api/keys", { name: "Second administrator", role: "admin" });
  await call("/api/approval-policy", { actions: ["case.delete"] }, "PUT");
  const spare = await call("/api/cases", { title: "Spare case", purpose: "Asked to be deleted", confirmed: true });
  const asked = await fetch(`${base}/api/cases/${spare.id}`, { method: "DELETE", headers: { Authorization: `Bearer ${second.key}` } });
  assert.equal(asked.status, 202, "deleting the spare case waits for an approval");
  return c;
}

async function auditCaseTable(page, label, caseId) {
  await page.goto(`${base}/#/cases`);
  await settle(page);
  await openCase(page, caseId);
  await page.locator('[data-case-tab="table"]').click();
  await page.waitForSelector("#case-table tbody tr");
  await page.getByRole("button", { name: "Mara Quist", exact: true }).click();
  await page.waitForSelector("#case-table-detail");
  results[`${label}:case-table`] = await audit(page);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `${label}:case-table is wider than the screen by ${overflow}px`);
  // Comments on the selection (1.235.0): open the panel, with a thread, a reply and a resolved thread.
  if ((await page.locator(".case-comments-toggle").getAttribute("aria-expanded")) !== "true") {
    await page.locator(".case-comments-toggle").click();
  }
  await page.waitForSelector(".comment-thread.resolved");
  await page.getByRole("button", { name: "Reply" }).first().click();
  await page.waitForSelector("textarea[id^='reply-']");
  results[`${label}:case-comments`] = await audit(page);
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(wide <= 0, `${label}:case-comments is wider than the screen by ${wide}px`);
  await page.getByRole("button", { name: "Cancel" }).click();
  // The other linked views (1.234.0), each with the shared filter bar and the selection.
  for (const [tab, ready] of [["chart", "#chart-side h3"], ["map", "#case-map"], ["timeline", "[data-mode=timeline] .tl-entry"]]) {
    await page.locator(`[data-case-tab="${tab}"]`).click();
    await page.waitForSelector(ready);
    await settle(page);
    results[`${label}:case-${tab}`] = await audit(page);
  }
  const entry = page.locator(".tl-entry .tl-title", { hasText: "Board meeting" });
  await entry.focus(); // by keyboard: the demo banner can sit over the last entry
  await page.keyboard.press("Enter");
  await page.waitForSelector(".tl-entry.selected");
  results[`${label}:case-timeline-selected`] = await audit(page);
  // The board (1.236.0), with the dropped cards shown
  await page.locator('[data-case-tab="board"]').click();
  await page.waitForSelector(".board-columns .board-card");
  await page.locator(".board-dropped summary").click();
  await page.locator(".ach-question summary").first().click();
  await page.waitForSelector(".ach-matrix");
  results[`${label}:case-board`] = await audit(page);
  const boardWide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(boardWide <= 0, `${label}:case-board is wider than the screen by ${boardWide}px`);
  // The report studio (1.238.0), previewed as shared
  await page.locator('[data-case-tab="report"]').click();
  await page.waitForSelector(".studio-blocks .studio-finding");
  await page.locator(".studio-share .studio-check input").check();
  await page.waitForSelector(".studio-kicker");
  results[`${label}:case-report`] = await audit(page);
  const reportWide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(reportWide <= 0, `${label}:case-report is wider than the screen by ${reportWide}px`);
  // The activity feed and the inbox (1.235.0)
  await page.locator('[data-case-tab="activity"]').click();
  await page.waitForSelector(".activity-entry");
  results[`${label}:case-activity`] = await audit(page);
  await page.locator("#btn-inbox").click();
  await page.waitForSelector("#inbox-panel:not([hidden]) .inbox");
  results[`${label}:inbox`] = await audit(page);
  await page.keyboard.press("Escape");
}

const results = {};
const errors = [];
const seeded = await seedCase();
const browser = await chromium.launch();
try {
  for (const [label, options] of CONTEXTS) {
    // The page's Content-Security-Policy (script-src 'self') would block the injected axe script.
    const context = await browser.newContext({ ...options, bypassCSP: true });
    const page = await context.newPage();
    page.on("pageerror", (e) => errors.push(`${label}: ${e.message}`));
    await page.addInitScript((k) => sessionStorage.setItem("argus_api_key", k), key);
    await page.goto(`${base}/#/overview`);
    await settle(page);
    await page.keyboard.press("Escape"); // the first-visit tour
    for (const view of VIEWS) {
      await page.goto(`${base}/#/${view}`);
      await settle(page);
      if (view === "review") {
        await page.waitForSelector('[data-review="approval"]'); // the request to decide, with its buttons
        await page.locator('[data-review="approval"] .btn.primary').first().click(); // "Approve…" asks once more
        await page.waitForSelector(".review-confirm textarea");
      }
      results[`${label}:${view}`] = await audit(page);
      // Every page fits the screen: wide tables scroll inside their own keyboard-reachable region instead.
      const layout = await page.evaluate(() => ({
        overflow: document.documentElement.scrollWidth - innerWidth,
        bare: [...document.querySelectorAll(".view table.table")]
          .filter((t) => !t.parentElement.matches(".table-scroll[role=region][tabindex='0'][aria-label]")).length,
      }));
      assert.ok(layout.overflow <= 0, `${label}:${view} is wider than the screen by ${layout.overflow}px`);
      assert.equal(layout.bare, 0, `${label}:${view} has a table outside a scrolling region`);
    }
    if (label === "desktop-light") {
      await page.keyboard.press("Control+k");
      await page.waitForTimeout(400);
      results[`${label}:command-palette`] = await audit(page);
      await page.keyboard.press("Escape");
      for (const [button, name] of [["#btn-new", "new-menu"], ["#btn-user", "account-menu"]]) {
        await page.click(button);
        await page.waitForSelector(".menu[role=menu]");
        results[`${label}:${name}`] = await audit(page);
        await page.keyboard.press("Escape");
      }
    }
    if (label === "desktop-light" || label === "phone") {
      const previous = page.url();
      await page.locator("#nav-more").click();
      const sheet = page.locator("#nav-sheet.open");
      await sheet.waitFor();
      await sheet.evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished)));
      results[`${label}:more-sheet`] = await audit(page);
      assert.equal(page.url(), previous, "Opening All pages must preserve the current route");
      assert.equal(await sheet.locator('[aria-current="page"]').getAttribute("data-sheet-view"), "settings");
      await page.keyboard.press("Escape");
      assert.equal(await page.locator("#nav-more").evaluate((el) => el === document.activeElement), true);
      await page.locator("#nav-more").click();
      await sheet.locator('[data-sheet-view="cases"]').click();
      await page.waitForSelector('#view-cases.active');
      await page.goBack();
      await page.waitForSelector('#view-settings.active');
      assert.equal(page.url(), previous);
    }
    await auditCaseTable(page, label, seeded.id);
    await context.close();
  }
  // Right to left (1.239.0): the interface in Arabic, on a desktop and on a phone. The page must say lang="ar"
  // dir="rtl", mirror without spilling sideways, and still meet WCAG 2.2 AA.
  for (const [label, options] of [["desktop-ar", CONTEXTS[0][1]], ["phone-ar", CONTEXTS[2][1]]]) {
    const context = await browser.newContext({ ...options, bypassCSP: true });
    const page = await context.newPage();
    page.on("pageerror", (e) => errors.push(`${label}: ${e.message}`));
    await page.addInitScript((k) => { sessionStorage.setItem("argus_api_key", k); localStorage.setItem("argus_lang", "ar"); }, key);
    await page.goto(`${base}/#/overview`);
    await settle(page);
    await page.keyboard.press("Escape");
    const check = async (name) => {
      results[`${label}:${name}`] = await audit(page);
      const state = await page.evaluate(() => ({ lang: document.documentElement.lang, dir: document.documentElement.dir,
        overflow: document.documentElement.scrollWidth - innerWidth }));
      assert.deepEqual([state.lang, state.dir], ["ar", "rtl"], `${label}:${name} is not right to left`);
      assert.ok(state.overflow <= 0, `${label}:${name} is wider than the screen by ${state.overflow}px`);
    };
    for (const view of ["overview", "cases", "review", "settings"]) {
      await page.goto(`${base}/#/${view}`);
      await settle(page);
      await check(view);
    }
    assert.equal(await page.locator("#settings-language").inputValue(), "ar");
    await page.goto(`${base}/#/cases`);
    await settle(page);
    await openCase(page, seeded.id);
    for (const [tab, ready] of [["table", "#case-table tbody tr"], ["board", ".board-columns .board-card"],
      ["report", ".studio-blocks .studio-finding"], ["activity", ".activity-entry"]]) {
      await page.locator(`[data-case-tab="${tab}"]`).click();
      await page.waitForSelector(ready);
      if (tab === "board") {
        await page.locator(".ach-question summary").first().click();
        await page.waitForSelector(".ach-matrix");
      }
      await settle(page);
      await check(`case-${tab}`);
    }
    assert.equal((await page.locator('[data-case-tab="board"]').innerText()).trim(), "اللوحة");
    await context.close();
  }
} finally {
  await browser.close();
}

const failing = Object.entries(results).filter(([, v]) => v.length);
console.log(JSON.stringify({ scanned: Object.keys(results).length, failing: failing.length, errors, violations: Object.fromEntries(failing) }, null, 1));
process.exit(failing.length || errors.length ? 1 : 0);
