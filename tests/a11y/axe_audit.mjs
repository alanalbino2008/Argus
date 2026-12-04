// Accessibility audit: axe-core (WCAG 2.1 A + AA) over every page of a running Argus — desktop in light and
// dark, a phone, the command palette, the New and account menus, and the phone's "More" sheet. Prints every violation and exits 1 if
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
const VIEWS = ["executive", "cases", "overview", "graph", "paths", "people", "monitoring", "suppliers", "exposure",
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
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] }, resultTypes: ["violations"],
    });
    return r.violations.map((v) => ({ rule: v.id, impact: v.impact, help: v.help, url: v.helpUrl,
      nodes: v.nodes.slice(0, 5).map((n) => ({ target: n.target.join(" "), why: (n.failureSummary || "").replace(/\s+/g, " ").slice(0, 240) })) }));
  });
}

async function settle(page) {
  await page.waitForLoadState("networkidle").catch(() => {});
  await page.waitForTimeout(600);
}

const results = {};
const errors = [];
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
    await context.close();
  }
} finally {
  await browser.close();
}

const failing = Object.entries(results).filter(([, v]) => v.length);
console.log(JSON.stringify({ scanned: Object.keys(results).length, failing: failing.length, errors, violations: Object.fromEntries(failing) }, null, 1));
process.exit(failing.length || errors.length ? 1 : 0);
