// DOM helpers. All HTML is built with the `html` tagged template, which escapes every
// interpolated value unless it is itself trusted markup (SafeHTML). Everything Argus
// displays comes from targets (DNS records, profile names, banners...) and must be
// treated as hostile; this makes forgetting to escape the hard thing to do.

import { t } from "./app/i18n.js";

class SafeHTML {
  constructor(value) { this.value = value; }
  toString() { return this.value; }
}

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };

export function escape(value) {
  return String(value ?? "").replace(/[&<>"'`]/g, (c) => ESCAPES[c]);
}

function render(value) {
  if (value instanceof SafeHTML) return value.value;
  if (Array.isArray(value)) return value.map(render).join("");
  if (value === null || value === undefined || value === false) return "";
  return escape(value);
}

export function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => { out += render(v) + strings[i + 1]; });
  return new SafeHTML(out);
}

/** Mark trusted, internally generated markup (e.g. icons) as safe. Never pass target data here. */
export function trusted(markup) {
  return new SafeHTML(markup);
}

export function setHTML(el, content) {
  if (!(content instanceof SafeHTML)) throw new TypeError("setHTML requires html`` output");
  el.innerHTML = content.value;
  scrollableTables(el);
}

// Wide tables scroll sideways on their own instead of widening the page (phones), and the scrolling area can be
// reached and scrolled with the keyboard. Every table on every page gets this, whatever view rendered it.
export function scrollableTables(root) {
  for (const table of root.querySelectorAll("table.table")) {
    let box = table.parentElement;
    if (!box?.classList.contains("table-scroll")) {
      box = document.createElement("div");
      box.className = "table-scroll";
      table.replaceWith(box);
      box.append(table);
    }
    if (box.hasAttribute("role")) continue;
    const card = box.closest(".card, section, .modal, .page");
    const heading = card?.querySelector("h1, h2, h3, h4, .card-title");
    box.setAttribute("role", "region");
    box.setAttribute("tabindex", "0");
    box.setAttribute("aria-label", table.getAttribute("aria-label") || heading?.textContent.trim().slice(0, 80) || "Table");
  }
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function on(root, event, selector, handler) {
  root.addEventListener(event, (e) => {
    const target = e.target.closest(selector);
    if (target && root.contains(target)) handler(e, target);
  });
}

// ------------------------------------------------------------------ formatting
export function timeAgo(iso) {
  if (!iso) return t("never");
  const secs = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (secs < 45) return t("just now");
  const mins = Math.round(secs / 60);
  if (mins < 60) return t("{n} min ago", { n: mins });
  const hours = Math.round(mins / 60);
  if (hours < 24) return t("{n} h ago", { n: hours });
  const days = Math.round(hours / 24);
  return days < 30 ? t("{n} d ago", { n: days }) : dmy(iso);
}

// Dates are shown DD/MM/YYYY (a month MM/YYYY, a moment DD/MM/YYYY HH:MM in the browser's time zone).
// The API's dates stay ISO (YYYY-MM-DD); only what a person reads or types changes.
const pad = (n) => String(n).padStart(2, "0");

function asDate(value) {
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function dmy(value) {
  if (value === null || value === undefined || value === "") return "";
  const s = String(value).trim();
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/); // a day: no time zone to shift it
  if (m) return `${m[3]}/${m[2]}/${m[1]}`;
  m = s.match(/^(\d{4})-(\d{2})$/);
  if (m) return `${m[2]}/${m[1]}`;
  if (/^\d{4}$/.test(s) || !/^\d{4}-\d{2}-\d{2}[T ]\d/.test(s)) return s; // a year, or not a date at all
  const d = asDate(s);
  return d ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()}` : s;
}

export function dmyTime(value) {
  const d = value ? asDate(value) : null;
  return d ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}` : "";
}

// A typed date, DD/MM/YYYY (or D/M/YYYY, with "-", "." or spaces), to YYYY-MM-DD; "" when empty, null when wrong.
export function parseDmy(text) {
  const s = String(text || "").trim();
  if (!s) return "";
  let m = s.match(/^(\d{1,2})\s*[/.\- ]\s*(\d{1,2})\s*[/.\- ]\s*(\d{4})$/);
  const [y, mo, d] = m ? [+m[3], +m[2], +m[1]] : (m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/)) ? [+m[1], +m[2], +m[3]] : [];
  if (!y) return null;
  const check = new Date(Date.UTC(y, mo - 1, d));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) return null;
  return `${y}-${pad(mo)}-${pad(d)}`;
}

export function formatDate(iso) {
  return dmyTime(iso) || "—";
}

export function formatDay(iso) {
  return (iso && asDate(iso) && dmy(iso)) || "—";
}

export function plural(n, word, pluralWord = `${word}s`) {
  return `${n} ${n === 1 ? word : pluralWord}`;
}

// ------------------------------------------------------------------ toasts
export function toast(message, kind = "info", ms = 4200) {
  const root = $("#toasts");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.setAttribute("role", kind === "error" ? "alert" : "status");
  setHTML(el, html`<span class="dot"></span><span>${message}</span>`);
  root.append(el);
  setTimeout(() => {
    el.classList.add("leaving");
    setTimeout(() => el.remove(), 220);
  }, ms);
}

// ------------------------------------------------------------------ modals
let lastFocus = null;

export function openModal(id) {
  lastFocus = document.activeElement;
  const root = document.getElementById(id);
  root.classList.add("open");
  root.setAttribute("aria-hidden", "false");
  setTimeout(() => root.querySelector("[autofocus], input, textarea, select, button")?.focus(), 60);
}

export function closeModal(id) {
  const root = document.getElementById(id);
  if (!root.classList.contains("open")) return;
  root.classList.remove("open");
  root.setAttribute("aria-hidden", "true");
  root.dispatchEvent(new Event("modal-closed"));
  lastFocus?.focus?.();
}

export function closeTopModal() {
  const open = $$(".modal-root.open");
  const top = open[open.length - 1];
  if (top?.id) closeModal(top.id);
  else if (top) top.remove(); // a dialog made on the fly (the research tools): closing it takes it away
  return open.length > 0;
}

export function setupModals() {
  on(document, "click", "[data-close]", (_e, el) => closeModal(el.closest(".modal-root").id));
  $$(".modal-root").forEach((root) => {
    root.addEventListener("mousedown", (e) => { if (e.target === root) closeModal(root.id); });
  });
}

/** Promise-based confirmation dialog (replaces window.confirm). */
export function confirmDialog({ title, message, confirm = t("Confirm"), danger = false }) {
  return new Promise((resolve) => {
    setHTML($("#confirm-title"), html`${title}`);
    setHTML($("#confirm-message"), html`${message}`);
    const ok = $("#confirm-ok");
    ok.textContent = confirm;
    ok.className = `btn ${danger ? "danger" : "primary"}`;
    const root = $("#confirm-modal");
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      ok.removeEventListener("click", yes);
      root.removeEventListener("modal-closed", no);
      closeModal("confirm-modal");
      resolve(value);
    };
    const yes = () => finish(true);
    const no = () => finish(false); // cancel button, Esc or clicking outside
    ok.addEventListener("click", yes);
    root.addEventListener("modal-closed", no);
    openModal("confirm-modal");
  });
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied to clipboard", "success", 2000);
  } catch {
    toast("Copy failed — select the text and copy manually", "error");
  }
}
