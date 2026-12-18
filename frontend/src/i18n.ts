// The interface's words in the analyst's language (1.239.0).
//
// Text is written in English in the code and looked up, as it is, in the language's catalogue
// (argus/web/locales/<code>.json). A sentence the catalogue doesn't have stays in English, so a missing
// translation never shows a key or an empty label. {name} marks a value put in; tn() picks the plural form the
// language needs (Arabic has six).
//
// lang.js, which runs before the page is drawn, decides the language and sets <html lang dir>; this module reads
// it from there, and loads the catalogue before anything that imports it runs (a top-level await).

export type Dir = "ltr" | "rtl";
export interface Language { code: string; name: string; dir: Dir }

/** The languages the interface comes in, each named in itself. lang.js keeps the same list. */
export const LANGUAGES: readonly Language[] = [
  { code: "en", name: "English", dir: "ltr" },
  { code: "ar", name: "العربية", dir: "rtl" },
  { code: "es", name: "Español", dir: "ltr" },
  { code: "fr", name: "Français", dir: "ltr" },
];

export const STORAGE_KEY = "argus_lang";

type Forms = Partial<Record<Intl.LDMLPluralRule, string>>;
export type Catalogue = Record<string, string | Forms>;

let code = "en";
let table: Catalogue = {};
let rules = new Intl.PluralRules("en");

/** Use `catalogue` for language `lang` (the page does this once, at start; tests do it directly). */
export function use(lang: string, catalogue: Catalogue): void {
  code = LANGUAGES.some((l) => l.code === lang) ? lang : "en";
  table = code === "en" ? {} : catalogue;
  rules = new Intl.PluralRules(code);
}

export const language = (): string => code;
export const direction = (): Dir => LANGUAGES.find((l) => l.code === code)?.dir ?? "ltr";

// In a right-to-left language a value put into a sentence (a name, a title, often in English) is isolated
// (U+2068 … U+2069), so its own direction can't reorder the words and punctuation around it. Numbers need no
// isolation and are left as they are.
const isolate = (value: string | number): string =>
  typeof value === "number" || /^[\d.,\s%+-]*$/.test(value) || direction() !== "rtl" ? String(value) : `\u2068${value}\u2069`;

const fill = (text: string, vars?: Record<string, string | number>): string =>
  vars ? text.replace(/\{(\w+)\}/g, (all, key: string) => (key in vars ? isolate(vars[key] ?? "") : all)) : text;

/** `text` in the analyst's language, with {name} filled from `vars`. */
export function t(text: string, vars?: Record<string, string | number>): string {
  const entry = table[text];
  return fill(typeof entry === "string" && entry ? entry : text, vars);
}

/** The form of a counted phrase for `n`, from its English singular and plural ({n} is the count). The catalogue keys
 *  it by the English plural, with one form per plural category the language has. */
export function tn(n: number, one: string, other: string, vars?: Record<string, string | number>): string {
  const entry = table[other];
  let text = n === 1 ? one : other;
  if (typeof entry === "string" && entry) text = entry;
  else if (entry && typeof entry === "object") text = entry[rules.select(n)] ?? entry.other ?? text;
  return fill(text, { n: number(n), ...vars });
}

// Argus writes British English ("A, B and C", no serial comma); Arabic keeps Western digits, as the records do.
const intl = (): string => (code === "en" ? "en-GB" : code === "ar" ? "ar-u-nu-latn" : code);

/** A number written the language's way. */
export const number = (n: number): string => new Intl.NumberFormat(intl()).format(n);

/** "A, B and C" in the language. */
export function list(items: readonly string[]): string {
  return new Intl.ListFormat(intl(), { style: "long", type: "conjunction" }).format(items);
}

/** Choose a language: remembered in this browser, and the page starts again in it. */
export function choose(lang: string): void {
  try { localStorage.setItem(STORAGE_KEY, lang); } catch { /* private mode: for this page only */ }
  location.reload();
}

const ATTRIBUTES = ["title", "aria-label", "placeholder"] as const;

/** Translate the fixed words of markup written in English (the page's frame: navigation, top bar). Only whole
 *  texts the catalogue has are changed, so names and data are never touched. */
export function translateTree(root: ParentNode | null): void {
  if (!root || code === "en") return;
  const walker = document.createTreeWalker(root as Node, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const raw = node.nodeValue ?? "";
    const text = raw.trim();
    if (text && typeof table[text] === "string") node.nodeValue = raw.replace(text, t(text));
  }
  for (const el of (root as Element).querySelectorAll?.("[title], [aria-label], [placeholder]") ?? []) {
    for (const name of ATTRIBUTES) {
      const value = el.getAttribute(name);
      if (value && typeof table[value] === "string") el.setAttribute(name, t(value));
    }
  }
}

async function start(): Promise<void> {
  if (typeof document === "undefined") return; // node tests: English
  const lang = document.documentElement.lang || "en";
  if (lang === "en" || !LANGUAGES.some((l) => l.code === lang)) return;
  try {
    const reply = await fetch(`/static/locales/${lang}.json`, { credentials: "same-origin" });
    if (reply.ok) use(lang, (await reply.json()) as Catalogue);
  } catch {
    /* offline or blocked: the interface stays in English */
  }
}

await start();
