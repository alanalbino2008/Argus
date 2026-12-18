import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { type Catalogue, LANGUAGES, direction, language, list, number, t, tn, use } from "../src/i18n";
import { say } from "../src/collabcore";

// Tests run from frontend/ (see test.mjs): the real catalogues the server ships.
const catalogue = (code: string): Catalogue =>
  JSON.parse(readFileSync(join(process.cwd(), "..", "argus", "web", "locales", `${code}.json`), "utf8")) as Catalogue;

test("English by default: the sentence itself, with its places filled", () => {
  use("en", {});
  assert.equal(language(), "en");
  assert.equal(direction(), "ltr");
  assert.equal(t("Due {date}", { date: "01/02/2026" }), "Due 01/02/2026");
  assert.equal(t("{x} stays", {}), "{x} stays");
  assert.equal(tn(1, "{n} row", "{n} rows"), "1 row");
  assert.equal(tn(1200, "{n} row", "{n} rows"), "1,200 rows");
  assert.equal(list(["A", "B", "C"]), "A, B and C");
});

test("Arabic: right to left, and the plural form the count needs", () => {
  use("ar", catalogue("ar"));
  assert.equal(direction(), "rtl");
  assert.equal(t("Cancel"), "إلغاء");
  // A value put into the sentence is isolated (U+2068 … U+2069) so its own direction can't reorder the sentence;
  // counts are left bare.
  assert.equal(t("Due {date}", { date: "01/02/2026" }), "مستحق \u206801/02/2026\u2069");
  assert.equal(t("Opened by {name}", { name: "Jane Roe" }), "فتحها \u2068Jane Roe\u2069");
  assert.equal(tn(1, "{n} row", "{n} rows"), "صف واحد");
  assert.equal(tn(2, "{n} row", "{n} rows"), "صفان");
  assert.equal(tn(3, "{n} row", "{n} rows"), "3 صفوف");
  assert.equal(tn(11, "{n} row", "{n} rows"), "11 صفًا");
  assert.equal(tn(100, "{n} row", "{n} rows"), "100 صف");
  assert.equal(number(1200), "1,200"); // Western digits, as the records are written
  // A sentence the catalogue doesn't have stays in English rather than showing a key.
  assert.equal(t("A sentence nobody wrote"), "A sentence nobody wrote");
});

test("French and Spanish", () => {
  use("fr", catalogue("fr"));
  assert.equal(t("Comments on {what}", { what: "Mara" }), "Commentaires sur Mara");
  assert.equal(tn(1, "{n} answer", "{n} answers"), "1 réponse");
  assert.equal(tn(4, "{n} answer", "{n} answers"), "4 réponses");
  assert.equal(list(["A", "B"]), "A et B");
  use("es", catalogue("es"));
  assert.equal(tn(4, "{n} piece of evidence", "{n} pieces of evidence"), "4 pruebas");
  use("de", catalogue("fr")); // not a language Argus has: English
  assert.equal(language(), "en");
  assert.equal(t("Cancel"), "Cancel");
});

test("phrases from the server are said word by word", () => {
  const phrase = { phrase: "commented on {what}", values: { what: { phrase: "an entity “{title}”", values: { title: "Jane Roe" } } } };
  use("en", {});
  assert.equal(say(phrase), "commented on an entity “Jane Roe”");
  use("es", catalogue("es"));
  assert.equal(say(phrase), "comentó sobre una entidad «Jane Roe»");
  assert.equal(say({ phrase: "opened the case" }), "abrió el caso");
  use("ar", catalogue("ar")); // one form of the noun that reads right after a verb and after a preposition
  assert.equal(say(phrase), "علّق على \u2068كيان «\u2068Jane Roe\u2069»\u2069");
  use("en", {});
});

test("every language names itself", () => {
  assert.deepEqual(LANGUAGES.map((l) => l.code), ["en", "ar", "es", "fr"]);
  assert.equal(LANGUAGES.find((l) => l.code === "ar")?.dir, "rtl");
});
