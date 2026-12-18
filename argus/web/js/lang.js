// Runs before first paint (classic script, no inline JS under the CSP): choose the interface's language and set
// <html lang> and <html dir>, so a right-to-left language is laid out right-to-left from the first frame.
// It is the analyst's own choice (Settings, Appearance), kept in this browser; English until they choose. Argus
// doesn't follow the browser's language on its own: parts of the interface are still English only, and a page
// that half changes language by itself on an upgrade would surprise the people using it.
// frontend/src/i18n.ts keeps the same list of languages.
(function () {
  var LANGUAGES = { en: "ltr", ar: "rtl", es: "ltr", fr: "ltr" };
  var KEY = "argus_lang";

  function pick() {
    try {
      var saved = localStorage.getItem(KEY);
      if (saved && LANGUAGES[saved]) return saved;
    } catch (e) { /* storage blocked */ }
    return "en";
  }

  var lang = pick();
  document.documentElement.setAttribute("lang", lang);
  document.documentElement.setAttribute("dir", LANGUAGES[lang]);
})();
