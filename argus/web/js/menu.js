// A small accessible drop-down menu (WAI-ARIA menu button): the "New" button and the account menu.
// Arrow keys move, Enter/Space choose, Esc or a click outside closes and returns focus to the button.
import { $$, html, setHTML } from "./dom.js";
import { ico } from "./components.js";

let open = null; // { button, menu }

function close(focusButton = true) {
  if (!open) return;
  const { button, menu } = open;
  menu.parentNode?.removeChild(menu);
  button.setAttribute("aria-expanded", "false");
  open = null;
  if (focusButton) button.focus();
}

export function attachMenu(button, buildItems, { align = "right", label = "" } = {}) {
  button.setAttribute("aria-haspopup", "menu");
  button.setAttribute("aria-expanded", "false");
  const show = (focusFirst) => {
    if (open?.button === button) return close();
    close(false);
    const items = buildItems().filter((it) => it && !it.hidden);
    const menu = document.createElement("div");
    menu.className = `menu menu-${align}`;
    menu.setAttribute("role", "menu");
    if (label) menu.setAttribute("aria-label", label);
    setHTML(menu, html`${items.map((it, i) => it.header
      ? html`<div class="menu-header" role="presentation"><b>${it.header}</b>${it.sub ? html`<span>${it.sub}</span>` : ""}</div>`
      : it.separator ? html`<div class="menu-sep" role="separator"></div>`
      : html`<button type="button" role="menuitem" class="menu-item ${it.danger ? "danger" : ""}" data-i="${i}" tabindex="-1">
          ${it.icon ? ico(it.icon) : ""}<span class="menu-text"><span>${it.label}</span>${it.hint ? html`<span class="menu-hint">${it.hint}</span>` : ""}</span>${it.kbd ? html`<span class="kbd">${it.kbd}</span>` : ""}</button>`)}`);
    const rect = button.getBoundingClientRect();
    menu.style.top = `${rect.bottom + 6}px`;
    if (align === "right") menu.style.right = `${Math.max(8, window.innerWidth - rect.right)}px`;
    else menu.style.left = `${Math.max(8, rect.left)}px`;
    document.body.appendChild(menu);
    button.setAttribute("aria-expanded", "true");
    open = { button, menu };
    const entries = $$(".menu-item", menu);
    menu.addEventListener("click", (e) => {
      const el = e.target.closest(".menu-item");
      if (!el) return;
      const item = items[Number(el.dataset.i)];
      close(false);
      item.run();
    });
    menu.addEventListener("keydown", (e) => {
      const at = entries.indexOf(document.activeElement);
      if (e.key === "ArrowDown") { e.preventDefault(); entries[(at + 1) % entries.length]?.focus(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); entries[(at - 1 + entries.length) % entries.length]?.focus(); }
      else if (e.key === "Home") { e.preventDefault(); entries[0]?.focus(); }
      else if (e.key === "End") { e.preventDefault(); entries.at(-1)?.focus(); }
      else if (e.key === "Tab") { e.preventDefault(); close(); }
    });
    if (focusFirst) entries[0]?.focus();
  };
  button.addEventListener("click", (e) => { e.preventDefault(); show(e.detail === 0); });
  button.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); show(true); }
  });
}

document.addEventListener("click", (e) => {
  if (open && !open.menu.contains(e.target) && !open.button.contains(e.target)) close(false);
});
window.addEventListener("resize", () => close(false));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && open) { e.stopPropagation(); close(); }
}, true);
