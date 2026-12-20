// Signing in with an Argus account: email and password (or single sign-on), then an authenticator app.
// One card, one step at a time: sign in · create an account · confirm the email · set up the authenticator ·
// save the recovery codes · enter a code · forgot / reset the password. The server decides the step
// (/api/signin/state); this only shows it. Nothing here keeps a secret: the session is an HttpOnly cookie.
import { $, html, setHTML, trusted } from "./dom.js";

let ctx = null; // { config, onSignedIn }
let message = "";

async function send(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  let data = {};
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : data.detail;
    const err = new Error(detail || `Something went wrong (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

const brand = html`<div class="brand"><svg fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-logo"/></svg></div>`;
const field = (id, label, attrs = "", hint = "") => html`<div class="field"><label class="label" for="${id}">${label}${hint ? html` <span class="muted small">${hint}</span>` : ""}</label><input id="${id}" class="input" ${trusted(attrs)}></div>`;
const errorLine = () => html`<div class="error-text" id="acct-error" role="alert">${message}</div>`;
const card = () => $("#account-card");

function render(content, focus) {
  setHTML(card(), html`${brand}${content}`);
  message = "";
  setTimeout(() => (focus ? $(focus) : card().querySelector("input, button"))?.focus(), 30);
}

function fail(err) {
  const box = $("#acct-error");
  if (box) box.textContent = err.message;
  card().querySelector("button[type=submit]")?.removeAttribute("disabled");
}

function onSubmit(handler) {
  const form = card().querySelector("form");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    try { await handler(); } catch (err) { fail(err); }
  });
}

function link(id, run) {
  $(`#${id}`)?.addEventListener("click", (e) => { e.preventDefault(); run(); });
}

// Continue with Google / Microsoft: the first factor; the authenticator app is asked for after it.
const LOGOS = {
  google: '<svg viewBox="0 0 48 48" aria-hidden="true" width="18" height="18"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>',
  microsoft: '<svg viewBox="0 0 21 21" aria-hidden="true" width="18" height="18"><rect x="1" y="1" width="9" height="9" fill="#F25022"/><rect x="11" y="1" width="9" height="9" fill="#7FBA00"/><rect x="1" y="11" width="9" height="9" fill="#00A4EF"/><rect x="11" y="11" width="9" height="9" fill="#FFB900"/></svg>',
};

function providerButtons(divider) {
  const list = ctx.config.accounts.providers || [];
  if (!list.length) return "";
  return html`<div class="provider-btns">${list.map((p) => html`<a class="btn provider-btn" href="/auth/${p.id}/login">${trusted(LOGOS[p.id] || "")}<span>Continue with ${p.name}</span></a>`)}</div>
    <div class="divider"><span>${divider}</span></div>`;
}

// ---------------------------------------------------------------------------- steps
function signIn() {
  const { config } = ctx;
  const acc = config.accounts;
  const returnTo = location.pathname + location.hash;
  render(html`<h1>Sign in to Argus</h1>
    ${providerButtons("or with your email")}
    ${config.sso?.enabled ? html`<a class="btn sso-btn" href="/auth/oidc/login?return_to=${encodeURIComponent(returnTo || "/")}">Continue with ${config.sso.name || "single sign-on"}</a>` : ""}
    ${config.saml?.enabled ? html`<a class="btn sso-btn" href="/auth/saml/login?return_to=${encodeURIComponent(returnTo || "/")}">Continue with ${config.saml.name || "single sign-on"}</a>` : ""}
    ${config.sso?.enabled || config.saml?.enabled ? html`<div class="divider"><span>or with your email</span></div>` : ""}
    <form novalidate>
      ${field("acct-email", "Email", 'type="email" autocomplete="username" maxlength="320" required')}
      ${field("acct-password", "Password", 'type="password" autocomplete="current-password" maxlength="256" required')}
      ${errorLine()}
      <button type="submit" class="btn primary wide">Sign in</button>
    </form>
    <p class="small muted signin-links">${acc.password_reset ? html`<a href="#" id="acct-forgot">Forgot your password?</a>` : ""}
      ${acc.signup ? html`<span>New to Argus? <a href="#" id="acct-signup">Create an account</a></span>` : acc.provider_signup && acc.providers?.length ? html`<span>New to Argus? Continue with ${acc.providers.map((p) => p.name).join(" or ")} to create your account.</span>` : ""}
</p>`, "#acct-email");
  onSubmit(async () => {
    const r = await send("/api/signin", { email: $("#acct-email").value.trim(), password: $("#acct-password").value });
    await step(r.stage);
  });
  link("acct-forgot", forgot);
  link("acct-signup", () => signUp(false));
}

function signUp(owner) {
  render(html`<h1>${owner ? "Create the owner's account" : "Create your Argus account"}</h1>
    ${owner ? "" : providerButtons("or with an email and password")}
    <p class="muted small">${owner ? "Use this server's owner email. To prove you run this server, you'll also need one of its administrator API keys (printed in the server log at first start, or made with argus --create-api-key)." : "You'll confirm your email with a code, then set up an authenticator app: every Argus account uses one."}</p>
    <form novalidate>
      <div class="field-row">${field("acct-first", "First name", 'autocomplete="given-name" maxlength="80" required')}${field("acct-last", "Last name", 'autocomplete="family-name" maxlength="80"')}</div>
      ${field("acct-email", "Email", 'type="email" autocomplete="email" maxlength="320" required')}
      ${field("acct-password", "Password", 'type="password" autocomplete="new-password" maxlength="256" minlength="12" required', "12 or more characters")}
      ${owner ? field("acct-setup-key", "Administrator API key", 'type="password" autocomplete="off" maxlength="256" class="mono" required') : ""}
      ${errorLine()}
      <button type="submit" class="btn primary wide">Create account</button>
    </form>
    <p class="small muted signin-links"><a href="#" id="acct-back">Back to sign in</a></p>`, "#acct-first");
  onSubmit(async () => {
    const r = await send("/api/signup", { first_name: $("#acct-first").value.trim(), last_name: $("#acct-last").value.trim(),
      email: $("#acct-email").value.trim(), password: $("#acct-password").value, setup_key: $("#acct-setup-key")?.value.trim() || "" });
    await step(r.stage);
  });
  link("acct-back", signIn);
}

function verifyEmail() {
  render(html`<h1>Check your email</h1><p class="muted small">We sent a 6-digit code to your email address. It works for 15 minutes.</p>
    <form novalidate>${field("acct-code", "Code from the email", 'inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="mono" required')}
      ${errorLine()}<button type="submit" class="btn primary wide">Confirm email</button></form>
    <p class="small muted signin-links"><a href="#" id="acct-resend">Send a new code</a><a href="#" id="acct-cancel">Start again</a></p>`, "#acct-code");
  onSubmit(async () => { const r = await send("/api/signup/verify", { code: $("#acct-code").value.trim() }); await step(r.stage); });
  link("acct-resend", async () => { try { await send("/api/signup/resend"); message = "A new code is on its way."; verifyEmail(); } catch (err) { fail(err); } });
  link("acct-cancel", cancel);
}

async function enrol() {
  let setup;
  try { setup = await send("/api/mfa/setup"); } catch (err) { message = err.message; return signIn(); }
  render(html`<h1>Set up your authenticator app</h1>
    <ol class="signin-steps small">
      <li>Open an authenticator app on your phone: Google Authenticator, Microsoft Authenticator, Authy or 1Password.</li>
      <li>Scan this code with it.</li>
      <li>Type the 6-digit code it shows.</li>
    </ol>
    <div class="qr" role="img" aria-label="QR code to scan with your authenticator app">${trusted(setup.qr_svg)}</div>
    <details class="small"><summary>Can't scan it?</summary><p>Enter this key in the app instead: <code class="mono">${setup.secret}</code></p></details>
    <form novalidate>${field("acct-code", "Code from the app", 'inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="mono" required')}
      ${errorLine()}<button type="submit" class="btn primary wide">Turn on</button></form>`, "#acct-code");
  onSubmit(async () => { const r = await send("/api/mfa/setup/finish", { code: $("#acct-code").value.trim() }); recoveryCodes(r.recovery_codes); });
}

function recoveryCodes(codes) {
  const text = `Argus recovery codes (each works once)\n\n${codes.join("\n")}\n`;
  render(html`<h1>Save your recovery codes</h1>
    <p class="muted small">If you lose your phone, each of these lets you sign in once. Keep them somewhere safe, such as a password manager. They won't be shown again.</p>
    <ul class="recovery-codes mono">${codes.map((c) => html`<li>${c}</li>`)}</ul>
    <div class="signin-links"><button type="button" class="btn sm" id="acct-copy">Copy</button><button type="button" class="btn sm" id="acct-download">Download</button></div>
    <form novalidate><label class="small check"><input type="checkbox" id="acct-saved" required> I've saved my recovery codes</label>
      ${errorLine()}<button type="submit" class="btn primary wide">Continue to Argus</button></form>`, "#acct-copy");
  $("#acct-copy").addEventListener("click", async () => { await navigator.clipboard?.writeText(text).catch(() => {}); $("#acct-copy").textContent = "Copied"; });
  $("#acct-download").addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = "argus-recovery-codes.txt";
    a.click();
  });
  onSubmit(async () => {
    if (!$("#acct-saved").checked) throw new Error("Save your recovery codes first, then tick the box.");
    await ctx.onSignedIn();
  });
}

function code(recovery = false) {
  render(html`<h1>${recovery ? "Use a recovery code" : "Enter your code"}</h1>
    <p class="muted small">${recovery ? "Each recovery code works once." : "Open your authenticator app and enter the 6-digit code for Argus."}</p>
    <form novalidate>${recovery ? field("acct-code", "Recovery code", 'autocomplete="off" maxlength="32" class="mono" required')
      : field("acct-code", "6-digit code", 'inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="mono" required')}
      ${errorLine()}<button type="submit" class="btn primary wide">Sign in</button></form>
    <p class="small muted signin-links"><a href="#" id="acct-switch">${recovery ? "Use the authenticator app" : "Lost your phone? Use a recovery code"}</a><a href="#" id="acct-cancel">Sign in as someone else</a></p>`, "#acct-code");
  onSubmit(async () => {
    const r = await send("/api/signin/code", { code: $("#acct-code").value.trim() });
    if (r.recovery) sessionStorage.setItem("argus.recoveryUsed", "1");
    await ctx.onSignedIn();
  });
  link("acct-switch", () => code(!recovery));
  link("acct-cancel", cancel);
}

function forgot() {
  render(html`<h1>Reset your password</h1><p class="muted small">Enter your account's email. If it has an account, we'll send a link to choose a new password. Your authenticator app is still needed to sign in.</p>
    <form novalidate>${field("acct-email", "Email", 'type="email" autocomplete="username" maxlength="320" required')}
      ${errorLine()}<button type="submit" class="btn primary wide">Send the link</button></form>
    <p class="small muted signin-links"><a href="#" id="acct-back">Back to sign in</a></p>`, "#acct-email");
  onSubmit(async () => {
    await send("/api/password-reset", { email: $("#acct-email").value.trim() });
    message = "If that email has an account, a link is on its way. It works for an hour.";
    signIn();
  });
  link("acct-back", signIn);
}

function resetPassword(token) {
  render(html`<h1>Choose a new password</h1>
    <form novalidate>${field("acct-password", "New password", 'type="password" autocomplete="new-password" maxlength="256" minlength="12" required', "12 or more characters")}
      ${errorLine()}<button type="submit" class="btn primary wide">Save password</button></form>`, "#acct-password");
  onSubmit(async () => {
    await send("/api/password-reset/confirm", { token, password: $("#acct-password").value });
    message = "Password changed: sign in with it.";
    signIn();
  });
}

async function cancel() {
  await fetch("/api/signin/cancel", { method: "POST" }).catch(() => null);
  signIn();
}

async function step(stage) {
  if (stage === "verify") return verifyEmail();
  if (stage === "enrol") return enrol();
  if (stage === "mfa") return code();
  if (stage === "full") return ctx.onSignedIn();
  return signIn();
}

// ---------------------------------------------------------------------------- entry
/** Show the account sign-in, resuming a sign-in already under way (e.g. after single sign-on). */
export async function startAccountSignIn(config, onSignedIn, notice = "") {
  if (!$("#account-signin").hidden && ctx && !notice) return; // already showing: don't wipe what's being typed
  ctx = { config, onSignedIn };
  message = notice;
  $("#account-signin").hidden = false;
  const url = new URL(location.href);
  if (url.searchParams.has("signup")) { // from an invitation email: create the account with that address
    url.searchParams.delete("signup");
    history.replaceState(null, "", url);
    return signUp(false);
  }
  if (url.searchParams.has("setup")) { // the owner's first visit (from the set-up guide); never linked from here
    url.searchParams.delete("setup");
    history.replaceState(null, "", url);
    return signUp(true);
  }
  const reset = url.searchParams.get("reset");
  if (reset) {
    url.searchParams.delete("reset");
    history.replaceState(null, "", url);
    return resetPassword(reset);
  }
  const state = await fetch("/api/signin/state").then((r) => r.json()).catch(() => ({ stage: null }));
  return step(state.stage === "full" ? null : state.stage);
}

export function hideAccountSignIn() {
  $("#account-signin").hidden = true;
}
