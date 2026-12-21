// Settings: appearance, account and (for admins) API keys, audit log and plugins.

import { LANGUAGES, choose, language, t } from "../app/i18n.js";
import { api, download, enc, request } from "../api.js";
import { buildSettingsIndex } from "../settings-index.js";
import { empty, ico } from "../components.js";
import { $, confirmDialog, copyText, formatDate, html, on, openModal, setHTML, timeAgo, toast, trusted } from "../dom.js";
import { emit, on as onState, state } from "../state.js";
import { verifyFile } from "./reports.js";
import { openBreakGlass } from "./cases.js";
import { countryOptions, planCards, wirePlanButtons } from "../onboarding.js";

let pendingLogo; // undefined = keep, "" = remove, "data:..." = replace
let logoUrl = null;
let dsr = null; // 1.242.0: the personal-data request open in Settings, with what was found

let root;
const checks = {}; // route name -> result of its last test
let data = { keys: null, audit: null, plugins: null, health: null, verify: null, users: null, members: null };

const VAULT_FORMS = {
  "backup-file-form": async (e) => {
    const body = { file: $("#backup-file").value.trim(), password: $("#backup-file-pass").value };
      const r = await api.post("/api/backups/check", body);
      const counts = r.backup.counts || {};
      toast(`The backup is complete and readable: made ${formatDate(r.backup.created_at)}, ${counts.cases ?? 0} case(s), ${counts.evidence_captures ?? 0} evidence capture(s)`, "success", 9000);
  },
  "vault-enable-form": async () => {
    if ($("#vault-new").value !== $("#vault-new2").value) throw new Error("The two passphrases don't match");
    const r = await api.post("/api/vault/enable", { passphrase: $("#vault-new").value, understood: $("#vault-understood").checked });
    recoveryCode = r.recovery_code;
    $("#btn-vault-lock").hidden = false;
    toast("The vault is on: your cases are encrypted", "success", 6000);
  },
  "vault-pass-form": async () => {
    await api.post("/api/vault/passphrase", { current: $("#vault-current").value, new: $("#vault-next").value });
    toast("Passphrase changed", "success");
  },
  "vault-code-form": async () => {
    recoveryCode = (await api.post("/api/vault/recovery-code", { passphrase: $("#vault-code-pass").value })).recovery_code;
  },
  "vault-off-form": async () => {
    if (!(await confirmDialog({ title: "Turn the vault off?", message: "Everything will be decrypted and stored readable on this computer again.", confirm: "Decrypt and turn off", danger: true }))) return;
    await api.post("/api/vault/disable", { passphrase: $("#vault-off-pass").value });
    $("#btn-vault-lock").hidden = true;
    toast("The vault is off", "success");
  },
};

export function initSettings(el) {
  root = el;
  window.addEventListener("argus:billing-updated", () => refresh());
  root.addEventListener("submit", async (e) => {
    const handler = VAULT_FORMS[e.target.id];
    if (!handler) return;
    e.preventDefault();
    const error = e.target.querySelector(".error-text");
    const button = e.target.querySelector("button[type=submit]");
    error.textContent = "";
    button.disabled = true;
    try {
      await handler(e);
      data.vault = await api.get("/api/vault/status").catch(() => data.vault);
      render();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      button.disabled = false;
    }
  });
  onState("workspace", () => { data = { ...data, keys: null, audit: null, members: null }; refresh(); });
  on(root, "click", "[data-copy]", (_e, btn) => copyText(btn.dataset.copy));
  on(root, "click", "[data-goto]", (e, el2) => { e.preventDefault(); document.querySelector(`.nav-item[data-view="${el2.dataset.goto}"]`)?.click(); });
  on(root, "click", "[data-theme-choice]", (_e, btn) => { window.argusTheme.set(btn.dataset.themeChoice); render(); });
  root.addEventListener("change", (e) => { if (e.target.id === "settings-language" && e.target.value !== language()) choose(e.target.value); });
  on(root, "click", "[data-act]", async (_e, btn) => {
    const { act, id } = btn.dataset;
    try {
      if (act === "vault-code-saved") { recoveryCode = null; render(); return; }
      if (act === "vault-lock") {
        await api.post("/api/vault/lock");
        window.dispatchEvent(new CustomEvent("argus:vault-locked"));
        return;
      }
      if (act === "plan-trial") {
        btn.disabled = true;
        try {
          const r = await api.post("/api/plan/trial");
          if (!r.started) { toast(r.detail || "The trial could not be started", "error"); return; }
          toast(`Your free trial has started: it runs until ${formatDate(r.valid_until)}`);
          refresh();
        } finally { btn.disabled = false; }
        return;
      }
      if (act === "plan-seats") {
        const seats = Number($("#plan-seats")?.value);
        if (!Number.isInteger(seats) || seats < 1) { toast("Enter a number of people", "error"); return; }
        if (seats === data.plan?.seats) return;
        const ok = await confirmDialog({ title: `Pay for ${seats} people?`, message: seats > data.plan.seats
          ? `${seats - data.plan.seats} more on the Business plan, charged now for the rest of this month.`
          : `${data.plan.seats - seats} fewer; the difference is credited to your next invoice.`, confirm: "Update" });
        if (!ok) return;
        btn.disabled = true;
        try {
          await api.post("/api/plan/seats", { seats });
          toast(`Your plan now pays for ${seats} people`);
          refresh();
        } finally { btn.disabled = false; }
        return;
      }
      if (act === "plan-portal") {
        btn.disabled = true;
        try {
          const page = await api.post("/api/plan/portal");
          if (page.url?.startsWith("https://")) { location.assign(page.url); return; }
          toast("The billing page could not be opened", "error");
        } finally { btn.disabled = false; }
        return;
      }
      if (act === "billing-details-save") {
        const v = (id) => ($(`#${id}`)?.value || "").trim();
        const business = document.querySelector("input[name=bill-type]:checked")?.value === "business";
        const a = data.account || {};
        const body = { first_name: a.first_name || data.details?.first_name || "", last_name: a.last_name || "", preferred_name: a.preferred_name || "", account_type: business ? "business" : "personal" };
        if (business) {
          for (const [id, what] of [["bill-name", "the business name"], ["bill-line1", "the address"], ["bill-city", "the town or city"], ["bill-postcode", "the postcode"], ["bill-country", "the country"]]) {
            if (!v(id)) { toast(`Enter ${what}.`, "error"); $(`#${id}`)?.focus(); return; }
          }
          Object.assign(body, { business_name: v("bill-name"), tax_id: v("bill-tax"),
            address: { line1: v("bill-line1"), line2: v("bill-line2"), city: v("bill-city"), region: v("bill-region"), postcode: v("bill-postcode"), country: v("bill-country") } });
        }
        await api.post("/api/account/details", body);
        toast("Billing details saved");
        emit("workspaces-changed");
        refresh();
        return;
      }
      if (act === "backup-now") {
        btn.disabled = true;
        btn.textContent = "Backing up…";
        try {
          data.backups = await api.post("/api/backups/run");
          toast("Backup made", "success");
        } catch (err) {
          toast(err.message, "error", 8000);
          data.backups = await api.get("/api/backups").catch(() => data.backups);
        }
        render();
        return;
      }
      if (act === "backup-drill") {
        btn.disabled = true;
        btn.textContent = "Testing…";
        try {
          data.backups = await api.post("/api/backups/drill");
          toast("The newest backup restores and checks out", "success");
        } catch (err) {
          toast(err.message, "error", 8000);
          data.backups = await api.get("/api/backups").catch(() => data.backups);
        }
        render();
        return;
      }
      if (act === "backup-pick") {
        $("#backup-file-details").open = true;
        $("#backup-file").value = btn.dataset.file;
        $("#backup-file-pass").focus();
        return;
      }
      if (act === "backup-restore-cancel") {
        data.backups = await api.post("/api/backups/restore/cancel");
        render();
        return;
      }
      if (act === "route-check") {
        btn.disabled = true;
        btn.textContent = "Testing…";
        try {
          checks[id] = await api.post(`/api/opsec/routes/${enc(id)}/check`);
        } finally {
          btn.disabled = false;
        }
        render();
        return;
      }
      if (act === "brand-logo-remove") {
        pendingLogo = "";
        setHTML($("#brand-logo-preview"), html`<span class="muted small">Logo will be removed when you save</span>`);
        return;
      }
      if (act === "member-remove") {
        if (!(await confirmDialog({ title: "Remove from this workspace?", message: "They lose access to its investigations immediately.", confirm: "Remove", danger: true }))) return;
        await api.del(`/api/workspaces/${enc(state.workspace.id)}/members/${enc(id)}`);
        toast("Member removed", "success");
      } else if (act === "ws-delete") {
        if (!(await confirmDialog({ title: "Delete this workspace?", message: "Only empty workspaces can be deleted.", confirm: "Delete", danger: true }))) return;
        await api.del(`/api/workspaces/${enc(id)}`);
        toast("Workspace deleted", "success");
        emit("workspaces-changed");
      } else if (act === "user-toggle") {
        const disabling = btn.dataset.disabled !== "true";
        if (disabling && !(await confirmDialog({ title: "Disable this user?", message: "They are signed out everywhere immediately and cannot sign in again until re-enabled.", confirm: "Disable", danger: true }))) return;
        await api.patch(`/api/users/${enc(id)}`, { disabled: disabling });
        toast(disabling ? "User disabled and signed out" : "User re-enabled", "success");
      } else if (act === "calibration-fit") {
        btn.disabled = true;
        const r = await api.post("/api/v2/scoring/calibration/fit");
        toast(r.status === "fitted" ? `Adjusted from ${r.decisions} decisions` : r.detail?.reason || "The default weights still apply", r.status === "fitted" ? "success" : "info", 6000);
      } else if (act === "calibration-toggle") {
        const on = btn.dataset.enabled === "true";
        await api.put("/api/v2/scoring/calibration", { enabled: on });
        toast(on ? "Scores use this workspace's adjustment" : "Scores use the default weights", "success");
      } else if (act === "break-glass") {
        openBreakGlass(id);
        return;
      } else if (act === "dsr-open") {
        dsr = await api.get(`/api/privacy/requests/${enc(id)}`);
        render();
        return;
      } else if (act === "dsr-hide") {
        dsr = null;
        render();
        return;
      } else if (act === "dsr-export") {
        await download(`/api/privacy/requests/${enc(id)}/export`, `personal-data-${id}.json`);
        toast("Exported. Check it for other people's data and exemptions before sending it", "success", 8000);
        dsr = await api.get(`/api/privacy/requests/${enc(id)}`);
      } else if (act === "dsr-plan") {
        dsr = { ...dsr, plan: await api.get(`/api/privacy/requests/${enc(id)}/erasure`) };
        render();
        return;
      } else if (act === "dsr-erase") {
        const c = dsr?.plan?.counts || {};
        if (!(await confirmDialog({ title: "Erase this person's data?", message: `${c.delete || 0} record(s) are permanently deleted. ${c.review || 0} only mention them and are left for you to deal with by hand; ${c.kept || 0} are kept (legal hold or a restricted case). The request then keeps only how many identifiers it had.`, confirm: "Erase", danger: true }))) return;
        try {
          const r = await api.post(`/api/privacy/requests/${enc(id)}/erase`);
          const n = Object.values(r.erased || {}).reduce((a, b) => a + b, 0);
          toast(`Erased ${n} record(s)`, "success");
          dsr = await api.get(`/api/privacy/requests/${enc(id)}`);
        } catch (err) { toast(err.message, err.status === 202 ? "info" : "error", 8000); }
      } else if (act === "dsr-status") {
        await api.patch(`/api/privacy/requests/${enc(id)}`, { status: btn.dataset.status });
        toast("Request updated", "success");
        dsr = null;
      } else if (act === "ropa") {
        const format = btn.dataset.format;
        await download(`/api/privacy/ropa?format=${format}`, `records-of-processing.${format}`);
        return;
      } else if (act === "integrity-check") {
        btn.disabled = true;
        btn.textContent = "Checking…";
        const result = await api.post("/api/integrity/check");
        toast(result.ok ? "Everything is whole" : `${result.problems} problem(s) found`, result.ok ? "success" : "error", 6000);
      } else if (act === "scim-unmap") {
        await api.put("/api/scim/group-roles", { group: btn.dataset.group, workspace_id: btn.dataset.ws, role: null });
        toast("Mapping removed: its members lose that access", "success");
      } else if (act === "data-export") {
        btn.disabled = true;
        btn.textContent = "Preparing your download…";
        try {
          const slug = state.workspace?.slug || "workspace";
          await download("/api/workspace-data/export", `argus-${slug}.zip`);
          toast("Your data is downloaded", "success");
        } finally { btn.disabled = false; btn.textContent = "Download everything"; }
        return;
      } else if (act === "workspace-close") {
        const typed = $("#close-confirm")?.value.trim() || "";
        if (typed !== (data.closure?.workspace?.name || "").trim()) { toast("Type the workspace's name exactly to close it", "error"); return; }
        if (!(await confirmDialog({ title: "Close this workspace?", message: `Your subscription is cancelled now and the workspace becomes read-only. Everything in it is deleted for good after ${data.closure.grace_days} days; until then you can reopen it.`, confirm: "Close workspace", danger: true }))) return;
        const r = await api.post("/api/workspace-data/close", { confirm: typed });
        toast(`Closing: everything is deleted on ${formatDate(r.closing.delete_after)}`, "success", 8000);
      } else if (act === "workspace-reopen") {
        await api.post("/api/workspace-data/reopen");
        toast("Reopened: choose a plan to carry on working", "success");
      } else if (act === "account-delete") {
        const typed = $("#delete-me-confirm")?.value.trim() || "";
        if (!(await confirmDialog({ title: "Delete your account?", message: "You leave every workspace you're in and can't sign in again. Their data stays with them.", confirm: "Delete my account", danger: true }))) return;
        await api.post("/api/account/delete", { confirm: typed });
        location.assign("/");
        return;
      } else if (act === "profile-save") {
        const r = await api.patch("/api/account", { first_name: $("#acct-p-first").value, last_name: $("#acct-p-last").value, preferred_name: $("#acct-p-preferred").value });
        toast("Saved", "success");
        const name = $("#user-name");
        if (name) name.textContent = r.display_name;
        const initial = $("#user-initial");
        if (initial) initial.textContent = (r.display_name || "?").charAt(0).toUpperCase();
        if (state.me) state.me.display_name = r.display_name;
      } else if (act === "password-change") {
        await withFreshCode(() => api.post("/api/account/password", { current_password: $("#acct-p-current")?.value || "", new_password: $("#acct-p-new").value }));
        toast(data.account?.has_password ? "Password changed: your other browsers were signed out" : "Password set: you can sign in with it too", "success");
      } else if (act === "sign-in-link") {
        const { url } = await withFreshCode(() => api.post(`/api/account/sign-ins/${enc(id)}`));
        location.href = url;
        return;
      } else if (act === "sign-in-unlink") {
        if (!(await confirmDialog({ title: "Remove this sign-in?", message: "You won't be able to sign in with it any more.", confirm: "Remove", danger: true }))) return;
        await withFreshCode(() => api.del(`/api/account/sign-ins/${enc(id)}`));
        toast("Sign-in removed", "success");
      } else if (act === "recovery-new") {
        if (!(await confirmDialog({ title: "Make new recovery codes?", message: "Your old recovery codes stop working.", confirm: "Make new codes" }))) return;
        const { recovery_codes: codes } = await withFreshCode(() => api.post("/api/account/recovery-codes"));
        showRecoveryCodes(codes);
        return;
      } else if (act === "session-end") {
        await api.del(`/api/auth/sessions/${enc(id)}`);
        toast("Signed out of that browser", "success");
      } else if (act === "sessions-end-others") {
        if (!(await confirmDialog({ title: "Sign out everywhere else?", message: "Every other browser signed in as you is signed out now.", confirm: "Sign out", danger: true }))) return;
        const { ended } = await api.post("/api/auth/sessions/end-others");
        toast(`Signed out of ${ended} other browser(s)`, "success");
      } else if (act === "audit-export") {
        const format = btn.dataset.format;
        await download(`/api/audit/export?format=${format}`, `argus-audit.${format === "csv" ? "csv" : "jsonl"}`);
        return;
      } else if (act === "audit-stream-pause" || act === "audit-stream-resume") {
        await api.patch(`/api/audit/streams/${enc(id)}`, { enabled: act === "audit-stream-resume" });
        toast(act === "audit-stream-resume" ? "Streaming resumed from where it stopped" : "Streaming paused", "success");
      } else if (act === "audit-stream-delete") {
        if (!(await confirmDialog({ title: "Stop streaming the audit log?", message: "The SIEM will stop receiving Argus audit entries.", confirm: "Remove", danger: true }))) return;
        await api.del(`/api/audit/streams/${enc(id)}`);
        toast("Stream removed", "success");
      } else if (act === "retention-run") {
        const w = data.retention.would_delete;
        if (!(await confirmDialog({ title: "Purge now?", message: `This permanently deletes ${w.investigations} investigation(s), ${w.alerts} alert(s) and ${w.cases} case(s).`, confirm: "Purge", danger: true }))) return;
        const result = await api.post("/api/retention/run");
        toast(`Deleted ${result.investigations} investigation(s), ${result.alerts} alert(s), ${result.cases} case(s)`, "success");
      } else if (act === "approval-approve" || act === "approval-reject") {
        const approving = act === "approval-approve";
        if (!(await confirmDialog({ title: approving ? "Approve this request?" : "Reject this request?", message: approving ? "They can then do it once, within 24 hours of asking." : "They will have to ask again.", confirm: approving ? "Approve" : "Reject", danger: !approving }))) return;
        await api.post(`/api/approvals/${enc(id)}/${approving ? "approve" : "reject"}`, {});
        toast(approving ? "Approved" : "Rejected", "success");
      } else if (act === "key-rotate") {
        const ok = await confirmDialog({ title: "Rotate this API key?", message: "You get a new key with the same name, role and networks. The old one keeps working for 24 hours so you can switch whatever uses it.", confirm: "Rotate" });
        if (!ok) return;
        const created = await api.post(`/api/keys/${enc(id)}/rotate`, { overlap_hours: 24 });
        $("#key-value").textContent = created.key;
        $("#key-copy").onclick = () => copyText(created.key);
        openModal("key-modal");
      } else if (act === "revoke") {
        const ok = await confirmDialog({ title: "Revoke this API key?", message: "Anything using it will lose access immediately.", confirm: "Revoke", danger: true });
        if (!ok) return;
        await api.del(`/api/keys/${enc(id)}`);
        toast("Key revoked", "success");
      } else if (act === "verify") {
        data.verify = await api.get("/api/audit/verify");
        const anchors = data.verify.anchors || { checked: 0, broken: [] };
        const stamped = anchors.checked ? `, ${anchors.checked} trusted timestamp${anchors.checked === 1 ? "" : "s"} matched` : "";
        toast(data.verify.valid ? `Audit log intact — ${data.verify.checked} entries verified${stamped}` : (anchors.broken.length ? "Audit log was rewritten: it no longer matches its trusted timestamps!" : "Audit log has been tampered with!"), data.verify.valid ? "success" : "error", 6000);
        render();
        return;
      }
      await refresh();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  root.addEventListener("change", async (e) => {
    if (e.target.matches("[data-member-role]")) {
      try {
        await api.put(`/api/workspaces/${enc(state.workspace.id)}/members/${enc(e.target.dataset.memberRole)}`, { role: e.target.value });
        toast("Role updated", "success");
      } catch (err) { toast(err.message, "error"); }
      await refresh();
      return;
    }
    if (!e.target.matches("[data-user-role]")) return;
    try {
      await api.patch(`/api/users/${enc(e.target.dataset.userRole)}`, { role: e.target.value });
      toast("Role updated", "success");
      await refresh();
    } catch (err) {
      toast(err.message, "error");
      await refresh();
    }
  });
  root.addEventListener("change", async (e) => {
    if (e.target.id === "brand-logo-file") {
      const file = e.target.files[0];
      if (!file) return;
      if (file.size > 1_000_000) return toast("The logo must be smaller than 1 MB", "error");
      pendingLogo = await new Promise((resolve) => { const r = new FileReader(); r.onload = () => resolve(r.result); r.readAsDataURL(file); });
      setHTML($("#brand-logo-preview"), html`<img src="${pendingLogo}" alt="New logo preview">`);
    } else if (e.target.id === "brand-accent-picker") {
      $("#brand-accent").value = e.target.value;
    } else if (e.target.id === "verify-file") {
      const file = e.target.files[0];
      if (!file) return;
      const out = $("#verify-result");
      setHTML(out, html`<p class="muted small">Checking ${file.name}…</p>`);
      try {
        const { sha, ok, body } = await verifyFile(file);
        setHTML(out, ok
          ? html`<div class="verify ok">${ico("check")}<div><b>Genuine and unmodified.</b> Report ${body.report_id}, issued by ${body.issued_by} on ${formatDate(body.issued_at)} for ${body.target}${body.prepared_for ? html` (prepared for ${body.prepared_for})` : ""} · ${body.classification}</div></div>`
          : html`<div class="verify bad">${ico("alert")}<div><b>Not verified.</b> ${body.detail || "No report with this fingerprint was issued here."}<div class="muted small mono">SHA-256 ${sha}</div></div></div>`);
      } catch (err) {
        setHTML(out, html`<p class="error-text">${err.message}</p>`);
      }
      e.target.value = "";
    }
  });
  root.addEventListener("submit", async (e) => {
    if (e.target.id === "brand-form") {
      e.preventDefault();
      try {
        const body = { organisation: $("#brand-org").value.trim(), accent: $("#brand-accent").value.trim(), footer_note: $("#brand-footer").value.trim() };
        if (pendingLogo !== undefined) body.logo = pendingLogo;
        await api.put("/api/reports/branding", body);
        pendingLogo = undefined;
        toast("Report branding saved", "success");
        data.branding = null;
        await refresh();
      } catch (err) { toast(err.message, "error"); }
      return;
    }
    if (e.target.id === "member-form" || e.target.id === "ws-form") {
      e.preventDefault();
      try {
        if (e.target.id === "member-form") {
          await api.post(`/api/workspaces/${enc(state.workspace.id)}/members`, { email: $("#member-email").value.trim(), role: $("#member-role").value });
          toast("Member added", "success");
        } else {
          const ws = await api.post("/api/workspaces", { name: $("#ws-name").value.trim() });
          toast(`Workspace “${ws.name}” created — switch to it from the top bar`, "success", 5000);
          emit("workspaces-changed");
        }
        await refresh();
      } catch (err) { toast(err.message, "error"); }
      return;
    }
    if (e.target.id === "scim-form") {
      e.preventDefault();
      try {
        await api.put("/api/scim/group-roles", { group: $("#scim-group").value.trim(), workspace_id: $("#scim-ws").value, role: $("#scim-role").value });
        toast("Group mapped: its members now have that role", "success");
      } catch (err) { toast(err.message, "error"); }
      await refresh();
      return;
    }
    if (e.target.id === "access-form") {
      e.preventDefault();
      const networks = $("#access-networks").value.split(/[\s,]+/).map((n) => n.trim()).filter(Boolean);
      try {
        await api.put("/api/access-policy", { allowed_networks: networks });
        toast(networks.length ? "This workspace now only works from those networks" : "This workspace works from anywhere", "success");
      } catch (err) { toast(err.message, "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id === "audit-stream-form") {
      e.preventDefault();
      try {
        await api.post("/api/audit/streams", { channel_id: $("#audit-stream-channel").value, start: $("#audit-stream-start").value });
        toast("Streaming the audit log", "success");
      } catch (err) { toast(err.message, "error"); }
      await refresh();
      return;
    }
    if (e.target.id === "retention-form") {
      e.preventDefault();
      const days = (id) => Number($(id).value || 0);
      try {
        await api.put("/api/retention", { investigations_days: days("#ret-inv"), alerts_days: days("#ret-alerts"), cases_days: days("#ret-cases") });
        toast("Retention saved", "success");
      } catch (err) { toast(err.message, err.status === 202 ? "info" : "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id === "ai-policy-form") {
      e.preventDefault();
      const raw = $("#ai-budget").value.trim();
      const enabled = $("#ai-enabled").checked;
      if (enabled && !data.aiPolicy?.enabled && !(await confirmDialog({ title: "Use the AI analyst here?", message: "Investigators in this workspace will be able to send case material, including evidence and notes about people, to Anthropic for analysis. Each request is still confirmed by the person asking.", confirm: "Turn on" }))) return;
      try {
        await api.put("/api/ai/policy", { enabled, monthly_budget_usd: raw === "" ? null : Number(raw) });
        toast(enabled ? "The AI analyst is on in this workspace" : "The AI analyst is off in this workspace", "success");
      } catch (err) { toast(err.message, "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id === "dsr-form") {
      e.preventDefault();
      const list = (sel) => $(sel).value.split(/[,\n]/).map((v) => v.trim()).filter(Boolean);
      const identifiers = { names: list("#dsr-names"), emails: list("#dsr-emails"), phones: list("#dsr-phones"), usernames: list("#dsr-usernames"), wallets: list("#dsr-wallets") };
      try {
        dsr = await api.post("/api/privacy/requests", { kind: $("#dsr-kind").value, label: $("#dsr-label").value, identifiers, received_at: $("#dsr-received").value ? new Date($("#dsr-received").value).toISOString() : null });
        toast("Request recorded; here is what the workspace holds", "success");
      } catch (err) { toast(err.message, "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id === "case-policy-form") {
      e.preventDefault();
      const breakGlass = $("#cp-glass").checked;
      if (breakGlass && !data.casePolicy?.break_glass && !(await confirmDialog({ title: "Allow break-glass?", message: "Administrators will be able to open restricted cases they are not on, read only, for a few hours, by giving a reason. Every opening is audited, raises a high alert and is told to the case's people, who can end it.", confirm: "Allow" }))) return;
      try {
        await api.put("/api/case-access/policy", { require_basis: $("#cp-basis").value, break_glass: breakGlass, break_glass_hours: Number($("#cp-hours").value) });
        toast("Case access saved", "success");
      } catch (err) { toast(err.message, "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id === "approval-policy-form") {
      e.preventDefault();
      const actions = [...e.target.querySelectorAll("[name=approval-action]:checked")].map((i) => i.value);
      try {
        await api.put("/api/approval-policy", { actions });
        toast("Approval policy saved", "success");
      } catch (err) { toast(err.message, err.status === 202 ? "info" : "error", 6000); }
      await refresh();
      return;
    }
    if (e.target.id !== "key-form") return;
    e.preventDefault();
    const name = $("#key-name").value.trim();
    const role = $("#key-role").value;
    const platform = $("#key-platform")?.checked || false;
    if (!name) return toast("Give the key a name", "error");
    try {
      const expiry = $("#key-expiry").value;
      const networks = $("#key-networks").value.split(/[\s,]+/).map((n) => n.trim()).filter(Boolean);
      const created = await api.post("/api/keys", { name, role: platform ? "admin" : role, platform,
        expires_in_days: expiry ? Number(expiry) : null, allowed_networks: networks });
      $("#key-value").textContent = created.key;
      $("#key-copy").onclick = () => copyText(created.key);
      openModal("key-modal");
      await refresh();
    } catch (err) {
      toast(err.message, "error");
    }
  });
}

export async function refresh() {
  const wsAdmin = state.workspace?.role === "admin";
  const platform = !!state.me?.platform_admin;
  const ws = state.workspace ? enc(state.workspace.id) : "";
  const tasks = [
    api.get("/api/health").catch(() => null),
    wsAdmin ? api.get("/api/keys").catch(() => null) : null,
    wsAdmin ? api.get("/api/audit?limit=50").catch(() => null) : null,
    platform ? api.get("/api/plugins").catch(() => null) : null,
    platform ? api.get("/api/users").catch(() => null) : null,
    wsAdmin && ws ? api.get(`/api/workspaces/${ws}/members`).catch(() => null) : null,
    wsAdmin ? api.get("/api/reports/branding").catch(() => null) : null,
    api.get("/api/opsec/routes").catch(() => null),
    platform ? api.get("/api/vault/status").catch(() => null) : null,
    platform ? api.get("/api/backups").catch(() => null) : null,
    wsAdmin ? api.get("/api/approval-policy").catch(() => null) : null,
    wsAdmin ? api.get("/api/approvals?status=all").catch(() => null) : null,
    wsAdmin ? api.get("/api/retention").catch(() => null) : null,
    wsAdmin ? api.get("/api/audit/streams").catch(() => null) : null,
    state.me?.auth === "session" ? api.get("/api/auth/sessions").catch(() => null) : null,
    wsAdmin ? api.get("/api/access-policy").catch(() => null) : null,
    wsAdmin ? api.get("/api/notifications/channels").catch(() => null) : null,
    platform ? api.get("/api/scim/group-roles").catch(() => null) : null,
    platform ? api.get("/api/integrity").catch(() => null) : null,
    state.workspace ? api.get("/api/quota").catch(() => null) : null,
    state.me?.auth === "session" ? api.get("/api/account").catch(() => null) : null,
    state.workspace && state.me?.auth === "session" ? api.get("/api/plan").catch(() => null) : null,
    state.me?.onboarding?.customer ? api.get("/api/account/details").catch(() => null) : null,
    wsAdmin ? api.get("/api/workspace-data").catch(() => null) : null,
    wsAdmin ? api.get("/api/v2/scoring/calibration").catch(() => null) : null,
    wsAdmin ? api.get("/api/v2/scoring/quality").catch(() => null) : null,
    wsAdmin ? api.get("/api/ai/policy").catch(() => null) : null,
    wsAdmin ? api.get("/api/case-access/policy").catch(() => null) : null,
    wsAdmin ? api.get("/api/privacy/requests").catch(() => null) : null,
  ];
  const [health, keys, audit, plugins, users, members, branding, opsec, vault, backups, approvalPolicy, approvals, retention, auditStreams, mySessions, accessPolicy, siemChannels, scim, integrity, quota, account, plan, details, closure, calibration, quality, aiPolicy, casePolicy, dataRequests] = await Promise.all(tasks);
  data = { ...data, health, keys, audit, plugins, users, members, branding, opsec, vault, backups, approvalPolicy, approvals, retention, auditStreams, siemChannels, mySessions, accessPolicy, scim, integrity, integrityLoaded: platform, quota, account, plan, details, closure, calibration, quality, aiPolicy, casePolicy, dataRequests,
    sealed: casePolicy?.break_glass ? await api.get("/api/case-access/restricted").catch(() => []) : [] };
  if (logoUrl) URL.revokeObjectURL(logoUrl);
  logoUrl = null;
  if (branding?.has_logo) {
    try { logoUrl = URL.createObjectURL(await (await request("/api/reports/branding/logo", { raw: true })).blob()); } catch { /* no preview */ }
  }
  render();
}

function themeChooser() {
  const choice = window.argusTheme.choice();
  return html`<div class="segmented">${[["light", "Light"], ["dark", "Dark"], ["system", "System"]].map(([v, l]) =>
    html`<button class="${choice === v ? "active" : ""}" data-theme-choice="${v}">${l}</button>`)}</div>`;
}

// Phase 96: is everything still whole?
function integrityCard() {
  if (!data.integrityLoaded) return "";
  const r = data.integrity;
  const label = { storage: "Storage", references: "References", audit_chain: "Audit chain", evidence: "Evidence" };
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Integrity</h2><p class="muted small">Checks the database for damage, every reference between records, the audit chain and every piece of evidence against its fingerprint. Runs weekly; nothing is changed.</p></div>
      <button class="btn" data-act="integrity-check">${ico("shield")}Check now</button></div>
    ${r ? html`<p class="small">${r.ok ? html`<span class="pill ok">Whole</span>` : html`<span class="pill critical">${r.problems} problem(s)</span>`} Checked ${timeAgo(r.checked_at)}.</p>
      <table class="table"><tbody>${r.checks.map((c) => html`<tr>
        <td><b>${label[c.name] || c.name}</b><div class="muted small">${c.detail}</div></td>
        <td>${c.skipped ? html`<span class="pill">skipped</span>` : c.ok ? html`<span class="pill ok">ok</span>` : html`<span class="pill critical">${c.count}</span>`}</td>
        <td class="small">${c.problems.map((p) => html`<div>${p}</div>`)}${c.count > c.problems.length ? html`<div class="muted">… and ${c.count - c.problems.length} more</div>` : ""}</td>
      </tr>`)}</tbody></table>` : html`<p class="muted small">Not checked yet.</p>`}
  </div>`;
}

// Phase 94: users and groups provisioned by the identity provider, and what the groups give.
function scimCard() {
  const scim = data.scim;
  if (!scim) return "";
  const workspaces = (state.me?.workspaces || []).map((w) => [w.id, w.name]);
  const wsName = (id) => (workspaces.find(([wid]) => wid === id) || [id, id])[1];
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Provisioning (SCIM)</h2><p class="muted small">Your identity provider (Okta, Entra ID…) creates and deactivates people here, and its groups decide workspace roles. Deactivating someone there signs them out here at once.</p></div>
      <span class="pill ${scim.enabled ? "ok" : ""}">${scim.enabled ? "On" : "Off"}</span></div>
    <p class="small">SCIM endpoint: <span class="mono">${scim.endpoint}</span>${scim.enabled ? "" : html` · set <span class="mono">ARGUS_SCIM_TOKEN</span> on the server to switch it on`}</p>
    ${scim.mappings.length ? html`<table class="table"><thead><tr><th>Group</th><th>Workspace</th><th>Role</th><th></th></tr></thead><tbody>${scim.mappings.map((m) => html`<tr>
      <td class="mono">${m.group}</td><td>${wsName(m.workspace_id)}</td><td>${m.role}</td>
      <td class="actions"><button class="btn sm ghost danger" data-act="scim-unmap" data-group="${m.group}" data-ws="${m.workspace_id}">Remove</button></td></tr>`)}</tbody></table>`
      : html`<p class="muted small">No group gives access yet.</p>`}
    <form id="scim-form" class="filters" style="margin-top:8px">
      <input id="scim-group" aria-label="Identity-provider group name" class="input" placeholder="Group name in your identity provider" style="max-width:260px" required>
      <select id="scim-ws" aria-label="Workspace for this group" class="select" style="max-width:200px">${workspaces.map(([id, name]) => html`<option value="${id}">${name}</option>`)}</select>
      <select id="scim-role" aria-label="Role for this group" class="select" style="max-width:140px"><option value="viewer">Viewer</option><option value="analyst" selected>Analyst</option><option value="admin">Admin</option></select>
      <button class="btn sm" type="submit">Map group</button>
    </form>
  </div>`;
}

// Phase 100: what this workspace uses of its limits (shown once a limit is set).
function quotaCard() {
  const q = data.quota;
  const limited = q ? Object.values(q.resources).filter((r) => r.limit) : [];
  if (!limited.length) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Workspace usage</h2><p class="muted small">This workspace's limits on a shared server. A platform administrator can raise them.</p></div></div>
    ${Object.entries(q.resources).filter(([, r]) => r.limit).map(([, r]) => html`<div style="margin:10px 0">
      <div class="small" style="display:flex;justify-content:space-between"><span>${r.label}</span><span class="${r.warning ? "error-text" : "muted"}">${r.used} of ${r.limit}</span></div>
      <div style="height:6px;border-radius:3px;background:var(--surface-3);overflow:hidden"><div style="height:100%;width:${Math.min(100, Math.round((r.share || 0) * 100))}%;background:${r.warning ? "var(--sev-high)" : "var(--accent)"}"></div></div>
    </div>`)}
  </div>`;
}

// Phase 93: where this person is signed in.
// A sensitive change needs a code from the authenticator in the last 10 minutes: ask for one, then retry.
async function withFreshCode(run) {
  try {
    return await run();
  } catch (err) {
    if (!err.confirm) throw err;
    const code = ($("#acct-p-code")?.value || "").trim();
    if (!code) throw new Error("Enter a code from your authenticator app (under Security), then try again");
    await api.post("/api/account/confirm", { code });
    $("#acct-p-code").value = "";
    return run();
  }
}

function showRecoveryCodes(codes) {
  const card = $("#acct-codes");
  if (!card) return;
  card.hidden = false;
  setHTML(card, html`<p class="small"><b>Your new recovery codes.</b> Each works once; save them now, they won't be shown again.</p>
    <ul class="recovery-codes mono">${codes.map((c) => html`<li>${c}</li>`)}</ul>`);
}

function accountCard() {
  const a = data.account;
  if (!a) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Your account</h2><p class="muted small">${a.email} · signs in with ${a.sign_in !== "password" ? "single sign-on" : [a.has_password ? "a password" : "", ...(a.linked || []).map((l) => providerName(l.provider))].filter(Boolean).join(" or ") || "a password"} and an authenticator app${a.owner ? " · the owner of this server" : ""}.</p></div></div>
    <div class="grid two">
      <div><h3 class="small">Profile</h3>
        <div class="field-row"><div class="field"><label class="label" for="acct-p-first">First name</label><input id="acct-p-first" class="input" maxlength="80" autocomplete="given-name" value="${a.first_name || ""}"></div>
          <div class="field"><label class="label" for="acct-p-last">Last name</label><input id="acct-p-last" class="input" maxlength="80" autocomplete="family-name" value="${a.last_name || ""}"></div></div>
        <div class="field"><label class="label" for="acct-p-preferred">Preferred name <span class="muted small">what Argus calls you</span></label><input id="acct-p-preferred" class="input" maxlength="80" autocomplete="nickname" value="${a.preferred_name || ""}"></div>
        <button class="btn sm" data-act="profile-save">Save profile</button></div>
      <div><h3 class="small">Security</h3>
        <dl class="kv"><dt>Authenticator app</dt><dd>${a.mfa_enrolled ? "On" : "Not set up"}</dd><dt>Recovery codes left</dt><dd>${a.recovery_left ?? "—"}</dd></dl>
        <div class="field"><label class="label" for="acct-p-code">Authenticator code <span class="muted small">needed for the changes below</span></label><input id="acct-p-code" class="input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="32"></div>
        ${a.has_password ? html`<div class="field-row"><div class="field"><label class="label" for="acct-p-current">Current password</label><input id="acct-p-current" class="input" type="password" autocomplete="current-password" maxlength="256"></div>
          <div class="field"><label class="label" for="acct-p-new">New password</label><input id="acct-p-new" class="input" type="password" autocomplete="new-password" maxlength="256"></div></div>
          <button class="btn sm" data-act="password-change">Change password</button>` : a.sign_in === "password" ? html`<div class="field"><label class="label" for="acct-p-new">Set a password <span class="muted small">to sign in without ${a.linked.map((l) => providerName(l.provider)).join(" or ") || "a provider"} too</span></label><input id="acct-p-new" class="input" type="password" autocomplete="new-password" maxlength="256"></div>
          <button class="btn sm" data-act="password-change">Set password</button>` : ""}
        ${signInMethods(a)}
        <button class="btn sm ghost" data-act="recovery-new">New recovery codes</button>
        <div id="acct-codes" hidden></div></div>
    </div>
    ${a.sign_in === "password" && !a.owner && !state.me?.platform_admin && !data.details?.customer ? html`<details class="plan-details" style="margin-top:14px"><summary class="small"><b>Delete your account</b> <span class="muted">leave every workspace and stop signing in</span></summary>
      <p class="muted small">The workspaces you're in keep their data; only your sign-in and your place in them go.</p>
      <div class="field-row"><div class="field"><label class="label" for="delete-me-confirm">Type your email address to confirm</label><input id="delete-me-confirm" class="input" type="email" autocomplete="off" maxlength="320"></div>
        <button class="btn sm danger" data-act="account-delete">Delete my account</button></div></details>` : ""}
  </div>`;
}

// 1.140.0: take everything away, or close the workspace (its data is deleted after a waiting time).
function dataCard() {
  const c = data.closure;
  if (!c) return "";
  const closing = c.closing;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head wrap"><div><h2>${ico("download")}Your data</h2><p class="muted small">Download everything in this workspace: cases, scans and findings, evidence files, monitors, alerts, reports, notes and its audit log, as one zip of readable files. API keys and other secrets are left out.</p></div>
      <button class="btn sm" data-act="data-export">Download everything</button></div>
    ${closing ? html`<div class="callout warn" style="margin:10px 0">${ico("alert")}<span><b>This workspace is closing.</b> It's read-only, and everything in it is deleted on <b>${formatDate(closing.delete_after)}</b>. Download it before then, or reopen it to keep it.</span></div>
      ${c.can_close ? html`<button class="btn sm" data-act="workspace-reopen">Reopen this workspace</button>` : ""}`
    : c.can_close ? html`<details class="plan-details" style="margin-top:8px"><summary class="small"><b>Close this workspace</b> <span class="muted">cancel your subscription and delete everything</span></summary>
      <p class="muted small">Your subscription is cancelled at once, so nothing more is charged. The workspace becomes read-only, and after ${c.grace_days} days everything in it is deleted for good, with the sign-ins of people who aren't in another workspace. Until then you can reopen it. Your invoices stay with Stripe, and the server keeps its audit log and billing records as the law requires.</p>
      ${c.legal_holds.length ? html`<div class="callout warn" style="margin:10px 0">${ico("alert")}<span>${c.legal_holds.length} case(s) are on legal hold, so this workspace can't be closed until the hold is released.</span></div>` : html`<div class="field-row"><div class="field"><label class="label" for="close-confirm">Type <b>${c.workspace.name}</b> to confirm</label><input id="close-confirm" class="input" autocomplete="off" maxlength="200"></div>
        <button class="btn sm danger" data-act="workspace-close">Close workspace</button></div>`}</details>` : ""}
  </div>`;
}

// Argus as a service: this workspace's plan, the plans it could have, and who it's billed to.
const PLAN_STATUS = { trialing: "Active", active: "Active", past_due: "Payment failed: retrying", canceled: "Cancelled", suspended: "Suspended" };
function workspacePlanCard() {
  const p = data.plan;
  if (!p?.managed) return "";
  const d = data.details;
  const until = p.valid_until ? formatDate(p.valid_until) : null;
  const status = !p.chosen ? html`<span class="pill warn">No plan yet</span>`
    : p.active ? html`<span class="pill ok">${PLAN_STATUS[p.status] || p.status}</span>` : html`<span class="pill critical">Ended</span>`;
  const addr = d?.address ? [d.address.line1, d.address.line2, d.address.city, d.address.region, d.address.postcode, d.address.country].filter(Boolean).join(", ") : "";
  const field = (id, label, value, attrs = "") => html`<div class="field"><label class="label" for="${id}">${label}</label><input id="${id}" class="input" value="${value || ""}" ${trusted(attrs)}></div>`;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Plan and billing</h2><p class="muted small">${p.business_name ? html`Billed to <b>${p.business_name}</b>. ` : ""}${p.can_manage ? "Payments are handled by Stripe." : "Only the person who set up this workspace can change its plan."}</p></div>
      ${p.can_manage && p.has_billing ? html`<button class="btn sm" data-act="plan-portal">${ico("external")}Invoices and payment method</button>` : ""}</div>
    <dl class="kv"><dt>Plan</dt><dd><b>${p.label}</b> ${status}</dd>
      ${until ? html`<dt>${p.status === "trialing" ? "Trial ends" : p.active ? "Renews or ends" : "Ended"}</dt><dd>${until}</dd>` : ""}
      ${p.chosen ? html`<dt>People</dt><dd>${p.members} of ${p.plan === "business" ? p.seats : p.plan === "trial" ? 3 : 1}</dd>` : ""}
      ${p.credits ? html`<dt>Credits</dt><dd><b>${p.credits.available}</b> left <span class="muted small">(${p.credits.allowance_remaining} of this month's ${p.credits.allowance}${p.credits.purchased ? `, plus ${p.credits.purchased} bought` : ""}; used by the AI analyst, renewed on the 1st)</span></dd>` : ""}</dl>
    ${p.can_manage && p.plan === "business" && p.active && p.has_billing ? html`<div class="field-row seats-change">
      <div class="field"><label class="label" for="plan-seats">People paid for <span class="muted small">at least the ${p.members} in this workspace</span></label>
        <input id="plan-seats" class="input" type="number" min="${Math.max(1, p.members)}" max="100" value="${p.seats}"></div>
      <button class="btn sm" data-act="plan-seats">Update</button></div>
      <p class="muted small">Adding people is charged now for the rest of the month; removing them is credited to your next invoice.</p>` : ""}
    ${!p.chosen || !p.active ? html`<div class="callout warn" style="margin:10px 0">${ico("alert")}<span>${!p.chosen ? "Choose a plan to start working in this workspace." : "This workspace is read-only until a plan is chosen. You can still export and delete your data."}</span></div>` : ""}
    ${p.can_manage ? html`
      ${p.trial_available ? html`<div class="trial-box"><div><b>Try everything free for ${p.trial_days} days</b><div class="muted small">Every Professional feature. No card needed.</div></div><button class="btn primary" data-act="plan-trial">Start free trial</button></div>` : ""}
      <h3 class="small" style="margin-top:14px">${p.chosen && p.plan !== "trial" ? "Change plan" : "Plans"}</h3>
      <div id="plan-cards">${planCards(p, p.active ? p.plan : null)}</div>
      <div class="error-text" id="plan-error" role="alert"></div>` : ""}
    ${d?.customer && p.can_manage ? html`<details class="plan-details" style="margin-top:14px"><summary class="small"><b>Billing details</b> <span class="muted">${d.account_type === "business" ? `${d.business_name || ""}${addr ? ` · ${addr}` : ""}` : "for you personally"}</span></summary>
      <fieldset class="choice"><legend class="label">This account is for</legend>
        <label class="check"><input type="radio" name="bill-type" value="personal" ${d.account_type === "business" ? "" : "checked"}> Me</label>
        <label class="check"><input type="radio" name="bill-type" value="business" ${d.account_type === "business" ? "checked" : ""}> A business</label></fieldset>
      <div id="bill-business" ${d.account_type === "business" ? "" : "hidden"}>
        ${field("bill-name", "Business name", d.business_name, 'autocomplete="organization" maxlength="200"')}
        <div class="field-row">${field("bill-line1", "Address", d.address?.line1, 'autocomplete="address-line1" maxlength="200"')}${field("bill-line2", "Address line 2 (optional)", d.address?.line2, 'autocomplete="address-line2" maxlength="200"')}</div>
        <div class="field-row">${field("bill-city", "Town or city", d.address?.city, 'autocomplete="address-level2" maxlength="100"')}${field("bill-region", "County, state or region (optional)", d.address?.region, 'autocomplete="address-level1" maxlength="100"')}</div>
        <div class="field-row">${field("bill-postcode", "Postcode or ZIP", d.address?.postcode, 'autocomplete="postal-code" maxlength="20"')}
          <div class="field"><label class="label" for="bill-country">Country</label><select id="bill-country" class="input" autocomplete="country">${countryOptions(d.address?.country || "")}</select></div></div>
        ${field("bill-tax", "VAT or tax number (optional)", d.tax_id, 'maxlength="64"')}</div>
      <button class="btn sm" data-act="billing-details-save">Save billing details</button></details>` : ""}
  </div>`;
}

const providerName = (id) => ({ google: "Google", microsoft: "Microsoft" })[id] || id;

// Continue with Google / Microsoft: which are linked to this account, and the ones that can be.
function signInMethods(a) {
  const linked = a.linked || [];
  const ids = [...new Set([...(a.providers || []).map((p) => p.id), ...linked.map((l) => l.provider)])];
  if (!ids.length) return "";
  return html`<h3 class="small" style="margin-top:14px">Sign in with</h3>
    <table class="table"><tbody>${ids.map((id) => {
      const link = linked.find((l) => l.provider === id);
      return html`<tr><td><b>${providerName(id)}</b><div class="muted small">${link ? link.email || "linked" : "not linked"}</div></td>
        <td class="actions">${link ? html`<button class="btn sm ghost danger" data-act="sign-in-unlink" data-id="${id}">Remove</button>` : html`<button class="btn sm" data-act="sign-in-link" data-id="${id}">Link ${providerName(id)}</button>`}</td></tr>`;
    })}</tbody></table>`;
}

function sessionsCard() {
  const sessions = data.mySessions;
  if (!sessions) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Your sessions</h2><p class="muted small">Browsers signed in as you. A session ends after a period without use, or when you end it here.</p></div>
      ${sessions.length > 1 ? html`<button class="btn sm" data-act="sessions-end-others">Sign out everywhere else</button>` : ""}</div>
    <table class="table"><tbody>${sessions.map((s) => html`<tr>
      <td><b>${s.user_agent || "Unknown browser"}</b>${s.current ? html` <span class="pill accent">this browser</span>` : ""}<div class="muted small">${s.ip || "unknown address"}</div></td>
      <td class="small">Active ${timeAgo(s.last_seen_at)}<div class="muted small">Signed in ${timeAgo(s.created_at)}</div></td>
      <td class="actions">${s.current ? "" : html`<button class="btn sm ghost danger" data-act="session-end" data-id="${s.id}">Sign out</button>`}</td>
    </tr>`)}</tbody></table>
  </div>`;
}

// Phase 93: the networks this workspace may be used from.
function accessCard() {
  const policy = data.accessPolicy;
  if (!policy) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Network access</h2><p class="muted small">Only these networks can use this workspace, from a browser or with an API key; empty means anywhere. Your address now: <span class="mono">${policy.your_address || "unknown"}</span>.</p></div></div>
    <form id="access-form" class="filters">
      <input id="access-networks" aria-label="Allowed networks" class="input" style="max-width:520px" value="${policy.allowed_networks.join(", ")}" placeholder="e.g. 203.0.113.0/24, 10.0.0.0/8 (empty: anywhere)">
      <button class="btn sm" type="submit">Save</button>
    </form>
  </div>`;
}

// Phase 91: how long this workspace keeps old data. Legal hold (on the case page) always wins.
function retentionCard() {
  const r = data.retention;
  if (!r) return "";
  const field = (id, label, value, hint) => html`<label class="small" style="display:flex;flex-direction:column;gap:4px">${label}
    <input id="${id}" class="input" type="number" min="0" max="3650" value="${value}" style="max-width:140px" title="${hint}"></label>`;
  const w = r.would_delete;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Data retention</h2><p class="muted small">Days to keep old data; 0 keeps it forever. Kept regardless: open alerts and cases, cases on legal hold, the latest scan of each target, and scans a case, monitor or watch uses. The audit log is never purged.</p></div></div>
    <form id="retention-form" class="filters" style="align-items:flex-end;gap:14px;flex-wrap:wrap">
      ${field("ret-inv", "Finished investigations", r.investigations_days, "By when the scan finished")}
      ${field("ret-alerts", "Resolved alerts", r.alerts_days, "By when the alert was closed")}
      ${field("ret-cases", "Closed cases", r.cases_days, "By when the case was last changed")}
      <button class="btn sm" type="submit">Save</button>
      <button class="btn sm ghost" type="button" data-act="retention-run" ${w.investigations + w.alerts + w.cases ? "" : "disabled"}>Purge now</button>
    </form>
    <p class="muted small" style="margin-top:10px">Would delete now: ${w.investigations} investigation(s), ${w.alerts} alert(s), ${w.cases} case(s)${r.kept?.cases_on_legal_hold ? ` · ${r.kept.cases_on_legal_hold} case(s) kept by legal hold` : ""}.
      ${r.last_run_at ? html`Last purge ${timeAgo(r.last_run_at)}.` : ""}</p>
  </div>`;
}

// 1.225.0-1.226.0: how well candidate scores match this workspace's decisions, and the weights adjusted to them.
function scoringCard() {
  const c = data.calibration, q = data.quality;
  if (!c) return "";
  const pct = (v) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(1)}%`);
  const measured = q && q.enough ? html`<p class="small">From ${q.examples.toLocaleString()} decisions: ${pct(q.v2.likely.precision)} of "likely" candidates were the person (target ${Math.round(q.targets.precision * 100)}%), and scores were ${pct(q.v2.calibration_error)} from how often they turned out right on average (target ${Math.round(q.targets.calibration_error * 100)}% or less).</p>`
    : html`<p class="muted small">${q ? q.examples : 0} decisions so far: the numbers mean something from ${c.limits.min_decisions}.</p>`;
  const status = !c.enabled ? html`<span class="pill">Off</span> The default weights apply.`
    : c.status === "fitted" ? html`<span class="pill ok">${c.in_use ? "In use" : "Ready"}</span> Adjusted ${c.fitted_at ? timeAgo(c.fitted_at) : ""} from ${c.decisions.toLocaleString()} decisions.${c.in_use ? "" : " It applies with scoring v2 (ARGUS_SCORING=v2)."}`
    : html`<span class="pill">Defaults</span> ${c.detail?.reason || "Not adjusted yet."}`;
  const cv = c.detail?.cross_validated;
  const weights = c.status === "fitted" && (c.weights.length || c.shift) ? html`<div class="table-scroll" style="margin-top:10px"><table class="table"><thead><tr><th>Evidence</th><th>Default</th><th>Here</th></tr></thead><tbody>
      ${c.weights.map((w) => html`<tr><td>${w.label}</td><td>${w.default_ratio}× likelier</td><td>${w.ratio}× <span class="muted small">(weight ${w.weight})</span></td></tr>`)}
      ${c.shift ? html`<tr><td>Every candidate, before evidence</td><td>—</td><td>odds ${c.shift < 0 ? "÷" : "×"} ${Math.exp(Math.abs(c.shift)).toFixed(2)}</td></tr>` : ""}
    </tbody></table></div>${cv ? html`<p class="muted small">On decisions it wasn't fitted on, it predicted better than the defaults (log loss ${cv.calibrated} against ${cv.defaults}).</p>` : ""}` : "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Candidate scoring</h2><p class="muted small">Person-search scores are adjusted to this workspace's own decisions (marked theirs or not theirs): each kind of evidence can count between half and one and a half times its default weight, only when that predicts decisions better than the defaults, and nothing is shared with other workspaces.</p></div>
      <div style="display:flex;gap:8px"><button class="btn sm" data-act="calibration-fit">Adjust now</button>
      <button class="btn sm ghost" data-act="calibration-toggle" data-enabled="${c.enabled ? "false" : "true"}">${c.enabled ? "Turn off" : "Turn on"}</button></div></div>
    <p class="small">${status}</p>${weights}${measured}
  </div>`;
}

// 1.229.0: whether this workspace sends material to the AI analyst, and how much it may spend on it a month.
function aiCard() {
  const p = data.aiPolicy;
  if (!p) return "";
  const usd = (v) => `US$${Number(v || 0).toFixed(2)}`;
  const spent = html`This month: ${p.requests} request${p.requests === 1 ? "" : "s"}, ${usd(p.spent_usd)} at list prices${p.monthly_budget_usd !== null ? html` of a ${usd(p.monthly_budget_usd)} budget (${usd(p.budget_left_usd)} left)` : ""}.`;
  const state = p.enabled ? html`<span class="pill ok">On</span>` : html`<span class="pill">Off</span>`;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>AI analyst</h2><p class="muted small">Whether investigators here may send case material to the AI analyst (Claude, made by Anthropic) for briefings, reports, dossiers and checks. Off, nothing is sent. Every request is still confirmed by the person asking${p.approval ? ", and needs a second administrator's approval (Two-person approval)" : ""}.${p.default ? ` Not chosen yet: the server's default (${p.server_default}) applies.` : ""}</p></div></div>
    <form id="ai-policy-form" class="filters" style="align-items:flex-end;gap:14px;flex-wrap:wrap">
      <label class="check small"><input type="checkbox" id="ai-enabled" ${p.enabled ? "checked" : ""}> Use the AI analyst in this workspace</label>
      <label class="small" style="display:flex;flex-direction:column;gap:4px">Monthly budget (US$, empty for none)
        <input id="ai-budget" class="input" type="number" min="0" step="0.01" value="${p.monthly_budget_usd ?? ""}" style="max-width:160px"></label>
      <button class="btn sm" type="submit">Save</button>
    </form>
    <p class="small" style="margin-top:10px">${state} ${spent}</p>
  </div>`;
}

// 1.242.0: personal-data requests (find, export, erase) and the records of processing.
const DSR_KINDS = { subjects: "person records", items: "case notes and entities", evidence: "evidence", comments: "comments", scans: "scans", knowledge: "identifiers in the knowledge graph" };

function dsrFound(found) {
  if (!found) return html`<p class="muted small">This person's data was erased; the request keeps only how many identifiers it had.</p>`;
  const c = found.counts;
  const hidden = Object.values(found.cases).filter((x) => !x.visible);
  return html`<ul class="small" style="margin:6px 0 10px 18px">
      ${Object.entries(DSR_KINDS).map(([k, label]) => html`<li>${c[k]} ${label}</li>`)}
      <li>in ${c.cases} case(s)${c.held_cases ? `, ${c.held_cases} on legal hold` : ""}</li>
    </ul>
    ${found.names_only ? html`<p class="muted small">Found by name only: two people can share a name, so check each match.</p>` : ""}
    ${hidden.length ? html`<p class="small">${ico("lock")} ${hidden.length} restricted case(s) you are not on also hold matches: ${hidden.map((x) => html`<code>${x.id}</code> (owner ${x.owner}, ${x.matches})`)}. Ask their owners to deal with them.</p>` : ""}`;
}

function dsrPlan(plan) {
  if (!plan) return "";
  const rows = (group) => Object.entries(group || {}).map(([k, v]) => html`<li>${v.length} ${DSR_KINDS[k] || (k === "mentions" ? "scans that found their identifiers (taken out of each)" : k === "legal_hold" ? "kept: legal hold" : k === "restricted" ? "kept: restricted case" : k)}</li>`);
  return html`<div class="card-pad" style="border:1px solid var(--line);border-radius:8px;margin:8px 0">
    <strong class="small">Erasing would delete</strong><ul class="small" style="margin:4px 0 8px 18px">${rows(plan.delete)}</ul>
    <strong class="small">Left for you to deal with by hand (they only mention the person)</strong><ul class="small" style="margin:4px 0 8px 18px">${rows(plan.review)}</ul>
    <strong class="small">Kept</strong><ul class="small" style="margin:4px 0 8px 18px">${rows(plan.kept)}</ul>
    <button class="btn sm danger" data-act="dsr-erase" data-id="${dsr.request.id}">${ico("trash")}Erase…</button>
  </div>`;
}

function privacyCard() {
  const list = data.dataRequests;
  if (!list) return "";
  const status = { open: "Open", answered: "Answered", erased: "Erased", refused: "Refused", closed: "Closed" };
  const open = dsr?.request;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Personal-data requests</h2><p class="muted small">When someone asks for a copy of what you hold about them, or for it to be erased, record the request here: Argus finds them across the workspace by name, email, phone, username or wallet, exports what you hold, and erases what is about them while keeping legal holds. The month to answer runs from when it was received.</p></div>
      <div class="actions"><button class="btn sm" data-act="ropa" data-format="csv">${ico("download")}Records of processing (CSV)</button><button class="btn sm ghost" data-act="ropa" data-format="json">JSON</button></div></div>
    <form id="dsr-form" class="filters" style="flex-wrap:wrap;gap:10px;margin-bottom:12px">
      <label class="small">Request <select id="dsr-kind" class="select"><option value="access">Access (a copy)</option><option value="erasure">Erasure</option></select></label>
      <label class="small">Reference <input id="dsr-label" class="input" required minlength="2" maxlength="300" placeholder="DSR-2026-014"></label>
      <label class="small">Received <input id="dsr-received" class="input" type="date"></label>
      <label class="small">Names <input id="dsr-names" class="input" placeholder="Full name, another name"></label>
      <label class="small">Emails <input id="dsr-emails" class="input" placeholder="one@example.com, two@…"></label>
      <label class="small">Phones <input id="dsr-phones" class="input" placeholder="+44 20 7946 0000"></label>
      <label class="small">Usernames <input id="dsr-usernames" class="input"></label>
      <label class="small">Wallets <input id="dsr-wallets" class="input"></label>
      <button class="btn sm" type="submit">Record and search</button>
    </form>
    ${open ? html`<div class="card-pad" style="border:1px solid var(--line);border-radius:8px;margin-bottom:12px">
      <div class="card-head"><div><h3 style="margin:0">${open.label} <span class="pill">${status[open.status] || open.status}</span></h3>
        <p class="muted small">${open.kind === "erasure" ? "Erasure" : "Access"} · received ${formatDate(open.received_at)} · due ${formatDate(open.due_at)}${open.overdue ? " · overdue" : ""}</p></div>
        <button class="btn sm ghost" data-act="dsr-hide" aria-label="Close this request">${ico("x")}</button></div>
      ${dsrFound(dsr.found)}
      ${open.status !== "erased" ? html`<div class="actions" style="flex-wrap:wrap">
        <button class="btn sm" data-act="dsr-export" data-id="${open.id}">${ico("download")}Export what you hold</button>
        ${open.kind === "erasure" ? html`<button class="btn sm" data-act="dsr-plan" data-id="${open.id}">See what erasing would do</button>` : ""}
        ${open.status === "open" ? html`<button class="btn sm ghost" data-act="dsr-status" data-status="answered" data-id="${open.id}">Mark answered</button>` : ""}
        <button class="btn sm ghost" data-act="dsr-status" data-status="closed" data-id="${open.id}">Close</button></div>` : ""}
      ${dsrPlan(dsr.plan)}
    </div>` : ""}
    ${list.length ? html`<table class="table"><thead><tr><th>Reference</th><th>Request</th><th>Status</th><th>Due</th><th></th></tr></thead><tbody>${list.map((r) => html`<tr>
      <td>${r.label}</td><td>${r.kind === "erasure" ? "Erasure" : "Access"}</td>
      <td>${status[r.status] || r.status}</td>
      <td>${r.overdue ? html`<span class="pill high">overdue</span> ` : ""}${formatDate(r.due_at)}</td>
      <td><button class="btn sm" data-act="dsr-open" data-id="${r.id}">Open</button></td></tr>`)}</tbody></table>` : html`<p class="muted small">No requests yet.</p>`}
    <p class="muted small">Searches, exports and erasures are in the audit log by the request's reference number, never with the person's details. Erasure can need a second administrator (Two-person approval).</p>
  </div>`;
}

// Phase 90: actions that need a second administrator, and the requests waiting for one.
// 1.241.0: need-to-know access: a lawful basis on cases, and break-glass into restricted cases.
function caseAccessCard() {
  const p = data.casePolicy;
  if (!p) return "";
  const levels = { off: "Optional", people: "Before a person is researched in the case", all: "For every case" };
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Case access</h2><p class="muted small">Every case states its purpose. Choose when it must also record its lawful basis. Restricted cases are open only to their owner and members; break-glass lets an administrator in, read only and for a few hours, never silently.</p></div></div>
    <form id="case-policy-form" class="filters" style="flex-wrap:wrap;gap:14px;margin-bottom:12px">
      <label class="small">Lawful basis needed <select id="cp-basis" class="select">${p.levels.map((l) => html`<option value="${l}" ${p.require_basis === l ? "selected" : ""}>${levels[l] || l}</option>`)}</select></label>
      <label class="check small"><input type="checkbox" id="cp-glass" ${p.break_glass ? "checked" : ""}> Allow break-glass into restricted cases</label>
      <label class="small">for at most <input id="cp-hours" class="input" type="number" min="1" max="${p.max_hours}" value="${p.break_glass_hours}" style="width:5em"> hours</label>
      <button class="btn sm" type="submit">Save</button>
    </form>
    ${p.break_glass ? html`<h3 class="small" style="margin:6px 0">Restricted cases you are not on</h3>
      ${data.sealed.length ? html`<table class="table"><thead><tr><th>Case</th><th>Owner</th><th>Status</th><th></th></tr></thead><tbody>${data.sealed.map((c) => html`<tr>
        <td><code>${c.id}</code><div class="muted small">${c.members} member(s) · opened ${timeAgo(c.created_at)}${c.legal_hold ? " · on legal hold" : ""}</div></td>
        <td>${c.owner}</td><td>${c.status}</td>
        <td>${c.break_glass ? html`<span class="pill high">open to you until ${formatDate(c.break_glass.expires_at)}</span>` : html`<button class="btn sm danger" data-act="break-glass" data-id="${c.id}">${ico("shield")}Break glass…</button>`}</td>
      </tr>`)}</tbody></table>` : html`<p class="muted small">There is none.</p>`}` : ""}
    <p class="muted small">Changes are in the audit log.</p>
  </div>`;
}

function approvalsCard() {
  const policy = data.approvalPolicy;
  if (!policy) return "";
  const pending = (data.approvals || []).filter((a) => a.status === "pending");
  const recent = (data.approvals || []).filter((a) => a.status !== "pending").slice(0, 5);
  const row = (a) => html`<tr>
    <td><b>${a.label}</b><div class="muted small">${a.summary}${a.reason ? html` · “${a.reason}”` : ""}</div></td>
    <td>${a.requested_by}<div class="muted small">${timeAgo(a.requested_at)}</div></td>
    <td>${a.status === "pending" ? html`
      <button class="btn sm primary" data-act="approval-approve" data-id="${a.id}">Approve</button>
      <button class="btn sm ghost danger" data-act="approval-reject" data-id="${a.id}">Reject</button>`
      : html`<span class="pill ${a.status === "approved" || a.status === "used" ? "ok" : ""}">${a.status}</span>${a.decided_by ? html` <span class="muted small">by ${a.decided_by}</span>` : ""}`}</td>
  </tr>`;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Two-person approval</h2><p class="muted small">Ticked actions need a second administrator's approval before they happen. Nobody can approve their own request; an approval works once and lapses after 24 hours. Unticking an action needs an approval too.</p></div></div>
    <form id="approval-policy-form" class="filters" style="flex-wrap:wrap;gap:14px;margin-bottom:12px">
      ${Object.entries(policy.available).map(([action, label]) => html`<label class="check small"><input type="checkbox" name="approval-action" value="${action}" ${policy.actions.includes(action) ? "checked" : ""}> ${label}</label>`)}
      <button class="btn sm" type="submit">Save</button>
    </form>
    ${pending.length ? html`<h3 class="small" style="margin:6px 0">Waiting for approval</h3><table class="table"><tbody>${pending.map(row)}</tbody></table>` : html`<p class="muted small">No request is waiting.</p>`}
    ${recent.length ? html`<h3 class="small" style="margin:12px 0 6px">Recent decisions</h3><table class="table"><tbody>${recent.map(row)}</tbody></table>` : ""}
  </div>`;
}

// Phase 89: when a key stops working (replaced keys show their overlap end).
function keyExpiry(k) {
  if (!k.expires_at) return html`<span class="muted">never</span>`;
  if (k.expired) return html`<span class="muted">${formatDate(k.expires_at)}</span>`;
  const soon = k.expires_in_days !== null && k.expires_in_days <= 14;
  return html`<span class="${soon ? "pill high" : ""}" title="${formatDate(k.expires_at)}">${k.replaced_by ? "replaced, ends " : ""}in ${k.expires_in_days} d</span>`;
}

function keysCard() {
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>API keys</h2><p class="muted small">Keys are stored only as SHA-256 hashes. Viewer: read · Analyst: + scan · Admin: + delete, keys, audit.</p></div></div>
    <p class="muted small" style="margin:-6px 0 12px">New keys are bound to <b>${state.workspace?.name || "this workspace"}</b> and cannot see any other workspace.</p>
    <form id="key-form" class="filters" style="margin-bottom:12px">
      <input id="key-name" aria-label="API key name" class="input" placeholder="Key name, e.g. alice-laptop" maxlength="128" style="max-width:260px">
      <select id="key-role" aria-label="API key role" class="select" style="max-width:150px"><option value="viewer">Viewer</option><option value="analyst" selected>Analyst</option><option value="admin">Admin</option></select>
      <select id="key-expiry" class="select" style="max-width:170px" title="When the key stops working">
        <option value="30">Expires in 30 days</option><option value="90" selected>Expires in 90 days</option>
        <option value="365">Expires in a year</option><option value="">Never expires</option></select>
      <input id="key-networks" class="input" placeholder="Allowed networks, e.g. 203.0.113.0/24 (optional)" style="max-width:300px"
        title="Comma-separated addresses or CIDRs the key may be used from; empty: anywhere">
      ${state.me?.platform_admin ? html`<label class="check small"><input type="checkbox" id="key-platform"> Platform-wide admin key</label>` : ""}
      <button class="btn primary" type="submit">${ico("plus")}Create key</button>
    </form>
    ${data.keys ? html`<table class="table"><thead><tr><th>Name</th><th>Role</th><th>Key</th><th>Last used</th><th>Expires</th><th>Networks</th><th></th></tr></thead><tbody>
      ${data.keys.map((k) => html`<tr style="${k.revoked ? "opacity:.5" : ""}">
        <td><b>${k.name}</b>${k.id === state.me?.key_id ? html` <span class="pill accent">you</span>` : ""}</td>
        <td>${k.role}</td><td class="mono">${k.prefix}…</td>
        <td>${k.last_used_at ? timeAgo(k.last_used_at) : "never"}${k.stale ? html` <span class="pill medium" title="Not used for 90 days: revoke it if nothing needs it">unused</span>` : ""}</td>
        <td>${keyExpiry(k)}</td>
        <td class="small">${k.allowed_networks?.length ? k.allowed_networks.join(", ") : html`<span class="muted">anywhere</span>`}</td>
        <td class="actions">${k.revoked ? html`<span class="pill">revoked</span>` : k.expired ? html`<span class="pill">expired</span>` : html`
          ${k.replaced_by ? "" : html`<button class="btn sm ghost" data-act="key-rotate" data-id="${k.id}" title="A new key; this one keeps working for 24 hours">Rotate</button>`}
          <button class="btn sm ghost danger" data-act="revoke" data-id="${k.id}">Revoke</button>`}</td>
      </tr>`)}</tbody></table>` : html`<p class="muted">Loading…</p>`}
  </div>`;
}

function snippet(text, label) {
  return html`<div class="snippet"><pre class="mono">${text}</pre>
    <button class="btn sm ghost" data-copy="${text}" aria-label="Copy ${label}">${ico("copy")}Copy</button></div>`;
}

function apiCard() {
  const base = location.origin;
  const ws = state.workspace?.slug || "default";
  const curl = `curl -H "Authorization: Bearer $ARGUS_API_KEY" \\
     -H "X-Argus-Workspace: ${ws}" \\
     ${base}/api/ratings`;
  const python = `import os
from argus_client import ArgusClient

argus = ArgusClient(
    "${base}",
    api_key=os.environ["ARGUS_API_KEY"],
    workspace="${ws}",
)
scan = argus.scan("example.com", purpose="Authorised test, SEC-42")
done = argus.wait(scan["investigation_id"])
print(argus.rating(done["id"])["grade"])`;
  return html`<div class="card card-pad" style="margin-top:16px" id="api-card">
    <div class="card-head wrap"><div><h2>API &amp; integrations</h2><p class="muted small">Everything in Argus is available through a documented REST API. Use an API key (below) and name the workspace with the <code>X-Argus-Workspace</code> header.</p></div>
      <div class="page-actions"><a class="btn sm" href="/docs" target="_blank" rel="noopener">${ico("external")}Interactive reference</a><a class="btn sm ghost" href="/openapi.json" target="_blank" rel="noopener">OpenAPI 3.1</a></div></div>
    <dl class="kv" style="margin-bottom:12px"><dt>Base URL</dt><dd class="mono">${base}</dd><dt>Workspace</dt><dd class="mono">${ws}</dd>
      <dt>Rate limit</dt><dd>A per-minute budget for each key; every response reports it in <code>RateLimit-*</code> headers</dd></dl>
    <div class="grid two" style="align-items:start">
      <div><div class="section-title">curl</div>${snippet(curl, "the curl example")}</div>
      <div><div class="section-title">Python (clients/python)</div>${snippet(python, "the Python example")}</div>
    </div>
    <div class="section-title" style="margin-top:14px">Threat-intelligence feed (TAXII 2.1)</div>
    <p class="muted small">OpenCTI, MISP, Microsoft Sentinel, Splunk and other TAXII clients can pull this workspace's indicators on their own schedule: entities your team has tagged (tags become labels), lookalike domains from brand watches, and servers found by fingerprint watches. Read-only. Use a <b>viewer</b> API key as the password (HTTP Basic; any user name) or as a Bearer token.</p>
    <dl class="kv"><dt>Discovery URL</dt><dd class="mono">${base}/taxii2/</dd><dt>API root</dt><dd class="mono">${base}/taxii2/${ws}/</dd></dl>
    <p class="muted small" style="margin-top:12px">${ico("info")} To open Jira issues or ServiceNow incidents for alerts, or stream events to Splunk or Microsoft Sentinel, add them as destinations under <a href="#" data-goto="monitoring">Monitoring → Notifications</a>.</p>
  </div>`;
}

function checkResult(c) {
  if (!c) return "";
  if (!c.working) return html`<div class="callout warn" style="margin-top:6px">${ico("alert")}<span>${c.error}</span></div>`;
  const facts = html`Sites see <b class="mono">${c.exit_ip}</b>${c.direct_ip ? html` instead of this server's <span class="mono">${c.direct_ip}</span>` : ""}${c.is_tor === true ? " · confirmed Tor exit" : ""}`;
  return c.error ? html`<div class="callout warn" style="margin-top:6px">${ico("alert")}<span>${c.error}. ${facts}</span></div>`
    : html`<div class="callout safe" style="margin-top:6px">${ico("check")}<span>Working and hiding this server. ${facts}</span></div>`;
}

function safetyCard() {
  const o = data.opsec;
  if (!o) return "";
  const canTest = ["analyst", "admin"].includes(state.workspace?.role);
  const kind = { tor: "Tor", proxy: "Proxy / VPN" };
  return html`<div class="card card-pad" style="margin-top:16px" id="safety-card">
    <div class="card-head"><div><h2>Investigator safety</h2><p class="muted small">The people you investigate can see every visit in their logs. Routes send captures and scans through Tor, a VPN or a proxy so they never see this server's address. Choose a route per case (or per capture and scan); make a case <b>anonymous</b> so nothing in it touches its subjects directly.</p></div></div>
    ${o.routes.length ? html`<div class="list">${o.routes.map((r) => html`<div class="list-row" style="flex-wrap:wrap">
        <span class="pill ${r.anonymous ? "ok" : ""}">${kind[r.kind] || r.kind}</span>
        <div class="list-main"><div class="list-title">${r.name}${r.anonymous ? " · anonymous" : ""}</div><div class="list-sub">${r.description || (r.kind === "tor" ? "The Tor network: sites see a Tor exit, and neither they nor the exit learn who you are" : "A proxy or VPN: sites see its address; whoever runs it can see what is visited")}</div>
          ${checkResult(checks[r.name])}</div>
        ${canTest ? html`<button class="btn sm" data-act="route-check" data-id="${r.name}">${ico("check")}Test</button>` : ""}</div>`)}</div>
      <p class="muted small" style="margin-top:10px">${ico("info")} Test asks <span class="mono">${o.check_url}</span> who is calling, through the route and directly, and warns if the route leaks this server's address.</p>`
    : html`<p class="muted small">No routes are set up, so captures and scans connect directly. An administrator can add Tor or a VPN with <code>ARGUS_EGRESS_ROUTES</code> (see the deployment guide).</p>`}
    <p class="muted small" style="margin-top:8px">Captures and routed scans always present an ordinary browser (Chrome on Windows, US English, UTC), never "Argus".</p>
  </div>`;
}

function brandingCard() {
  const b = data.branding;
  if (!b) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Report branding</h2><p class="muted small">How this workspace's PDF reports look to clients. Logos are re-encoded on upload (PNG or JPEG, up to 1 MB) so no hidden metadata reaches a report.</p></div></div>
    <form id="brand-form" class="brand-form">
      <div class="field"><label class="label" for="brand-org">Organisation (shown as “Prepared by”)</label>
        <input id="brand-org" class="input" maxlength="128" value="${b.organisation}" required></div>
      <div class="field"><label class="label" for="brand-accent">Accent colour</label>
        <div style="display:flex;gap:8px;align-items:center"><input type="color" id="brand-accent-picker" value="${b.accent}" aria-label="Pick accent colour" style="width:42px;height:34px;border:0;background:none">
        <input id="brand-accent" class="input mono" value="${b.accent}" pattern="#[0-9a-fA-F]{6}" style="max-width:120px"></div></div>
      <div class="field"><label class="label" for="brand-footer">Footer note (optional)</label>
        <input id="brand-footer" class="input" maxlength="200" value="${b.footer_note}" placeholder="e.g. Confidential — Northwind Security Ltd"></div>
      <div class="field"><span class="label">Logo</span>
        <div class="brand-logo"><div id="brand-logo-preview">${logoUrl ? html`<img src="${logoUrl}" alt="Current logo">` : html`<span class="muted small">No logo</span>`}</div>
          <label class="btn sm">${ico("plus")}Choose image<input type="file" id="brand-logo-file" accept="image/png,image/jpeg" hidden></label>
          ${b.has_logo ? html`<button type="button" class="btn sm ghost danger" data-act="brand-logo-remove">Remove</button>` : ""}</div></div>
      <div><button class="btn primary" type="submit">Save branding</button>
        ${b.updated_by ? html`<span class="muted small" style="margin-inline-start:8px">Last changed by ${b.updated_by} ${timeAgo(b.updated_at)}</span>` : ""}</div>
    </form>
  </div>`;
}

function verifyCard() {
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Verify a report</h2><p class="muted small">Check that a PDF really was issued by this Argus and has not been altered. The file never leaves your browser: only its SHA-256 fingerprint is looked up. Recipients without an account can do the same with <code>sha256sum</code> and <code>/api/reports/verify/&lt;fingerprint&gt;</code>.</p></div>
      <label class="btn">${ico("shield")}Choose PDF<input type="file" id="verify-file" accept="application/pdf" hidden></label></div>
    <div id="verify-result"></div>
  </div>`;
}

let recoveryCode = null; // shown once, right after it is created

const sizeText = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`);

function backupsCard() {
  const b = data.backups;
  if (!b) return "";
  const pill = { ok: ["ok", "Working"], warn: ["warn", b.enabled ? "Check" : "Off"], error: ["critical", "Failing"], off: ["", "Provider"] }[b.health] || ["", b.health];
  const head = html`<div class="card-head wrap"><div><h2>${ico("download")}Backups</h2><p class="muted small">Everything (cases, evidence, settings and this installation's encryption key) in one encrypted file, so a lost, stolen or broken computer doesn't mean lost cases.</p></div><span class="pill ${pill[0]}">${pill[1]}</span></div>`;
  if (!b.available) return html`<div class="card card-pad" style="margin-top:16px">${head}<p class="small">${b.summary}</p></div>`;
  const list = b.backups.length ? html`<table class="table" style="margin-top:8px"><thead><tr><th>Made</th><th>Size</th><th>Argus</th><th></th></tr></thead><tbody>
    ${b.backups.slice(0, 8).map((x) => html`<tr><td>${formatDate(x.created_at)} <span class="muted small">${timeAgo(x.created_at)}</span></td><td>${sizeText(x.size)}</td><td class="small">${x.argus_version}</td>
      <td class="actions"><button class="btn sm ghost" data-act="backup-pick" data-file="${x.file}">Check…</button></td></tr>`)}</tbody></table>` : "";
  const setup = b.managed ? html`<dl class="kv"><dt>Folder</dt><dd class="mono small">${b.folder}</dd><dt>How often</dt><dd>every ${b.every_hours} hours, keeping ${b.keep}</dd></dl>
      <p class="muted small">Set by this server's configuration (ARGUS_BACKUP_DIR, ARGUS_BACKUP_PASSWORD).</p>` : html`<p class="muted small">Turn backups on in this server's configuration: ARGUS_BACKUP_DIR and ARGUS_BACKUP_PASSWORD.</p>`;
  return html`<div class="card card-pad" style="margin-top:16px" id="backups-card">${head}
    ${b.restore_pending ? html`<div class="callout warn" style="margin-bottom:10px">${ico("alert")}<span>A restore is ready and takes over the next time Argus starts. <button class="btn sm" data-act="backup-restore-cancel">Cancel it</button></span></div>` : ""}
    <p class="small"${b.health === "error" ? ' style="color:var(--sev-high-text)"' : ""}>${b.summary}${b.last_backup && b.health !== "error" ? ` · ${sizeText(b.last_backup.size)}` : ""}</p>
    ${b.enabled ? html`<div style="display:flex;gap:8px;flex-wrap:wrap">
      <button class="btn sm" data-act="backup-now" ${b.running ? "disabled" : ""}>${ico("download")}${b.running ? "Backing up…" : "Back up now"}</button>
      ${b.last_success_at ? html`<button class="btn sm ghost" data-act="backup-drill" title="Restore the newest backup into a scratch folder and check it, keeping nothing">${ico("shield")}Test a restore</button>` : ""}</div>` : ""}
    ${b.last_drill ? html`<p class="small" style="margin-top:6px">${b.last_drill.ok
      ? html`<span class="pill ok">Restores</span> The newest backup was restored and checked ${timeAgo(b.last_drill.at)}.`
      : html`<span class="pill critical">Restore failed</span> ${b.last_drill.error} (${timeAgo(b.last_drill.at)})`}</p>` : ""}
    ${setup}${list}
    <details style="margin-top:12px" id="backup-file-details"><summary>Check a backup</summary>
      <form id="backup-file-form" style="display:grid;gap:8px;max-width:560px;margin-top:8px">
        <label class="label" for="backup-file">Backup file <span class="muted small">full path to a .argusbackup file (from this list, a USB drive, or another computer's cloud folder)</span></label>
        <input class="input mono" id="backup-file" required>
        <label class="label" for="backup-file-pass">Its backup password</label>
        <input class="input" type="password" id="backup-file-pass" autocomplete="off" required>
        <p class="error-text"></p>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" type="submit" value="check">${ico("check")}Check it</button>
</div>
        <p class="muted small">Checking opens the whole backup and verifies every file's fingerprint without changing anything. To restore, use the command line on the server: argus backup restore.</p>
      </form></details>
  </div>`;
}

function vaultCard() {
  const v = data.vault;
  if (!v) return "";
  const codeBlock = recoveryCode ? html`<div class="callout warn" style="margin:12px 0;display:block">
      <b>Your recovery code. Write it down and keep it somewhere safe, away from this computer.</b>
      <div class="key-reveal" style="margin:10px 0"><span class="mono">${recoveryCode}</span></div>
      <p class="small">It opens the vault if you forget your passphrase. It is shown only now. If you lose both, nobody can recover your cases: not you, not us.</p>
      <button class="btn sm" data-copy="${recoveryCode}">${ico("copy")}Copy</button> <button class="btn sm primary" data-act="vault-code-saved">I've saved it</button></div>` : "";
  if (!v.available) {
    return html`<div class="card card-pad" style="margin-top:16px"><div class="card-head"><h2>${ico("shield")}Case vault</h2></div>
      <p class="muted small">The case vault encrypts cases on one computer's own database (Argus Personal). This installation uses a shared database server; protect it with the server's own encryption at rest.</p></div>`;
  }
  if (!v.enabled) {
    return html`<div class="card card-pad" style="margin-top:16px"><div class="card-head"><h2>${ico("shield")}Case vault</h2><span class="pill">Off</span></div>
      <p>Encrypt your cases, evidence and scan results on this computer with a passphrase. If this computer is lost, stolen or seized, they can't be read without it.</p>
      <form id="vault-enable-form" style="display:grid;gap:8px;max-width:440px">
        <label class="label" for="vault-new">Passphrase <span class="muted small">at least 12 characters; a short sentence works well</span></label>
        <input class="input" type="password" id="vault-new" autocomplete="new-password" minlength="12" maxlength="1024" required>
        <label class="label" for="vault-new2">Type it again</label>
        <input class="input" type="password" id="vault-new2" autocomplete="new-password" maxlength="1024" required>
        <label class="small"><input type="checkbox" id="vault-understood" required> I understand: if I lose both this passphrase and the recovery code I'm given next, my cases can't be recovered by anyone.</label>
        <p class="error-text"></p>
        <div><button class="btn primary" type="submit">${ico("shield")}Turn on the vault</button></div>
      </form>
      <p class="muted small" style="margin-top:8px">For the strongest protection, also turn on your computer's own disk encryption (FileVault, BitLocker or LUKS).</p></div>`;
  }
  return html`<div class="card card-pad" style="margin-top:16px"><div class="card-head"><h2>${ico("shield")}Case vault</h2><span class="pill ok">On</span></div>
    ${codeBlock}
    <p>Your cases, evidence and scan results are encrypted on this computer. ${v.idle_minutes ? `The vault locks itself after ${v.idle_minutes} minutes without activity (never during a scan).` : "It locks only when you lock it."}</p>
    <button class="btn sm" data-act="vault-lock">${ico("shield")}Lock now</button>
    <details style="margin-top:12px"><summary>Change the passphrase</summary>
      <form id="vault-pass-form" style="display:grid;gap:8px;max-width:440px;margin-top:8px">
        <input class="input" type="password" id="vault-current" placeholder="Current passphrase" autocomplete="current-password" required>
        <input class="input" type="password" id="vault-next" placeholder="New passphrase (12+ characters)" autocomplete="new-password" minlength="12" required>
        <p class="error-text"></p><div><button class="btn sm" type="submit">Change passphrase</button></div></form></details>
    <details style="margin-top:8px"><summary>Get a new recovery code</summary>
      <form id="vault-code-form" style="display:grid;gap:8px;max-width:440px;margin-top:8px">
        <p class="muted small">The old code stops working.</p>
        <input class="input" type="password" id="vault-code-pass" placeholder="Passphrase" autocomplete="current-password" required>
        <p class="error-text"></p><div><button class="btn sm" type="submit">New recovery code</button></div></form></details>
    <details style="margin-top:8px"><summary>Turn the vault off</summary>
      <form id="vault-off-form" style="display:grid;gap:8px;max-width:440px;margin-top:8px">
        <p class="muted small">Everything is decrypted and stored readable on this computer again.</p>
        <input class="input" type="password" id="vault-off-pass" placeholder="Passphrase" autocomplete="current-password" required>
        <p class="error-text"></p><div><button class="btn sm danger" type="submit">Decrypt and turn off</button></div></form></details>
  </div>`;
}

function workspacesCard() {
  const current = state.workspace;
  const platform = !!state.me?.platform_admin;
  const members = data.members;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Workspace: ${current?.name || "—"}</h2>
      <p class="muted small">Each team works in its own workspace: investigations, monitors, alerts, API keys and audit entries are never visible to other workspaces. Your role here: <b>${current?.role || "—"}</b>.</p></div></div>
    ${members ? html`
      <form id="member-form" class="filters" style="margin-bottom:12px">
        <input id="member-email" aria-label="Colleague's email address" class="input" type="email" placeholder="colleague@company.com (signed in once with SSO)" style="max-width:320px" required>
        <select id="member-role" aria-label="Role for the new member" class="select" style="max-width:150px"><option value="viewer">Viewer</option><option value="analyst" selected>Analyst</option><option value="admin">Admin</option></select>
        <button class="btn primary" type="submit">${ico("plus")}Add member</button>
      </form>
      ${members.length ? html`<table class="table"><thead><tr><th>Member</th><th>Role</th><th>Added</th><th></th></tr></thead><tbody>
        ${members.map((m) => {
          const self = state.me?.key_id === `user:${m.user_id}`;
          return html`<tr style="${m.disabled ? "opacity:.55" : ""}"><td><b>${m.name || m.email}</b> <span class="muted">${m.email || ""}</span>${self ? html` <span class="pill accent">you</span>` : ""}</td>
            <td><select class="select sm" data-member-role="${m.user_id}" ${self ? "disabled" : ""} aria-label="Role for ${m.email}">${["viewer", "analyst", "admin"].map((r) => html`<option value="${r}" ${m.role === r ? "selected" : ""}>${r[0].toUpperCase() + r.slice(1)}</option>`)}</select></td>
            <td>${m.added_at ? timeAgo(m.added_at) : "—"}</td>
            <td class="actions">${self ? "" : html`<button class="btn sm ghost danger" data-act="member-remove" data-id="${m.user_id}">Remove</button>`}</td></tr>`;
        })}</tbody></table>` : html`<p class="muted small">No people yet — API keys bound to this workspace can still use it.</p>`}` : ""}
    ${platform ? html`<div class="section"><div class="section-title">All workspaces (platform administration)</div>
      <form id="ws-form" class="filters" style="margin-bottom:10px">
        <input id="ws-name" aria-label="New workspace name" class="input" placeholder="New workspace, e.g. Red Team" maxlength="128" style="max-width:260px" required>
        <button class="btn" type="submit">${ico("plus")}Create workspace</button>
      </form>
      <div class="chips">${(state.me.workspaces || []).map((w) => html`<span class="chip">${w.name}${w.default ? "" : html` <button class="btn sm ghost danger" style="height:20px;padding:0 6px" data-act="ws-delete" data-id="${w.id}" title="Delete (only if empty)">×</button>`}</span>`)}</div>
    </div>` : ""}
  </div>`;
}

function usersCard() {
  const users = data.users;
  if (!users?.length) return "";
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>People with access</h2><p class="muted small">Accounts created by single sign-on. Disabling someone signs them out everywhere at once. If roles come from your identity provider's groups, changes here last until their next sign-in.</p></div></div>
    <table class="table"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead><tbody>
      ${users.map((u) => {
        const self = state.me?.key_id === `user:${u.id}`;
        return html`<tr style="${u.disabled ? "opacity:.55" : ""}">
          <td><b>${u.name || "—"}</b>${self ? html` <span class="pill accent">you</span>` : ""}</td>
          <td>${u.email || u.subject}</td>
          <td><select class="select sm" data-user-role="${u.id}" ${self ? "disabled" : ""} aria-label="Role for ${u.email || u.id}">
            ${["viewer", "analyst", "admin"].map((r) => html`<option value="${r}" ${u.role === r ? "selected" : ""}>${r[0].toUpperCase() + r.slice(1)}</option>`)}
          </select></td>
          <td>${u.last_login_at ? timeAgo(u.last_login_at) : "never"}</td>
          <td class="actions">${self ? "" : html`<button class="btn sm ghost ${u.disabled ? "" : "danger"}" data-act="user-toggle" data-id="${u.id}" data-disabled="${u.disabled}">${u.disabled ? "Enable" : "Disable"}</button>`}</td>
        </tr>`;
      })}
    </tbody></table>
  </div>`;
}

// Phase 92: the audit log forwarded to a SIEM destination, from a checkpoint.
function auditStreams() {
  const streams = data.auditStreams;
  if (!streams) return "";
  const siem = (data.siemChannels || []).filter((ch) => ["splunk", "sentinel", "elastic", "webhook"].includes(ch.type));
  const name = (id) => (data.siemChannels || []).find((ch) => ch.id === id)?.name || id;
  return html`<div style="margin-bottom:12px;padding:12px 14px;border:1px solid var(--border);border-radius:var(--radius);background:var(--surface-2)">
    <b>Streaming to a SIEM</b>
    ${streams.length ? html`<table class="table" style="margin-top:6px"><tbody>${streams.map((st) => html`<tr>
      <td><b>${name(st.channel_id)}</b>${st.platform ? html` <span class="pill">all workspaces</span>` : ""}</td>
      <td class="small">${st.sent} sent${st.behind ? html` · <span class="${st.last_error ? "error-text" : ""}">${st.behind} waiting</span>` : ""}${st.last_sent_at ? html` · last ${timeAgo(st.last_sent_at)}` : ""}
        ${st.last_error ? html`<div class="error-text small">${st.last_error}</div>` : ""}</td>
      <td class="actions">${st.enabled ? html`<button class="btn sm ghost" data-act="audit-stream-pause" data-id="${st.id}">Pause</button>` : html`<span class="pill">paused</span> <button class="btn sm ghost" data-act="audit-stream-resume" data-id="${st.id}">Resume</button>`}
        <button class="btn sm ghost danger" data-act="audit-stream-delete" data-id="${st.id}">Remove</button></td>
    </tr>`)}</tbody></table>` : html`<p class="muted small" style="margin:4px 0">Send every new audit entry to Splunk, Sentinel or a webhook, in order. Nothing is lost while the destination is down.</p>`}
    ${siem.length ? html`<form id="audit-stream-form" class="filters" style="margin-top:6px">
      <select id="audit-stream-channel" class="select" style="max-width:260px">${siem.map((ch) => html`<option value="${ch.id}">${ch.name} (${ch.type})</option>`)}</select>
      <select id="audit-stream-start" class="select" style="max-width:220px"><option value="now">From now on</option><option value="beginning">Everything so far, then new entries</option></select>
      <button class="btn sm" type="submit">Start streaming</button></form>`
      : html`<p class="muted small" style="margin:4px 0">Add a Splunk, Sentinel or webhook destination under Monitoring → Notifications first.</p>`}
  </div>`;
}

function auditCard() {
  const v = data.verify;
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head">
      <div><h2>Audit log</h2><p class="muted small">Every scan, export, deletion and access decision. Each entry is hash-chained to the previous one, and the chain is timestamped every day when a timestamp authority is set, so edits are detectable.</p></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn" data-act="verify">${ico("shield")}Verify integrity</button>
        <button class="btn" data-act="audit-export" data-format="jsonl" title="Signed: check it offline with argus --verify-audit">${ico("download")}Export (signed)</button>
        <button class="btn ghost" data-act="audit-export" data-format="csv">CSV</button>
      </div>
    </div>
    ${auditStreams()}
    ${v ? html`<div class="callout" style="margin-bottom:12px">${v.valid ? html`<span class="pill ok">Intact</span> All ${v.checked} entries verified — no tampering detected.`
      : html`<span class="pill critical">Tampered</span> Entry #${v.first_invalid_id} does not match the chain.`}</div>` : ""}
    ${data.audit ? data.audit.length ? html`<table class="table"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead><tbody>
      ${data.audit.map((e) => html`<tr>
        <td title="${e.ts}">${timeAgo(e.ts)}</td><td>${e.actor_name}</td><td class="mono">${e.action}</td>
        <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e.resource || "—"}</td>
        <td><span class="pill ${e.outcome === "success" ? "ok" : "critical"}">${e.outcome}</span></td></tr>`)}
      </tbody></table>` : html`<p class="muted">No events yet.</p>` : html`<p class="muted">Loading…</p>`}
  </div>`;
}

function pluginRow(name, src, m) {
  if (!m) return html`<div class="list-row"><span class="pill ok">loaded</span><div class="list-main"><div class="list-title">${name}</div><div class="list-sub mono">${src}</div></div></div>`;
  const hosts = (m.hosts || []).join(", ") || "no hosts";
  const where = m.sandboxed ? html`<span class="pill ok">sandboxed</span>` : html`<span class="pill warn">in process</span>`;
  return html`<div class="list-row">${where}<div class="list-main"><div class="list-title">${name} <span class="muted small">${m.version}${m.licence ? ` · ${m.licence}` : ""}</span></div>
    <div class="list-sub mono">${src}</div>
    <div class="list-sub">May contact: ${hosts}${m.personal_data ? " · collects personal data" : ""}${m.probe ? " · checked daily" : ""}</div></div></div>`;
}

function pluginsCard() {
  const p = data.plugins;
  if (!p) return "";
  const loaded = Object.entries(p.loaded);
  const errors = Object.entries(p.errors);
  return html`<div class="card card-pad" style="margin-top:16px">
    <div class="card-head"><div><h2>Plugins</h2><p class="muted small">Third-party collectors load only when allowlisted in <code>ARGUS_PLUGINS</code>, and run in a sandbox that may contact only the hosts their manifest lists.</p></div></div>
    ${!loaded.length && !errors.length && !p.available.length ? html`<p class="muted small">No plugins installed.</p>` : html`<div class="list">
      ${loaded.map(([name, src]) => pluginRow(name, src, (p.manifests || {})[name]))}
      ${errors.map(([name, why]) => html`<div class="list-row"><span class="pill critical">rejected</span><div class="list-main"><div class="list-title">${name}</div><div class="list-sub">${why}</div></div></div>`)}
      ${p.available.map((name) => html`<div class="list-row"><span class="pill">installed</span><div class="list-main"><div class="list-title">${name}</div><div class="list-sub">Not allowlisted</div></div></div>`)}
    </div>`}
  </div>`;
}

function render() {
  if (!root) return;
  const admin = state.workspace?.role === "admin";
  const platform = !!state.me?.platform_admin;
  const h = data.health;
  setHTML(root, html`<div class="page" style="max-width:1040px">
    <div class="page-head"><div><h1>Settings</h1><p>Your account, your plan, and your workspace.</p></div></div>
    <div class="grid two">
      <div class="card card-pad"><div class="card-head"><h2>Appearance</h2></div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px"><span>Theme</span>${themeChooser()}</div>
        <p class="muted small" style="margin-top:10px">“System” follows your device's light / dark setting. Shortcut: <span class="kbd">T</span></p>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:14px">
          <label for="settings-language">${t("Language")}</label>
          <select id="settings-language" class="select sm" style="width:auto">${LANGUAGES.map((l) => html`<option value="${l.code}" lang="${l.code}" ${l.code === language() ? "selected" : ""}>${l.name}</option>`)}</select>
        </div>
        <p class="muted small" style="margin-top:6px">${t("For you, in this browser. Some pages are still in English only.")}</p>
      </div>
      <div class="card card-pad"><div class="card-head"><h2>Your access</h2></div>
        <dl class="kv"><dt>Signed in as</dt><dd>${state.me?.name || "—"}</dd><dt>Role here</dt><dd>${{ admin: "Administrator", analyst: "Analyst", viewer: "Viewer" }[state.workspace?.role] || state.me?.role || "—"}</dd>
          <dt>Method</dt><dd>${state.me?.auth === "session" ? (data.account?.sign_in === "password" ? "Argus account" : "Single sign-on") : state.me?.auth === "owner" ? "Owner console" : "API key"}</dd>
          ${platform ? html`<dt>Version</dt><dd>${h ? `Argus ${h.version}` : "—"}</dd><dt>Database</dt><dd>${h ? `${h.database.backend} · ${h.database.reachable ? "reachable" : "unreachable"}` : "—"}</dd>` : ""}</dl>
      </div>
    </div>
    ${backupsCard()}
    ${vaultCard()}
    ${workspacesCard()}
    ${workspacePlanCard()}
    ${dataCard()}
    ${accountCard()}
    ${sessionsCard()}
    ${quotaCard()}
    ${safetyCard()}
    ${apiCard()}
    ${brandingCard()}
    ${verifyCard()}
    ${admin ? html`${platform ? usersCard() : ""}${platform ? scimCard() : ""}${platform ? integrityCard() : ""}${approvalsCard()}${caseAccessCard()}${privacyCard()}${accessCard()}${retentionCard()}${scoringCard()}${aiCard()}${keysCard()}${auditCard()}${platform ? pluginsCard() : ""}`
      : html`<div class="card" style="margin-top:16px">${empty("shield", "Administration", "API keys and the audit log are available to this workspace's administrators.")}</div>`}
  </div>`);
  buildSettingsIndex(root);
  const cards = root.querySelector("#plan-cards");
  if (cards) wirePlanButtons(cards, state.workspace?.id, (err) => { const box = $("#plan-error"); if (box) box.textContent = err.message; });
  root.querySelectorAll("input[name=bill-type]").forEach((r) => r.addEventListener("change", () => { $("#bill-business").hidden = !(r.checked && r.value === "business"); }));
}
