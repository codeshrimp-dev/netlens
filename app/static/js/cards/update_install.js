// Installing updates from Netlens (off until an administrator turns it on under Settings → Updates): the buttons and the newest runs of one host,
// on its Updates card and in an opened row of the Updates page. The host needs its update login first (a separate locked-down account, set up once
// with an administrator login that is not stored). See app/patchrun.py and app/hostprobe/updater.py.
import { get, post } from "../api.js";
import { h, clear, toast, timeAgo, fmtTime, isAdmin } from "../util.js";
import { ask as askApproval, isApprovalRequired } from "../approval.js";

export const MODES = { security: "Security updates", all: "All updates" };
const STATES = { scheduled: "planned", queued: "starting", running: "running", ok: "done", failed: "failed", cancelled: "cancelled" };
const OPEN = new Set(["scheduled", "queued", "running"]);
let dialogOpen = 0;
const openLogs = new Set();          // the runs whose log is unfolded: a refresh of the card keeps them open

export const isUpdateDialogOpen = () => dialogOpen > 0;

function dialogShell(title, label) {
  const dialog = h("dialog", { class: "stepup-dialog update-dialog", "aria-label": label || title });
  dialogOpen++;
  let gone = false;
  const tidy = () => { if (gone) return; gone = true; dialog.remove(); dialogOpen = Math.max(0, dialogOpen - 1); };
  dialog.addEventListener("close", tidy);              // Escape, the Close button, or the browser closing it: always the same tidy-up
  const close = () => { if (dialog.open) dialog.close(); else tidy(); };
  document.body.appendChild(dialog);
  return { dialog, close };
}

const when = (s) => (s ? `${fmtTime(s)} (${timeAgo(s)})` : "");

function runLine(r, { admin, onChanged }) {
  const tone = r.state === "failed" ? "bad" : r.state === "ok" ? "ok" : OPEN.has(r.state) ? "warn" : "";
  const head = h("span", {}, h("strong", {}, MODES[r.mode] || r.mode), " · ", h("span", { class: tone }, STATES[r.state] || r.state),
    r.state === "scheduled" && r.not_before ? ` · from ${fmtTime(r.not_before)}${r.window_name ? ` (${r.window_name})` : ""}` : "",
    " · ", h("span", { title: `Asked by ${r.requested_by || "?"} ${when(r.created)}${r.reason ? `: ${r.reason}` : ""}` }, timeAgo(r.finished || r.started || r.created)),
    r.snapshot_name && r.snapshot_state ? h("span", { class: "hint", title: `Snapshot ${r.snapshot_name}` }, ` · snapshot ${({ taken: "kept", removed: "removed", rolled_back: "rolled back to", failed: "failed", kept: "kept" })[r.snapshot_state] || r.snapshot_state}`) : null);
  const log = h("pre", { class: "update-log", hidden: openLogs.has(r.id) ? null : "hidden" }, (r.log || []).join("\n"));
  const buttons = [];
  const act = (label, cls, fn) => buttons.push(h("button", { class: `btn small ${cls}`, type: "button", onclick: async (e) => {
    const b = e.currentTarget; b.disabled = true;
    try { await fn(); onChanged && onChanged(); } catch (err) { toast(err.message || String(err), "error"); } finally { b.disabled = false; }
  } }, label));
  if (admin && (r.state === "scheduled" || r.state === "queued")) act("Cancel", "", () => post(`/api/updates/runs/${r.id}/cancel`, {}));
  if (admin && r.snapshot_state === "taken" && r.state !== "running") {
    act("Roll back", "danger", async () => {
      if (!window.confirm(`Put ${r.device || "this host"} back to the snapshot taken before these updates (${r.snapshot_name})? Everything written on it since then is lost.`)) return;
      try {
        await post(`/api/updates/runs/${r.id}/rollback`, {});
      } catch (err) {
        if (!isApprovalRequired(err.message)) throw err;
        if (!(await askApproval("rollback", String(r.device_id), r.device || ""))) return;
        await post(`/api/updates/runs/${r.id}/rollback`, {});
      }
      toast("Rolled back", "success");
    });
    act("Remove snapshot", "", async () => {
      if (!window.confirm(`Remove the snapshot ${r.snapshot_name}? You cannot roll back to it afterwards.`)) return;
      await post(`/api/updates/runs/${r.id}/snapshot/remove`, {});
    });
  }
  const toggle = h("button", { class: "btn small", type: "button", "aria-expanded": String(openLogs.has(r.id)), onclick: (e) => {
    log.hidden = !log.hidden; e.currentTarget.setAttribute("aria-expanded", String(!log.hidden));
    if (log.hidden) openLogs.delete(r.id); else openLogs.add(r.id);
  } }, "Log");
  return h("li", { class: "update-run", "data-run": r.id }, h("div", {}, head), r.result ? h("div", { class: "hint" }, r.result) : null,
    h("div", { class: "btn-row" }, toggle, ...buttons), log);
}

// The part of a host's Updates card that installs. Returns null when installing from Netlens is off and the host never had a run.
export async function installPanel(device, { onChanged = null } = {}) {
  let view;
  try { view = await get(`/api/updates/${device.id}/install`); } catch { return null; }
  if (!view.enabled && !(view.runs || []).length) return null;
  const admin = isAdmin();
  const box = h("div", { class: "update-install" });
  let timer = null;
  const refresh = async () => {
    try { view = await get(`/api/updates/${device.id}/install`); } catch { return; }
    draw();
    onChanged && onChanged();
  };
  const draw = () => {
    clear(box);
    box.append(h("h3", {}, "Install from Netlens"));
    if (view.enabled && admin) {
      const row = h("div", { class: "btn-row" });
      if (view.proxmox) {
        row.append(h("button", { class: "btn", type: "button", disabled: "disabled", title: view.proxmox.charAt(0).toUpperCase() + view.proxmox.slice(1) }, "Install updates…"));
        if (view.login) row.append(h("button", { class: "btn", type: "button", title: "Remove the update login: this host is updated in the Proxmox web interface", onclick: () => setupDialog(device, view, refresh) }, "Update login…"));
      } else if (view.login) {
        row.append(h("button", { class: "btn primary", type: "button", onclick: () => installDialog(device, view, refresh) }, "Install updates…"));
        row.append(h("button", { class: "btn", type: "button", title: `The update login (account netlens-upd, script version ${view.login.version || "?"}) was set up ${timeAgo(view.login.since)}${view.login.by ? ` by ${view.login.by}` : ""}${view.login_outdated ? ". A newer version of its script is available: choose Update" : ""}`,
          onclick: () => setupDialog(device, view, refresh) }, "Update login…"));
      } else {
        row.append(h("button", { class: "btn", type: "button", disabled: view.can_set_up ? null : "disabled",
          title: view.can_set_up ? "Puts a separate locked-down account on the host that can install updates and nothing else (needs an administrator login once, not stored)"
            : "Needs a health monitor over SSH and the locked-down probe (Linux hosts only)",
          onclick: () => setupDialog(device, view, refresh) }, "Allow installing updates…"));
      }
      box.append(row);
    }
    const runs = view.runs || [];
    if (runs.length) box.append(h("ul", { class: "update-runs" }, runs.map((r) => runLine({ ...r, device: r.device || device.name }, { admin, onChanged: refresh }))));
    clearTimeout(timer);
    if (runs.some((r) => OPEN.has(r.state) || r.rechecking)) timer = setTimeout(() => { if (box.isConnected) refresh(); }, 5000);
  };
  draw();
  return box;
}

function installDialog(device, view, done) {
  const { dialog, close } = dialogShell("Install updates");
  const name = device.name || device.hostname || device.primary_ip || `device ${device.id}`;
  const radio = (group, value, label, checked, attrs = {}) => {
    const input = h("input", { type: "radio", name: group, value, checked: checked ? "checked" : null, ...attrs });
    return [input, h("label", { class: "check-row", title: attrs.title || null }, input, ` ${label}`)];
  };
  const modes = [radio("mode", "security", "Security updates only", true), radio("mode", "all", "All updates", false)];
  const reboot = h("input", { type: "checkbox" });
  const snapOk = view.snapshot && view.snapshot.possible;
  const snap = h("input", { type: "checkbox", checked: snapOk ? "checked" : null, disabled: snapOk ? null : "disabled" });
  const snapTip = snapOk ? `Through ${view.snapshot.plugin}: the disks of ${view.snapshot.guest} as they are now, so you can roll back. Kept for a few days when the update goes well.`
    : view.snapshot && view.snapshot.switched_off ? "Snapshots before updates are switched off (Settings → Updates)" : `No snapshot possible: ${(view.snapshot && view.snapshot.why_not) || "unknown"}`;
  const win = view.window;
  const whens = [radio("when", "now", "Now", true),
    radio("when", "window", win ? `In the maintenance window "${win.name}" (${fmtTime(win.starts)})` : "In the next maintenance window", false,
      win ? {} : { disabled: "disabled", title: "No maintenance window covers this host (Monitoring → Maintenance)" })];
  const reason = h("input", { type: "text", maxlength: "300", autocomplete: "off", placeholder: "for example: monthly patching, INC-1234", "aria-label": "Reason" });
  const error = h("p", { class: "error", hidden: "hidden" });
  const go = h("button", { class: "btn primary", type: "submit" }, "Install");
  const form = h("form", { method: "dialog" },
    h("h2", {}, `Install updates on ${name}`),
    h("fieldset", {}, h("legend", {}, "What"), ...modes.map(([, l]) => l)),
    h("fieldset", {}, h("legend", {}, "When"), ...whens.map(([, l]) => l)),
    h("label", { class: "check-row", title: snapTip }, snap, " Take a snapshot first"),
    h("label", { class: "check-row", title: "Only when the update needs it (a new kernel, for example). Otherwise the Updates page keeps saying a restart is needed." }, reboot, " Restart the host when needed"),
    h("div", { class: "field" }, h("label", {}, "Reason"), reason),
    error,
    h("div", { class: "btn-row" }, go, h("button", { class: "btn", type: "button", onclick: close }, "Cancel")));
  const send = () => post(`/api/updates/${device.id}/install`, {
    mode: modes.find(([i]) => i.checked)[0].value, when: whens.find(([i]) => i.checked)[0].value,
    reboot: reboot.checked ? "if_needed" : "never", snapshot: snap.checked, reason: reason.value,
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    go.disabled = true; error.hidden = true;
    try {
      let run;
      try {
        run = await send();
      } catch (err) {
        if (!isApprovalRequired(err.message)) throw err;
        if (!(await askApproval("updates", String(device.id), name))) { go.disabled = false; return; }
        run = await send();
      }
      close();
      toast(run.state === "scheduled" ? `Planned for ${fmtTime(run.not_before)}` : "Installing: the card shows how it goes", "success");
      done && done();
    } catch (err) {
      error.textContent = err.message || String(err); error.hidden = false; go.disabled = false;
    }
  });
  dialog.appendChild(form);
  dialog.showModal();
}

async function setupDialog(device, view, done) {
  const { dialog, close } = dialogShell("Update login");
  const name = device.name || device.hostname || device.primary_ip || `device ${device.id}`;
  let logins = [];
  try { logins = (await get("/api/credentials")).credentials || []; } catch { logins = []; }
  const stored = h("select", { "aria-label": "Administrator login" }, h("option", { value: "" }, "Type an administrator login"),
    ...logins.map((c) => h("option", { value: c.id }, `${c.name}${c.username ? ` (${c.username})` : ""}`)));
  const user = h("input", { type: "text", autocomplete: "off", placeholder: "root or a sudo user", "aria-label": "User name" });
  const pass = h("input", { type: "password", autocomplete: "new-password", "aria-label": "Password" });
  const sudo = h("input", { type: "password", autocomplete: "new-password", placeholder: "only when it differs", "aria-label": "Password for sudo" });
  const reason = h("input", { type: "text", maxlength: "200", autocomplete: "off", "aria-label": "Reason" });
  const typed = h("div", { class: "field-row" }, h("div", { class: "field" }, h("label", {}, "User name"), user), h("div", { class: "field" }, h("label", {}, "Password"), pass),
    h("div", { class: "field" }, h("label", {}, "Password for sudo"), sudo));
  stored.addEventListener("change", () => { typed.hidden = !!stored.value; });
  const out = h("ul", { class: "step-log" });
  const error = h("p", { class: "error", hidden: "hidden" });
  const busy = (on) => dialog.querySelectorAll("button").forEach((b) => { b.disabled = on; });
  const run = async (action) => {
    if (action === "remove" && !window.confirm(`Take the update login off ${name}? Netlens can then no longer install updates there.`)) return;
    busy(true); error.hidden = true; clear(out); out.append(h("li", { class: "hint" }, "Working…"));
    try {
      const r = await post(`/api/updates/${device.id}/updater`, { action, admin_credential_id: stored.value || undefined, username: user.value, password: pass.value,
        sudo_password: sudo.value || undefined, reason: reason.value });
      clear(out);
      out.append(...(r.log || []).map((l) => h("li", {}, l)));
      if (!r.ok) { error.textContent = r.error || "It did not work"; error.hidden = false; }
      else if (action !== "check") { toast(action === "remove" ? "Update login removed" : "Update login ready", "success"); done && done(); }
    } catch (err) {
      clear(out); error.textContent = err.message || String(err); error.hidden = false;
    } finally { busy(false); }
  };
  const has = !!view.login;
  const form = h("form", { method: "dialog" },
    h("h2", {}, `Update login on ${name}`),
    h("p", { class: "hint" }, "A separate account, netlens-upd, that can install updates with the package manager and do nothing else. The read-only probe account stays read-only. The administrator login is used once and not stored."),
    logins.length ? h("div", { class: "field" }, h("label", {}, "Administrator login"), stored) : null,
    typed,
    h("div", { class: "field" }, h("label", {}, "Reason"), reason),
    out, error,
    h("div", { class: "btn-row" },
      h("button", { class: "btn primary", type: "submit" }, has ? "Update" : "Set up"),
      h("button", { class: "btn", type: "button", onclick: () => run("check") }, "Check"),
      h("button", { class: "btn", type: "button", onclick: close }, "Close"),
      has ? h("button", { class: "btn danger", type: "button", onclick: () => run("remove") }, "Remove") : null));
  form.addEventListener("submit", (e) => { e.preventDefault(); run(has ? "update" : "install"); });
  dialog.appendChild(form);
  dialog.showModal();
  setTimeout(() => (logins.length ? stored : user).focus(), 0);
}
