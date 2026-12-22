import { get, put } from "../api.js";
import { h, toast } from "../util.js";

// When the patch status of a host needs attention (Analysis → Updates): how long security updates and restarts may wait, and the other limits.
const FIELDS = [
  ["security_days", "Security updates may wait (days)", 1, 90, "Counted from the first look that saw them. Twice as long counts as serious."],
  ["reboot_days", "A needed restart may wait (days)", 1, 90, ""],
  ["stale_days", "Package lists refreshed at least every (days)", 2, 90, "Older lists do not show new updates, so the counts say nothing."],
  ["quiet_days", "Warn when nothing was installed for (days)", 7, 365, "Only while updates are waiting."],
  ["eol_warn_days", "Warn before an operating system's end of life (days)", 0, 365, ""],
];

export async function buildUpdatesSettingsCard() {
  const [doc, runs] = await Promise.all([get("/api/updates"), get("/api/updates/runs")]);
  const inst = runs.settings;
  const card = h("div", { class: "card" });
  card.appendChild(h("h2", {}, "Updates"));
  card.appendChild(h("p", { class: "hint" }, "When a host's updates show under Needs attention and on the Updates page, and whether Netlens may install them."));
  const form = h("form", { class: "edit-form" });
  const inputs = {};
  const limits = h("fieldset", {}, h("legend", {}, "Limits"));
  for (const [key, label, min, max, tip] of FIELDS) {
    inputs[key] = h("input", { type: "number", name: key, min: String(min), max: String(max), step: "1", value: String(doc.settings[key]) });
    limits.append(h("div", { class: "field" }, h("label", { title: tip }, label), inputs[key]));
  }
  // installing from Netlens: off until an administrator turns it on; a business that leaves patching to its own tools keeps it off
  const on = h("input", { type: "checkbox", name: "install_enabled", checked: inst.enabled ? "checked" : null });
  const snaps = h("input", { type: "checkbox", name: "install_snapshots", checked: inst.snapshots ? "checked" : null });
  const keep = h("input", { type: "number", name: "install_keep_days", min: "1", max: "30", step: "1", value: String(inst.keep_days) });
  const atOnce = h("input", { type: "number", name: "install_at_once", min: "1", max: "20", step: "1", value: String(inst.at_once) });
  const stop = h("input", { type: "checkbox", name: "install_stop", checked: inst.stop_on_failure ? "checked" : null });
  const install = h("fieldset", {}, h("legend", {}, "Install updates from Netlens"),
    h("label", { class: "check-row", title: "Administrators can install security updates or all updates on Linux hosts, now or in a maintenance window. Each host needs its own locked-down update login first. Off: Netlens only reads." }, on, " Allow installing updates"),
    h("label", { class: "check-row", title: "Before it installs anything on a virtual machine, Netlens asks its hypervisor plugin for a snapshot (Proxmox VE: the token needs VM.Snapshot, and VM.Snapshot.Rollback to roll back). No snapshot, no install." }, snaps, " Take a snapshot first when the host is a virtual machine"),
    h("div", { class: "field" }, h("label", { title: "A snapshot of a run that went well is removed after this; one of a run that failed stays until you remove it." }, "Keep snapshots (days)"), keep),
    h("div", { class: "field" }, h("label", { title: "In a maintenance window the hosts are updated in the order they were planned. With 1, two servers that stand in for each other never restart together. Hosts whose turn does not come wait for the next window." }, "Hosts at the same time in a window"), atOnce),
    h("label", { class: "check-row", title: "The hosts of that window that still wait are not updated. A host that could not be reached or was not changed does not count as a failed update." }, stop, " Stop the window when an update fails"));
  form.append(limits, install);
  form.append(h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "submit" }, "Save")));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await put("/api/updates/settings", Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, Number(el.value)])));
      const wanted = { enabled: on.checked, snapshots: snaps.checked, keep_days: Number(keep.value), at_once: Number(atOnce.value), stop_on_failure: stop.checked };
      if (Object.keys(wanted).some((k) => wanted[k] !== inst[k])) Object.assign(inst, await put("/api/updates/install-settings", wanted));
      toast("Saved", "success");
    } catch (err) { toast(err.message || "Could not save", "error"); }
  });
  card.appendChild(form);
  return card;
}
