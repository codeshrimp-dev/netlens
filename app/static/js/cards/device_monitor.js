import { canMonitor } from "../devicekinds.js";
import { get, put, post, del } from "../api.js";
import { h, clear, toast, timeAgo } from "../util.js";
import { monitorSetupForm, INTERVALS, NAMES } from "./monitor_setup.js";

let formOpen = false;
// While the set-up form is open the device page must not refresh itself, or what was typed would vanish
export function isMonitorFormOpen() {
  return formOpen || !!(shownCard && shownCard.querySelector("details.limits-box[open]"));          // an opened list or limits box counts too, also before anything is typed
}
let shownCard = null;

// Health monitoring of one device: how it is read (SNMP or SSH), what it answers, and the form to set it up.
export async function buildDeviceMonitorCard(device, { onChange = null } = {}) {
  formOpen = false;
  const card = h("div", { class: "card admin-only monitor-card" });
  shownCard = card;
  let info = null;

  async function load() {
    info = await get(`/api/devices/${device.id}/monitor`);
    draw();
  }

  function groupsText(groups) {
    const titles = info.groups || {};
    return groups.map((g) => titles[g] || g).join(", ");
  }

  function draw() {
    formOpen = false;
    clear(card);
    card.appendChild(h("h2", {}, "Health monitoring"));
    const m = info.monitor;
    if (!m) {
      card.append(
        h("p", { class: "hint" }, "Read this device's processor, memory, disks, network traffic, temperature and UPS battery now and then, draw graphs and warn when something runs out. Nothing is installed on the device: Netlens asks over SNMP (switches, NAS, printers, UPS, Windows with the SNMP service) or SSH (Linux)."),
        h("button", { class: "btn primary", type: "button", onclick: () => showForm(null) }, "Set up health monitoring"));
      return;
    }
    const status = h("div", { class: "kv" }, h("span", { class: "kv-label" }, "Status"),
      m.last_ok === null ? h("span", { class: "hint" }, "waiting for the first reading")
        : m.last_ok ? h("span", {}, `Reading works (${timeAgo(m.last_ts)})`) : h("span", { class: "error" }, m.last_error || "The last reading failed"));
    if (m.method === "plugin") {         // a router plugin reports this device's health with every sync: nothing to read or edit here, only the limits
      card.append(
        h("div", { class: "kv" }, h("span", { class: "kv-label" }, "Status"), h("span", {}, m.last_ts ? `Reported by the ${m.source || "router"} plugin ${timeAgo(m.last_ts)}` : "Waiting for the plugin's next sync")),
        h("div", { class: "kv" }, h("span", { class: "kv-label" }, "Warnings"), h("span", {}, m.alerts ? "on (limits are in Monitoring → Health)" : "off")),
        h("p", { class: "hint" }, "The router tells Netlens its processor, memory, temperature and uptime when the plugin syncs, so there is nothing to set up. Set up SNMP or SSH instead to read more, more often."));
      card.append(limitsBox(), h("div", { class: "form-actions" }, h("button", { class: "btn", type: "button", onclick: () => showForm(null) }, "Use SNMP or SSH instead")));
      return;
    }
    card.append(
      status,
      h("div", { class: "kv" }, h("span", { class: "kv-label" }, "How"), h("span", {}, `${m.method.toUpperCase()} to ${m.address}:${m.port}, ${INTERVALS.find(([s]) => s === m.interval_s)?.[1] || `every ${m.interval_s} seconds`}`)),
      h("div", { class: "kv" }, h("span", { class: "kv-label" }, "Reads"), h("span", {}, m.groups.length ? groupsText(m.groups) : "not known yet")),
      h("div", { class: "kv" }, h("span", { class: "kv-label" }, "Warnings"), h("span", {}, m.alerts ? "on (limits are in Monitoring → Health)" : "off")),
      ...[m.secret_unreadable ? h("p", { class: "error" }, "The stored login cannot be read (the encryption key is missing). Edit it and enter the login again.") : null].filter(Boolean));
    const bad = (info.state || []).filter((s) => s.level !== "ok");
    for (const s of bad) card.appendChild(h("p", { class: s.level === "critical" ? "error" : "hint" }, `${s.level === "critical" ? "Critical" : "Warning"}: ${NAMES[s.metric] || s.metric}${s.label ? ` (${s.label})` : ""} is ${Math.round(s.value * 10) / 10}`));
    const run = h("button", { class: "btn", type: "button" }, "Read now");
    run.addEventListener("click", async () => {
      run.disabled = true;
      try {
        const r = await post(`/api/devices/${device.id}/monitor/run`, {});
        toast(r.ok ? `Read ${r.points} values` : r.error, r.ok ? "success" : "error");
      } catch (err) {
        toast(err.message || "Could not read", "error");
      }
      await load();
    });
    const remove = h("button", { class: "btn danger", type: "button" }, "Remove");
    remove.addEventListener("click", async () => {
      if (!window.confirm("Stop reading this device's health? The graphs already recorded stay.")) return;
      try { await del(`/api/devices/${device.id}/monitor`); toast("Health monitoring removed", "success"); } catch (err) { toast(err.message || "Could not remove", "error"); }
      await load();
    });
    card.append(limitsBox(), h("div", { class: "form-actions" }, run, h("button", { class: "btn", type: "button", onclick: () => showForm(m) }, "Edit"), remove));
  }

  // The limits of this device alone: empty boxes follow the general limits (Monitoring -> Health)
  const LIMIT_ROWS = [["cpu_pct", "Processor busy (%)"], ["mem_pct", "Memory in use (%)"], ["disk_pct", "Disk full (%)"], ["temp_c", "Temperature (°C)"],
    ["supply_pct", "Supply left (%)"], ["battery_pct", "UPS battery (%)"], ["if_util_pct", "Port busy (%)"], ["if_err_ps", "Port errors (per second)"]];
  function limitsBox() {
    const box = h("details", { class: "limits-box" }, h("summary", {}, "Limits for this device"));
    box.addEventListener("toggle", async () => {
      if (!box.open || box.dataset.ready) return;
      box.dataset.ready = "1";
      let data;
      try {
        data = await get(`/api/devices/${device.id}/limits`);
      } catch (err) {
        box.appendChild(h("p", { class: "error" }, "The limits could not be loaded"));
        return;
      }
      const table = h("div", { class: "limits-table" }, h("span", { class: "limits-head" }, ""), h("span", { class: "limits-head" }, "Warn at"), h("span", { class: "limits-head" }, "Critical at"));
      const inputs = {};
      for (const [metric, title] of LIMIT_ROWS) {
        const mine = data.overrides[metric] || {};
        const base = data.general[metric] || {};
        const warn = h("input", { type: "number", step: "any", placeholder: base.warn == null ? "" : String(base.warn), value: mine.warn == null ? "" : String(mine.warn) });
        const crit = h("input", { type: "number", step: "any", placeholder: base.crit == null ? "" : String(base.crit), value: mine.crit == null ? "" : String(mine.crit) });
        inputs[metric] = { warn, crit };
        table.append(h("span", {}, title), warn, crit);
      }
      // the link rule: alert when a link of this host goes down (a cable out of a bond), for all or some interfaces
      const mineLink = data.overrides.if_up || {};
      const linkMode = h("select", { "aria-label": "Alert when a link goes down" },
        h("option", { value: "" }, `As in the general limits (${(data.general.if_up || {}).enabled ? "on" : "off"})`), h("option", { value: "on" }, "Alert"), h("option", { value: "off" }, "Do not alert"));
      linkMode.value = typeof mineLink.enabled === "boolean" ? (mineLink.enabled ? "on" : "off") : "";
      const linkOnly = h("input", { type: "text", maxlength: "400", placeholder: ((data.general.if_up || {}).only || []).join(", ") || "all interfaces", value: (mineLink.only || []).join(", "), "aria-label": "Interfaces to watch" });
      const save = h("button", { class: "btn primary", type: "button" }, "Save");
      save.addEventListener("click", async () => {
        const rules = {};
        for (const [metric, f] of Object.entries(inputs)) {
          const item = {};
          if (f.warn.value !== "") item.warn = Number(f.warn.value);
          if (f.crit.value !== "") item.crit = Number(f.crit.value);
          if (Object.keys(item).length) rules[metric] = item;
        }
        const link = {};
        if (linkMode.value) link.enabled = linkMode.value === "on";
        const only = linkOnly.value.split(",").map((x) => x.trim()).filter(Boolean);
        if (only.length) link.only = only;
        if (Object.keys(link).length) rules.if_up = link;
        try {
          await put(`/api/devices/${device.id}/limits`, { rules });
          toast(Object.keys(rules).length ? "Limits for this device saved" : "This device follows the general limits", "success");
          if (onChange) onChange();
        } catch (err) {
          toast(err.message || "Could not save the limits", "error");
        }
      });
      box.append(h("p", { class: "hint" }, "Leave a box empty to use the general limit shown in grey. Changes apply to the warnings and to the lines in the graphs."), table,
        h("div", { class: "edit-grid" }, h("label", {}, "Alert when a link goes down", linkMode), h("label", {}, "Interfaces to watch (separated by commas)", linkOnly)),
        h("p", { class: "hint" }, "For a host with a bond: name the interfaces of its network cards (for example eno1, eno2). The link of each is read from the host itself."), h("div", { class: "form-actions" }, save));
    });
    return box;
  }

  // the same set-up form as Settings → Hosts, for this one host
  async function showForm(m) {
    formOpen = true;
    clear(card);
    card.appendChild(h("h2", {}, "Health monitoring"));
    const [hostsRes, credRes] = await Promise.all([get("/api/hosts").catch(() => null), get("/api/credentials").catch(() => null)]);
    const entry = (hostsRes && hostsRes.hosts.find((x) => x.id === device.id)) || { id: device.id, name: device.name, ip: device.primary_ip, monitor: null, probes: {}, can_monitor: null };
    card.appendChild(monitorSetupForm({
      hosts: [entry], monitor: m, device, logins: credRes ? credRes.credentials : [],
      onCancel: () => draw(),
      onDone: async (results) => {
        if (!results.every((r) => r.ok)) return;            // keep the form and what went wrong on screen
        formOpen = false;
        if (onChange) onChange();      // redraw the page so the graphs appear straight away
        else await load();
      },
    }));
  }

  await load();
  if (!info.monitor && !canMonitor(device)) return null;          // a phone or TV with nothing set up: no card
  return card;
}
