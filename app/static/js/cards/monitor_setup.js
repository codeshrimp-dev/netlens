import { fmtBytes } from "../charts.js";
import { post } from "../api.js";
import { field } from "../ui.js";
import { WINRM_HTTPS_SCRIPT } from "./winrm_https.js";
import { h, clear, toast } from "../util.js";
import { reasonFor } from "../reason.js";

// The one set-up form for health monitoring and the probes: the device page uses it for one host, Settings → Hosts for the hosts that are ticked.
// Both send it to POST /api/hosts/apply, so a host is set up the same way wherever it is done.

const PORTS = { snmp: "161", ssh: "22", winrm: "5986" };
export const INTERVALS = [[30, "every 30 seconds"], [60, "every minute"], [120, "every 2 minutes"], [300, "every 5 minutes"], [600, "every 10 minutes"], [1800, "every 30 minutes"]];
export const NAMES = {
  cpu_pct: "Processor", load1: "Load", mem_pct: "Memory in use", swap_pct: "Swap in use", disk_pct: "Disk used", disk_free_b: "Disk free", net_rx_bps: "Received",
  net_tx_bps: "Sent", temp_c: "Temperature", fan_rpm: "Fan speed", voltage_v: "Voltage", sensor_fault: "Fan or power supply", uptime_s: "Running for", supply_pct: "Supply", battery_pct: "UPS battery", ups_load_pct: "UPS load", battery_minutes: "UPS runtime", on_battery: "On battery power", storage_status: "Storage", service_stopped: "Stopped service",
};
export const fmtValue = (v) => {
  const n = v.value;
  if (v.unit === "%") return `${n.toFixed(n >= 100 ? 0 : 1)}%`;
  if (v.unit === "s") return n >= 86400 ? `${(n / 86400).toFixed(1)} days` : `${Math.round(n / 3600)} h`;
  if (v.unit === "B") return `${fmtBytes(n)} free`;
  if (v.unit === "bps") return n >= 1e6 ? `${(n / 1e6).toFixed(1)} Mbit/s` : `${(n / 1e3).toFixed(0)} kbit/s`;
  if (v.unit === "state") return n >= 1 ? "yes" : "no";
  return `${Math.round(n * 10) / 10}${v.unit ? ` ${v.unit}` : ""}`;
};

const hasProbe = (x) => !!(x.probes && (x.probes.enabled || x.probes.installed_version));

// The levels that make sense for these hosts: probes can only be updated or taken off where there are some.
function levels(hosts) {
  const out = [["basic", "Health monitoring", false], ["probes", "Health monitoring and probes", true]];
  if (hosts.some((x) => x.probes && x.probes.update_available)) out.push(["update", "Update the probe script", true]);
  if (hosts.some(hasProbe)) out.push(["unprobe", "Take the probes off, keep health monitoring", true]);
  if (hosts.some((x) => x.monitor || hasProbe(x))) out.push(["remove", "Remove health monitoring and probes", true]);
  return out;
}

/**
 * hosts:   entries of GET /api/hosts (one for the device page, the ticked ones in Settings → Hosts)
 * monitor: the current monitor of a single host (GET /api/devices/{id}/monitor), or null
 * device:  the device (single host only; its open ports pick the method)
 * logins:  GET /api/credentials → credentials
 * state:   an object that keeps what was typed while the page around the form redraws (Settings → Hosts redraws on every tick)
 */
export function monitorSetupForm({ hosts, monitor = null, device = null, logins = [], state = {}, onDone = null, onCancel = null, onBusy = null }) {
  const single = hosts.length === 1 && !!device;
  const m = monitor && ["snmp", "ssh", "winrm"].includes(monitor.method) ? monitor : null;
  const someMonitored = hosts.some((x) => x.monitor);
  const touched = state.touched || (state.touched = new Set());          // with several hosts only what was changed is sent: each host keeps its own interval and the like

  // an input whose value lives in `state`, so that a redraw keeps it
  function keep(el, key, initial) {
    const prop = el.type === "checkbox" ? "checked" : "value";
    if (state[key] === undefined) state[key] = initial;
    el[prop] = state[key];
    el.addEventListener(el.tagName === "SELECT" || el.type === "checkbox" ? "change" : "input", () => { state[key] = el[prop]; touched.add(key); });
    return el;
  }
  const sel = (key, initial, options, attrs = {}) => keep(h("select", attrs, options.map(([v, t]) => h("option", { value: v }, t))), key, initial);
  const txt = (key, initial, attrs = {}) => keep(h("input", { type: "text", autocomplete: "off", ...attrs }), key, initial);
  const pwd = (key, placeholder) => keep(h("input", { type: "password", autocomplete: "new-password", placeholder }), key, "");
  const kept = (flag) => (flag ? "(kept, type to change)" : someMonitored && !single ? "(unchanged if left empty)" : "");

  const lv = levels(hosts);
  if (!lv.some(([v]) => v === state.level)) state.level = single && hosts[0] && hasProbe(hosts[0]) ? "probes" : "basic";
  const level = sel("level", state.level, lv.map(([v, t]) => [v, t]));

  const hasPort = (n) => ((device && device.ports) || []).some((p) => p.port === n && (!p.state || p.state.startsWith("open")));
  const guess = m ? m.method : !single ? "" : hasPort(5986) || hasPort(5985) ? "winrm" : hasPort(22) ? "ssh" : hosts[0] && hosts[0].can_monitor ? hosts[0].can_monitor : "snmp";
  const method = sel("method", guess, [...(single ? [] : [["", "Automatic (SSH or WinRM, from the open ports)"]]),
    ["snmp", "SNMP (switch, NAS, printer, UPS, Windows ...)"], ["ssh", "SSH (Linux, or Windows with OpenSSH)"], ["winrm", "WinRM (Windows, built in)"]]);

  // the login: a stored one (Settings → Credentials) or typed in this form (kept encrypted with the monitor)
  const usable = logins.filter((c) => !(c.pam && c.pam.reason_required));
  const stored = sel("credential", m && m.credential_id ? m.credential_id : "", [["", "Type a login"], ...usable.map((c) => [c.id, `${c.name}${c.username ? ` (${c.username})` : ""}`])]);
  const username = txt("username", m && m.method === "ssh" && m.username ? m.username : "");
  const password = pwd("password", kept(m && m.method === "ssh" && m.has_password));
  const key = keep(h("textarea", { rows: "3", spellcheck: "false", placeholder: m && m.has_private_key ? "(kept, paste to change)" : "-----BEGIN OPENSSH PRIVATE KEY-----" }), "private_key", "");
  const wUser = txt("w_username", m && m.method === "winrm" && m.username ? m.username : "");
  const wPass = pwd("w_password", kept(m && m.method === "winrm" && m.has_password));
  const version = sel("version", m && m.version ? m.version : "2c", [["2c", "2c (normal)"], ["3", "3 (user name and passwords, more secure)"], ["1", "1 (old devices)"]]);
  const community = pwd("community", m && m.has_community ? "(kept, type to change)" : someMonitored && !single ? "(unchanged if left empty)" : "public");
  const v3user = txt("v3_username", m && m.version === "3" && m.username ? m.username : "");
  const authProto = sel("auth_proto", m && m.auth_proto ? m.auth_proto : "SHA", [["", "none"], ...["SHA", "SHA256", "SHA512", "MD5"].map((p) => [p, p])]);
  const authPw = pwd("auth_password", m && m.has_auth_password ? "(kept, type to change)" : "at least 8 characters");
  const privProto = sel("priv_proto", m && m.priv_proto ? m.priv_proto : "AES", [["", "none (not encrypted)"], ["AES", "AES"], ["DES", "DES (old devices)"]]);
  const privPw = pwd("priv_password", m && m.has_priv_password ? "(kept, type to change)" : "at least 8 characters");

  // more options: sensible defaults, rarely changed
  const address = txt("address", m ? m.address : (device && device.primary_ip) || (hosts[0] && hosts[0].ip) || "");
  const port = keep(h("input", { type: "number", min: "1", max: "65535" }), "port", m ? String(m.port) : "");
  const interval = sel("interval_s", String(m ? m.interval_s : 60), INTERVALS.map(([s, t]) => [String(s), t]));
  const alerts = keep(h("input", { type: "checkbox" }), "alerts", m ? m.alerts : true);
  const arpMode = sel("arp_mode", (m && m.arp_mode) || "auto", [["auto", "Automatic (routers and switches)"], ["on", "Always"], ["off", "Never"]]);
  const platform = sel("platform", (m && m.platform) || "auto", [["auto", "Detect automatically"], ["linux", "Linux / Unix"], ["windows", "Windows"]]);
  const wAuth = sel("auth", (m && m.auth) || "ntlm", [["ntlm", "NTLM (local and domain users)"], ["basic", "Basic (only when you turned it on in WinRM)"]]);
  const wVerify = keep(h("input", { type: "checkbox" }), "verify_tls", !!(m && m.verify_tls));

  // the administrator login that puts the probe on the host (or takes it off): used once, never stored
  const adm = sel("admin_credential", "", [["", "Type an administrator login"], ...logins.map((c) => [c.id, `${c.name}${c.username ? ` (${c.username})` : ""}`])]);
  const aUser = txt("admin_username", "", { placeholder: "administrator account" });
  const aPass = keep(h("input", { type: "password", autocomplete: "new-password", placeholder: "password (also used for sudo)" }), "admin_password", "");
  const sshd = keep(h("input", { type: "checkbox" }), "enable_sshd", false);

  const storedBox = field("Login", stored, "A login from Settings → Credentials: change it there once and every host that uses it follows. Or type one here.");
  const sshTitle = h("h4", {}, "SSH (Linux)");
  const winTitle = h("h4", {}, "WinRM (Windows)");
  const sshBox = h("div", {}, sshTitle, field("User name", username, "An ordinary account is enough; nothing is changed on the host."), field("Password", password), field("Private key (instead of a password)", key));
  const winBox = h("div", {}, winTitle, field("User name", wUser, "A Windows account in Remote Management Users and Performance Monitor Users (a domain user is DOMAIN\\name). It only reads."), field("Password", wPass));
  const communityField = field("Community", community, "The read community set on the device. Read-only access is all that is needed.");
  const v3Box = h("div", {}, field("SNMPv3 user name", v3user), field("Authentication", authProto), field("Authentication password", authPw), field("Encryption", privProto), field("Encryption password", privPw));
  const snmpBox = h("div", {}, field("SNMP version", version), communityField, v3Box);
  const loginBox = h("div", {}, storedBox, snmpBox, sshBox, winBox);

  const arpField = field("MAC addresses from its ARP table", arpMode, "A router or layer-3 switch knows the MAC address of every host on its networks. Netlens reads that table now and then and gives scanned hosts behind the router their MAC address." + (m && m.arp_entries ? ` It knows ${m.arp_entries} addresses now.` : ""));
  const platformField = field("System", platform, "Windows over SSH needs the OpenSSH server and a user that may read performance data.");
  const winMore = h("div", {}, field("Login method", wAuth), h("label", { class: "check-row" }, wVerify, " Verify the TLS certificate (leave off for the self-signed one WinRM makes)"),
    h("details", {}, h("summary", {}, "How to switch WinRM over HTTPS on"), h("pre", { class: "remote-code" }, WINRM_HTTPS_SCRIPT)));
  const more = h("details", { class: "limits-box" }, h("summary", {}, "More options"),
    single ? field("Address", address, "Where to ask: the device's address, unless it has a separate management address.") : null,
    field("Port", port, "Leave empty for the usual one. 5985 (WinRM over plain http) only works when allowed under Settings → Hosts: it sends the password unencrypted."),
    field("How often", interval), h("label", { class: "check-row" }, alerts, " Warn when a value gets too high or too low (limits under Monitoring → Health)"),
    arpField, platformField, winMore);
  more.open = !!state.more_open;
  more.addEventListener("toggle", () => { state.more_open = more.open; });
  const monitorBox = h("div", {}, field("How to ask", method), loginBox, more);

  const adminBox = h("div", {}, field("Administrator login for the host (used once)", adm, "Only used to put the probe on the host or take it off. A typed login is never stored or logged; a stored one is used for this run and the use is logged."),
    h("div", { class: "field" }, aUser, aPass),
    h("div", { class: "field" }, h("label", { class: "check-row" }, sshd, " Windows: also install the OpenSSH server if it is missing")));

  const vis = (el, on) => { el.style.display = on ? "" : "none"; };       // .field sets display, which beats the hidden attribute
  const show = () => {
    const lvl = level.value;
    const monitoring = lvl === "basic" || lvl === "probes";
    const meth = method.value;
    const typed = stored.value === "";
    vis(monitorBox, monitoring);
    vis(adminBox, lv.find(([v]) => v === lvl)[2]);
    vis(aUser.closest(".field"), !adm.value);
    vis(storedBox, meth !== "snmp");
    vis(snmpBox, meth === "snmp");
    // automatic: SSH or WinRM, so both typed logins may be needed (each host uses the one that fits)
    vis(sshBox, typed && (meth === "ssh" || meth === ""));
    vis(winBox, typed && (meth === "winrm" || meth === ""));
    vis(sshTitle, meth === "");                  // automatic: one login for the SSH hosts and one for the Windows hosts
    vis(winTitle, meth === "");
    vis(communityField, version.value !== "3");
    vis(v3Box, version.value === "3");
    port.placeholder = PORTS[meth] || "";
    vis(arpField, meth === "snmp");
    vis(platformField, meth === "ssh" || meth === "");
    vis(winMore, meth === "winrm" || meth === "");
  };
  for (const el of [level, method, stored, version, adm]) el.addEventListener("change", show);

  // what goes to the server as `monitor`: only the fields of the chosen method; with several hosts only what was changed (and the login)
  function monitorBody(meth) {
    const out = {};
    const put = (k, v, always = false) => { if (single || always || touched.has(k)) out[k] = v; };
    if (meth) out.method = meth;
    if (single) out.address = address.value.trim();
    if (port.value) put("port", Number(port.value));
    put("interval_s", Number(interval.value));
    put("alerts", alerts.checked);
    if (meth === "snmp") {
      out.version = version.value;
      put("arp_mode", arpMode.value);
      if (version.value === "3") {
        out.username = v3user.value.trim();
        out.auth_proto = authProto.value;
        out.priv_proto = authProto.value ? privProto.value : "";
        if (authPw.value) out.auth_password = authPw.value;
        if (privPw.value) out.priv_password = privPw.value;
      } else if (community.value) out.community = community.value;
      return out;
    }
    const typed = stored.value === "";
    if (meth === "ssh" || meth === "") put("platform", platform.value);
    if (meth === "winrm" || meth === "") { put("auth", wAuth.value); put("verify_tls", wVerify.checked); }
    if (typed && meth === "ssh") {
      if (username.value.trim()) out.username = username.value.trim();
      if (password.value) out.password = password.value;
      if (key.value.trim()) out.private_key = key.value.trim();
    }
    if (typed && meth === "winrm") {
      if (wUser.value.trim()) out.username = wUser.value.trim();
      if (wPass.value) out.password = wPass.value;
    }
    return out;
  }
  // automatic picks SSH or WinRM per host: the matching typed login goes with each
  const methodOf = (x) => method.value || (x.monitor && !x.monitor.other ? x.monitor.method : x.can_monitor) || "";

  const result = h("div", { class: "monitor-result" });
  const test = h("button", { class: "btn", type: "button" }, "Test");
  test.addEventListener("click", async () => {
    test.disabled = true;
    clear(result);
    const sample = hosts.slice(0, 10);
    for (const x of sample) {
      const meth = methodOf(x);
      const body = monitorBody(meth);
      if (meth !== "snmp" && stored.value) body.credential_id = stored.value;
      else if (meth !== "snmp" && body.username) body.credential_id = "";          // a typed login replaces a stored one
      const line = h("div", { class: "field" }, h("strong", {}, single ? "" : `${x.name}: `), h("span", { class: "hint" }, "reading…"));
      result.appendChild(line);
      if (!meth) { line.lastChild.replaceWith(h("span", { class: "error" }, "neither SSH nor WinRM was seen on this host: choose how to ask")); continue; }
      try {
        const r = await post(`/api/devices/${x.id}/monitor/test`, body);
        if (!r.ok) { line.lastChild.replaceWith(h("span", { class: "error" }, r.error)); continue; }
        line.lastChild.replaceWith(h("span", {}, `It works. Found: ${r.found_titles.join(", ")}.`));
        if (single) {
          if (r.new_host_key) result.appendChild(h("p", { class: "hint" }, `The host key (${r.fingerprint}) will be remembered the first time it is read, like for the web terminal.`));
          const list = h("div", { class: "monitor-values" });
          for (const v of r.values.slice(0, 18)) list.appendChild(h("div", { class: "kv" }, h("span", { class: "kv-label" }, `${NAMES[v.metric] || v.metric}${v.label ? ` · ${v.label}` : ""}`), h("span", {}, fmtValue(v))));
          result.appendChild(list);
        }
      } catch (err) {
        line.lastChild.replaceWith(h("span", { class: "error" }, err.message || "The test failed"));
      }
    }
    if (hosts.length > sample.length) result.appendChild(h("p", { class: "hint" }, `Tested the first ${sample.length} of ${hosts.length} hosts.`));
    test.disabled = false;
  });

  const apply = h("button", { class: "btn primary", type: "button" }, single ? "Save" : `Apply to ${hosts.length} host${hosts.length === 1 ? "" : "s"}`);
  apply.disabled = hosts.length === 0;
  apply.addEventListener("click", async () => {
    const lvl = level.value;
    if (lvl === "remove" && !window.confirm(single ? "Remove the probes and the health monitoring of this host? The graphs already recorded stay." : `Remove the probes and the health monitoring of ${hosts.length} hosts?`)) return;
    const reason = lv.find(([v]) => v === lvl)[2] ? await reasonFor(adm.value) : "";
    if (reason === null) return;
    const monitoring = lvl === "basic" || lvl === "probes";
    // with automatic and a typed login, each host gets the login of its own method: one request per method
    const groups = new Map();
    for (const x of hosts) {
      const meth = monitoring ? methodOf(x) : "";
      if (!groups.has(meth)) groups.set(meth, []);
      groups.get(meth).push(x.id);
    }
    if (!monitoring || method.value) { groups.clear(); groups.set(method.value, hosts.map((x) => x.id)); }
    apply.disabled = true; test.disabled = true;
    const label = apply.textContent;
    apply.textContent = "Working… (up to a minute per host)";
    if (onBusy) onBusy(true);
    clear(result);
    const results = [];
    try {
      const answers = await Promise.all([...groups].map(([meth, ids]) => {
        const body = { device_ids: ids, level: lvl, credential_id: monitoring && meth !== "snmp" ? stored.value : "", admin_credential_id: adm.value, admin_username: aUser.value, admin_password: aPass.value, enable_sshd: sshd.checked, reason };
        if (monitoring) body.monitor = monitorBody(meth);
        return post("/api/hosts/apply", body);
      }));
      for (const res of answers) results.push(...res.results);
      aPass.value = ""; state.admin_password = "";
      for (const k of ["password", "w_password", "community", "auth_password", "priv_password", "private_key"]) state[k] = "";
      const failed = results.filter((r) => !r.ok);
      toast(failed.length ? `${results.length - failed.length} done, ${failed.length} failed` : single ? "Saved" : `${results.length} host${results.length === 1 ? "" : "s"} done`, failed.length ? "error" : "success");
      for (const r of results) {
        result.appendChild(h("div", { class: "field" }, h("strong", { class: r.ok ? "" : "error" }, single ? (r.ok ? "Done" : "Failed") : `${r.name}: ${r.ok ? "done" : "failed"}`),
          r.error ? h("p", { class: "error" }, r.error) : null, h("ul", { class: "plain hint" }, r.steps.map((t) => h("li", {}, t)))));
      }
      if (onDone) onDone(results);
    } catch (err) {
      toast(err.message || "Could not apply", "error");
    } finally {
      apply.textContent = label; apply.disabled = false; test.disabled = false;
      if (onBusy) onBusy(false);
    }
  });
  const testShown = () => { test.style.display = level.value === "basic" || level.value === "probes" ? "" : "none"; };
  level.addEventListener("change", testShown);
  testShown();

  show();
  return h("form", { class: "edit-form monitor-setup", onsubmit: (e) => e.preventDefault() },
    field("What it gets", level), monitorBox, adminBox,
    h("div", { class: "form-actions" }, test, apply, onCancel ? h("button", { class: "btn", type: "button", onclick: onCancel }, "Cancel") : null), result);
}
