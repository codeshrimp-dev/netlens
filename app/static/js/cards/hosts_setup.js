import { get, post, put } from "../api.js";
import { WINRM_HTTPS_SCRIPT } from "./winrm_https.js";
import { h, clear, toast, timeAgo, statusDot } from "../util.js";
import { monitorSetupForm } from "./monitor_setup.js";

// Settings → Hosts: choose hosts, choose what they get, apply to all at once.
export async function buildHostsSetupCard() {
  const card = h("div", { class: "card admin-only" });
  let data = await get("/api/hosts");
  let logins = (await get("/api/credentials")).credentials;
  const chosen = new Set();
  let filter = "";
  let results = null;
  const formState = {};                 // what was typed in the set-up form survives the redraw that every tick causes

  const reach = (x) => (x.monitor && x.monitor.method ? x.monitor.method.toUpperCase() : x.can_monitor ? x.can_monitor.toUpperCase() : x.winrm_http_only ? h("span", { title: "The scan saw WinRM on the plain-http port (5985) only, and it does not look at the https port (5986). Netlens tries 5986 when you set the host up." }, "WinRM ?") : "–");
  const monText = (x) => {
    if (!x.monitor) return h("span", { class: "hint" }, "not monitored");
    if (x.monitor.other) return h("span", { class: "hint" }, `monitored over ${x.monitor.method.toUpperCase()}`);
    const state = x.monitor.ok === false ? h("span", { class: "error", title: x.monitor.error || "" }, "not working") : x.monitor.ok ? "working" : "waiting";
    return h("span", {}, state, " ", h("span", { class: "hint" }, x.monitor.via === "locked" ? " via the locked-down probe account (one-time certificates)" : `${x.monitor.method.toUpperCase()}${x.monitor.login ? (x.monitor.stored ? ` · stored login ${x.monitor.login}` : " · typed login") : ""}`));
  };
  const probeText = (x) => {
    const p = x.probes;
    if (!p.enabled && !p.installed_version) return h("span", { class: "hint" }, "off");
    return h("span", {}, p.installed_version ? `script v${p.installed_version}` : p.mode === "direct" ? "direct (no script on the host)" : "on", p.update_available ? h("span", { class: "tag unknown-tag gap-l" }, "update") : null,
      p.last ? h("span", { class: "hint" }, ` · looked ${timeAgo(p.last)}`) : null);
  };

  function draw() {
    clear(card);
    card.appendChild(h("h2", {}, "Hosts"));
    card.appendChild(h("p", { class: "hint" }, "Set up or remove the monitoring of many hosts in one go. Health monitoring reads the usual figures over SNMP, SSH or WinRM. " +
      "The probes are read-only looks for finding causes: they are put on the host with an administrator login that is used once and never stored. Nothing is changed on a host by the probes themselves."));

    const q = filter.trim().toLowerCase();
    const shown = data.hosts.filter((x) => !q || `${x.name} ${x.ip}`.toLowerCase().includes(q));
    const search = h("input", { type: "search", placeholder: "Filter hosts", value: filter });
    search.addEventListener("input", () => { filter = search.value; draw(); const s = card.querySelector('input[type="search"]'); if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); } });
    const all = h("input", { type: "checkbox", checked: shown.length > 0 && shown.every((x) => chosen.has(x.id)) });
    all.addEventListener("change", () => { for (const x of shown) (all.checked ? chosen.add(x.id) : chosen.delete(x.id)); draw(); });
    const pickOnly = (label, test) => h("button", { class: "btn linklike", type: "button", onclick: () => { chosen.clear(); for (const x of data.hosts.filter(test)) chosen.add(x.id); draw(); } }, label);
    card.appendChild(h("div", { class: "toolbar" }, search, " Select: ", pickOnly("not monitored", (x) => !x.monitor && (x.can_monitor || x.winrm_http_only)), pickOnly("monitored", (x) => x.monitor && !x.monitor.other),
      pickOnly("with an old probe", (x) => x.probes.update_available), pickOnly("none", () => false)));

    const rows = shown.map((x) => {
      const box = h("input", { type: "checkbox", checked: chosen.has(x.id) });
      box.addEventListener("change", () => { box.checked ? chosen.add(x.id) : chosen.delete(x.id); draw(); });
      const result = results && results.find((r) => r.device_id === x.id);
      return h("tr", { class: result ? (result.ok ? "" : "hl-bad") : "" }, h("td", {}, box), h("td", {}, statusDot(x.online), " ", h("a", { href: `#/device/${x.id}` }, x.name), h("div", { class: "mono hint" }, x.ip)),
        h("td", {}, reach(x)), h("td", {}, monText(x)), h("td", {}, probeText(x)),
        h("td", {}, result ? h("strong", { class: result.ok ? "" : "error", title: result.error || result.steps.join("\n") }, result.ok ? "Done" : "Failed") : null));
    });
    card.appendChild(h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, all), ["Host", "Reached over", "Health monitoring", "Probes", "Result"].map((t) => h("th", {}, t)))), h("tbody", {}, rows))));

    // security: plain http WinRM, and how to get https
    const plain = h("input", { type: "checkbox", checked: Boolean(data.settings && data.settings.allow_plain_winrm) });
    plain.addEventListener("change", async () => {
      if (plain.checked && !window.confirm("WinRM over plain http sends the Windows password across the network without encryption, and needs the Windows host to allow unencrypted Basic logins. Allow it anyway?")) { plain.checked = false; return; }
      try { const r = await put("/api/hosts/settings", { allow_plain_winrm: plain.checked }); data.settings = r.settings; toast(plain.checked ? "Plain http WinRM allowed" : "Plain http WinRM is off", plain.checked ? "info" : "success"); data = await get("/api/hosts"); draw(); }
      catch (err) { plain.checked = !plain.checked; toast(err.message || "Could not change it", "error"); }
    });
    const needsHttps = data.hosts.filter((x) => x.winrm_http_only).length;
    card.appendChild(h("details", { class: "limits-box" },
      h("summary", {}, needsHttps ? `Windows hosts: switch WinRM over HTTPS on (${needsHttps} host${needsHttps === 1 ? " has" : "s have"} only the plain http port open)` : "Windows hosts: WinRM over HTTPS"),
      h("p", { class: "hint" }, "A Windows host is monitored over WinRM with https (port 5986): the connection is encrypted. Plain http (port 5985) is switched off by default because it can only carry the Windows password unencrypted. " +
        "Run this once in PowerShell as administrator on each Windows host (or with your software distribution), then press Rescan, and the host shows up as WinRM."),
      h("pre", { class: "remote-code" }, WINRM_HTTPS_SCRIPT),
      h("div", { class: "field" }, h("label", { class: "check-row" }, plain, " Allow WinRM over plain http (port 5985) anyway"),
        h("p", { class: "hint" }, "Not recommended, and not acceptable in most companies. Only for a lab on a network you fully trust."))));

    // what they get: the same form as on the device page
    const picked = data.hosts.filter((x) => chosen.has(x.id));
    if (picked.length) {
      card.appendChild(h("section", { class: "probe-section" }, h("h3", {}, "What the chosen hosts get"),
        monitorSetupForm({ hosts: picked, logins, state: formState, onDone: async (res) => { results = res; data = await get("/api/hosts"); draw(); } })));
    }

    // what was done, host by host, kept out of the table so that the table stays one line per host
    if (results) {
      card.appendChild(h("section", { class: "probe-section" }, h("h3", {}, "What was done"),
        h("p", { class: "hint" }, "Every action is also in the audit log (Settings → Audit log)."),
        ...results.map((r) => h("div", { class: "field" }, h("strong", { class: r.ok ? "" : "error" }, `${r.name}: ${r.ok ? "done" : "failed"}`),
          r.error ? h("p", { class: "error" }, r.error) : null,
          h("ul", { class: "plain hint" }, r.steps.map((t) => h("li", {}, t)))))));
    }
  }
  draw();
  return card;
}
