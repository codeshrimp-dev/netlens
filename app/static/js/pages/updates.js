// Updates: which hosts have (security) updates waiting and for how long, which need a restart, whether updates install themselves, and which run an
// operating system that gets no more updates. Read-only: the figures come from the security probe and from Prometheus exporters.
import { get } from "../api.js";
import { h, clear, timeAgo, isAdmin } from "../util.js";
import { pageHead, tile, tileRow, emptyState } from "../ui.js";

const SHOW = 50;
const FILTERS = [
  ["", "All hosts"],
  ["attention", "Needs attention"],
  ["security", "Security updates waiting"],
  ["reboot", "Restart needed"],
  ["eol", "End of life"],
  ["auto_off", "Updates do not install themselves"],
];

const has = (x, code) => x.issues.some((i) => i.code === code);
const matches = (x, f) => (!f ? true
  : f === "attention" ? x.level === "bad" || x.level === "warn"
  : f === "security" ? (x.security || 0) > 0
  : f === "reboot" ? !!x.reboot
  : f === "eol" ? has(x, "eol") || has(x, "eol_soon")
  : f === "auto_off" ? has(x, "auto_off") : true);

function osText(x) {
  const name = x.os.name || x.os.id || "";
  return h("span", {}, name || "—", x.eol ? h("span", { class: "hint", title: "Security updates until " + x.eol }, has(x, "eol") ? " · end of life" : has(x, "eol_soon") ? ` · until ${x.eol}` : "") : null);
}

function waiting(x) {
  if (x.pending === null || x.pending === undefined) return h("span", { class: "hint", title: "The host did not say (Windows Update can only be asked by an administrator account)" }, "?");
  if (!x.pending) return "0";
  return h("span", {}, String(x.pending), x.security ? h("strong", { class: x.level === "bad" ? "bad" : x.level === "warn" ? "warn" : "" }, ` · ${x.security} security`) : null);
}

function auto(x) {
  if (!x.auto) return "?";
  return h("span", { title: [x.auto.tool, x.auto.detail].filter(Boolean).join(": ") }, x.auto.on ? "yes" : "no");
}

function detail(x, row) {
  const box = h("td", { colspan: 8 }, h("p", { class: "hint" }, "…"));
  row.after(h("tr", { class: "detail-row" }, box));
  get(`/api/updates/${x.device_id}`).then((d) => {
    clear(box);
    if (d.issues.length) box.append(h("ul", { class: "issue-list" }, d.issues.map((i) => h("li", { class: i.level }, i.text))));
    const facts = [
      d.kernel && d.kernel.newest && d.kernel.newest !== d.kernel.running ? `Kernel ${d.kernel.running} runs, ${d.kernel.newest} is installed` : null,
      d.lists_refreshed ? `Package lists refreshed ${timeAgo(d.lists_refreshed)}` : null,
      d.defender_sig_age !== null && d.defender_sig_age !== undefined ? `Defender signatures ${d.defender_sig_age} day${d.defender_sig_age === 1 ? "" : "s"} old` : null,
      `Read ${timeAgo(d.checked)} by ${d.source === "probe" ? "the security probe" : d.source.replace("plugin:", "the plugin ")}`,
    ].filter(Boolean);
    box.append(h("p", { class: "hint" }, facts.join(" · ")));
    if (d.packages && d.packages.length) {
      let all = false;
      const list = h("div", {});
      const draw = () => {
        clear(list);
        const shown = all ? d.packages : d.packages.slice(0, 15);
        list.append(h("table", { class: "data compact" },
          h("thead", {}, h("tr", {}, ["Package", "Installed", "Available", ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, shown.map((p) => h("tr", {}, h("td", {}, p.name), h("td", {}, p.from || ""), h("td", {}, p.to || ""),
            h("td", {}, p.security ? h("strong", { class: "warn" }, p.severity || "security") : (p.severity || "")))))));
        if (d.packages.length > 15) list.append(h("button", { class: "btn", type: "button", onclick: () => { all = !all; draw(); } }, all ? "Show fewer" : `Show all ${d.packages.length}`));
      };
      draw();
      box.append(list);
    }
  }).catch((e) => { clear(box); box.append(h("p", { class: "hint" }, e.message || String(e))); });
}

export async function render(container) {
  clear(container);
  const focus = Number((/[?&]device=(\d+)/.exec(location.hash) || [])[1] || 0);
  let filter = (/[?&]filter=([a-z_]+)/.exec(location.hash) || [])[1] || "";
  let q = "", all = false, focusDone = false;
  const settingsLink = isAdmin() ? h("a", { class: "btn", href: "#/settings/updates" }, "Limits") : null;
  container.append(pageHead("Updates", "Which hosts have updates waiting, how long security updates have waited, which need a restart, and which run an operating system that gets no more updates. Netlens only reads this; it installs nothing.", settingsLink));
  const body = h("div", {});
  container.append(body);
  const data = await get("/api/updates");
  const s = data.summary;
  if (!s.hosts) {
    body.append(emptyState("No host reports its updates yet",
      "Netlens reads the waiting updates with the read-only probes of a host (set up health monitoring over SSH or WinRM with the probes), or from node_exporter and windows_exporter through the Prometheus plugin.",
      h("a", { class: "btn primary", href: "#/settings/hosts" }, "Set up hosts")));
    return;
  }
  const go = (f) => () => { filter = f; draw(); };
  body.append(tileRow(
    tile("Security updates waiting", String(s.security_hosts), s.overdue ? `${s.overdue} host(s) longer than ${data.settings.security_days} days; ${s.security_updates} updates in all` : `${s.security_updates} updates in all`,
      s.overdue ? "bad" : s.security_hosts ? "warn" : "ok", s.security_hosts ? go("security") : null),
    tile("Restart needed", String(s.reboot), "to finish installing updates", s.reboot ? "warn" : "ok", s.reboot ? go("reboot") : null),
    tile("End of life", String(s.eol), s.eol_soon ? `and ${s.eol_soon} soon` : "operating systems without security updates", s.eol ? "bad" : s.eol_soon ? "warn" : "ok", s.eol || s.eol_soon ? go("eol") : null),
    tile("Up to date", `${s.up_to_date} / ${s.hosts}`, "nothing waiting and no restart needed", s.up_to_date === s.hosts ? "ok" : ""),
  ));
  const list = h("div", {});
  body.append(list);

  function draw() {
    clear(list);
    const needle = q.trim().toLowerCase();
    const rows = data.hosts.filter((x) => matches(x, filter) && (!needle || `${x.device} ${x.ip || ""} ${x.os.name || ""}`.toLowerCase().includes(needle)));
    const bar = h("div", { class: "toolbar" },
      h("select", { onchange: (e) => { filter = e.target.value; draw(); } }, FILTERS.map(([v, t]) => h("option", { value: v, selected: v === filter }, t))),
      h("input", { type: "search", placeholder: "Search host or system", value: q, oninput: (e) => { q = e.target.value; clearTimeout(draw.t); draw.t = setTimeout(draw, 200); } }));
    list.append(bar);
    if (!rows.length) {
      list.append(h("p", { class: "hint" }, "Nothing matches."));
      return;
    }
    const shown = all || (focus && !focusDone) ? rows : rows.slice(0, SHOW);
    const tbody = h("tbody", {});
    for (const x of shown) {
      const first = x.issues.find((i) => i.level !== "info") || x.issues[0];
      const tr = h("tr", { class: `clickable lvl-${x.level}`, "data-device": x.device_id },
        h("td", {}, h("a", { href: `#/device/${x.device_id}`, onclick: (e) => e.stopPropagation() }, x.device || x.ip || `device ${x.device_id}`)),
        h("td", {}, osText(x)),
        h("td", {}, waiting(x)),
        h("td", {}, x.security_since ? timeAgo(x.security_since) : ""),
        h("td", {}, x.reboot ? h("span", { class: has(x, "reboot_overdue") ? "warn" : "" }, x.reboot_since ? `yes, ${timeAgo(x.reboot_since)}` : "yes") : x.reboot === false ? "no" : "?"),
        h("td", { class: "col-opt" }, auto(x)),
        h("td", { class: "col-opt" }, x.last_change ? timeAgo(x.last_change) : ""),
        h("td", {}, first ? h("span", { class: first.level, title: x.issues.map((i) => i.text).join("\n") }, first.text) : ""));
      let open = false;
      tr.addEventListener("click", () => {
        if (open) { tr.nextSibling && tr.nextSibling.classList.contains("detail-row") && tr.nextSibling.remove(); open = false; return; }
        open = true;
        detail(x, tr);
      });
      tbody.append(tr);
    }
    list.append(h("div", { class: "table-wrap" }, h("table", { class: "data updates-table" },
      h("thead", {}, h("tr", {}, ["Host", "System", "Waiting", "Security waits since", "Restart needed", "Installs itself", "Last installed", "What needs doing"].map((t, n) => h("th", n === 5 || n === 6 ? { class: "col-opt" } : {}, t)))),
      tbody)));
    if (rows.length > SHOW && shown.length < rows.length || all && rows.length > SHOW) list.append(h("button", { class: "btn", type: "button", onclick: () => { all = !all; draw(); } }, all ? "Show fewer" : `Show all ${rows.length}`));
    if (focus && !focusDone) {
      focusDone = true;
      const tr = tbody.querySelector(`tr[data-device="${focus}"]`);
      if (tr) { tr.click(); tr.scrollIntoView({ block: "center" }); }
    }
  }
  draw();
}
