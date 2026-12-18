// The update status of one host: on its device page (Overview) and when a row is opened on the Updates page.
// The figures come from the security probe or a metrics plugin (app/patches.py); a device without them gets no card.
// When installing from Netlens is switched on, the card also has the install buttons and the newest runs (update_install.js).
import { get } from "../api.js";
import { h, clear, timeAgo } from "../util.js";
import { installPanel } from "./update_install.js";

// what is wrong, the facts behind it and the packages that wait
// `compact` (the device card, half a page wide): the package and the version it goes to, fewer rows
export function updateDetail(d, { compact = false } = {}) {
  const out = [];
  if (d.issues.length) out.push(h("ul", { class: "issue-list" }, d.issues.map((i) => h("li", { class: i.level }, i.text))));
  const facts = [
    d.kernel && d.kernel.newest && d.kernel.newest !== d.kernel.running ? `Kernel ${d.kernel.running} runs, ${d.kernel.newest} is installed` : null,
    d.lists_refreshed ? `Package lists refreshed ${timeAgo(d.lists_refreshed)}` : null,
    d.defender_sig_age !== null && d.defender_sig_age !== undefined ? `Defender signatures ${d.defender_sig_age} day${d.defender_sig_age === 1 ? "" : "s"} old` : null,
    `Read ${timeAgo(d.checked)} by ${d.source === "probe" ? "the security probe" : d.source.replace("plugin:", "the plugin ")}`,
  ].filter(Boolean);
  out.push(h("p", { class: "hint" }, facts.join(" · ")));
  if (d.packages && d.packages.length) {
    let all = false;
    const list = h("div", {});
    const draw = () => {
      clear(list);
      const few = compact ? 8 : 15;
      const shown = all ? d.packages : d.packages.slice(0, few);
      const mark = (p) => h("td", {}, p.security ? h("strong", { class: "warn" }, p.severity || "security") : (p.severity || ""));
      list.append(h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
        h("thead", {}, h("tr", {}, (compact ? ["Package", "Goes to", ""] : ["Package", "Installed", "Available", ""]).map((t) => h("th", {}, t)))),
        h("tbody", {}, shown.map((p) => h("tr", { title: compact && p.from ? `Installed: ${p.from}` : null }, h("td", {}, p.name),
          ...(compact ? [] : [h("td", {}, p.from || "")]), h("td", {}, p.to || ""), mark(p)))))));
      if (d.packages.length > few) list.append(h("button", { class: "btn", type: "button", onclick: () => { all = !all; draw(); } }, all ? "Show fewer" : `Show all ${d.packages.length}`));
    };
    draw();
    out.push(list);
  }
  return out;
}

// one line at the top of the card: the system and what waits (the list below says what is wrong)
function summaryLine(d) {
  const parts = [];
  const os = d.os && (d.os.name || d.os.id);
  if (os) parts.push(h("span", { title: d.eol ? `Security updates until ${d.eol}` : null }, os));
  if (d.pending === null || d.pending === undefined) parts.push(h("span", { class: "hint", title: "The host did not say (Windows Update can only be asked by an administrator account)" }, "updates waiting: unknown"));
  else if (!d.pending) parts.push(h("span", {}, "up to date"));
  else parts.push(h("span", {}, `${d.pending} update${d.pending === 1 ? "" : "s"} waiting`,
    d.security ? h("strong", { class: d.level === "bad" ? "bad" : d.level === "warn" ? "warn" : "" }, `, ${d.security} for security`) : null));
  const line = h("p", {});
  parts.forEach((p, i) => { if (i) line.append(" · "); line.append(p); });
  return line;
}

export async function buildDeviceUpdatesCard(device) {
  let d;
  try {
    d = await get(`/api/updates/${device.id}`);
  } catch (e) {
    return null;          // no update status for this device (or not allowed to see it): no card
  }
  if (!d) return null;
  const install = await installPanel({ id: device.id, name: device.custom_name || device.hostname || device.primary_ip });
  return h("div", { class: "card" }, h("h2", {}, "Updates"), summaryLine(d), ...updateDetail(d, { compact: true }), install,
    h("p", { class: "hint" }, h("a", { href: `#/updates?device=${device.id}` }, "All hosts on the Updates page")));
}
