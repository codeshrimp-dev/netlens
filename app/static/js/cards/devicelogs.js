import { get } from "../api.js";
import { h, clear, fmtTime, isAdmin, latest } from "../util.js";

// Device logs (app/logstore.py): the syslog lines devices send, searchable. Used on Scans & events (the whole list) and on a
// device page (that device only, compact). Reading them is for administrators, operators and custom roles with "device logs".
const RANGES = [["1h", "Last hour", 3600], ["24h", "Last 24 hours", 86400], ["7d", "Last 7 days", 7 * 86400], ["30d", "Last 30 days", 30 * 86400], ["all", "Everything kept", 0]];
const LEVELS = [["", "All severities"], ["error", "Errors and worse"], ["warning", "Warnings and worse"], ["notice", "Notices and worse"], ["info", "Info and worse"]];
const SERIOUS = new Set(["emergency", "alert", "critical", "error"]);
const PAGE = 50;

const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
const withSeconds = (ts) => { const d = new Date(ts); return isNaN(d.getTime()) ? "" : `${fmtTime(ts)}:${String(d.getSeconds()).padStart(2, "0")}`; };

// opts: { deviceId, compact, initial: {q, severity, range, sender, unknown} }
// "plugin:loki" → "loki", "file:remote/fw1.log" → "remote/fw1.log", "udp" → "UDP"
function sourceLabel(source) {
  const s = String(source || "");
  if (s.startsWith("plugin:")) return s.slice(7);
  if (s.startsWith("file:")) return s.slice(5);
  return s.toUpperCase();
}

export function buildDeviceLogsPanel(opts = {}) {
  const compact = Boolean(opts.compact);
  const init = opts.initial || {};
  const root = h("div", { class: "dlog" + (compact ? " dlog-compact" : "") });
  const search = h("input", { type: "search", class: "w-search", placeholder: "Search the logs", "aria-label": "Search the logs",
    title: 'All words must be in the line. "a phrase" keeps words together, -word leaves lines out, pref* finds words that start with pref.' });
  search.value = init.q || "";
  const level = h("select", { class: "kind-filter", "aria-label": "Severity" }, ...LEVELS.map(([v, t]) => h("option", { value: v }, t)));
  level.value = init.severity || "";
  const range = h("select", { class: "kind-filter", "aria-label": "Time" }, ...RANGES.map(([v, t]) => h("option", { value: v }, t)));
  range.value = init.range || (compact ? "7d" : "24h");
  const liveBox = h("input", { type: "checkbox", checked: true });
  const live = h("label", { class: "check dlog-live", title: "Show new lines as they arrive" }, liveBox, " Live");
  const download = h("a", { class: "btn", download: "device-logs.csv", title: "The lines that match (at most 100,000) as a spreadsheet file" }, "Download");
  const summary = h("span", { class: "muted dlog-summary" });
  const chips = h("span", { class: "dlog-chips" });
  const bars = h("div", { class: "dlog-bars", role: "img", "aria-label": "Lines over time" });
  const barsLegend = h("div", { class: "dlog-bars-axis muted" });
  const list = h("div", { class: "sys-log dlog-list" });
  const more = h("button", { type: "button", class: "btn", hidden: true }, "Show older lines");

  // filters set by clicking a line: a sender, or a narrower time window from the bars
  const pinned = { sender: init.sender || "", senderLabel: init.sender || "", source: init.source || "", unknown: Boolean(init.unknown), since: init.since || null, until: init.until || null,
    device: init.device != null ? Number(init.device) : null, deviceLabel: init.deviceLabel || (init.device != null ? `device ${init.device}` : "") };
  let lines = [];
  let newest = null;
  const fresh = latest();

  function params(extra = {}) {
    const p = new URLSearchParams();
    if (search.value.trim()) p.set("q", search.value.trim());
    if (level.value) p.set("severity", level.value);
    if (opts.deviceId != null) p.set("device_id", String(opts.deviceId));
    else if (pinned.device != null) p.set("device_id", String(pinned.device));
    if (pinned.sender) p.set("sender", pinned.sender);
    if (pinned.source) p.set("source", pinned.source);
    if (pinned.unknown) p.set("unknown", "true");
    const r = RANGES.find((x) => x[0] === range.value);
    if (pinned.since) p.set("since", pinned.since);
    else if (r && r[2]) p.set("since", iso(Date.now() - r[2] * 1000));
    if (pinned.until) p.set("until", pinned.until);
    for (const [k, v] of Object.entries(extra)) if (v != null) p.set(k, String(v));
    return p;
  }

  function drawChips() {
    clear(chips);
    const chip = (text, drop) => h("button", { type: "button", class: "chip dlog-chip", title: "Remove this filter", onclick: () => { drop(); reload(); } }, text, " ×");
    if (pinned.device != null) chips.appendChild(chip(`from ${pinned.deviceLabel}`, () => { pinned.device = null; }));
    if (pinned.sender) chips.appendChild(chip(`from ${pinned.senderLabel}`, () => { pinned.sender = ""; }));
    if (pinned.unknown) chips.appendChild(chip("unknown senders", () => { pinned.unknown = false; }));
    if (pinned.source) chips.appendChild(chip(`via ${sourceLabel(pinned.source)}`, () => { pinned.source = ""; }));
    if (pinned.since && pinned.until) chips.appendChild(chip(`${fmtTime(pinned.since)} – ${fmtTime(pinned.until)}`, () => { pinned.since = pinned.until = null; }));
  }

  function lineEl(x, withContext = true) {
    const who = x.device || x.host || x.sender;
    const whoEl = x.device_id != null && !compact
      ? h("a", { class: "sys-name", href: `#/device/${x.device_id}`, title: `${x.sender}${x.host ? " · " + x.host : ""}` }, who)
      : h("span", { class: "sys-name", title: `${x.sender}${x.host ? " · " + x.host : ""}${x.device_id == null ? " · not a known device" : ""}` }, who);
    const el = h("div", { class: `sys-line sys-${x.severity} dlog-line`, "data-id": String(x.id) },
      h("span", { class: "sys-time", title: `${x.ts}${x.dev_ts ? " · device time " + x.dev_ts : ""} · ${x.source}` }, withSeconds(x.ts)),
      h("span", { class: "sys-level" }, x.severity),
      compact ? null : whoEl,
      x.app ? h("span", { class: "sys-name" }, x.app) : null,
      h("span", { class: "sys-text" }, x.message));
    if (withContext) {
      el.tabIndex = 0;
      el.title = "Click for the lines around this one";
      const open = () => toggleContext(el, x);
      el.addEventListener("click", (e) => { if (!e.target.closest("a")) open(); });
      el.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    }
    return el;
  }

  async function toggleContext(el, x) {
    const next = el.nextElementSibling;
    if (next && next.classList.contains("dlog-context")) { next.remove(); return; }
    const box = h("div", { class: "dlog-context" }, h("div", { class: "muted" }, "Loading…"));
    el.after(box);
    try {
      const r = await get(`/api/device-logs/${x.id}/context?around=10`);
      clear(box);
      box.appendChild(h("div", { class: "dlog-context-head" },
        h("span", { class: "muted" }, `Lines around this one from ${x.device || x.sender}`),
        compact ? null : h("button", { type: "button", class: "btn", onclick: () => { pinned.sender = x.sender; pinned.senderLabel = x.device || x.sender; reload(); } }, "Only this sender"),
        compact || ["udp", "tcp", "tls", "demo"].includes(x.source) ? null : h("button", { type: "button", class: "btn", onclick: () => { pinned.source = x.source; reload(); } }, `Only via ${sourceLabel(x.source)}`)));
      for (const y of r.lines) {
        const row = lineEl(y, false);
        if (y.id === x.id) row.classList.add("dlog-focus");
        box.appendChild(row);
      }
    } catch (err) {
      clear(box);
      box.appendChild(h("div", { class: "error" }, err.message || "Could not load the lines around it."));
    }
  }

  function drawBars(hist) {
    clear(bars);
    const max = Math.max(1, ...hist.counts);
    const start = Date.parse(hist.since);
    hist.counts.forEach((n, i) => {
      const from = start + i * hist.width_s * 1000;
      const to = from + hist.width_s * 1000;
      const s = hist.serious[i] || 0;
      const bar = h("button", { type: "button", class: "dlog-bar", title: `${fmtTime(iso(from))}: ${n} line${n === 1 ? "" : "s"}${s ? `, ${s} serious` : ""}`, "aria-label": `${n} lines` },
        h("span", { class: "dlog-bar-all", style: `height:${(n / max) * 100}%` }, h("span", { class: "dlog-bar-bad", style: `height:${n ? (s / n) * 100 : 0}%` })));
      if (n) bar.addEventListener("click", () => { pinned.since = iso(from); pinned.until = iso(to); reload(); });
      else bar.disabled = true;
      bars.appendChild(bar);
    });
    clear(barsLegend);
    barsLegend.append(h("span", {}, fmtTime(hist.since)), h("span", {}, fmtTime(hist.until)));
  }

  function draw(append) {
    if (!append) clear(list);
    if (!lines.length) {
      list.appendChild(h("div", { class: "empty" }, emptyText()));
      return;
    }
    const frag = document.createDocumentFragment();
    for (const x of append || lines) frag.appendChild(lineEl(x));
    list.appendChild(frag);
  }

  let status = null;
  function emptyText() {
    const filtered = search.value.trim() || level.value || pinned.sender || pinned.source || pinned.unknown || pinned.since || pinned.device != null;
    if (filtered) return "No lines match.";
    if (status && !status.stats.lines) {
      if (opts.deviceId != null) return "This device has not sent any syslog lines.";
      return isAdmin()
        ? h("span", {}, "No device logs yet. Switch on syslog under ", h("a", { href: "#/settings/inbound" }, "Settings → Device messages"), " and point your devices at this Netlens.")
        : "No device logs yet.";
    }
    return "No lines in this time range.";
  }

  async function reload() {
    const current = fresh();
    drawChips();
    download.href = `/api/device-logs/export?${params().toString()}`;
    try {
      const [page, hist] = await Promise.all([
        get(`/api/device-logs?${params({ limit: PAGE }).toString()}`),
        compact ? null : get(`/api/device-logs/histogram?${params({ buckets: 60 }).toString()}`),
      ]);
      if (!current()) return;
      lines = page.lines;
      newest = lines.length ? lines[0].id : newest;
      if (pinned.device != null && lines.length && lines[0].device) { pinned.deviceLabel = lines[0].device; drawChips(); }
      more.hidden = !page.more;
      if (hist) drawBars(hist);
      draw();
    } catch (err) {
      if (!current()) return;
      clear(list);
      list.appendChild(h("div", { class: "error" }, err.message || "Could not load the device logs."));
    }
  }

  more.addEventListener("click", async () => {
    if (!lines.length) return;
    more.disabled = true;
    try {
      const page = await get(`/api/device-logs?${params({ limit: PAGE, before_id: lines[lines.length - 1].id }).toString()}`);
      lines = lines.concat(page.lines);
      more.hidden = !page.more;
      draw(page.lines);
    } finally { more.disabled = false; }
  });

  // the live view: only what is new since the newest line shown, put on top; skipped while the user pages back or looks at an older window
  let seen = false;
  async function tick() {
    if (root.isConnected) seen = true;
    else if (seen) { clearInterval(timer); return; }                  // the page was left or redrawn: stop asking
    if (!liveBox.checked || document.hidden || pinned.until || root.querySelector(".dlog-context")) return;
    try {
      const page = await get(`/api/device-logs?${params({ limit: 200, after_id: newest == null ? 0 : newest }).toString()}`);
      if (!page.lines.length) return;
      if (!lines.length) { reload(); return; }
      newest = page.lines[0].id;
      lines = page.lines.concat(lines);
      const frag = document.createDocumentFragment();
      for (const x of page.lines) { const el = lineEl(x); el.classList.add("dlog-new"); frag.appendChild(el); }
      list.prepend(frag);
      while (list.children.length > 1000) list.lastElementChild.remove();
    } catch (e) { /* the next tick tries again */ }
  }

  let typing = null;
  search.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(reload, 350); });
  level.addEventListener("change", reload);
  range.addEventListener("change", () => { pinned.since = pinned.until = null; reload(); });

  if (!compact) {
    root.append(h("div", { class: "filter-row" }, search, level, range, live, download, summary), chips, h("div", { class: "dlog-chart" }, bars, barsLegend), list, h("div", { class: "btn-row" }, more));
    get("/api/device-logs/status").then((s) => {
      status = s;
      summary.textContent = s.stats.lines ? `${s.stats.lines.toLocaleString()} lines kept` : "";
      summary.title = s.stats.lines ? `Oldest ${fmtTime(s.stats.oldest)}, ${Math.round(s.stats.bytes / 1048576)} MB of ${s.policy.max_mb} MB, kept ${s.policy.days} days` : "";
      if (!lines.length) draw();
    }).catch(() => {});
  } else {
    root.append(h("div", { class: "filter-row" }, search, level, range), list, h("div", { class: "btn-row" }, more,
      h("a", { class: "btn", href: `#/scans?tab=logs&device=${opts.deviceId}` }, "Open in device logs")));
    status = { stats: { lines: 0 } };
  }
  reload();
  const timer = setInterval(tick, 5000);
  root.dispose = () => clearInterval(timer);
  return root;
}

// The card on a device page: its own lines, newest first. Null when the user may not read logs or the device never sent any.
export async function buildDeviceLogCard(device) {
  const probe = await get(`/api/device-logs?device_id=${device.id}&limit=1`).catch(() => null);
  if (!probe || !probe.lines.length) return null;
  const card = h("div", { class: "card" }, h("h2", {}, "Device logs"));
  card.appendChild(buildDeviceLogsPanel({ deviceId: device.id, compact: true }));
  return card;
}

