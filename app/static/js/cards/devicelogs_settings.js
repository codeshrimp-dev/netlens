import { get, put, post } from "../api.js";
import { h, clear, toast, fmtTime, timeAgo } from "../util.js";

// Settings -> Device logs: how many syslog lines are kept to be searched (app/logstore.py). Receiving them is under Device messages.
export async function buildDeviceLogsSettingsCard() {
  const card = h("div", { class: "card", id: "devicelogs-card" });
  // one row per syslog server that gets a copy of the lines (app/logforward.py)
  function destRow(d, st, severities, onRemove) {
    const row = h("fieldset", { class: "dlog-dest" });
    const on = h("input", { type: "checkbox", checked: d.enabled !== false });
    const name = h("input", { type: "text", value: d.name || "", placeholder: "Central log server", maxlength: "60" });
    const host = h("input", { type: "text", value: d.host || "", placeholder: "192.168.1.20 or logs.example.lan", spellcheck: "false" });
    const port = h("input", { type: "number", min: "1", max: "65535", value: String(d.port || 514), class: "w-s" });
    const proto = h("select", {}, ...[["udp", "UDP"], ["tcp", "TCP"], ["tls", "TLS (encrypted)"]].map(([v, t]) => h("option", { value: v, selected: v === (d.protocol || "udp") }, t)));
    const sev = h("select", {}, ...severities.map((s) => h("option", { value: s, selected: s === (d.min_severity || "debug") }, s === "debug" ? "debug (everything)" : s)));
    const known = h("input", { type: "checkbox", checked: Boolean(d.known_only) });
    const origin = h("input", { type: "checkbox", checked: Boolean(d.origin) });
    const verify = h("input", { type: "checkbox", checked: d.verify !== false });
    const ca = h("textarea", { rows: "3", placeholder: "-----BEGIN CERTIFICATE-----", spellcheck: "false" });
    ca.value = d.ca || "";
    const tlsPart = h("div", { class: "field" }, h("label", { class: "check" }, verify, " Check the server's certificate"),
      h("label", {}, "CA certificate of the server (PEM, optional)"), ca);
    const showTls = () => { tlsPart.style.display = proto.value === "tls" ? "" : "none"; };
    proto.addEventListener("change", showTls);
    showTls();
    const remove = h("button", { type: "button", class: "btn danger" }, "Remove");
    remove.addEventListener("click", () => { row.remove(); onRemove(); });
    const test = h("button", { type: "button", class: "btn", disabled: !d.id, title: d.id ? "Send one line to this server now" : "Save first" }, "Send a test line");
    test.addEventListener("click", async () => {
      test.disabled = true;
      try { await post(`/api/device-logs/forward/${encodeURIComponent(d.id)}/test`, {}); toast(`Test line sent to ${d.host}`, "success"); }
      catch (err) { toast(err.message || "Could not send", "error"); }
      test.disabled = false;
    });
    let state = null;
    if (st) {
      const bits = [];
      if (st.sent) bits.push(`${st.sent.toLocaleString()} line${st.sent === 1 ? "" : "s"} passed on since Netlens started` + (st.last ? `, the last ${timeAgo(st.last)}` : ""));
      if (st.queued) bits.push(`${st.queued.toLocaleString()} waiting`);
      if (st.dropped) bits.push(`${st.dropped.toLocaleString()} lost because the queue was full`);
      if (st.error) state = h("p", { class: "error" }, st.error + (bits.length ? ` (${bits.join(" · ")})` : ""));
      else if (bits.length) state = h("p", { class: "muted" }, bits.join(" · ") + ".");
    }
    row.append(
      h("label", { class: "check" }, on, " Pass lines on to this server"),
      h("div", { class: "field" }, h("label", {}, "Name"), name),
      h("div", { class: "field" }, h("label", {}, "Address"), host),
      h("div", { class: "field" }, h("label", {}, "Port"), port),
      h("div", { class: "field" }, h("label", {}, "Protocol"), proto),
      h("div", { class: "field" }, h("label", {}, "Lowest severity to pass on"), sev),
      h("div", { class: "field" }, h("label", { class: "check" }, known, " Only lines from known devices"),
        h("label", { class: "check", title: "The receiving server sees Netlens as the sender. This adds the device's own address to each line ([origin ip=\"…\"], RFC 5424)." }, origin, " Add the sender's address to each line")),
      ...[tlsPart, state, h("div", { class: "btn-row" }, test, remove)].filter(Boolean));
    row.value = () => ({ id: d.id, enabled: on.checked, name: name.value.trim(), host: host.value.trim(), port: Number(port.value), protocol: proto.value,
      min_severity: sev.value, known_only: known.checked, origin: origin.checked, verify: verify.checked, ca: proto.value === "tls" ? ca.value.trim() : "" });
    return row;
  }

  function filesPart(files) {
    const cfg = files.settings, st = files.status || {};
    const on = h("input", { type: "checkbox", checked: Boolean(cfg.enabled) });
    const patterns = h("textarea", { rows: "3", placeholder: "remote/*.log", spellcheck: "false" });
    patterns.value = (cfg.patterns || []).join("\n");
    const fromStart = h("input", { type: "checkbox", checked: Boolean(cfg.from_start) });
    let state = null;
    if (!st.root_exists) state = h("p", { class: "muted" }, `The folder ${st.root} does not exist in the container.`);
    else if (st.error) state = h("p", { class: "error" }, st.error);
    else if (cfg.patterns.length) {
      const n = files.matching.length;
      state = h("p", { class: "muted", title: files.matching.join("\n") }, `${n} file${n === 1 ? "" : "s"} in ${st.root} match${n === 1 ? "es" : ""}`
        + (st.lines ? ` · ${st.lines.toLocaleString()} line${st.lines === 1 ? "" : "s"} read since Netlens started` : "") + ".");
    }
    const part = h("div", { class: "dlog-files" },
      h("label", { class: "check" }, on, " Read log files"),
      h("div", { class: "field" }, h("label", { title: `Paths inside ${st.root}, one per line; * and ? match any characters. Packed files (.gz) are skipped.` }, `Files in ${st.root}`), patterns),
      h("label", { class: "check", title: "Off: a file is read from the moment Netlens first sees it. On: what a new file already holds is read too." }, fromStart, " Also read what the files already hold"),
      state);
    part.value = () => ({ enabled: on.checked, patterns: patterns.value.split("\n").map((x) => x.trim()).filter(Boolean), from_start: fromStart.checked });
    return part;
  }

  function draw(info, fwd, files) {
    clear(card);
    const p = info.policy;
    const keep = h("input", { type: "checkbox", checked: p.keep });
    const days = h("input", { type: "number", min: "1", max: "3650", value: String(p.days), class: "w-s" });
    const size = h("input", { type: "number", min: "10", max: "1000000", value: String(p.max_mb), class: "w-s" });
    const sev = h("select", {}, ...info.severities.map((s) => h("option", { value: s, selected: s === p.min_severity }, s === "debug" ? "debug (everything)" : s)));
    const unknown = h("select", {}, h("option", { value: "keep", selected: p.unknown === "keep" }, "Keep them, marked as unknown"), h("option", { value: "drop", selected: p.unknown === "drop" }, "Drop them"));
    const rate = h("input", { type: "number", min: "10", max: "100000", value: String(p.rate), class: "w-s" });
    const st = info.stats;
    const dests = h("div", { class: "dlog-dests" });
    const statusOf = (id) => (fwd.status || []).find((s) => s.id === id);
    const add = h("button", { type: "button", class: "btn" }, "Add a syslog server");
    const updateAdd = () => { add.disabled = dests.children.length >= fwd.max; };
    for (const d of fwd.destinations) dests.appendChild(destRow(d, statusOf(d.id), info.severities, updateAdd));
    add.addEventListener("click", () => { dests.appendChild(destRow({ enabled: true, port: 514, protocol: "udp" }, null, info.severities, updateAdd)); updateAdd(); });
    updateAdd();
    const filesBox = filesPart(files);
    const save = h("button", { class: "btn primary", type: "button" }, "Save");
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        const saved = await put("/api/device-logs/settings", { keep: keep.checked, days: Number(days.value), max_mb: Number(size.value), min_severity: sev.value, unknown: unknown.value, rate: Number(rate.value) });
        const f = await put("/api/device-logs/forward", { destinations: [...dests.children].map((r) => r.value()) });
        const fl = await put("/api/device-logs/files", filesBox.value());
        draw(saved, f, fl);
        toast("Saved", "success");
      } catch (err) { toast(err.message || "Could not save", "error"); save.disabled = false; }
    });
    const wipe = h("button", { class: "btn danger", type: "button", disabled: !st.lines }, "Remove all stored lines");
    wipe.addEventListener("click", async () => {
      if (!confirm(`Remove all ${st.lines.toLocaleString()} stored device log lines? Events are not touched. This cannot be undone.`)) return;
      wipe.disabled = true;
      try { const r = await post("/api/device-logs/clear", {}); toast(`${r.removed.toLocaleString()} lines removed`, "success"); draw(await get("/api/device-logs/settings"), await get("/api/device-logs/forward"), await get("/api/device-logs/files")); }
      catch (err) { toast(err.message || "Could not remove", "error"); wipe.disabled = false; }
    });
    card.append(
      h("h2", {}, "Device logs"),
      h("p", { class: "hint" }, "The syslog lines devices send are kept so you can search them under Scans & events → Device logs. They are stored in their own file (logs.db) and left out of backups. Whichever limit is reached first removes the oldest lines. Receiving syslog is set up under Settings → Device messages."),
      h("label", { class: "check" }, keep, " Keep syslog lines to search"),
      h("div", { class: "field" }, h("label", {}, "Keep lines for (days)"), days),
      h("div", { class: "field" }, h("label", {}, "Largest size of the logs (MB)"), size),
      h("div", { class: "field" }, h("label", {}, "Lowest severity to keep"), sev),
      h("div", { class: "field" }, h("label", {}, "Lines from senders that are not a known device"), unknown),
      h("div", { class: "field" }, h("label", {}, "Most lines kept per sender and minute"), rate,
        h("p", { class: "hint" }, "A sender that logs more (a firewall logging every connection) is cut off for the rest of that minute; the lines are counted on Device messages.")),
      h("p", { class: "hint" }, st.lines ? `${st.lines.toLocaleString()} lines kept, ${(st.bytes / 1048576).toFixed(1)} MB, from ${fmtTime(st.oldest)} to ${fmtTime(st.newest)}.` : "No lines kept yet."),
      h("h3", {}, "Pass lines on to another syslog server"),
      h("p", { class: "hint" }, "Every syslog line Netlens receives can also go to your central log server (rsyslog, syslog-ng, Graylog, a SIEM), unchanged, so each device needs only one destination. Lines wait in a queue when that server is down and are sent when it is back. This is separate from Log forwarding, which sends Netlens' own events and audit log."),
      dests, h("div", { class: "btn-row" }, add),
      h("h3", {}, "Read log files"),
      h("p", { class: "hint" }, "Lines that another syslog server (rsyslog, syslog-ng) writes to files can be read too: mount its log folder into the container, read-only. Log servers such as Graylog, Elasticsearch, OpenSearch and Loki are read by their plugins (Settings → Plugins)."),
      filesBox,
      h("div", { class: "form-actions" }, save, wipe));
  }
  const [info, fwd, files] = await Promise.all([get("/api/device-logs/settings"), get("/api/device-logs/forward"), get("/api/device-logs/files")]);
  draw(info, fwd, files);
  return card;
}
