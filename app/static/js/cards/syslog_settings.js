import { get, put, post } from "../api.js";
import { h, clear, toast, fmtTime, timeAgo } from "../util.js";

// Settings -> Syslog: everything about the syslog lines devices send, in the order a line travels: received (app/inbound.py), kept to search
// (app/logstore.py), turned into an event when it matters, passed on (app/logforward.py), or read from files and log servers (app/logsource.py).
// SNMP traps have their own page (cards/inbound.js).
export async function buildSyslogSettingsCard() {
  const card = h("div", { class: "card", id: "syslog-card" });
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

  function listening(st) {
    if (st.error) return h("p", { class: "error" }, st.error);
    if (!st.listening) return null;
    return h("p", { class: "muted" }, st.last ? `Listening. ${st.received.toLocaleString()} line${st.received === 1 ? "" : "s"} received, the last ${timeAgo(st.last)}.` : "Listening. Nothing received yet.");
  }

  function draw(rx, info, fwd, files) {
    clear(card);
    const ps = rx.policy.syslog;
    const n = (x, word) => `${x.toLocaleString()} ${word}${x === 1 ? "" : "s"}`;
    // 1. receive
    const udpOn = h("input", { type: "checkbox", checked: ps.enabled });
    const udpPort = h("input", { type: "number", min: "1", max: "65535", value: String(ps.port), class: "w-s" });
    const tcpOn = h("input", { type: "checkbox", checked: ps.tcp_enabled });
    const tcpPort = h("input", { type: "number", min: "1", max: "65535", value: String(ps.tcp_port), class: "w-s" });
    const tlsOn = h("input", { type: "checkbox", checked: ps.tls_enabled });
    const tlsPort = h("input", { type: "number", min: "1", max: "65535", value: String(ps.tls_port), class: "w-s" });
    const allowed = h("textarea", { rows: "3", placeholder: "192.168.1.0/24\n10.0.0.5", spellcheck: "false" });
    allowed.value = (ps.allowed || []).join("\n");
    // 2. keep to search
    const p = info.policy;
    const keep = h("input", { type: "checkbox", checked: p.keep });
    const days = h("input", { type: "number", min: "1", max: "3650", value: String(p.days), class: "w-s" });
    const size = h("input", { type: "number", min: "10", max: "1000000", value: String(p.max_mb), class: "w-s" });
    const sev = h("select", {}, ...info.severities.map((s) => h("option", { value: s, selected: s === p.min_severity }, s === "debug" ? "debug (everything)" : s)));
    const unknown = h("select", {}, h("option", { value: "keep", selected: p.unknown === "keep" }, "Keep them, marked as unknown"), h("option", { value: "drop", selected: p.unknown === "drop" }, "Drop them"));
    const rate = h("input", { type: "number", min: "10", max: "100000", value: String(p.rate), class: "w-s" });
    const st = info.stats;
    // 3. turn into events
    const evSev = h("select", {}, ...rx.severities.map((s) => h("option", { value: s, selected: s === ps.min_severity }, s)));
    const skip = h("textarea", { rows: "4", placeholder: "not mesh client\nHTTPD: [LOGIN]*successed", spellcheck: "false" });
    skip.value = (ps.skip || []).join("\n");
    const purge = h("button", { class: "btn danger", type: "button", disabled: !(ps.skip || []).length }, "Remove what matches the dropped texts");
    purge.addEventListener("click", async () => {
      if (!confirm("Delete the kept lines and the events already recorded that match the saved texts to drop? This cannot be undone.")) return;
      purge.disabled = true;
      try { const r = await post("/api/inbound/syslog/remove-matching", {}); toast(`${n(r.lines || 0, "line")} and ${n(r.removed, "event")} removed`, "success"); await reload(); }
      catch (err) { toast(err.message || "Could not remove", "error"); }
      purge.disabled = false;
    });
    // 4. pass on
    const dests = h("div", { class: "dlog-dests" });
    const statusOf = (id) => (fwd.status || []).find((s) => s.id === id);
    const add = h("button", { type: "button", class: "btn" }, "Add a syslog server");
    const updateAdd = () => { add.disabled = dests.children.length >= fwd.max; };
    for (const d of fwd.destinations) dests.appendChild(destRow(d, statusOf(d.id), info.severities, updateAdd));
    add.addEventListener("click", () => { dests.appendChild(destRow({ enabled: true, port: 514, protocol: "udp" }, null, info.severities, updateAdd)); updateAdd(); });
    updateAdd();
    // 5. read
    const filesBox = filesPart(files);

    const save = h("button", { class: "btn primary", type: "button" }, "Save");
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        const syslog = { ...ps, enabled: udpOn.checked, port: Number(udpPort.value), tcp_enabled: tcpOn.checked, tcp_port: Number(tcpPort.value), tls_enabled: tlsOn.checked,
          tls_port: Number(tlsPort.value), allowed: allowed.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean), min_severity: evSev.value,
          skip: skip.value.split("\n").map((x) => x.trim()).filter(Boolean) };
        const r = await put("/api/inbound", { traps: rx.policy.traps, syslog });
        const saved = await put("/api/device-logs/settings", { keep: keep.checked, days: Number(days.value), max_mb: Number(size.value), min_severity: sev.value, unknown: unknown.value, rate: Number(rate.value) });
        const f = await put("/api/device-logs/forward", { destinations: [...dests.children].map((row) => row.value()) });
        const fl = await put("/api/device-logs/files", filesBox.value());
        draw(r, saved, f, fl);
        toast("Saved", "success");
      } catch (err) { toast(err.message || "Could not save", "error"); save.disabled = false; }
    });
    const wipe = h("button", { class: "btn danger", type: "button", disabled: !st.lines }, "Remove all kept lines");
    wipe.addEventListener("click", async () => {
      if (!confirm(`Remove all ${st.lines.toLocaleString()} kept syslog lines? Events are not touched. This cannot be undone.`)) return;
      wipe.disabled = true;
      try { const r = await post("/api/device-logs/clear", {}); toast(`${n(r.removed, "line")} removed`, "success"); await reload(); }
      catch (err) { toast(err.message || "Could not remove", "error"); wipe.disabled = false; }
    });

    const counts = [];
    if (rx.syslog.skipped) counts.push(`${n(rx.syslog.skipped, "line")} dropped by the texts above`);
    if (rx.refused) counts.push(`${n(rx.refused, "line")} or connections refused (sender not allowed, or too many connections)`);
    const rxs = rx.syslog;
    card.append(...[
      h("h2", {}, "Syslog"),
      h("p", { class: "hint" }, "Devices send their log lines to Netlens. Every line is kept to search; only the lines that matter become events that can alert you."),

      h("h3", {}, "1. Receive"),
      h("div", { class: "field" }, h("label", { class: "check" }, udpOn, " Receive over UDP"), h("label", {}, "UDP port"), udpPort),
      h("div", { class: "field" }, h("label", { class: "check" }, tcpOn, " Receive over TCP"), h("label", {}, "TCP port"), tcpPort,
        rx.tcp && rx.tcp.error ? h("p", { class: "error" }, rx.tcp.error) : null),
      h("div", { class: "field" }, h("label", { class: "check", title: "Uses the certificate of Settings → HTTPS (RFC 5425; devices usually expect port 6514)." }, tlsOn, " Receive over TLS (encrypted)"),
        h("label", {}, "TLS port"), tlsPort, rx.tls && rx.tls.error ? h("p", { class: "error" }, rx.tls.error) : null),
      h("div", { class: "field" }, h("label", { title: "Empty: every sender. UDP is easy to fake, so on a network with guests list your devices' networks." }, "Only accept syslog from (addresses or networks, one per line)"), allowed),
      h("div", { class: "field" }, h("label", { title: "Case is ignored and * stands for any text. A dropped line is not kept, not passed on and does not become an event." }, "Drop lines that contain (one per line)"), skip),
      listening(rxs),
      counts.length ? h("p", { class: "muted" }, counts.join(" · ") + ".") : null,
      h("p", { class: "muted" }, `Point your devices at ${location.hostname}, UDP ${ps.port}` + (ps.tcp_enabled ? `, TCP ${ps.tcp_port}` : "") + (ps.tls_enabled ? `, TLS ${ps.tls_port}` : "") + ". With Docker bridge networking, publish those ports."),

      h("h3", {}, "2. Keep to search"),
      h("p", { class: "hint" }, "The lines received or read are kept to search under Scans & events → Device logs, on the device pages and by Ask. Kept lines never alert. They are stored in their own file (logs.db), left out of backups; the first limit reached removes the oldest lines."),
      h("label", { class: "check" }, keep, " Keep syslog lines to search"),
      h("div", { class: "field" }, h("label", {}, "Keep lines for (days)"), days),
      h("div", { class: "field" }, h("label", {}, "Largest size (MB)"), size),
      h("div", { class: "field" }, h("label", {}, "Lowest severity to keep"), sev),
      h("div", { class: "field" }, h("label", {}, "Lines from senders that are not a known device"), unknown),
      h("div", { class: "field" }, h("label", { title: "A sender that logs more (a firewall logging every connection) is cut off for the rest of that minute." }, "Most lines kept per sender and minute"), rate),
      h("p", { class: "muted" }, (st.lines ? `${n(st.lines, "line")} kept, ${(st.bytes / 1048576).toFixed(1)} MB, from ${fmtTime(st.oldest)} to ${fmtTime(st.newest)}` : "No lines kept yet")
        + (rxs.not_stored ? `; ${n(rxs.not_stored, "line")} not kept since Netlens started (severity, unknown sender or too many a minute).` : ".")),

      h("h3", {}, "3. Turn into events"),
      h("p", { class: "hint" }, "A line from a known device at or above this severity also becomes an event: it shows on the device's page, in the event log and in your alert channels."),
      h("div", { class: "field" }, h("label", {}, "Lowest severity that becomes an event"), evSev),
      rx.dropped ? h("p", { class: "muted" }, `${n(rx.dropped, "line")} not made into events since Netlens started, because a sender sent more than 60 a minute.`) : null,

      h("h3", {}, "4. Pass on to another syslog server"),
      h("p", { class: "hint" }, "Lines can also go, unchanged, to your central log server (rsyslog, syslog-ng, Graylog, a SIEM), so each device needs only one destination. Lines wait in a queue while that server is down. Netlens' own events and audit log are sent under Log forwarding."),
      dests, h("div", { class: "btn-row" }, add),

      h("h3", {}, "5. Read from files and log servers"),
      h("p", { class: "hint" }, "Lines another syslog server writes to files can be read too: mount its log folder into the container, read-only. Graylog, Elasticsearch, OpenSearch and Loki are read by their plugins (Settings → Plugins)."),
      filesBox,
      h("div", { class: "form-actions" }, save, purge, wipe)].filter(Boolean));
  }
  async function reload() {
    const [rx, info, fwd, files] = await Promise.all([get("/api/inbound"), get("/api/device-logs/settings"), get("/api/device-logs/forward"), get("/api/device-logs/files")]);
    draw(rx, info, fwd, files);
  }
  await reload();
  return card;
}
