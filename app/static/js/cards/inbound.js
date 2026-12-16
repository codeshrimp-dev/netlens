import { get, put, post } from "../api.js";
import { h, clear, toast, timeAgo } from "../util.js";

// Settings page: SNMP traps and syslog that devices send to Netlens (see app/inbound.py).
export async function buildInboundCard() {
  const card = h("div", { class: "card", id: "inbound-card" });
  function listening(s, off) {
    if (s.error) return h("p", { class: "error" }, s.error);
    if (!s.listening) return h("p", { class: "hint" }, off);
    return h("p", { class: "hint" }, s.last ? `Listening. ${s.received} message${s.received === 1 ? "" : "s"} received, the last ${timeAgo(s.last)}.` : "Listening. Nothing received yet.");
  }
  function draw(info) {
    clear(card);
    const p = info.policy;
    card.appendChild(h("h2", {}, "Device messages: SNMP traps and syslog"));
    card.appendChild(h("p", { class: "hint" },
      "Devices can tell Netlens when something happens instead of waiting to be asked: a switch that loses a link, a UPS that goes on battery, a router that logs an error. Netlens turns those messages into events on the right device, so they appear on its page, in your alert channels and in the log forwarding. Both listeners are off until you switch them on, and they use high ports because the standard ones (162 and 514) need extra privileges: point the devices at the ports below. Only the sender's IP address is used to find the device."));

    const trapOn = h("input", { type: "checkbox" });
    trapOn.checked = p.traps.enabled;
    const trapPort = h("input", { type: "number", min: "1", max: "65535", value: String(p.traps.port), class: "w-s" });
    const comm = h("input", { type: "text", value: p.traps.communities.join(", "), placeholder: "public" });
    const sysOn = h("input", { type: "checkbox" });
    sysOn.checked = p.syslog.enabled;
    const sysPort = h("input", { type: "number", min: "1", max: "65535", value: String(p.syslog.port), class: "w-s" });
    const tcpOn = h("input", { type: "checkbox" });
    tcpOn.checked = p.syslog.tcp_enabled;
    const tcpPort = h("input", { type: "number", min: "1", max: "65535", value: String(p.syslog.tcp_port), class: "w-s" });
    const tlsOn = h("input", { type: "checkbox" });
    tlsOn.checked = p.syslog.tls_enabled;
    const tlsPort = h("input", { type: "number", min: "1", max: "65535", value: String(p.syslog.tls_port), class: "w-s" });
    const allowed = h("textarea", { rows: "3", placeholder: "192.168.1.0/24\n10.0.0.5", spellcheck: "false" });
    allowed.value = (p.syslog.allowed || []).join("\n");
    const sev = h("select", {}, ...info.severities.map((s) => h("option", { value: s, selected: s === p.syslog.min_severity }, s)));
    const skip = h("textarea", { rows: "4", placeholder: "not mesh client\nHTTPD: [LOGIN]*successed", spellcheck: "false" });
    skip.value = (p.syslog.skip || []).join("\n");
    const purge = h("button", { class: "btn danger", type: "button", disabled: !(p.syslog.skip || []).length }, "Remove matching messages from the log");
    purge.addEventListener("click", async () => {
      if (!confirm("Delete the device log messages already in the event log that match the saved texts? This cannot be undone.")) return;
      purge.disabled = true;
      try { const r = await post("/api/inbound/syslog/remove-matching", {}); toast(`${r.removed} message${r.removed === 1 ? "" : "s"} removed`, "success"); }
      catch (err) { toast(err.message || "Could not remove", "error"); }
      purge.disabled = false;
    });

    const body = () => ({
      traps: { enabled: trapOn.checked, port: Number(trapPort.value), communities: comm.value.split(",").map((c) => c.trim()).filter(Boolean) },
      syslog: { enabled: sysOn.checked, port: Number(sysPort.value), tcp_enabled: tcpOn.checked, tcp_port: Number(tcpPort.value), tls_enabled: tlsOn.checked, tls_port: Number(tlsPort.value),
        allowed: allowed.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean), min_severity: sev.value, skip: skip.value.split("\n").map((x) => x.trim()).filter(Boolean) },
    });
    const save = h("button", { class: "btn primary", type: "button" }, "Save");
    save.addEventListener("click", async () => {
      save.disabled = true;
      try { draw(await put("/api/inbound", body())); toast("Saved", "success"); } catch (err) { toast(err.message || "Could not save", "error"); save.disabled = false; }
    });

    card.append(...[
      h("h3", {}, "SNMP traps"),
      h("p", { class: "hint" }, "SNMP v1 and v2c traps and informs. SNMP v3 traps are not supported. A trap is only accepted when it carries one of the community names below."),
      h("label", { class: "check" }, trapOn, " Receive SNMP traps"),
      h("div", { class: "field" }, h("label", {}, "UDP port"), trapPort),
      h("div", { class: "field" }, h("label", {}, "Community names (separated by commas)"), comm),
      listening(info.traps, "Off."),
      h("h3", {}, "Syslog"),
      h("p", { class: "hint" }, "RFC 3164 and RFC 5424 over UDP, TCP or TLS. Every line is kept in the device logs (Scans & events → Device logs, limits under Settings → Device logs). Only lines from devices Netlens knows, at or above the severity you choose, also become events."),
      h("div", { class: "field" }, h("label", { class: "check" }, sysOn, " Receive over UDP"), h("label", {}, "UDP port"), sysPort),
      h("div", { class: "field" }, h("label", { class: "check" }, tcpOn, " Receive over TCP"), h("label", {}, "TCP port"), tcpPort,
        info.tcp && info.tcp.error ? h("p", { class: "error" }, info.tcp.error) : null),
      h("div", { class: "field" }, h("label", { class: "check" }, tlsOn, " Receive over TLS (encrypted)"), h("label", {}, "TLS port"), tlsPort,
        h("p", { class: "hint" }, "Uses the certificate of Settings → HTTPS (RFC 5425; devices usually expect port 6514)."),
        info.tls && info.tls.error ? h("p", { class: "error" }, info.tls.error) : null),
      h("div", { class: "field" }, h("label", {}, "Only accept syslog from (addresses or networks, one per line)"), allowed,
        h("p", { class: "hint" }, "Empty: every sender. UDP is easy to fake, so on a network with guests list your devices' networks here.")),
      h("div", { class: "field" }, h("label", {}, "Lowest severity that becomes an event"), sev),
      h("div", { class: "field" }, h("label", {}, "Leave out messages that contain (one per line)"), skip,
        h("p", { class: "hint" }, "Case is ignored and * stands for any text. A message that matches is dropped before it becomes an event, so it sends no alert either. The text is matched as the event shows it, for example “[warning] kernel: … not mesh client”.")),
      listening(info.syslog, "Off."),
      info.syslog.skipped ? h("p", { class: "hint" }, `${info.syslog.skipped} message${info.syslog.skipped === 1 ? "" : "s"} left out since Netlens started.`) : null,
      info.dropped || info.ignored ? h("p", { class: "hint" }, `${info.ignored} message${info.ignored === 1 ? "" : "s"} ignored (wrong community or not understood), ${info.dropped} not made into events because a sender was too chatty (more than 60 a minute).`) : null,
      info.refused ? h("p", { class: "hint" }, `${info.refused} message${info.refused === 1 ? "" : "s"} or connection${info.refused === 1 ? "" : "s"} refused: the sender is not in the list above, or sent too many connections.`) : null,
      info.syslog.stored || info.syslog.not_stored ? h("p", { class: "hint" }, `${info.syslog.stored} line${info.syslog.stored === 1 ? "" : "s"} kept in the device logs since Netlens started` + (info.syslog.not_stored ? `, ${info.syslog.not_stored} not kept (Settings → Device logs: lowest severity, unknown senders or lines per minute).` : ".")) : null,
      h("p", { class: "hint" }, `Point your devices at ${location.hostname}: traps to UDP port ${p.traps.port}, syslog to UDP ${p.syslog.port}` + (p.syslog.tcp_enabled ? `, TCP ${p.syslog.tcp_port}` : "") + (p.syslog.tls_enabled ? `, TLS ${p.syslog.tls_port}` : "") + ". With Docker bridge networking, publish those ports."),
      h("div", { class: "form-actions" }, save, purge)].filter(Boolean));
  }
  draw(await get("/api/inbound"));
  return card;
}
