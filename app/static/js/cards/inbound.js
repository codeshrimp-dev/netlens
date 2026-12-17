import { get, put } from "../api.js";
import { h, clear, toast, timeAgo } from "../util.js";

// Settings -> SNMP traps: traps and informs devices send to Netlens (app/inbound.py). Syslog has its own page (cards/syslog_settings.js).
export async function buildTrapsCard() {
  const card = h("div", { class: "card", id: "traps-card" });
  function draw(info) {
    clear(card);
    const p = info.policy, st = info.traps;
    const on = h("input", { type: "checkbox", checked: p.traps.enabled });
    const port = h("input", { type: "number", min: "1", max: "65535", value: String(p.traps.port), class: "w-s" });
    const comm = h("input", { type: "text", value: p.traps.communities.join(", "), placeholder: "public" });
    const save = h("button", { class: "btn primary", type: "button" }, "Save");
    save.addEventListener("click", async () => {
      save.disabled = true;
      const traps = { enabled: on.checked, port: Number(port.value), communities: comm.value.split(",").map((c) => c.trim()).filter(Boolean) };
      try { draw(await put("/api/inbound", { traps, syslog: p.syslog })); toast("Saved", "success"); } catch (err) { toast(err.message || "Could not save", "error"); save.disabled = false; }
    });
    let state = null;
    if (st.error) state = h("p", { class: "error" }, st.error);
    else if (st.listening) state = h("p", { class: "muted" }, st.last ? `Listening. ${st.received} trap${st.received === 1 ? "" : "s"} received, the last ${timeAgo(st.last)}.` : "Listening. Nothing received yet.");
    card.append(...[
      h("h2", {}, "SNMP traps"),
      h("p", { class: "hint" }, "Devices can report a problem the moment it happens: a switch that loses a link, a UPS that goes on battery. Each trap becomes an event on the device that sent it, found by its IP address."),
      h("label", { class: "check", title: "SNMP v1 and v2c traps and informs; v3 is not supported." }, on, " Receive SNMP traps"),
      h("div", { class: "field" }, h("label", { title: "A high port, because 162 needs extra privileges. With Docker bridge networking, publish it." }, "UDP port"), port),
      h("div", { class: "field" }, h("label", { title: "A trap is only accepted when it carries one of these." }, "Community names (separated by commas)"), comm),
      state,
      info.ignored ? h("p", { class: "muted" }, `${info.ignored} message${info.ignored === 1 ? "" : "s"} ignored (wrong community or not understood).`) : null,
      h("p", { class: "muted" }, `Point your devices at ${location.hostname}, UDP port ${p.traps.port}.`),
      h("div", { class: "form-actions" }, save)].filter(Boolean));
  }
  draw(await get("/api/inbound"));
  return card;
}
