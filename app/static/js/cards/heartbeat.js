import { get, put, post } from "../api.js";
import { h, clear, toast, timeAgo } from "../util.js";

// Settings → Notifications → Outside heartbeat: Netlens calls an outside service while it is well; when the calls stop, that service sends the alert.
const EVERY = { 60: "every minute", 300: "every 5 minutes" };

function lastCall(info) {
  const st = info.status || {};
  if (!info.enabled || !st.at) return null;
  if (st.error) return h("p", { class: "error" }, `Not delivered ${timeAgo(st.at)}: ${st.error}.${st.last_ok ? ` It last arrived ${timeAgo(st.last_ok)}.` : ""}`);
  if (st.reason) return h("p", { class: "error" }, `Netlens reported a problem ${timeAgo(st.at)}: ${st.reason}.`);
  return h("p", { class: "hint" }, `Last call ${timeAgo(st.at)}: arrived${info.service ? ` at ${info.service}` : ""}.`);
}

export async function buildHeartbeatCard() {
  const card = h("div", { class: "card" });
  function draw(info) {
    clear(card);
    card.appendChild(h("h2", {}, "Outside heartbeat"));
    card.appendChild(h("p", { class: "hint" },
      "Netlens cannot warn you when its own host, container or internet line is down. A service outside can: Netlens calls it while everything is well, and it alerts you when the calls stop. " +
      "Works with healthchecks.io, an Uptime Kuma push monitor, Better Stack, Cronitor and similar services. Run your own service on another machine than Netlens. " +
      "Netlens also reports a problem, or stops calling, when it is up but its checks are late, its database cannot be written or no alert gets out. The call holds no data about your network."));
    const enabled = h("input", { type: "checkbox", name: "enabled" });
    enabled.checked = info.enabled;
    const url = h("input", { type: "password", name: "url", autocomplete: "off", placeholder: info.url_set ? `saved (${info.host}); type to replace` : "https://hc-ping.com/…" });
    const every = h("select", { name: "every" }, info.intervals.map((s) => h("option", { value: String(s), selected: s === info.every }, EVERY[s] || `every ${s} seconds`)));
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const test = h("button", { class: "btn", type: "button" }, "Send a test call");
    test.addEventListener("click", async () => {
      test.disabled = true;
      try { await post("/api/heartbeat/test", { url: url.value.trim() || null }); toast("The call arrived", "success"); } catch (err) { toast(err.message || "Failed", "error"); }
      test.disabled = false;
    });
    const form = h("form", { class: "edit-form" },
      h("div", { class: "field" }, h("label", { class: "check" }, enabled, " Call an outside service")),
      h("div", { class: "field" }, h("label", { title: "The address the service gave you for this check. It is stored encrypted and not shown again: whoever has it can keep the alarm quiet." }, "Address"), url),
      h("div", { class: "field" }, h("label", { title: "Set the same interval at the service, with a few minutes of grace so that a restart or an update of Netlens is not an alarm." }, "How often"), every),
      lastCall(info),
      h("div", { class: "form-actions" }, save, test));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      const typed = url.value.trim();
      try {
        draw(await put("/api/heartbeat", { enabled: enabled.checked, every: Number(every.value), ...(typed ? { url: typed } : {}) }));
        toast("Saved", "success");
      } catch (err) { toast(err.message || "Could not save", "error"); save.disabled = false; }
    });
    card.appendChild(form);
  }
  draw(await get("/api/heartbeat"));
  return card;
}
