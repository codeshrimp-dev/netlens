import { get, put } from "../api.js";
import { h, toast } from "../util.js";

// When the patch status of a host needs attention (Analysis → Updates): how long security updates and restarts may wait, and the other limits.
const FIELDS = [
  ["security_days", "Security updates may wait (days)", 1, 90, "Counted from the first look that saw them. Twice as long counts as serious."],
  ["reboot_days", "A needed restart may wait (days)", 1, 90, ""],
  ["stale_days", "Package lists refreshed at least every (days)", 2, 90, "Older lists do not show new updates, so the counts say nothing."],
  ["quiet_days", "Warn when nothing was installed for (days)", 7, 365, "Only while updates are waiting."],
  ["eol_warn_days", "Warn before an operating system's end of life (days)", 0, 365, ""],
];

export async function buildUpdatesSettingsCard() {
  const doc = await get("/api/updates");
  const card = h("div", { class: "card" });
  card.appendChild(h("h2", {}, "Updates"));
  card.appendChild(h("p", { class: "hint" }, "When a host's updates show under Needs attention and on the Updates page. Netlens reads the waiting updates; it installs nothing."));
  const form = h("form", { class: "edit-form" });
  const inputs = {};
  for (const [key, label, min, max, tip] of FIELDS) {
    inputs[key] = h("input", { type: "number", name: key, min: String(min), max: String(max), step: "1", value: String(doc.settings[key]) });
    form.append(h("div", { class: "field" }, h("label", { title: tip }, label), inputs[key]));
  }
  form.append(h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "submit" }, "Save")));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await put("/api/updates/settings", Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, Number(el.value)])));
      toast("Saved", "success");
    } catch (err) { toast(err.message || "Could not save", "error"); }
  });
  card.appendChild(form);
  return card;
}
