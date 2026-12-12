import { get, put } from "../api.js";
import { h, toast } from "../util.js";
import { setFeatures } from "../mainnav.js";

// Settings → Monitoring → Storage map: off until an administrator turns it on, because it shows where data sits and (with Storage inspection) folder names.
export async function buildStorageMapSettingsCard() {
  const doc = await get("/api/storage/map/settings");
  const card = h("div", { class: "card" });
  card.appendChild(h("h2", {}, "Storage map ", h("span", { class: "tag" }, "experimental")));
  card.appendChild(h("p", { class: "hint" }, "Monitoring → Storage map shows where the data on your network lives and how much space it takes, built from the storage and backup plugins, the health monitors and Storage inspection. It reveals where data sits and, with Storage inspection, folder names: only administrators see it, every view is in the audit log, and the language model gets folder names only when Host probes allows names."));
  card.appendChild(h("p", { class: "hint" }, "Limits: space inside a virtual machine also counts in its host's pool; a disk two hosts mount can show twice; the content is a guess from names (folders are never opened); backups are matched per device, not per folder; devices of remote sites are not on the map yet."));
  const box = h("input", { type: "checkbox", name: "enabled" });
  box.checked = !!doc.enabled;
  const form = h("form", { class: "edit-form" });
  form.append(
    h("div", { class: "field" }, h("label", { class: "check" }, box, " Show the storage map")),
    h("div", { class: "form-actions" }, h("button", { class: "btn primary", type: "submit" }, "Save")),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const out = await put("/api/storage/map/settings", { enabled: box.checked });
      toast(out.enabled ? "Storage map turned on" : "Storage map turned off", "success");
      try { setFeatures(await get("/api/features")); } catch { /* the menu catches up on the next load */ }
    } catch (err) { toast(err.message || "Could not save", "error"); }
  });
  card.appendChild(form);
  return card;
}
