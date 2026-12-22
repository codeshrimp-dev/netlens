import { get, put, post } from "../api.js";
import { fmtBytes } from "../charts.js";
import { h, clear, toast, timeAgo } from "../util.js";

// Settings → Data → Off-site copy: every scheduled backup is also encrypted with a passphrase and stored somewhere else.
const saved = (on, text = "") => (on ? "saved; type to replace" : text);
const field = (label, input, title = "") => h("div", { class: "field" }, h("label", title ? { title } : {}, label), input);
const text = (name, value, placeholder = "") => h("input", { type: "text", name, value: value ?? "", placeholder, autocomplete: "off" });
const secret = (name, on, placeholder = "") => h("input", { type: "password", name, autocomplete: "new-password", placeholder: saved(on, placeholder) });

function forms(info) {
  const s3 = {
    endpoint: text("endpoint", info.s3.endpoint, "https://s3.eu-central-003.backblazeb2.com"), region: text("region", info.s3.region, "found by itself for most services"),
    bucket: text("bucket", info.s3.bucket), prefix: text("prefix", info.s3.prefix.replace(/\/$/, ""), "optional"), key_id: text("key_id", info.s3.key_id), secret: secret("secret", info.s3.secret_set),
  };
  const sftp = {
    host: text("host", info.sftp.host, "nas.example.com or 192.168.0.9"), port: h("input", { type: "number", name: "port", min: "1", max: "65535", value: String(info.sftp.port) }), username: text("username", info.sftp.username),
    password: secret("password", info.sftp.password_set), private_key: h("textarea", { name: "private_key", rows: "3", placeholder: saved(info.sftp.private_key_set, "instead of a password"), autocomplete: "off", spellcheck: "false" }),
    path: text("path", info.sftp.path, "folder on the server"),
  };
  const folder = { path: text("folder", info.folder.path, "/offsite") };
  const boxes = {
    s3: [field("Address of the service", s3.endpoint, "Backblaze B2, Cloudflare R2, AWS S3, Wasabi, MinIO: the S3 endpoint, without the bucket"), field("Bucket", s3.bucket), field("Folder in the bucket", s3.prefix),
      field("Region", s3.region), field("Key id", s3.key_id, "Make a key for this bucket only: it needs to list, read, write and delete files"), field("Secret key", s3.secret)],
    sftp: [field("Server", sftp.host), field("Port", sftp.port), field("User name", sftp.username, "A login of its own that can only reach the folder for the backups"), field("Password", sftp.password), field("Private key", sftp.private_key),
      field("Folder", sftp.path)],
    folder: [field("Folder", folder.path, "A folder on another disk or a mounted share, given to the container as a volume")],
  };
  const read = {
    s3: () => Object.fromEntries(Object.entries(s3).map(([k, el]) => [k, el.value.trim()])),
    sftp: () => ({ ...Object.fromEntries(Object.entries(sftp).map(([k, el]) => [k, el.value.trim()])), password: sftp.password.value, port: Number(sftp.port.value) }),
    folder: () => ({ path: folder.path.value.trim() }),
  };
  return { boxes, read };
}

function state(info) {
  const st = info.status || {};
  if (!info.enabled) return [];
  if (!st.at) return [h("p", { class: "hint" }, "The newest backup is copied within a minute or two.")];
  if (!st.ok) return [h("p", { class: "error" }, `The last copy FAILED ${timeAgo(st.at)}: ${st.error}.${st.last_ok ? ` The last good one was ${timeAgo(st.last_ok)}.` : ""}`)];
  return [h("p", { class: "hint", title: st.name }, `Last copy ${timeAgo(st.at)}: ${fmtBytes(st.size)}. ${st.copies} cop${st.copies === 1 ? "y" : "ies"} kept there.`), st.warning ? h("p", { class: "warn-note" }, `${st.warning}.`) : null].filter(Boolean);
}

export async function buildOffsiteCard() {
  const card = h("div", { class: "card" });
  function draw(info) {
    clear(card);
    card.appendChild(h("h2", {}, "Off-site copy"));
    card.appendChild(h("p", { class: "hint" },
      "Scheduled backups are on the same disk as Netlens. Here each one is also encrypted and stored somewhere else, so that a broken disk or a stolen server does not take the history along. " +
      "To restore on an empty machine you need one of the copies and the passphrase, nothing else: Settings → Backup → Restore from file."));
    const enabled = h("input", { type: "checkbox", name: "enabled" });
    enabled.checked = info.enabled;
    const kind = h("select", { name: "kind" }, Object.entries(info.kinds).map(([k, label]) => h("option", { value: k, selected: k === info.kind }, label)));
    const keep = h("input", { type: "number", name: "keep", min: "1", max: "365", value: String(info.keep) });
    const pass = secret("passphrase", info.passphrase_set, `at least ${info.min_passphrase} characters`);
    const pass2 = h("input", { type: "password", name: "passphrase2", autocomplete: "new-password" });
    const pass2Row = field("Repeat the passphrase", pass2);
    pass2Row.hidden = true;
    pass.addEventListener("input", () => { pass2Row.hidden = !pass.value; });
    const { boxes, read } = forms(info);
    const place = h("fieldset", {}, h("legend", {}, "Where the copies go"));
    const show = () => place.replaceChildren(h("legend", {}, "Where the copies go"), field("Kind", kind), ...boxes[kind.value],
      ...(kind.value === "sftp" && info.sftp.fingerprint ? [forget()] : []));
    const forget = () => {
      const btn = h("button", { type: "button", class: "btn", title: info.sftp.fingerprint }, "Forget the host key of the server");
      btn.addEventListener("click", async () => {
        if (!window.confirm("Forget the host key? Only do this when the server was reinstalled or replaced: the next connection remembers whatever key it gets.")) return;
        try { draw(await put("/api/offsite", { sftp: { fingerprint: "" } })); toast("Forgotten", "success"); } catch (err) { toast(err.message || "Failed", "error"); }
      });
      return h("div", { class: "field" }, btn);
    };
    kind.addEventListener("change", show);
    show();
    const body = () => ({ kind: kind.value, [kind.value]: read[kind.value]() });
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const test = h("button", { class: "btn", type: "button", title: "Writes a small file there, reads it back and removes it" }, "Test the place");
    const run = h("button", { class: "btn", type: "button", hidden: !info.enabled }, "Copy now");
    const busy = async (btn, label, work) => {
      const before = btn.textContent;
      for (const b of [save, test, run]) b.disabled = true;
      btn.textContent = label;
      try { await work(); } catch (err) { toast(err.message || "Failed", "error"); }
      for (const b of [save, test, run]) b.disabled = false;
      btn.textContent = before;
    };
    test.addEventListener("click", () => busy(test, "Testing…", async () => { await post("/api/offsite/test", body()); toast("A file was written, read back and removed", "success"); }));
    run.addEventListener("click", () => busy(run, "Copying…", async () => { draw(await post("/api/offsite/run")); toast("Copied", "success"); }));
    const form = h("form", { class: "edit-form" },
      h("div", { class: "field" }, h("label", { class: "check" }, enabled, " Copy every scheduled backup to another place")),
      info.schedule_on ? null : h("p", { class: "warn-note" }, "Scheduled backups are off: ", h("a", { href: "#/settings/backup" }, "switch them on first"), "."),
      place,
      h("fieldset", {}, h("legend", {}, "The copies"),
        field("Passphrase", pass, "The copies are encrypted with it, and they hold the key of the stored passwords. Keep it in your password manager: without it the copies are worthless, and nobody can recover it. Copies made before a change keep the old one."), pass2Row,
        field("Copies to keep", keep)),
      ...state(info),
      h("div", { class: "form-actions" }, save, test, run));
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (pass.value && pass.value !== pass2.value) return void toast("The two passphrases are not the same", "error");
      busy(save, "Saving…", async () => {
        draw(await put("/api/offsite", { enabled: enabled.checked, keep: Number(keep.value), ...body(), ...(pass.value ? { passphrase: pass.value } : {}) }));
        toast("Saved", "success");
      });
    });
    card.appendChild(form);
  }
  draw(await get("/api/offsite"));
  return card;
}
