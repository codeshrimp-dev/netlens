// The storage map: where the data on the network lives, as blocks sized by the space they take (network -> device -> pool or disk -> share or folder).
// Click a block to open it; the path above the map goes back. The colour tells content, backup, growth or how full a pool or disk is.
import { get } from "../api.js";
import { h, clear } from "../util.js";
import { pageHead, tile, tileRow, emptyState } from "../ui.js";
import { bytes } from "./backups.js";

const CONTENT = {
  documents: ["#1d4ed8", "Documents and shares"], media: ["#7c3aed", "Video, photos and music"], vm: ["#0e7490", "Virtual machine disks"],
  backup: ["#047857", "Backups"], containers: ["#4338ca", "Containers"], database: ["#a21caf", "Databases"], logs: ["#b45309", "Logs"],
  system: ["#475569", "Operating system"], other: ["#64748b", "Other"],
};
const BACKUP = { ok: ["#15803d", "Backed up"], failing: ["#b45309", "Backup failing or old"], none: ["#b91c1c", "No backup known"], is_backup: ["#0e7490", "Is a backup"] };
const MODES = [["content", "Content"], ["backup", "Backup"], ["growth", "Growth"], ["fill", "Fill"]];
const KIND = { network: "Network", device: "Device", pool: "Pool", volume: "Share or volume", disk: "Disk", folder: "Folder", store: "Backup store", rest: "Other data" };

let mode = "content";
let path = [];               // ids from the root to the open block
let picked = null;           // id of the block shown on the right

function growthColour(n) {
  if (n.growth === null || n.growth === undefined) return ["#64748b", "No history yet"];
  const r = n.size ? (n.growth / n.size) * (30 / Math.max(n.growth_days || 30, 1)) : 0;          // share of its size per month
  if (r > 0.05) return ["#c2410c", "Fast: over 5% a month"];
  if (r > 0.005) return ["#1d4ed8", "Growing"];
  if (r < -0.005) return ["#0f766e", "Shrinking"];
  return ["#475569", "Steady"];
}

function fillColour(n) {
  if (!n.total) return ["#64748b", "Size unknown"];
  const p = n.size / n.total;
  if (p >= 0.95) return ["#b91c1c", "Over 95% full"];
  if (p >= 0.85) return ["#b45309", "Over 85% full"];
  if (p >= 0.6) return ["#1d4ed8", "60 to 85% full"];
  return ["#15803d", "Under 60% full"];
}

const colourOf = (n) => (mode === "content" ? CONTENT[n.content] || CONTENT.other : mode === "backup" ? BACKUP[(n.backup || {}).state] || BACKUP.none
  : mode === "growth" ? growthColour(n) : fillColour(n));

function legend() {
  const items = mode === "content" ? Object.values(CONTENT) : mode === "backup" ? Object.values(BACKUP)
    : mode === "growth" ? [["#c2410c", "Fast: over 5% a month"], ["#1d4ed8", "Growing"], ["#475569", "Steady"], ["#0f766e", "Shrinking"], ["#64748b", "No history yet"]]
      : [["#15803d", "Under 60% full"], ["#1d4ed8", "60 to 85% full"], ["#b45309", "Over 85% full"], ["#b91c1c", "Over 95% full"], ["#64748b", "Size unknown"]];
  return h("div", { class: "smap-legend" }, ...items.map(([c, t]) => h("span", {}, h("i", { style: `background:${c}` }), t)));
}

// Squarified treemap: rows of blocks whose sides are as close to square as the sizes allow.
function squarify(items, x, y, w, hgt, out) {
  if (!items.length || w <= 0 || hgt <= 0) return;
  const total = items.reduce((s, i) => s + i.size, 0);
  if (!total) return;
  if (items.length === 1) { out.push({ n: items[0], x, y, w, h: hgt }); return; }
  const scale = (w * hgt) / total;
  const side = Math.min(w, hgt);
  const worst = (row) => {
    const s = row.reduce((a, b) => a + b.size * scale, 0);
    const mx = Math.max(...row.map((e) => e.size * scale)), mn = Math.min(...row.map((e) => e.size * scale));
    return Math.max((side * side * mx) / (s * s), (s * s) / (side * side * mn));
  };
  let row = [], best = Infinity, i = 0;
  while (i < items.length) {
    const next = row.concat(items[i]);
    const v = worst(next);
    if (row.length && v > best) break;
    row = next; best = v; i += 1;
  }
  const area = row.reduce((a, b) => a + b.size, 0) * scale;
  if (w >= hgt) {
    const cw = area / hgt;
    let cy = y;
    for (const e of row) { const eh = (e.size * scale) / cw; out.push({ n: e, x, y: cy, w: cw, h: eh }); cy += eh; }
    squarify(items.slice(i), x + cw, y, w - cw, hgt, out);
  } else {
    const ch = area / w;
    let cx = x;
    for (const e of row) { const ew = (e.size * scale) / ch; out.push({ n: e, x: cx, y, w: ew, h: ch }); cx += ew; }
    squarify(items.slice(i), x, y + ch, w, hgt - ch, out);
  }
}

function findChain(root, ids) {
  const chain = [root];
  for (const id of ids) {
    const next = (chain[chain.length - 1].children || []).find((c) => c.id === id);
    if (!next) break;
    chain.push(next);
  }
  return chain;
}

function findNode(root, id) {
  if (root.id === id) return [root];
  for (const c of root.children || []) {
    const sub = findNode(c, id);
    if (sub) return [root, ...sub];
  }
  return null;
}

const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : "");
const span = (d) => (!d || d >= 28 ? "30 days" : `${Math.round(d)} days`);
const signed = (g) => `${g > 0 ? "+" : "−"}${bytes(Math.abs(g))}`;
const growthText = (n) => (n.growth === null || n.growth === undefined ? "No history yet" : n.growth === 0 ? "No change" : `${signed(n.growth)} in ${span(n.growth_days)}`);
const fullText = (d) => (d === null || d === undefined ? null : d === 0 ? "Full now" : d < 60 ? `Full in about ${d} day${d === 1 ? "" : "s"}` : `Full in about ${Math.round(d / 30)} months`);

export async function render(container) {
  let destroyed = false;
  let data = null;
  const body = h("div", {}, h("p", { class: "hint" }, "Loading..."));
  const head = pageHead("Storage map", "Experimental. Where the data on your network lives. Sizes come from the storage and backup plugins, the health monitors and Storage inspection (host probes). Folder names are only shown to administrators and each view is recorded in the audit log. Limits: space inside a VM also counts in its host's pool, a disk two hosts mount can show twice, content is a guess from names, backups are matched per device, remote sites are not on the map yet. Turn it off in Settings → Monitoring → Storage map.");
  head.querySelector("h1").insertBefore(h("span", { class: "tag smap-exp" }, "experimental"), head.querySelector("h1 .info-tip"));
  container.append(head, body);

  const mapBox = h("div", { class: "smap-map", role: "group", "aria-label": "Storage blocks" });
  const crumbs = h("nav", { class: "smap-crumbs", "aria-label": "Path" });
  const modes = h("div", { class: "smap-modes", role: "group", "aria-label": "Colour by" });
  const legendBox = h("div");
  const side = h("aside", { class: "card smap-side" });
  const extra = h("div", { class: "smap-extra" });

  function open(chainIds, pick) {
    path = chainIds;
    picked = pick || null;
    draw();
  }

  function drawModes() {
    clear(modes);
    modes.appendChild(h("span", { class: "hint" }, "Colour by"));
    for (const [k, label] of MODES) {
      modes.appendChild(h("button", { type: "button", class: `btn smap-mode${mode === k ? " on" : ""}`, "aria-pressed": String(mode === k), onclick: () => { mode = k; draw(); } }, label));
    }
  }

  function drawMap(node) {
    clear(mapBox);
    const kids = (node.children || []).filter((c) => c.size > 0).sort((a, b) => b.size - a.size);
    if (!kids.length) {
      mapBox.appendChild(h("div", { class: "smap-empty" }, h("p", {}, node.kind === "folder" || node.kind === "rest" ? "Netlens does not look deeper than this." : "Nothing inside is known.")));
      return;
    }
    const W = mapBox.clientWidth || 900, H = mapBox.clientHeight || 520;
    const rects = [];
    squarify(kids, 0, 0, W, H, rects);
    for (const { n, x, y, w, h: hh } of rects) {
      const [colour] = colourOf(n);
      const canOpen = (n.children || []).length > 0;
      const label = w > 90 && hh > 46;
      const b = h("button", { type: "button", class: `smap-tile${picked === n.id ? " picked" : ""}`, style: `left:${x}px;top:${y}px;width:${w}px;height:${hh}px;background:${colour}`,
        title: `${n.name} · ${bytes(n.size)}${canOpen ? " · click to open" : ""}`, "aria-label": `${n.name}, ${bytes(n.size)}${canOpen ? ", open" : ""}`,
        onclick: () => (canOpen ? open([...path, n.id], n.id) : open(path, n.id)) },
      label ? h("span", { class: "smap-name" }, n.name) : null,
      label ? h("span", { class: "smap-size" }, `${bytes(n.size)} · ${pct(n.size, node.size)}`) : null,
      label && hh > 70 && n.kind === "device" && n.total ? h("span", { class: "smap-sub" }, `${pct(n.size, n.total)} of ${bytes(n.total)} used`) : null);
      mapBox.appendChild(b);
    }
  }

  function drawSide(node, parent, owner) {
    clear(side);
    const b = (n) => n.backup || {};
    side.append(...[h("div", { class: "smap-kind" }, (KIND[node.kind] || node.kind) + (node.detail ? ` · ${node.detail}` : "")),
      h("h2", {}, node.path || node.name),
      owner && owner !== node ? h("p", { class: "hint" }, owner.device_id ? h("a", { href: `#/device/${owner.device_id}` }, owner.name) : owner.name) : null,
      h("div", { class: "smap-big" }, bytes(node.size)),
      parent ? h("p", { class: "hint" }, `${pct(node.size, parent.size)} of ${parent.name}`) : null].filter(Boolean));
    if (node.total) {
      const p = Math.min(100, Math.round((node.size / node.total) * 100));
      side.append(h("div", { class: "usage-bar", role: "img", "aria-label": `${p} percent used` }, h("div", { class: `usage-fill ${p >= 95 ? "bad" : p >= 85 ? "warn" : ""}`, style: `width:${p}%` })),
        h("p", { class: "hint" }, `${bytes(node.size)} of ${bytes(node.total)} used`));
    }
    const rows = [
      ["Change", growthText(node)],
      ["Fills up", fullText(node.days_to_full)],
      ["Content", (CONTENT[node.content] || CONTENT.other)[1]],
      ["Backup", b(node).text],
      ["Used by", (node.used_by || []).join(", ") || null],
      ["Read from", node.source || null],
    ].filter(([, v]) => v);
    side.appendChild(h("dl", { class: "smap-facts" }, ...rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])));
    const acts = h("div", { class: "page-actions" });
    const shown = path.length ? path[path.length - 1] : data.root.id;
    if ((node.children || []).length && shown !== node.id) {
      const chain = findNode(data.root, node.id) || [];
      acts.appendChild(h("button", { type: "button", class: "btn primary", onclick: () => open(chain.slice(1).map((c) => c.id), node.id) }, "Open"));
    }
    if (node.device_id) acts.appendChild(h("a", { class: "btn", href: `#/device/${node.device_id}` }, "Open device"));
    if (acts.childNodes.length) side.appendChild(acts);
  }

  function drawExtra() {
    clear(extra);
    if (data.largest.length) {
      const t = h("table", { class: "data" });
      t.appendChild(h("thead", {}, h("tr", {}, ...["Folder or share", "Device", "Size", "Change", "Backup"].map((c) => h("th", { scope: "col" }, c)))));
      const tb = h("tbody");
      for (const x of data.largest) {
        const chain = findNode(data.root, x.id) || [];
        const go = () => { open(chain.slice(1, -1).map((c) => c.id), x.id); mapBox.scrollIntoView({ behavior: "smooth", block: "nearest" }); };
        tb.appendChild(h("tr", {},
          h("th", { scope: "row" }, h("button", { type: "button", class: "smap-link", onclick: go }, x.name)),
          h("td", {}, x.device_id ? h("a", { href: `#/device/${x.device_id}` }, x.device) : x.device),
          h("td", { class: "num" }, bytes(x.size)),
          h("td", { class: `num${x.growth > x.size * 0.05 * (Math.max(x.growth_days || 30, 1) / 30) ? " warn-text" : ""}` }, x.growth === null || x.growth === undefined || x.growth === 0 ? "" : `${signed(x.growth)} in ${span(x.growth_days)}`),
          h("td", { class: (x.backup || {}).state === "none" ? "error" : (x.backup || {}).state === "failing" ? "warn-text" : "" }, (BACKUP[(x.backup || {}).state] || BACKUP.none)[1])));
      }
      t.appendChild(tb);
      extra.appendChild(h("section", { class: "card" }, h("h2", {}, "Largest folders and shares"), h("div", { class: "table-wrap" }, t)));
    }
    if (data.worth_a_look.length) {
      extra.appendChild(h("section", { class: "card" }, h("h2", {}, "Worth a look"),
        h("ul", { class: "smap-worth" }, ...data.worth_a_look.map((w) => {
          const chain = w.id ? findNode(data.root, w.id) || [] : [];
          return h("li", { class: w.level === "critical" ? "error" : "" }, chain.length
            ? h("button", { type: "button", class: "smap-link", onclick: () => open(chain.slice(1, -1).map((c) => c.id), w.id) }, w.text) : w.text);
        }))));
    }
  }

  function draw() {
    if (!data) return;
    const chain = findChain(data.root, path);
    path = chain.slice(1).map((c) => c.id);
    const node = chain[chain.length - 1];
    clear(crumbs);
    chain.forEach((c, i) => {
      if (i) crumbs.appendChild(h("span", { class: "hint", "aria-hidden": "true" }, "›"));
      crumbs.appendChild(i === chain.length - 1 ? h("strong", { "aria-current": "location" }, c.name)
        : h("button", { type: "button", class: "smap-link", onclick: () => open(chain.slice(1, i + 1).map((z) => z.id), null) }, c.name));
    });
    drawModes();
    drawMap(node);
    clear(legendBox);
    legendBox.appendChild(legend());
    const sel = picked ? (findNode(data.root, picked) || []) : chain;
    const selNode = sel[sel.length - 1] || node;
    drawSide(selNode, sel[sel.length - 2] || null, sel.find((c) => c.kind === "device") || null);
  }

  function drawPage() {
    clear(body);
    const s = data.summary;
    if (!data.root.children.length) {
      body.appendChild(emptyState("Nothing to put on the map yet",
        "The map is built from what Netlens already collects: a storage or backup plugin (pools, shares, backup stores), a health monitor on a host (its disks) and Storage inspection (the biggest folders on a host).",
        h("a", { class: "btn primary", href: "#/settings/plugin-browse" }, "Open the Plugin store"), h("a", { class: "btn", href: "#/settings/hosts" }, "Set up host monitoring")));
      return;
    }
    const firstFull = s.first_full;
    const jump = (id) => () => { const c = findNode(data.root, id) || []; open(c.slice(1, -1).map((x) => x.id), id); };
    body.appendChild(tileRow(
      tile("used", bytes(s.used), s.total ? `${pct(s.used, s.total)} of ${bytes(s.total)}` : "", ""),
      tile(`change in ${span(s.growth_days)}`, s.growth === null ? "–" : s.growth === 0 ? "No change" : signed(s.growth), "What really changed in that time, from the history of the health monitors, the storage plugins and the snapshots of Storage inspection. Space freed by a clean-up counts as a fall.", ""),
      tile("first to fill up", firstFull ? fullText(firstFull.days).replace("Full in about ", "") : "–", firstFull ? `${firstFull.name} on ${firstFull.device}` : "Nothing is filling up at the current rate", firstFull && firstFull.days < 30 ? "bad" : firstFull && firstFull.days < 180 ? "warn" : "", firstFull ? jump(firstFull.id) : null),
      tile("without a known backup", bytes(s.no_backup), "Data on devices that no backup plugin reports a recent copy of. Backup stores themselves are left out.", s.no_backup ? "warn" : "", s.no_backup ? () => { mode = "backup"; open([], null); } : null),
      tile("is backup data", bytes(s.backup_data), "", ""),
    ));
    body.appendChild(h("div", { class: "smap-layout" },
      h("section", { class: "card smap-main" }, h("div", { class: "smap-bar" }, crumbs, modes), mapBox, legendBox),
      side));
    body.appendChild(extra);
    drawExtra();
    requestAnimationFrame(draw);
  }

  async function load() {
    try {
      data = await get("/api/storage/map");
    } catch (err) {
      if (destroyed) return;
      clear(body);
      if (err.status === 403 && /is off/.test(err.message || "")) {
        body.appendChild(emptyState("The storage map is off", "It is an experimental feature that shows where data sits; an administrator turns it on.",
          h("a", { class: "btn primary", href: "#/settings/storagemap" }, "Open the setting")));
      } else body.appendChild(h("p", { class: "error" }, err.message || "Could not load the storage map."));
      return;
    }
    if (!destroyed) drawPage();
  }

  await load();
  let lastW = 0;
  const ro = new ResizeObserver(() => { if (mapBox.clientWidth && mapBox.clientWidth !== lastW) { lastW = mapBox.clientWidth; draw(); } });
  ro.observe(mapBox);
  const timer = setInterval(() => { if (!document.hidden) load(); }, 300000);
  return () => { destroyed = true; clearInterval(timer); ro.disconnect(); };
}
