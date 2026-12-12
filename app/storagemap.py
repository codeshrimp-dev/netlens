"""The storage map: where the data on the network lives, as one tree (network -> device -> pool or disk -> share or folder), like a disk scanner for the whole network.

Built from what Netlens already collects; nothing here logs in anywhere:
- storage plugins (NAS, SAN, Ceph ...): systems, pools and the volumes or shares in them;
- backup plugins: the stores of a backup server (the data there *is* a backup);
- host monitors: the size and use of every disk of a monitored host;
- host probes (Storage inspection): the biggest folders two levels deep on every disk of a host.

When a device is known through more than one of these, the most detailed wins (a plugin's pools over the probe's folders over the monitor's disks), so
space is not counted twice. Space inside a virtual machine is also space in its host's pool; that is told once in the summary, not subtracted.

Folder names come only from the host probes. They are private: the API is for administrators, a view is an audit line, and the language model gets
them only when Settings -> Host probes allows names (`names_to_llm`).
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from typing import Any

from app import tsdb
from app.stamps import STAMP

SPAN = 30 * 86400                 # growth is the change over at most the last 30 days (never projected from a shorter history)
FRESH_MONITOR = 3 * 3600          # a disk reading older than this is not shown
BACKUP_FRESH = 3 * 86400          # a backup older than this does not count as "backed up"
MIN_LEAF = 0.004                  # folders smaller than this share of their parent go into "other"
USED_METRIC = "storage_used_b"   # recorded per pool and volume when a storage plugin syncs (entity device = the system's device)

# What a name says about the data in it (a guess from the name only; the folder is never opened). First match wins.
CONTENT = [
    ("backup", r"backup|bak\b|veeam|timemachine|time.machine|\bpbs\b|borg|restic|duplicati|urbackup|snapshots?\b|dumps?\b|datastore|vzdump|bacula|acronis"),
    ("media", r"media|movies?|films?|video|tv\b|series|photos?|pictures|music|audio|plex|jellyfin|emby|footage|camera|surveillance|recordings?|nvr|frigate|immich|downloads?|torrents?"),
    ("vm", r"\bvms?\b|vm-|virtual|qemu|images?\b|vmdk|vhdx?|disk-|rbd|kvm|libvirt|hyper-?v|xen|datastore\d|iso\b|isos\b|templates?\b"),
    ("containers", r"docker|containers?|overlay2?|podman|k3s|kubelet|containerd|portainer|appdata|volumes\b"),
    ("database", r"\bdbs?\b|database|mysql|mariadb|postgres|pgsql|mongo|redis|influx|elastic|sql|clickhouse|prometheus|victoria"),
    ("logs", r"\blogs?\b|journal|syslog|audit\b"),
    ("system", r"^(/|[a-z]:\\?)$|/(usr|bin|sbin|lib|lib64|boot|opt|etc|snap|var/lib/apt|var/cache)\b|\\windows\b|program files|programdata|\\\$recycle|system volume|pagefile|swap"),
    ("documents", r"home|users?\b|documents?|shares?\b|projects?|profiles?|office|finance|hr\b|team|public|nextcloud|owncloud|seafile|files?\b|data\b|work"),
]
CONTENT_RE = [(k, re.compile(p, re.I)) for k, p in CONTENT]
CONTENT_TITLES = {"backup": "Backups", "media": "Video, photos and music", "vm": "Virtual machine disks", "containers": "Containers", "database": "Databases",
                  "logs": "Logs", "system": "Operating system", "documents": "Documents and shares", "other": "Other", "free": "Free"}


ENABLED_KEY = "storagemap.enabled"


def enabled(conn) -> bool:
    """The storage map is off until an administrator turns it on (Settings → Monitoring → Storage map): it shows folder names and where data sits."""
    from app.db import get_setting
    return get_setting(conn, ENABLED_KEY) == "1"


def set_enabled(conn, on: bool) -> bool:
    from app.db import set_setting
    set_setting(conn, ENABLED_KEY, "1" if on else "0")
    return bool(on)


def content_of(name: str) -> str:
    for key, rx in CONTENT_RE:
        if rx.search(name or ""):
            return key
    return "other"


def _epoch(stamp: str | None) -> float | None:
    try:
        return datetime.strptime(stamp, STAMP).replace(tzinfo=UTC).timestamp() if stamp else None
    except ValueError:
        return None


def _node(nid: str, name: str, kind: str, size: float, **extra: Any) -> dict[str, Any]:
    node = {"id": nid, "name": name, "kind": kind, "size": max(0, int(size or 0)), "total": None, "content": None, "growth": None, "growth_days": None, "backup": None,
            "days_to_full": None, "source": "", "device_id": None, "private": False, "children": []}
    node.update(extra)
    return node


# ----------------------------------------------------------------------------- recording (storage plugins)
def record_usage(conn, plugin_id: str, data: dict, now: float | None = None) -> int:
    """Keep the used bytes of every pool and volume of a storage plugin over time, so the map can tell growth. Only systems that are a known device."""
    store = tsdb.for_conn(conn)
    if store is None:
        return 0
    device_of = {r["system_id"]: r["device_id"] for r in conn.execute("SELECT system_id, device_id FROM storage_systems WHERE plugin_id = ?", (plugin_id,))}
    points = []
    for p in data.get("pools") or []:
        if device_of.get(p.get("system_id")) and p.get("used") is not None:
            points.append(("device", device_of[p["system_id"]], USED_METRIC, p["used"], f"pool:{p['name']}"[:60], "B"))
    for v in data.get("volumes") or []:
        if device_of.get(v.get("system_id")) and v.get("used") is not None:
            points.append(("device", device_of[v["system_id"]], USED_METRIC, v["used"], f"vol:{v['name']}"[:60], "B"))
    return store.record(points, ts=int(now if now is not None else time.time())) if points else 0


# ----------------------------------------------------------------------------- the tree
class _Ctx:
    def __init__(self, conn, now: float):
        self.conn, self.now = conn, now
        self.store = tsdb.for_conn(conn)
        self.names = {r["id"]: r["custom_name"] or r["hostname"] or r["primary_ip"] or f"device {r['id']}" for r in conn.execute("SELECT id, custom_name, hostname, primary_ip FROM devices")}
        self.backups = self._backups()

    def _backups(self) -> dict[int, dict[str, Any]]:
        """Per device: how many backup servers hold a recent good copy, and whether a backup is failing or old."""
        out: dict[int, dict[str, Any]] = {}
        try:
            rows = conn_rows(self.conn, "SELECT plugin_id, server_id, device_id, last_backup, last_state, stale FROM backup_targets WHERE device_id IS NOT NULL")
        except Exception:                      # noqa: BLE001 - an old database without the table
            rows = []
        for r in rows:
            b = out.setdefault(r["device_id"], {"servers": set(), "failing": False, "last": None})
            at = _epoch(r["last_backup"])
            if r["last_state"] in ("ok", "warning") and at and self.now - at <= BACKUP_FRESH and not r["stale"]:
                b["servers"].add((r["plugin_id"], r["server_id"]))
            else:
                b["failing"] = True
            if at and (b["last"] is None or at > b["last"]):
                b["last"] = at
        return out

    def backup_of(self, device_id: int | None) -> dict[str, Any]:
        b = self.backups.get(device_id) if device_id else None
        if not b:
            return {"state": "none", "copies": 0, "text": "No backup Netlens knows of"}
        copies = len(b["servers"])
        if copies:
            return {"state": "ok", "copies": copies, "text": f"{copies} backup server{'s' if copies > 1 else ''} hold{'' if copies > 1 else 's'} a recent copy of this device"}
        return {"state": "failing", "copies": 0, "text": "The last backup failed or is older than 3 days"}

    def growth(self, device_id: int | None, metric: str, label: str, now_value: float | None, invert: bool = False) -> tuple[float | None, float | None]:
        """(change, days): the change since the oldest point of the last 30 days, at least 3 days back. invert: the metric is free space, so growth is its fall.
        The change is what really happened in those days; it is not stretched to a month (a clean-up of a few days would look like a trend)."""
        if self.store is None or not device_id or now_value is None:
            return None, None
        try:
            pts = self.store.query("device", device_id, metric, label, span=SPAN, end=int(self.now), points=60)["points"]
        except Exception:                      # noqa: BLE001 - no history is not an error
            return None, None
        pts = [p for p in pts if p[1] is not None]
        if len(pts) < 2 or self.now - pts[0][0] < 3 * 86400:
            return None, None
        then = pts[0][1]
        return round((then - now_value) if invert else (now_value - then)), round((self.now - pts[0][0]) / 86400, 1)


def _g(pair: tuple) -> dict[str, Any]:
    return {"growth": pair[0], "growth_days": pair[1]}


def conn_rows(conn, sql: str, args: tuple = ()) -> list:
    return conn.execute(sql, args).fetchall()


def _fill(node: dict[str, Any]) -> None:
    if node["total"] and node["growth"] and node["growth"] > 0 and node["growth_days"]:
        free = node["total"] - node["size"]
        node["days_to_full"] = max(0, round(free / (node["growth"] / node["growth_days"]))) if free > 0 else 0


def _remainder(parent: dict[str, Any], name: str = "Other") -> None:
    """Space of the parent that its children do not account for, as one block (a pool's data outside its shares, files directly in a folder)."""
    rest = parent["size"] - sum(c["size"] for c in parent["children"])
    if parent["children"] and rest > parent["size"] * MIN_LEAF:
        parent["children"].append(
            _node(
                parent["id"] + "/~",
                name,
                "rest",
                rest,
                content=content_of(parent.get("path") or parent["name"]) if parent["kind"] != "disk" else "other",
                backup=parent["backup"],
                source=parent["source"],
                device_id=parent["device_id"],
                private=parent["private"],
            )
        )


def _plugin_devices(ctx: _Ctx) -> dict[str, dict[str, Any]]:
    conn, out = ctx.conn, {}
    for s in conn_rows(conn, "SELECT * FROM storage_systems ORDER BY LOWER(name)"):
        key = f"d{s['device_id']}" if s["device_id"] else f"s:{s['plugin_id']}:{s['system_id']}"
        dev = out.get(key) or _node(key, ctx.names.get(s["device_id"]) or s["name"], "device", 0, device_id=s["device_id"], source=f"{s['vendor'] or s['plugin_id']} plugin".strip(),
                                    detail=" ".join(x for x in (s["vendor"], s["model"]) if x), backup=ctx.backup_of(s["device_id"]))
        out[key] = dev
        pools = conn_rows(conn, "SELECT * FROM storage_pools WHERE plugin_id = ? AND system_id = ? ORDER BY used DESC", (s["plugin_id"], s["system_id"]))
        vols = conn_rows(conn, "SELECT * FROM storage_volumes WHERE plugin_id = ? AND system_id = ? ORDER BY used DESC", (s["plugin_id"], s["system_id"]))
        by_pool: dict[str | None, list] = {}
        for v in vols:
            by_pool.setdefault(v["pool_id"], []).append(v)
        for p in pools:
            if p["used"] is None:
                continue
            pn = _node(f"{key}/p:{p['pool_id']}", p["name"], "pool", p["used"], total=p["total"], content=content_of(p["name"]), device_id=s["device_id"], source=dev["source"],
                       detail=p["raid"] or "", health=p["health"], backup=dev["backup"], **_g(ctx.growth(s["device_id"], USED_METRIC, f"pool:{p['name']}"[:60], p["used"])))
            for v in by_pool.pop(p["pool_id"], []):
                pn["children"].append(_volume(ctx, key, s, v, dev))
            pn["children"] = [c for c in pn["children"] if c["size"] > 0]
            _remainder(pn, "Outside the shares")
            _fill(pn)
            dev["children"].append(pn)
        for v in sum(by_pool.values(), []):                # volumes without a (known) pool
            vn = _volume(ctx, key, s, v, dev)
            if vn["size"] > 0:
                dev["children"].append(vn)
    return out


def _volume(ctx: _Ctx, key: str, s, v, dev) -> dict[str, Any]:
    clients = [ctx.names.get(c.get("device_id")) or c.get("ip") for c in json.loads(v["clients"] or "[]")]
    n = _node(f"{key}/v:{v['volume_id']}", v["name"], "volume", v["used"] or 0, total=v["size"], content=content_of(v["name"]), device_id=s["device_id"], source=dev["source"],
              detail=" · ".join(x for x in (v["kind"], v["protocol"]) if x), health=v["health"], backup=dev["backup"], used_by=[c for c in clients if c][:8],
              **_g(ctx.growth(s["device_id"], USED_METRIC, f"vol:{v['name']}"[:60], v["used"])))
    _fill(n)
    return n


def _backup_devices(ctx: _Ctx, have: dict[str, dict[str, Any]]) -> None:
    try:
        servers = conn_rows(ctx.conn, "SELECT * FROM backup_servers")
    except Exception:                          # noqa: BLE001
        return
    for srv in servers:
        key = f"d{srv['device_id']}" if srv["device_id"] else f"b:{srv['plugin_id']}:{srv['server_id']}"
        if key in have and have[key]["children"]:
            continue                            # the same box is also a storage system: its pools already hold the stores
        dev = have.get(key) or _node(key, ctx.names.get(srv["device_id"]) or srv["name"], "device", 0, device_id=srv["device_id"], source=f"{srv['plugin_id']} plugin", detail="backup server")
        dev["backup"] = {"state": "is_backup", "copies": 0, "text": "This is a backup server"}
        for st in conn_rows(ctx.conn, "SELECT * FROM backup_stores WHERE plugin_id = ? AND server_id = ? ORDER BY used DESC", (srv["plugin_id"], srv["server_id"])):
            if st["used"] is None:
                continue
            n = _node(f"{key}/b:{st['store_id']}", st["name"], "store", st["used"], total=st["total"], content="backup", device_id=srv["device_id"], source=dev["source"],
                      backup=dev["backup"], detail="backup store")
            dev["children"].append(n)
        if dev["children"]:
            have[key] = dev


def _monitor_disks(ctx: _Ctx) -> dict[int, list[dict[str, Any]]]:
    """Every disk of every host monitor: label, size, used and the growth over 30 days."""
    out: dict[int, list[dict[str, Any]]] = {}
    if ctx.store is None:
        return out
    ids = [r["device_id"] for r in conn_rows(ctx.conn, "SELECT device_id FROM host_monitors WHERE enabled = 1")]
    if not ids:
        return out
    for device_id, series in ctx.store.metrics_of_many("device", ids).items():
        pct = {s["label"]: s for s in series if s["metric"] == "disk_pct" and s["last"] is not None and s["last_ts"] and ctx.now - s["last_ts"] <= FRESH_MONITOR}
        free = {s["label"]: s for s in series if s["metric"] == "disk_free_b" and s["last"] is not None and s["last_ts"] and ctx.now - s["last_ts"] <= FRESH_MONITOR}
        for label in sorted(set(pct) & set(free)):
            p, f = pct[label]["last"], free[label]["last"]
            if p >= 100 or p <= 0:
                total = None
                used = 0
            else:
                total = f / (1 - p / 100)
                used = total - f
            if not used:
                continue
            out.setdefault(device_id, []).append({"label": label, "total": round(total), "used": round(used), **_g(ctx.growth(device_id, "disk_free_b", label, f, invert=True))})
    return out


def _probe_tree(ctx: _Ctx, key: str, device_id: int, snap: dict[str, Any], old: dict[str, Any] | None, monitor: dict[str, dict], backup: dict) -> list[dict[str, Any]]:
    """One node per disk of a storage snapshot, with the biggest folders below it (two levels, as the probe reports them)."""
    from app.hostprobe import parse

    days = None
    if old:
        a, b = _epoch(old["taken"]), _epoch(snap["taken"])
        days = (b - a) / 86400 if a and b and b > a else None
    before, used_before = {}, {}
    if old and days and days >= 3:                        # less history than that would make a month out of a blip
        for m in old["data"].get("mounts") or []:
            used_before[m["mount"]] = m.get("used")
            for d in m.get("dirs") or []:
                before[d["path"]] = d["bytes"]
    out = []
    for m in snap["data"].get("mounts") or []:
        mount = m["mount"]
        mon = monitor.get(mount) or monitor.get(mount.rstrip("\\") + "\\") or {}
        mn = _node(f"{key}/m:{mount}", mount, "disk", m.get("used") or 0, total=m.get("size") or None, content=content_of(mount), device_id=device_id,
                   source="Storage inspection (host probe)", backup=backup, growth=mon.get("growth"), growth_days=mon.get("growth_days"), taken=snap["taken"])
        if used_before.get(mount) is not None:             # the probe's own history of this disk; the monitor's only when the probe has none
            mn["growth"], mn["growth_days"] = round(mn["size"] - used_before[mount]), round(days, 1)
        dirs = {d["path"]: d["bytes"] for d in m.get("dirs") or []}
        nodes: dict[str, dict[str, Any]] = {mount: mn}
        for path in sorted(dirs, key=lambda p: (len(p), p)):
            if path.rstrip("/\\") == mount.rstrip("/\\"):
                continue
            parent = parse._parent(path)
            while parent not in nodes and len(parent) > len(mount) and parse._parent(parent) != parent:
                parent = parse._parent(parent)                  # a folder whose parent is not listed hangs from the nearest one that is
            holder = nodes.get(parent, mn)
            name = path[len(parent):].lstrip("/\\") if path.startswith(parent) else path
            g = None
            if path in before and days:
                g = round(dirs[path] - before[path])
            child = _node(f"{key}/f:{path}", name or path, "folder", dirs[path], content=content_of(path), device_id=device_id, source=mn["source"], backup=backup,
                          growth=g, growth_days=round(days, 1) if g is not None else None, private=True, path=path)
            holder["children"].append(child)
            nodes[path] = child
        for n in nodes.values():
            n["children"] = [c for c in n["children"] if c["size"] > 0]
            if n["kind"] == "folder" and n["size"] < sum(c["size"] for c in n["children"]):
                n["size"] = sum(c["size"] for c in n["children"])
            _remainder(n, "Files and smaller folders")
        _fill(mn)
        out.append(mn)
    return out


def _host_devices(ctx: _Ctx, have: dict[str, dict[str, Any]]) -> None:
    from app.hostprobe import service as probes

    monitor = _monitor_disks(ctx)
    probed = {r["device_id"] for r in conn_rows(ctx.conn, "SELECT DISTINCT device_id FROM probe_snapshots WHERE probe = 'storage' AND ok = 1")}
    for device_id in sorted(set(monitor) | probed):
        key = f"d{device_id}"
        if key in have:
            continue                            # a storage or backup plugin already tells this device's storage, in more detail
        backup = ctx.backup_of(device_id)
        dev = _node(key, ctx.names.get(device_id, f"device {device_id}"), "device", 0, device_id=device_id, backup=backup)
        mons = {d["label"]: d for d in monitor.get(device_id, [])}
        snap = probes.latest_ok(ctx.conn, device_id) if device_id in probed else None
        if snap:
            back = _epoch(snap["taken"]) - SPAN if _epoch(snap["taken"]) else None
            old = probes.latest_ok(ctx.conn, device_id, after=datetime.fromtimestamp(back, UTC).strftime(STAMP)) if back else None
            old = old if old and old["id"] != snap["id"] else None
            dev["children"] = _probe_tree(ctx, key, device_id, snap, old, mons, backup)
            dev["source"] = "Storage inspection (host probe)"
            seen = {c["name"] for c in dev["children"]}
            mons = {k: v for k, v in mons.items() if k not in seen and k.rstrip("\\") not in seen}
        for d in mons.values():
            n = _node(f"{key}/m:{d['label']}", d["label"], "disk", d["used"], total=d["total"], content=content_of(d["label"]), device_id=device_id, backup=backup,
                      growth=d["growth"], growth_days=d["growth_days"], source="Health monitor")
            _fill(n)
            dev["children"].append(n)
        dev["source"] = dev["source"] or "Health monitor"
        if dev["children"]:
            have[key] = dev


def _sum_up(node: dict[str, Any]) -> None:
    """Sizes, capacity and growth of a device or the network from its children; the content of a parent is that of its biggest share."""
    for c in node["children"]:
        if c["children"] and c["kind"] in ("device", "network"):
            _sum_up(c)
    if node["kind"] in ("device", "network"):
        node["size"] = sum(c["size"] for c in node["children"])
        caps = [c["total"] for c in node["children"]]
        node["total"] = sum(caps) if caps and all(caps) else None
        grows = [c["growth"] for c in node["children"] if c["growth"] is not None]
        node["growth"] = sum(grows) if grows else None
        spans = [c["growth_days"] for c in node["children"] if c["growth_days"]]
        node["growth_days"] = max(spans) if spans else None
    node["children"].sort(key=lambda c: -c["size"])


def _content_up(node: dict[str, Any]) -> None:
    """A block with blocks inside it takes the content that most of its space is (the name of a pool says little; its shares say more)."""
    if not node["children"]:
        node["content"] = node["content"] or "other"
        return
    for c in node["children"]:
        _content_up(c)
    by: dict[str, int] = {}
    for leaf in _leaves(node):
        by[leaf["content"]] = by.get(leaf["content"], 0) + leaf["size"]
    node["content"] = max(by, key=by.get) if by else "other"


def build(conn, now: float | None = None) -> dict[str, Any]:
    """The whole map: {"root": tree, "summary": numbers, "worth_a_look": sentences, "largest": the biggest folders and shares}."""
    ctx = _Ctx(conn, now if now is not None else time.time())
    devices = _plugin_devices(ctx)
    _backup_devices(ctx, devices)
    _host_devices(ctx, devices)
    root = _node("net", "Network", "network", 0, children=[d for d in devices.values() if d["children"]])
    _sum_up(root)
    _content_up(root)
    return {"root": root, "summary": _summary(root), "worth_a_look": _worth(root), "largest": _largest(root), "taken": datetime.fromtimestamp(ctx.now, UTC).strftime(STAMP)}


def _walk(node: dict[str, Any], path: tuple = ()):
    yield node, path
    for c in node["children"]:
        yield from _walk(c, path + (node,))


def _leaves(node: dict[str, Any]) -> list[dict[str, Any]]:
    return [n for n, _ in _walk(node) if not n["children"]]


def _summary(root: dict[str, Any]) -> dict[str, Any]:
    leaves = _leaves(root)
    filling = [n for n, _ in _walk(root) if n["days_to_full"] is not None and n["kind"] in ("pool", "disk", "volume", "store")]
    first = min(filling, key=lambda n: n["days_to_full"]) if filling else None
    owner = lambda n: next((p for p in _walk_parents(root, n) if p["kind"] == "device"), None)    # noqa: E731
    unprotected = [n for n in leaves if (n["backup"] or {}).get("state") in ("none", "failing") and n["content"] != "backup"]
    return {"used": root["size"], "total": root["total"], "growth": root["growth"], "growth_days": root["growth_days"], "devices": len(root["children"]),
            "first_full": {"name": first["name"], "device": (owner(first) or {}).get("name"), "days": first["days_to_full"], "id": first["id"]} if first else None,
            "no_backup": sum(n["size"] for n in unprotected), "no_backup_devices": len({(owner(n) or {}).get("id") for n in unprotected}),
            "backup_data": sum(n["size"] for n in leaves if n["content"] == "backup"),
            "by_content": _by_content(leaves)}


def _walk_parents(root: dict[str, Any], target: dict[str, Any]) -> list[dict[str, Any]]:
    for n, path in _walk(root):
        if n is target:
            return list(path)
    return []


def _by_content(leaves: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by: dict[str, int] = {}
    for n in leaves:
        by[n["content"] or "other"] = by.get(n["content"] or "other", 0) + n["size"]
    return [{"content": k, "title": CONTENT_TITLES.get(k, k), "size": v} for k, v in sorted(by.items(), key=lambda kv: -kv[1]) if v > 0]


def _largest(root: dict[str, Any], limit: int = 12) -> list[dict[str, Any]]:
    """The biggest shares, backup stores and folders (the deepest folder level the probe reports), biggest first."""
    out = []
    for n, path in _walk(root):
        if n["kind"] not in ("volume", "folder", "store") or any(c["kind"] == "folder" for c in n["children"]):
            continue
        dev = next((p for p in path if p["kind"] == "device"), None)
        out.append(
            {
                "id": n["id"],
                "name": n.get("path") or n["name"],
                "device": dev["name"] if dev else "",
                "device_id": n["device_id"],
                "size": n["size"],
                "growth": n["growth"],
                "growth_days": n["growth_days"],
                "backup": n["backup"],
                "content": n["content"],
                "private": n["private"],
            }
        )
    out.sort(key=lambda x: -x["size"])
    return out[:limit]


def nice(n: float | None) -> str:
    if n is None:
        return "?"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1000 or unit == "PB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") or abs(n) >= 100 else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} PB"


def _worth(root: dict[str, Any]) -> list[dict[str, Any]]:
    """A few sentences about what stands out: what fills up first, what grows fast, big data without a backup."""
    out = []
    owner = {}
    for n, path in _walk(root):
        dev = next((p for p in reversed(path) if p["kind"] == "device"), None)
        owner[n["id"]] = dev["name"] if dev else ""
    full = sorted((n for n, _ in _walk(root) if n["days_to_full"] is not None and n["days_to_full"] <= 180 and n["kind"] in ("pool", "disk", "volume", "store")), key=lambda n: n["days_to_full"])
    for n in full[:2]:
        out.append({"id": n["id"], "level": "warning" if n["days_to_full"] > 30 else "critical",
                    "text": f"{n['name']} on {owner[n['id']]} is full in about {_days(n['days_to_full'])} at its recent growth (+{nice(n['growth'])} in {_span(n['growth_days'])})."})
    fast = sorted((n for n, _ in _walk(root) if n["growth"] and n["kind"] in ("folder", "volume") and n["growth"] > max(5e9, n["size"] * 0.1)), key=lambda n: -n["growth"])
    for n in fast[:2]:
        out.append({"id": n["id"], "level": "info", "private": n["private"], "text": f"{n.get('path') or n['name']} on {owner[n['id']]} grew {nice(n['growth'])} in {_span(n['growth_days'])}."})
    bare = {}
    for n in _leaves(root):
        if (n["backup"] or {}).get("state") in ("none", "failing") and n["content"] != "backup":
            dev = owner[n["id"]]
            bare[dev] = bare.get(dev, 0) + n["size"]
    for dev, size in sorted(bare.items(), key=lambda kv: -kv[1])[:2]:
        if size >= 50e9:
            out.append({"id": next((c["id"] for c in root["children"] if c["name"] == dev), None), "level": "warning", "text": f"{nice(size)} on {dev} has no backup Netlens knows of."})
    return out


def _span(d: float | None) -> str:
    return "the last month" if not d or d >= 28 else f"{round(d)} days"


def _days(d: int) -> str:
    return f"{d} days" if d < 60 else f"{round(d / 30)} months"


# ----------------------------------------------------------------------------- for the language model and Ask
def for_model(conn, names: bool, now: float | None = None) -> dict[str, Any]:
    """A short view of the map: devices and their pools or disks, the biggest folders (names only when allowed), what stands out."""
    data = build(conn, now)
    root, s = data["root"], data["summary"]

    def label(n: dict[str, Any]) -> str:
        return (n.get("path") or n["name"]) if (names or not n["private"]) else "(a folder; names are withheld)"

    devices = []
    for d in root["children"][:15]:
        devices.append(
            {
                "device": d["name"],
                "used": nice(d["size"]),
                "capacity": nice(d["total"]) if d["total"] else None,
                "growth": f"{nice(d['growth'])} in {_span(d['growth_days'])}" if d["growth"] is not None else None,
                "backup": (d["backup"] or {}).get("text"),
                "parts": [
                    {
                        "name": c["name"],
                        "kind": c["kind"],
                        "used": nice(c["size"]),
                        "capacity": nice(c["total"]) if c["total"] else None,
                        "full_in_days": c["days_to_full"],
                        "content": CONTENT_TITLES.get(c["content"] or "other"),
                    }
                    for c in d["children"][:6]
                ],
            }
        )
    return {
        "used": nice(s["used"]),
        "capacity": nice(s["total"]) if s["total"] else None,
        "growth": f"{nice(s['growth'])} in {_span(s['growth_days'])}" if s["growth"] is not None else None,
        "first_to_fill": s["first_full"],
        "without_backup": nice(s["no_backup"]),
        "by_content": [{"what": c["title"], "size": nice(c["size"])} for c in s["by_content"]],
        "devices": devices,
        "largest": [
            {
                "name": label(x),
                "device": x["device"],
                "size": nice(x["size"]),
                "growth": f"{nice(x['growth'])} in {_span(x['growth_days'])}" if x["growth"] is not None else None,
                "backup": (x["backup"] or {}).get("state"),
            }
            for x in data["largest"][:8]
        ],
        "worth_a_look": [
            w["text"] if names or not w.get("private") else "A folder grew fast (name withheld)."
            for w in data["worth_a_look"]
        ],
        "note": "Sizes come from the storage plugins, the health monitors and the host probes. Space inside a virtual machine is also counted in its host's pool.",
    }
