"""Patch status: which hosts have updates waiting, how long security updates have waited, whether updates install themselves, whether a restart is
needed, and whether the operating system still gets updates at all.

Read-only: Netlens never installs anything. The figures come from
  - the security probe (app/hostprobe): the package manager on Linux (apt, dnf/yum, zypper, apk, pacman), Windows Update on Windows;
  - a metrics plugin (Prometheus): node_exporter's apt/yum text-file collectors and windows_exporter's update collector.
One row per host and source in `patch_status`; a host with several sources shows the newest.

What is judged (limits under Settings → Updates):
  - security updates that have waited longer than `security_days` (counted from the first look that saw them);
  - a restart that has been needed for longer than `reboot_days`;
  - package lists not refreshed for `stale_days` (then the counts say nothing) and no update installed for `quiet_days`;
  - automatic updates switched off, Windows Update paused, Defender signatures older than a week;
  - an operating system past its end of life, or within `eol_warn_days` of it.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, date, datetime, timedelta
from typing import Any

from app import db
from app.db import get_setting, set_setting

SETTINGS_KEY = "patches.settings"
DEFAULTS = {"security_days": 7, "reboot_days": 7, "stale_days": 7, "quiet_days": 45, "eol_warn_days": 90}
LIMITS = {"security_days": (1, 90), "reboot_days": (1, 90), "stale_days": (2, 90), "quiet_days": (7, 365), "eol_warn_days": (0, 365)}
MAX_PACKAGES = 300

# When an operating system stops getting security updates (the vendor's own dates; check them at every release).
# Linux: (os-release ID, VERSION_ID or its major number) -> date. Distributions built on another (Proxmox on Debian) report the base's ID.
LINUX_EOL = {
    ("debian", "9"): "2022-06-30", ("debian", "10"): "2024-06-30", ("debian", "11"): "2026-08-31", ("debian", "12"): "2028-06-30", ("debian", "13"): "2030-06-30",
    ("ubuntu", "16.04"): "2021-04-30", ("ubuntu", "18.04"): "2023-05-31", ("ubuntu", "20.04"): "2025-05-31", ("ubuntu", "22.04"): "2027-06-01", ("ubuntu", "24.04"): "2029-05-31",
    ("ubuntu", "23.10"): "2024-07-11", ("ubuntu", "24.10"): "2025-07-10", ("ubuntu", "25.04"): "2026-01-15", ("ubuntu", "25.10"): "2026-07-09",
    ("rhel", "7"): "2024-06-30", ("rhel", "8"): "2029-05-31", ("rhel", "9"): "2032-05-31", ("rhel", "10"): "2035-05-31",
    ("rocky", "8"): "2029-05-31", ("rocky", "9"): "2032-05-31", ("rocky", "10"): "2035-05-31",
    ("almalinux", "8"): "2029-03-01", ("almalinux", "9"): "2032-05-31", ("almalinux", "10"): "2035-05-31",
    ("ol", "7"): "2024-12-31", ("ol", "8"): "2029-07-31", ("ol", "9"): "2032-06-30",
    ("centos", "7"): "2024-06-30", ("centos", "8"): "2021-12-31", ("centos", "9"): "2027-05-31", ("centos", "10"): "2030-01-01",
    ("fedora", "39"): "2024-11-26", ("fedora", "40"): "2025-05-13", ("fedora", "41"): "2025-12-15", ("fedora", "42"): "2026-05-13", ("fedora", "43"): "2026-12-09",
    ("opensuse-leap", "15.4"): "2023-12-07", ("opensuse-leap", "15.5"): "2024-12-31", ("opensuse-leap", "15.6"): "2026-04-30",
    ("alpine", "3.17"): "2024-11-22", ("alpine", "3.18"): "2025-05-09", ("alpine", "3.19"): "2025-11-01", ("alpine", "3.20"): "2026-04-01",
    ("alpine", "3.21"): "2026-11-01", ("alpine", "3.22"): "2027-05-01", ("alpine", "3.23"): "2027-11-01",
}
# Windows: (server?, build) -> date. Clients: the Home/Pro date; Enterprise and Education editions get a year more on the H2 releases of Windows 11.
WINDOWS_EOL = {
    (False, 19045): "2025-10-14", (False, 22000): "2023-10-10", (False, 22621): "2025-10-14", (False, 22631): "2025-11-11", (False, 26100): "2026-10-13",
    (False, 26200): "2027-10-12",
    (True, 9200): "2023-10-10", (True, 9600): "2023-10-10", (True, 14393): "2027-01-12", (True, 17763): "2029-01-09", (True, 20348): "2031-10-14", (True, 26100): "2034-10-10",
}
WINDOWS_ENTERPRISE_EOL = {22621: "2025-10-14", 22631: "2026-11-10", 26100: "2027-10-12", 26200: "2028-10-10", 19045: "2025-10-14"}


def _now(now: datetime | None = None) -> datetime:
    return now or datetime.now(UTC)


def _stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _days(since: str | None, now: datetime) -> float | None:
    t = _parse(since)
    return None if t is None else max(0.0, (now - t).total_seconds() / 86400)


# ----------------------------------------------------------------------------- settings
def settings(conn: sqlite3.Connection) -> dict[str, int]:
    try:
        saved = json.loads(get_setting(conn, SETTINGS_KEY) or "{}")
    except ValueError:
        saved = {}
    out = dict(DEFAULTS)
    for k, (lo, hi) in LIMITS.items():
        v = saved.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
            out[k] = v
    return out


def save_settings(conn: sqlite3.Connection, body: dict[str, Any]) -> dict[str, int]:
    cur = settings(conn)
    for k, (lo, hi) in LIMITS.items():
        if k in body:
            v = body[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"{k} must be a whole number from {lo} to {hi}")
            cur[k] = v
    set_setting(conn, SETTINGS_KEY, json.dumps(cur))
    return cur


# ----------------------------------------------------------------------------- end of life
def end_of_life(os_: dict[str, Any]) -> str | None:
    """The date an operating system stops getting security updates, or None when Netlens does not know it."""
    oid = str(os_.get("id") or "").lower()
    if oid in ("windows", "windows-server"):
        build, server = int(os_.get("build") or 0), oid == "windows-server"
        if not server and str(os_.get("edition") or "").lower().startswith(("enterprise", "education")) and build in WINDOWS_ENTERPRISE_EOL:
            return WINDOWS_ENTERPRISE_EOL[build]
        return WINDOWS_EOL.get((server, build))
    version = str(os_.get("version") or "")
    for key in (version, version.split(".")[0]):
        found = LINUX_EOL.get((oid, key))
        if found:
            return found
    for like in str(os_.get("like") or "").split():          # a derivative with its own ID and the same version numbers (Rocky-like rebuilds)
        if like in ("rhel", "centos") and version:
            found = LINUX_EOL.get(("rhel", version.split(".")[0]))
            if found:
                return found
    return None


# ----------------------------------------------------------------------------- recording
def _upsert(conn: sqlite3.Connection, device_id: int, source: str, row: dict[str, Any], now: datetime) -> None:
    prev = conn.execute("SELECT security, security_since, reboot, reboot_since FROM patch_status WHERE device_id = ? AND source = ?", (device_id, source)).fetchone()
    if row.get("reboot") and not row.get("reboot_since"):          # no date of its own (Windows, a newer kernel): since the first look that saw it
        row["reboot_since"] = prev["reboot_since"] if prev is not None and prev["reboot"] and prev["reboot_since"] else _stamp(now)
    if not row.get("reboot"):
        row["reboot_since"] = None
    security = row.get("security")
    since = None
    if security:
        since = prev["security_since"] if prev is not None and prev["security"] and prev["security_since"] else _stamp(now)
        oldest = row.pop("oldest_security", None)                # Windows says when an update was released: it has waited at least since then
        if oldest and (_parse(oldest) or now) < (_parse(since) or now):
            since = oldest
    row.pop("oldest_security", None)
    cols = {
        "checked": _stamp(now), "os_id": "", "os_version": "", "os_name": "", "os_build": None, "eol": None, "manager": "", "pending": None, "security": None,
        "reboot": None, "reboot_since": None, "security_since": since, "last_change": None, "lists_refreshed": None, "auto_on": None, "auto_tool": "", "auto_detail": "",
        "kernel_running": "", "kernel_newest": "", "defender_sig_age": None, "paused": 0, "packages": "[]",
    }
    cols.update({k: v for k, v in row.items() if k in cols and k != "security_since"})
    names = ", ".join(cols)
    updates = ", ".join(f"{k} = excluded.{k}" for k in cols)
    conn.execute(f"INSERT INTO patch_status (device_id, source, {names}) VALUES (?, ?, {', '.join('?' * len(cols))}) "        # noqa: S608 - fixed column names
                 f"ON CONFLICT (device_id, source) DO UPDATE SET {updates}", (device_id, source, *cols.values()))


def record_probe(conn: sqlite3.Connection, device_id: int, data: dict[str, Any], now: datetime | None = None) -> None:
    """Called with the answer of a successful security probe."""
    u = data.get("updates") if isinstance(data.get("updates"), dict) else None
    if u is None or (not u.get("manager") and not u.get("known", True)):
        return
    now = _now(now)
    os_ = data.get("os") if isinstance(data.get("os"), dict) else {}
    pkgs = [p for p in (u.get("packages") or []) if isinstance(p, dict)][:MAX_PACKAGES]
    windows = u.get("manager") == "windows-update"
    known = u.get("known", True)
    oldest = min((p["released"] for p in pkgs if p.get("security") and p.get("released")), default=None) if windows else None
    defender = data.get("defender") if isinstance(data.get("defender"), dict) else {}
    auto = u.get("auto") if isinstance(u.get("auto"), dict) else None
    k = u.get("kernel") if isinstance(u.get("kernel"), dict) else {}
    _upsert(conn, device_id, "probe", {
        "os_id": os_.get("id") or "", "os_version": os_.get("version") or "", "os_name": os_.get("name") or "", "os_build": os_.get("build") or None,
        "eol": end_of_life(os_), "manager": u.get("manager") or "", "pending": int(u.get("pending") or 0) if known else None,
        "security": int(u.get("security") or 0) if known else None, "reboot": 1 if u.get("reboot") else 0, "reboot_since": u.get("reboot_since"),
        "last_change": u.get("last_change"), "lists_refreshed": u.get("lists_refreshed"), "auto_on": None if auto is None or auto.get("on") is None else int(bool(auto["on"])),
        "auto_tool": (auto or {}).get("tool") or "", "auto_detail": (auto or {}).get("detail") or "", "kernel_running": k.get("running") or "", "kernel_newest": k.get("newest") or "",
        "defender_sig_age": defender.get("sig_age") if isinstance(defender.get("sig_age"), int) else None, "paused": 1 if u.get("paused") else 0,
        "packages": json.dumps(pkgs), "oldest_security": oldest,
    }, now)


def record_metrics(conn: sqlite3.Connection, device_id: int, plugin_id: str, updates: dict[str, Any], now: datetime | None = None) -> None:
    """Called by the metrics plugin sync with the update figures an exporter reports for a host ({pending, security, reboot})."""
    now = _now(now)
    pending, security = updates.get("pending"), updates.get("security")
    reboot = updates.get("reboot")
    _upsert(conn, device_id, f"plugin:{plugin_id}", {
        "manager": str(updates.get("manager") or "")[:20], "pending": None if pending is None else int(pending), "security": None if security is None else int(security),
        "reboot": None if reboot is None else int(bool(reboot)),
    }, now)


def forget_source(conn: sqlite3.Connection, source: str) -> None:
    conn.execute("DELETE FROM patch_status WHERE source = ?", (source,))


# ----------------------------------------------------------------------------- judging
def assess(row: dict[str, Any], cfg: dict[str, int], now: datetime | None = None) -> list[dict[str, Any]]:
    """What is wrong with one host's patch status, worst first: [{level: bad|warn|info, code, text}]."""
    now = _now(now)
    out: list[dict[str, Any]] = []
    eol = row.get("eol")
    if eol:
        left = (date.fromisoformat(eol) - now.date()).days
        name = row.get("os_name") or "The operating system"
        if left < 0:
            out.append({"level": "bad", "code": "eol", "text": f"{name} gets no more security updates (since {eol})"})
        elif left <= cfg["eol_warn_days"]:
            out.append({"level": "warn", "code": "eol_soon", "text": f"{name} gets security updates only until {eol} ({left} days)"})
    sec = row.get("security") or 0
    if sec:
        waited = _days(row.get("security_since"), now) or 0
        if waited >= cfg["security_days"]:
            out.append({"level": "bad" if waited >= 2 * cfg["security_days"] else "warn", "code": "security_overdue",
                        "text": f"{sec} security update{'s' if sec != 1 else ''} waiting for {int(waited)} days"})
        else:
            out.append({"level": "info", "code": "security_waiting", "text": f"{sec} security update{'s' if sec != 1 else ''} waiting"})
    if row.get("reboot"):
        waited = _days(row.get("reboot_since"), now)
        if waited is not None and waited >= cfg["reboot_days"]:
            out.append({"level": "warn", "code": "reboot_overdue", "text": f"needs a restart to finish installing updates, for {int(waited)} days"})
        else:
            out.append({"level": "info", "code": "reboot", "text": "needs a restart to finish installing updates"})
    stale = _days(row.get("lists_refreshed"), now)
    if stale is not None and stale >= cfg["stale_days"]:
        out.append({"level": "warn", "code": "stale_lists", "text": f"the package lists were last refreshed {int(stale)} days ago, so new updates are not seen"})
    quiet = _days(row.get("last_change"), now)
    if quiet is not None and quiet >= cfg["quiet_days"] and (row.get("pending") or 0) > 0:
        out.append({"level": "warn", "code": "quiet", "text": f"no update installed for {int(quiet)} days"})
    if row.get("auto_on") == 0:
        out.append({"level": "info", "code": "auto_off", "text": "updates do not install themselves" + (f" ({row['auto_tool']} is off)" if row.get("auto_tool") else "")})
    if row.get("paused"):
        out.append({"level": "warn", "code": "paused", "text": "Windows Update is paused" + (f": {row['auto_detail']}" if row.get("auto_detail") else "")})
    age = row.get("defender_sig_age")
    if isinstance(age, int) and age > 7:
        out.append({"level": "warn", "code": "defender_old", "text": f"Microsoft Defender's signatures are {age} days old"})
    order = {"bad": 0, "warn": 1, "info": 2}
    return sorted(out, key=lambda i: order[i["level"]])


def _rows(conn: sqlite3.Connection, device_id: int | None = None) -> list[dict[str, Any]]:
    """One row per host: the newest look of any source."""
    where, args = ("WHERE p.device_id = ?", (device_id,)) if device_id is not None else ("", ())
    rows: dict[int, list[dict[str, Any]]] = {}
    for r in conn.execute(
        f"SELECT p.*, COALESCE(d.custom_name, d.hostname, d.primary_ip) AS device, d.primary_ip AS ip FROM patch_status p JOIN devices d ON d.id = p.device_id {where}",  # noqa: S608
        args,
    ):
        rows.setdefault(r["device_id"], []).append(dict(r))
    best = {}
    for dev, items in rows.items():
        newest = max(items, key=lambda x: x["checked"])
        probe = next((x for x in items if x["source"] == "probe"), None)
        # the probe knows more than an exporter: it is shown unless it is more than three days older than the newest look
        best[dev] = probe if probe is not None and (_parse(newest["checked"]) - _parse(probe["checked"])).days < 3 else newest
    return list(best.values())


def _present(row: dict[str, Any], cfg: dict[str, int], now: datetime, packages: bool = False) -> dict[str, Any]:
    issues = assess(row, cfg, now)
    pk = json.loads(row.get("packages") or "[]")
    out = {
        "device_id": row["device_id"], "device": row["device"], "ip": row["ip"], "source": row["source"], "checked": row["checked"],
        "os": {"id": row["os_id"], "version": row["os_version"], "name": row["os_name"], "build": row["os_build"]}, "eol": row["eol"], "manager": row["manager"],
        "pending": row["pending"], "security": row["security"], "security_since": row["security_since"], "reboot": None if row["reboot"] is None else bool(row["reboot"]),
        "reboot_since": row["reboot_since"], "last_change": row["last_change"], "lists_refreshed": row["lists_refreshed"],
        "auto": None if row["auto_on"] is None else {"on": bool(row["auto_on"]), "tool": row["auto_tool"], "detail": row["auto_detail"]},
        "kernel": {"running": row["kernel_running"], "newest": row["kernel_newest"]} if row["kernel_running"] else None,
        "defender_sig_age": row["defender_sig_age"], "paused": bool(row["paused"]), "issues": issues,
        "level": issues[0]["level"] if issues and issues[0]["level"] != "info" else ("ok" if not issues else "info"),
    }
    if packages:
        out["packages"] = pk
    else:
        out["package_count"] = len(pk)
    return out


def overview(conn: sqlite3.Connection, now: datetime | None = None) -> dict[str, Any]:
    now = _now(now)
    cfg = settings(conn)
    hosts = [_present(r, cfg, now) for r in _rows(conn)]
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    hosts.sort(key=lambda h: (order[h["level"]], -(h["security"] or 0), -(h["pending"] or 0), (h["device"] or "").lower()))
    codes = lambda h: {i["code"] for i in h["issues"]}  # noqa: E731
    summary = {
        "hosts": len(hosts),
        "security_hosts": sum(1 for h in hosts if h["security"]),
        "security_updates": sum(h["security"] or 0 for h in hosts),
        "overdue": sum(1 for h in hosts if "security_overdue" in codes(h)),
        "reboot": sum(1 for h in hosts if h["reboot"]),
        "eol": sum(1 for h in hosts if "eol" in codes(h)),
        "eol_soon": sum(1 for h in hosts if "eol_soon" in codes(h)),
        "auto_off": sum(1 for h in hosts if "auto_off" in codes(h)),
        "up_to_date": sum(1 for h in hosts if h["pending"] == 0 and not h["reboot"] and not ({"eol"} & codes(h))),
    }
    return {"settings": cfg, "summary": summary, "hosts": hosts}


def host(conn: sqlite3.Connection, device_id: int, now: datetime | None = None) -> dict[str, Any] | None:
    now = _now(now)
    rows = _rows(conn, device_id)
    return _present(rows[0], settings(conn), now, packages=True) if rows else None


def attention(conn: sqlite3.Connection, now: datetime | None = None) -> list[dict[str, Any]]:
    """For the dashboard's "needs attention": one line per host with something serious; many hosts with the same problem become one line."""
    try:
        data = overview(conn, now)
    except db.Error:
        return []
    out: list[dict[str, Any]] = []
    serious = [(h, i) for h in data["hosts"] for i in h["issues"][:1] if i["level"] in ("bad", "warn")]
    by_code: dict[str, list] = {}
    for h, i in serious:
        by_code.setdefault(i["code"], []).append((h, i))
    for code, items in by_code.items():
        if len(items) > 5:
            level = "bad" if any(i["level"] == "bad" for _, i in items) else "warn"
            what = {"security_overdue": "have security updates that wait too long", "eol": "run an operating system that gets no more updates",
                    "eol_soon": "run an operating system that soon gets no more updates", "reboot_overdue": "need a restart to finish installing updates",
                    "stale_lists": "do not refresh their package lists", "quiet": "have not installed updates for a long time", "paused": "have Windows Update paused",
                    "defender_old": "have old Defender signatures"}.get(code, "have update problems")
            out.append({"level": level, "text": f"{len(items)} hosts {what}", "href": "#/updates", "snooze": f"metric:0:updates:{code}"})
        else:
            for h, i in items:
                out.append({"level": i["level"], "text": f"{h['device']}: {i['text']}", "href": f"#/updates?device={h['device_id']}", "snooze": f"metric:{h['device_id']}:updates:{code}"})
    return out


def has_data(conn: sqlite3.Connection) -> bool:
    try:
        return conn.execute("SELECT 1 FROM patch_status LIMIT 1").fetchone() is not None
    except db.Error:
        return False


def text_summary(conn: sqlite3.Connection, now: datetime | None = None, limit: int = 12) -> dict[str, Any]:
    """For Ask, the assistant and MCP: the counts and the hosts that need something, in words."""
    data = overview(conn, now)
    lines = []
    for h in data["hosts"]:
        if h["level"] in ("bad", "warn") or h["security"]:
            what = "; ".join(i["text"] for i in h["issues"] if i["level"] != "info" or i["code"] in ("security_waiting", "reboot"))
            os_ = h["os"]["name"] or h["os"]["id"]
            lines.append(f"{h['device']}{f' ({os_})' if os_ else ''}: {h['pending'] if h['pending'] is not None else '?'} updates waiting, {h['security'] or 0} for security"
                         + (f"; {what}" if what else ""))
    return {"summary": data["summary"], "settings": data["settings"], "lines": lines[:limit], "more": max(0, len(lines) - limit)}
