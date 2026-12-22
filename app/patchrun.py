"""Install updates from Netlens (off by default): security updates or all updates on a Linux host, now or in its next maintenance window, with a snapshot first
when the host is a virtual machine on a hypervisor whose plugin can take one (Proxmox), a restart when the update needs it, and a fresh look afterwards.

Who and what:
  * an organisation switch (Settings → Updates) that is off until an administrator turns it on; while it is off nothing here runs and no button shows;
  * administrators only; four-eyes approval when the policy asks for it (Settings → Sign-in security: "Install updates", "Roll back a snapshot");
  * on the host a separate locked-down account (app/hostprobe/updater.py) that can run the package manager's upgrade and nothing else; the probe account stays read-only;
  * every run is kept (who asked, why, the snapshot, the package manager's output, the counts before and after) and goes to the audit log and the events.

A run, step by step: (1) the snapshot, when asked and possible: without it nothing is installed; (2) `netlens-update security|all` as the update account; the update runs
detached on the host, so when the connection drops Netlens asks `status` until it has ended; (3) the security probe looks again; (4) when a restart is needed and was
allowed: `netlens-update reboot`, wait for the host, look again. The snapshot of a run that went well is removed after `keep_days`; one of a run that failed stays.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.db import add_event, connect, get_setting, insert_id, main_file, set_setting
from app.stamps import STAMP

log = logging.getLogger(__name__)
SETTINGS_KEY = "patchrun.settings"
HOSTS_KEY = "patchrun.hosts"
DEFAULTS: dict[str, Any] = {"enabled": False, "snapshots": True, "keep_days": 3, "at_once": 1, "stop_on_failure": True}
KEEP_LIMITS = (1, 30)
AT_ONCE_LIMITS = (1, 20)          # planned runs of a maintenance window that may be busy at the same time
NUMBERS = {"keep_days": KEEP_LIMITS, "at_once": AT_ONCE_LIMITS}
SWITCHES = ("enabled", "snapshots", "stop_on_failure")
MODES = {"security": "security updates", "all": "all updates"}
REBOOTS = ("never", "if_needed")
STATES = ("scheduled", "queued", "running", "ok", "failed", "cancelled")
OPEN_STATES = ("scheduled", "queued", "running")
RUN_TIMEOUT_S = 3600
POLL_S = 30.0
REBOOT_WAIT_S = 600
SNAPSHOT_WAIT_S = 540
LOOP_S = 60
IDLE_LOOKS = 3                   # times a host may say "not updating, and no result of this run" before the run ends
NOTHING = "nothing was installed"
MAX_LOG = 200
SNAPSHOT_RUNNER = None           # replaced by tests: (plugin, "snapshot", config, payload=..., timeout=...)
UPDATER = None                   # replaced by tests: an object with async command(conn, device_id, what, timeout) and refresh(conn, device_id)
_tasks: set[asyncio.Task] = set()
_active: set[int] = set()                 # runs this process is carrying out or following up: recover() leaves them alone
_rechecking: set[int] = set()             # runs whose host is looked at again after a roll back (the page keeps refreshing meanwhile)


class PatchError(ValueError):
    """A sentence the user can act on."""


class NothingInstalled(PatchError):
    """The run failed, and it is certain that the host was not changed: no reason to hold back the other hosts of the window."""


def _now() -> datetime:
    return datetime.now(UTC)


def _stamp(t: datetime | None = None) -> str:
    return (t or _now()).strftime(STAMP)


def _parse(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


# ----------------------------------------------------------------------------- settings
def settings(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        saved = json.loads(get_setting(conn, SETTINGS_KEY) or "{}")
    except ValueError:
        saved = {}
    saved = saved if isinstance(saved, dict) else {}
    out = dict(DEFAULTS)
    for key in SWITCHES:
        if isinstance(saved.get(key), bool):
            out[key] = saved[key]
    for key, (low, high) in NUMBERS.items():
        k = saved.get(key)
        if isinstance(k, int) and not isinstance(k, bool) and low <= k <= high:
            out[key] = k
    return out


def save_settings(conn: sqlite3.Connection, body: dict[str, Any]) -> dict[str, Any]:
    cur = settings(conn)
    for key in SWITCHES:
        if key in body:
            if not isinstance(body[key], bool):
                raise PatchError(f"{key} must be true or false")
            cur[key] = body[key]
    for key, (low, high) in NUMBERS.items():
        if key in body:
            k = body[key]
            if isinstance(k, bool) or not isinstance(k, int) or not low <= k <= high:
                raise PatchError(f"{key} must be a whole number from {low} to {high}")
            cur[key] = k
    set_setting(conn, SETTINGS_KEY, json.dumps(cur))
    conn.commit()
    return cur


def enabled(conn: sqlite3.Connection) -> bool:
    return bool(settings(conn)["enabled"])


def _hosts(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(get_setting(conn, HOSTS_KEY) or "{}")
    except ValueError:
        data = {}
    return data if isinstance(data, dict) else {}


def host_state(conn: sqlite3.Connection, device_id: int) -> dict[str, Any] | None:
    """The update login of a host as Netlens last saw it: {"version", "manager", "since"}, or None when it has none."""
    found = _hosts(conn).get(str(device_id))
    return found if isinstance(found, dict) else None


def set_host_state(conn: sqlite3.Connection, device_id: int, state: dict[str, Any] | None) -> None:
    data = _hosts(conn)
    if state is None:
        data.pop(str(device_id), None)
    else:
        data[str(device_id)] = state
    set_setting(conn, HOSTS_KEY, json.dumps(data))
    conn.commit()


# ----------------------------------------------------------------------------- snapshots through the hypervisor plugin
def guest_of(conn: sqlite3.Connection, device_id: int) -> dict[str, Any] | None:
    """The virtual machine or container this device is, as the newest hypervisor plugin reported it, with whether that plugin can take snapshots."""
    row = conn.execute("SELECT * FROM hypervisor_guests WHERE device_id = ? ORDER BY updated DESC LIMIT 1", (device_id,)).fetchone()
    if row is None:
        return None
    plugin = _plugin(conn, row["plugin_id"])
    can = bool(plugin is not None and plugin.manifest is not None and plugin.manifest.get("snapshots"))
    if can:
        from app.plugins.service import get_state

        can = get_state(conn, plugin)["enabled"]
    return {"plugin_id": row["plugin_id"], "plugin": plugin.name if plugin is not None else row["plugin_id"], "guest_id": row["guest_id"], "host": row["host_name"],
            "name": row["name"], "kind": row["kind"], "snapshots": can}


def _plugin(conn: sqlite3.Connection, plugin_id: str):
    from app.plugins.registry import discover

    return discover(Path(main_file(conn)).parent).get(plugin_id)


def snapshot_call(conn: sqlite3.Connection, plugin_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Call the plugin's snapshot(config, payload) (blocking). Raises PatchError with the plugin's own words when it fails."""
    from app.plugins.runner import PluginRunError, run_subprocess
    from app.plugins.service import get_state

    plugin = _plugin(conn, plugin_id)
    if plugin is None or plugin.manifest is None:
        raise PatchError(f"the plugin {plugin_id} is not available")
    if not plugin.manifest.get("snapshots"):
        raise PatchError(f"the plugin {plugin.name} cannot take snapshots (update it to a newer version)")
    try:
        out = (SNAPSHOT_RUNNER or run_subprocess)(plugin, "snapshot", get_state(conn, plugin)["config"], payload=payload, timeout=SNAPSHOT_WAIT_S + 60)
    except PluginRunError as exc:
        raise PatchError(str(exc)) from None
    return out if isinstance(out, dict) else {}


def snapshot_name(run_id: int, now: datetime | None = None) -> str:
    return f"netlens-upd-{(now or _now()).strftime('%Y%m%d-%H%M')}-{run_id}"[:40]


# ----------------------------------------------------------------------------- runs
def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    if r is None:
        return None
    out = {k: r[k] for k in r.keys()}
    try:
        out["log"] = json.loads(out.get("log") or "[]")
    except ValueError:
        out["log"] = []
    return out


def get_run(conn: sqlite3.Connection, run_id: int) -> dict[str, Any] | None:
    return _row(conn.execute("SELECT r.*, COALESCE(d.custom_name, d.hostname, d.primary_ip) AS device FROM patch_runs r LEFT JOIN devices d ON d.id = r.device_id WHERE r.id = ?",
                             (run_id,)).fetchone())


def runs(conn: sqlite3.Connection, device_id: int | None = None, limit: int = 30, log_lines: int = 12) -> list[dict[str, Any]]:
    where, args = ("WHERE r.device_id = ?", [device_id]) if device_id else ("", [])
    rows = conn.execute(f"SELECT r.*, COALESCE(d.custom_name, d.hostname, d.primary_ip) AS device FROM patch_runs r LEFT JOIN devices d ON d.id = r.device_id {where} "  # noqa: S608 - fixed text
                        "ORDER BY r.id DESC LIMIT ?", (*args, limit)).fetchall()
    out = []
    for r in rows:
        item = _row(r) or {}
        item["log"] = item["log"][-log_lines:]
        item["rechecking"] = item["id"] in _rechecking
        out.append(item)
    return out


def _note(conn: sqlite3.Connection, run_id: int, text: str) -> None:
    r = conn.execute("SELECT log FROM patch_runs WHERE id = ?", (run_id,)).fetchone()
    lines = json.loads(r["log"] or "[]") if r else []
    lines.append(f"{_now().strftime('%H:%M:%S')} {text}"[:400])
    conn.execute("UPDATE patch_runs SET log = ? WHERE id = ?", (json.dumps(lines[-MAX_LOG:]), run_id))
    conn.commit()


def _set(conn: sqlite3.Connection, run_id: int, **fields: Any) -> None:
    cols = ", ".join(f"{k} = ?" for k in fields)
    conn.execute(f"UPDATE patch_runs SET {cols} WHERE id = ?", (*fields.values(), run_id))  # noqa: S608 - the keys are this module's own
    conn.commit()


def _counts(conn: sqlite3.Connection, device_id: int) -> tuple[int | None, int | None, bool | None]:
    from app import patches

    found = patches.host(conn, device_id)
    if not found:
        return None, None, None
    return found.get("pending"), found.get("security"), found.get("reboot")


def next_window(conn: sqlite3.Connection, device_id: int, now: datetime | None = None) -> tuple[datetime, str] | None:
    """When the next maintenance window that covers this device starts (now, when one is open), with its name."""
    from app import maintenance as m

    now = now or _now()
    best: tuple[datetime, str] | None = None
    for window in m.load_windows(conn):
        if device_id not in m.device_ids(conn, window):
            continue
        if m.is_active(window, now):
            return now, window["name"]
        start = m.next_start(window, now)
        if start is not None and (best is None or start < best[0]):
            best = (start, window["name"])
    return best


PROXMOX_ADVICE = ("this is a Proxmox host: install its updates in the Proxmox web interface for now (the node → Updates → Upgrade; on a Backup Server: Administration → Updates), "
                  "which upgrades the way Proxmox needs; restart it yourself when its guests can go down")


def proxmox_host(conn: sqlite3.Connection, device_id: int) -> bool:
    """A Proxmox server itself (not one of its guests): the Proxmox plugin reports guests on it, the Backup Server plugin reads it, or the port of its
    web interface is open (8006: Virtual Environment and Mail Gateway, 8007: Backup Server)."""
    if conn.execute("SELECT 1 FROM hypervisor_guests WHERE host_device_id = ? AND plugin_id LIKE '%proxmox%' LIMIT 1", (device_id,)).fetchone():
        return True
    if conn.execute("SELECT 1 FROM backup_servers WHERE device_id = ? AND plugin_id = 'pbs' LIMIT 1", (device_id,)).fetchone():
        return True
    return conn.execute("SELECT 1 FROM ports WHERE device_id = ? AND port IN (8006, 8007) AND proto = 'tcp' AND state = 'open' LIMIT 1", (device_id,)).fetchone() is not None


def check_ready(conn: sqlite3.Connection, device_id: int) -> dict[str, Any]:
    """Raises PatchError when updates cannot be installed on this device from Netlens; returns what is known about it otherwise."""
    if not enabled(conn):
        raise PatchError("installing updates from Netlens is switched off (Settings → Updates)")
    if conn.execute("SELECT 1 FROM devices WHERE id = ?", (device_id,)).fetchone() is None:
        raise PatchError("no such device")
    if proxmox_host(conn, device_id):
        raise PatchError(PROXMOX_ADVICE)
    state = host_state(conn, device_id)
    if state is None:
        raise PatchError("this host has no update login yet: set it up first (it needs an administrator login once)")
    busy = conn.execute(f"SELECT id, state FROM patch_runs WHERE device_id = ? AND state IN ({','.join('?' * len(OPEN_STATES))}) ORDER BY id DESC LIMIT 1",  # noqa: S608
                        (device_id, *OPEN_STATES)).fetchone()
    if busy is not None:
        raise PatchError(f"an update run for this host is already {busy['state']} (run {busy['id']}): wait for it or cancel it")
    return state


def request(conn: sqlite3.Connection, device_id: int, mode: str, reboot: str, snapshot: bool, when: str, who: str, reason: str = "") -> dict[str, Any]:
    """Record a run: `when` is "now" (queued) or "window" (the next maintenance window that covers the host). The caller starts a queued run with launch()."""
    if mode not in MODES:
        raise PatchError("choose security updates or all updates")
    if reboot not in REBOOTS:
        raise PatchError("reboot must be never or if_needed")
    if when not in ("now", "window"):
        raise PatchError("when must be now or window")
    check_ready(conn, device_id)
    cfg = settings(conn)
    guest = guest_of(conn, device_id) if snapshot else None
    if snapshot and not cfg["snapshots"]:
        raise PatchError("snapshots before updates are switched off (Settings → Updates)")
    if snapshot and (guest is None or not guest["snapshots"]):
        raise PatchError("no snapshot is possible for this host: it is not a virtual machine of a hypervisor whose plugin can take snapshots (Proxmox VE 1.6 or newer)")
    not_before, window = None, ""
    state = "queued"
    if when == "window":
        found = next_window(conn, device_id)
        if found is None:
            raise PatchError("no maintenance window covers this host: plan one (Monitoring → Maintenance) or install now")
        not_before, window = _stamp(found[0]), found[1]
        state = "scheduled"
    pending, security, _reboot = _counts(conn, device_id)
    run_id = insert_id(conn, "INSERT INTO patch_runs (device_id, mode, reboot, snapshot, state, requested_by, reason, created, not_before, window_name, before_pending, before_security, log) "
                       "VALUES (?,?,?,?,?,?,?,?,?,?,?,?, '[]')",
                       (device_id, mode, reboot, int(bool(snapshot)), state, who[:80], " ".join(str(reason or "").split())[:300], _stamp(), not_before, window[:80], pending, security))
    conn.commit()
    _note(conn, run_id, f"{who or 'someone'} asked for {MODES[mode]}" + (f", planned for the maintenance window '{window}' ({not_before})" if window else "")
          + (", with a snapshot first" if snapshot else "") + (", restart when needed" if reboot == "if_needed" else ", no restart"))
    return get_run(conn, run_id) or {}


def cancel(conn: sqlite3.Connection, run_id: int, who: str) -> dict[str, Any]:
    run = get_run(conn, run_id)
    if run is None:
        raise PatchError("no such run")
    if run["state"] not in ("scheduled", "queued"):
        raise PatchError(f"this run is already {run['state']}: only a run that has not started can be cancelled")
    claimed = conn.execute("UPDATE patch_runs SET state = 'cancelled', finished = ?, result = ? WHERE id = ? AND state IN ('scheduled', 'queued')",
                           (_stamp(), f"cancelled by {who}", run_id)).rowcount
    conn.commit()
    if not claimed:
        raise PatchError("this run started just now")
    _note(conn, run_id, f"cancelled by {who}")
    return get_run(conn, run_id) or {}


# ----------------------------------------------------------------------------- doing it
class _Updater:
    """The real host side (app/hostprobe/updater.py); tests put a fake in UPDATER."""

    async def command(self, conn, device_id: int, what: str, timeout: float) -> dict[str, Any]:
        from app.hostprobe import updater

        try:
            return await updater.command(conn, device_id, what, timeout)
        except updater.UpdaterError as exc:
            raise PatchError(str(exc)) from None

    async def refresh(self, conn, device_id: int) -> dict[str, Any]:
        from app.hostprobe import service

        return await service.run(conn, device_id, "security", reason="update")


def _updater():
    return UPDATER or _Updater()


def _mark(st: dict[str, Any]) -> str:
    """Which result a host holds, as text to compare ('' = none): the host keeps the result of its last update until the next one starts."""
    return f"{st.get('started') or ''}|{st.get('finished') or ''}" if st.get("complete") else ""


async def _wait_for_end(conn, device_id: int, started: float, before: str | None) -> dict[str, Any]:
    """The connection dropped or the host stopped waiting: ask `status` until the update has ended (it runs on, detached). `before` is the mark of the
    result the host already held when the run began: that one is never taken for the result of this run (None: not known, a run from before 0.5.32)."""
    up = _updater()
    idle = 0
    while time.time() - started < RUN_TIMEOUT_S:
        await asyncio.sleep(POLL_S)
        try:
            st = await up.command(conn, device_id, "status", 40.0)
        except PatchError:
            continue
        if st.get("running"):
            idle = 0
            continue
        if st.get("complete") and (not before or _mark(st) != before):
            return st
        idle += 1
        if idle >= IDLE_LOOKS:            # not updating, and nothing to show for it: waiting longer changes nothing
            if st.get("complete"):
                raise NothingInstalled(f"the update never started on the host: {NOTHING}")
            raise PatchError("the host is not updating and has no result: the update did not start or was cut short (a restart or a power cut?); look at the host before trying again")
    raise PatchError(f"the update had not ended after {RUN_TIMEOUT_S // 60} minutes: look at the host (the log is in /var/lib/netlens-update/log)")


async def _wait_back(conn, device_id: int, since: float, first: float = 45.0) -> bool:
    up = _updater()
    await asyncio.sleep(min(first, REBOOT_WAIT_S / 4))
    while time.time() - since < REBOOT_WAIT_S:
        try:
            await up.command(conn, device_id, "status", 20.0)
            return True
        except PatchError:
            await asyncio.sleep(15.0)
    return False


def _unread_sources(res: dict[str, Any]) -> str:
    """The package sources apt could not read, from its own words. Update logins of before script version 2 do not report it themselves, and apt calls it a success."""
    if res.get("manager") != "apt-get":
        return ""
    found = [m.group(1)[:140] for line in res.get("log") or [] if (m := re.match(r"[EW]: Failed to fetch (\S+.*)", line))]
    if not found and not any(line.startswith("W: Some index files failed to download") for line in res.get("log") or []):
        return ""
    return "; ".join(sorted(set(found))[:3]) or "see the log"


def _check_result(res: dict[str, Any]) -> None:
    """Raises when the package manager did not do what was asked."""
    code, note = res.get("exit"), str(res.get("note") or "")
    if code not in (0, None):
        text = f"the package manager ({res.get('manager') or '?'}) stopped with code {code}" + (f": {note}" if note else "") + " — the log above has its own words"
        raise (NothingInstalled if note.startswith(NOTHING) else PatchError)(text)


def _installing(lines: list[str]) -> bool:
    """Whether a run got as far as installing (its log lines start with the time)."""
    return any(line[9:].startswith(("Installing ", "│ ", "A restart is needed")) for line in lines)


def _hold_back(conn, run: dict[str, Any]) -> None:
    """An update went wrong on one host of a maintenance window: the hosts of that window that still wait are not updated too, so one bad update stays one bad update."""
    name = run.get("device") or f"device {run['device_id']}"
    rows = conn.execute("SELECT id FROM patch_runs WHERE state = 'scheduled' AND window_name = ? AND not_before <= ? ORDER BY id", (run["window_name"], _stamp())).fetchall()
    held = 0
    for r in rows:
        text = f"not started: the update of {name} in the same maintenance window failed (run {run['id']})"
        if conn.execute("UPDATE patch_runs SET state = 'cancelled', finished = ?, result = ? WHERE id = ? AND state = 'scheduled'", (_stamp(), text, r["id"])).rowcount:
            _note(conn, r["id"], text[0].upper() + text[1:])
            held += 1
    if held:
        add_event(conn, "updates_failed", f"{held} more host{'s' if held != 1 else ''} of the maintenance window '{run['window_name']}' not updated, because the update of {name} failed")
        conn.commit()


def _finish(conn, run: dict[str, Any], ok: bool, result: str, counted: bool = True, changed: bool = True) -> None:
    """`counted`: the security probe looked after the update, so the counts are of after it (otherwise they are left empty).
    `changed`: False when it is certain that a failed run left the host as it was."""
    pending, security, reboot = _counts(conn, run["device_id"]) if counted else (None, None, None)
    _set(conn, run["id"], state="ok" if ok else "failed", finished=_stamp(), result=result[:500], after_pending=pending, after_security=security)
    _note(conn, run["id"], ("Done: " if ok else "Failed: ") + result)
    name = run.get("device") or f"device {run['device_id']}"
    counts = ""
    if run.get("before_pending") is not None and pending is not None:
        counts = f" ({run['before_pending']} waiting before, {pending} now" + (", a restart is still needed" if reboot else "") + ")"
    add_event(conn, "updates_installed" if ok else "updates_failed", f"{name}: {MODES[run['mode']]} {'installed' if ok else 'not installed'}{counts}"
              + ("" if ok else f": {result[:200]}"), device_id=run["device_id"])
    from app import audit

    audit.record(conn, "Netlens", "system", "", "RUN", f"/api/updates/runs/{run['id']}", 200 if ok else 502,
                 f"Update run {run['id']} on {name} ({MODES[run['mode']]}, asked by {run.get('requested_by') or '?'}): {'done' if ok else 'FAILED'}: {result[:200]}{counts}")
    conn.commit()
    if not ok and changed and run.get("window_name") and _installing(_log(run.get("log"))) and settings(conn)["stop_on_failure"]:
        _hold_back(conn, run)


async def execute(db_path, run_id: int) -> dict[str, Any]:
    """Carry out one run from start to end. Never raises: whatever goes wrong is the result of the run."""
    _active.add(run_id)
    conn = None
    try:
        conn = connect(str(db_path))
        claimed = conn.execute("UPDATE patch_runs SET state = 'running', started = ? WHERE id = ? AND state IN ('queued', 'scheduled')", (_stamp(), run_id)).rowcount
        conn.commit()
        if not claimed:
            return get_run(conn, run_id) or {}
        run = get_run(conn, run_id) or {}
        try:
            await _steps(conn, run)
        except PatchError as exc:
            _finish(conn, get_run(conn, run_id) or run, False, str(exc), changed=not isinstance(exc, NothingInstalled))
        except Exception as exc:  # noqa: BLE001 - a run ends with a result, never with a crash
            log.exception("update run %s", run_id)
            _finish(conn, get_run(conn, run_id) or run, False, f"{type(exc).__name__}: {str(exc)[:200]}")
        return get_run(conn, run_id) or {}
    finally:
        _active.discard(run_id)
        if conn is not None:
            conn.close()


async def _steps(conn, run: dict[str, Any]) -> None:
    run_id, device_id = run["id"], run["device_id"]
    up = _updater()
    if not enabled(conn):
        raise PatchError("installing updates from Netlens was switched off before the run started")
    # 0. can the update login be reached at all (a quick answer, before a snapshot is taken for nothing)
    st = await up.command(conn, device_id, "status", 40.0)
    if st.get("running"):
        raise PatchError("an update is already running on the host (started outside this run): nothing was done")
    before = _mark(st)
    _set(conn, run_id, host_before=before)
    _note(conn, run_id, f"The host answers (package manager: {st.get('manager') or '?'})")
    # 1. the snapshot
    if run.get("snapshot"):
        guest = guest_of(conn, device_id)
        if guest is None or not guest["snapshots"]:
            raise PatchError("the snapshot was asked for, but no hypervisor plugin that can take one knows this host any more: nothing was installed")
        name = snapshot_name(run_id)
        _note(conn, run_id, f"Taking snapshot {name} of {guest['name']} through {guest['plugin']}")
        payload = {"guest_id": guest["guest_id"], "host": guest["host"], "action": "create", "name": name, "wait_s": SNAPSHOT_WAIT_S,
                   "description": f"Taken by Netlens before {MODES[run['mode']]} (run {run_id}, asked by {run.get('requested_by') or '?'})"}
        try:
            out = await asyncio.to_thread(snapshot_call, conn, guest["plugin_id"], payload)
        except PatchError as exc:
            _set(conn, run_id, snapshot_state="failed")
            raise PatchError(f"the snapshot failed, so nothing was installed: {exc}") from None
        _set(conn, run_id, snapshot_plugin=guest["plugin_id"], snapshot_guest=guest["guest_id"], snapshot_host=guest["host"], snapshot_name=name, snapshot_state="taken")
        _note(conn, run_id, str(out.get("message") or f"Snapshot {name} taken"))
    # 2. the update
    _note(conn, run_id, f"Installing {MODES[run['mode']]}")
    started = time.time()
    try:
        res = await up.command(conn, device_id, run["mode"], float(RUN_TIMEOUT_S))
    except PatchError as exc:
        _note(conn, run_id, f"The connection ended before the update did ({exc}); asking the host how it went")
        res = await _wait_for_end(conn, device_id, started, before)
    if res.get("busy"):
        raise NothingInstalled("an update was already running on the host: nothing was started")
    if res.get("timeout") or not res.get("complete"):
        _note(conn, run_id, "The host stopped waiting before the update ended; asking it how it went")
        res = await _wait_for_end(conn, device_id, started, before)
    for line in (res.get("log") or [])[-25:]:
        _note(conn, run_id, "│ " + line)
    _check_result(res)
    if res.get("note"):
        _note(conn, run_id, res["note"])
    # 3. look again
    fresh = await up.refresh(conn, device_id)
    looked = bool(fresh.get("ok"))
    if not looked:
        _note(conn, run_id, f"The security probe could not look again: {fresh.get('error')}")
    if unread := _unread_sources(res):
        raise PatchError(f"not every package source could be read, so updates may be missing: {unread}")
    pending, security, needs_reboot = _counts(conn, device_id)
    needs_reboot = bool(needs_reboot) or bool(res.get("reboot"))
    # 4. the restart
    rebooted = False
    if needs_reboot and run.get("reboot") == "if_needed":
        _note(conn, run_id, "A restart is needed to finish: restarting the host")
        since = time.time()
        await up.command(conn, device_id, "reboot", 30.0)
        if not await _wait_back(conn, device_id, since):
            raise PatchError(f"the host did not come back within {REBOOT_WAIT_S // 60} minutes after the restart")
        rebooted = True
        _set(conn, run_id, rebooted=1)
        _note(conn, run_id, f"The host is back after {int(time.time() - since)} seconds")
        fresh = await up.refresh(conn, device_id)
        looked = bool(fresh.get("ok"))
        pending, security, needs_reboot = _counts(conn, device_id)
    elif needs_reboot:
        _note(conn, run_id, "A restart is needed to finish, but this run was not allowed to restart the host")
    left = f"{pending} update{'s' if pending != 1 else ''} still waiting" + (f", {security} for security" if security else "") if pending else "nothing left waiting"
    if not looked:
        left = "the security probe could not look again, so what still waits is not known yet (the next probe tells)"
    if res.get("left") and run["mode"] == "all" and res.get("manager") == "apt-get":
        left += " (apt kept back updates that would remove or replace packages: install those by hand)"
    _finish(conn, get_run(conn, run_id) or run, True, f"{MODES[run['mode']]} installed; {left}" + ("; restarted" if rebooted else "; a restart is still needed" if needs_reboot else ""),
            counted=looked)


def launch(db_path, run_id: int) -> None:
    """Start a queued run in the background (from a request handler)."""
    _active.add(run_id)
    task = asyncio.get_running_loop().create_task(execute(db_path, run_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


# ----------------------------------------------------------------------------- rolling back and cleaning up
def rollback(conn: sqlite3.Connection, run_id: int, who: str) -> dict[str, Any]:
    """Put the virtual machine back to the snapshot taken before this run (blocking: call it in a thread)."""
    run = get_run(conn, run_id)
    if run is None:
        raise PatchError("no such run")
    if run.get("snapshot_state") != "taken" or not run.get("snapshot_name"):
        raise PatchError("this run has no snapshot to go back to")
    if run["state"] == "running":
        raise PatchError("this run is still busy: wait for it to end")
    payload = {"guest_id": run["snapshot_guest"], "host": run["snapshot_host"], "action": "rollback", "name": run["snapshot_name"], "wait_s": SNAPSHOT_WAIT_S}
    _note(conn, run_id, f"{who} rolls the host back to snapshot {run['snapshot_name']}")
    try:
        out = snapshot_call(conn, run["snapshot_plugin"], payload)
    except PatchError as exc:
        _note(conn, run_id, f"The roll back failed: {exc}")
        raise
    _set(conn, run_id, snapshot_state="rolled_back")
    message = str(out.get("message") or f"rolled back to {run['snapshot_name']}")
    _note(conn, run_id, message + " (the snapshot is kept: remove it in Proxmox when you no longer need it); looking at the host again")
    add_event(conn, "updates_rolled_back", f"{run.get('device') or 'device ' + str(run['device_id'])}: {message} (by {who})", device_id=run["device_id"])
    conn.commit()
    return get_run(conn, run_id) or {}


async def recheck(db_path, run_id: int, first: float = 10.0) -> None:
    """After a roll back the host has its old packages again, but the update status Netlens holds is still the one from after the update.
    Wait until the host answers, let the security probe look again, and note what waits now in the run's log."""
    conn = connect(db_path)
    _rechecking.add(run_id)
    try:
        run = get_run(conn, run_id)
        if run is None:
            return
        device_id = run["device_id"]
        if not await _wait_back(conn, device_id, time.time(), first=first):
            _note(conn, run_id, f"The host did not answer within {REBOOT_WAIT_S // 60} minutes after the roll back: the update status is from before it")
            return
        fresh = await _updater().refresh(conn, device_id)
        if not fresh.get("ok"):
            _note(conn, run_id, f"The security probe could not look again after the roll back: {fresh.get('error')}")
            return
        pending, security, _ = _counts(conn, device_id)
        _note(conn, run_id, f"Looked again after the roll back: {pending} update{'s' if pending != 1 else ''} waiting" + (f", {security} for security" if security else ""))
    except Exception as exc:  # noqa: BLE001 - a background task: note it, never crash the loop
        try:
            _note(conn, run_id, f"Looking again after the roll back failed: {exc}")
        except Exception:  # noqa: BLE001
            pass
    finally:
        _rechecking.discard(run_id)
        conn.close()


def launch_recheck(db_path, run_id: int) -> None:
    task = asyncio.get_running_loop().create_task(recheck(db_path, run_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def remove_snapshot(conn: sqlite3.Connection, run_id: int, who: str) -> dict[str, Any]:
    run = get_run(conn, run_id)
    if run is None:
        raise PatchError("no such run")
    if run.get("snapshot_state") not in ("taken", "rolled_back") or not run.get("snapshot_name"):
        raise PatchError("this run has no snapshot that Netlens can remove")
    payload = {"guest_id": run["snapshot_guest"], "host": run["snapshot_host"], "action": "delete", "name": run["snapshot_name"], "wait_s": SNAPSHOT_WAIT_S}
    snapshot_call(conn, run["snapshot_plugin"], payload)
    _set(conn, run_id, snapshot_state="removed")
    _note(conn, run_id, f"Snapshot {run['snapshot_name']} removed by {who}")
    return get_run(conn, run_id) or {}


def tidy(conn: sqlite3.Connection, now: datetime | None = None) -> int:
    """Remove the snapshots of runs that went well and are older than keep_days (blocking). A failed run keeps its snapshot. Returns how many were removed."""
    now = now or _now()
    cutoff = _stamp(now - timedelta(days=settings(conn)["keep_days"]))
    done = 0
    for r in conn.execute("SELECT id FROM patch_runs WHERE state = 'ok' AND snapshot_state = 'taken' AND finished IS NOT NULL AND finished < ? ORDER BY id LIMIT 10",
                          (cutoff,)).fetchall():
        try:
            remove_snapshot(conn, r["id"], "Netlens (kept for " + str(settings(conn)["keep_days"]) + " days)")
            done += 1
        except PatchError as exc:
            _note(conn, r["id"], f"Could not remove the snapshot: {exc}")
            _set(conn, r["id"], snapshot_state="kept")
    return done


def due(conn: sqlite3.Connection, now: datetime | None = None) -> list[int]:
    """Planned runs whose maintenance window is open now. A run whose window went away is moved to the next one, or fails."""
    from app import maintenance as m

    now = now or _now()
    covered = m.covered(conn, now)
    out = []
    for r in conn.execute("SELECT id, device_id, not_before FROM patch_runs WHERE state = 'scheduled' ORDER BY id").fetchall():
        start = _parse(r["not_before"])
        if start is not None and start > now:
            continue
        if r["device_id"] in covered:
            out.append(r["id"])
            continue
        found = next_window(conn, r["device_id"], now)
        if found is None:
            conn.execute("UPDATE patch_runs SET state = 'failed', finished = ?, result = ? WHERE id = ? AND state = 'scheduled'",
                         (_stamp(now), "the maintenance window it was planned for is gone, and no other covers the host", r["id"]))
            conn.commit()
        else:
            conn.execute("UPDATE patch_runs SET not_before = ?, window_name = ? WHERE id = ?", (_stamp(found[0]), found[1][:80], r["id"]))
            _note(conn, r["id"], f"The maintenance window ended before this host's turn: planned for '{found[1]}' ({_stamp(found[0])})")
    return out


def startable(conn: sqlite3.Connection, now: datetime | None = None) -> list[int]:
    """The planned runs that may start now: in the order they were asked for, no more at the same time than the setting allows (so that, for example, two DNS
    servers in the same window do not restart together). Those that do not fit wait for their turn, or for the next window."""
    waiting = due(conn, now)
    busy = conn.execute("SELECT COUNT(*) FROM patch_runs WHERE state = 'running'").fetchone()[0]
    return waiting[:max(0, settings(conn)["at_once"] - busy)]


RESTARTED = "Netlens restarted while this run was busy"


def recover(conn: sqlite3.Connection) -> list[int]:
    """After a restart of Netlens (also when the run updated or restarted the host Netlens itself runs on): a run that had not started
    installing ends here, as nothing was installed; a run that had is followed up by resume(). Returns the runs to follow up."""
    follow: list[int] = []
    for r in conn.execute("SELECT id, state, not_before, log FROM patch_runs WHERE state IN ('running', 'queued')").fetchall():
        if r["id"] in _active or (r["state"] == "queued" and r["not_before"]):
            continue
        if r["state"] == "running" and _installing(_log(r["log"])):
            follow.append(r["id"])
            continue
        conn.execute("UPDATE patch_runs SET state = 'failed', finished = ?, result = ? WHERE id = ?",
                     (_stamp(), RESTARTED + ", before it started installing: nothing was installed", r["id"]))
    conn.execute("UPDATE patch_runs SET state = 'scheduled' WHERE state = 'queued' AND not_before IS NOT NULL")
    conn.commit()
    return follow


def _log(raw: Any) -> list[str]:
    if isinstance(raw, list):                               # get_run() gives the log already read
        return [str(x) for x in raw]
    try:
        out = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return [str(x) for x in out] if isinstance(out, list) else []


async def resume(db_path, run_id: int) -> dict[str, Any]:
    """Follow up a run that was installing when Netlens restarted: the update runs on, detached on the host, so wait until the host answers,
    ask how the update ended, look again, restart when needed and allowed (once), and end the run. Never raises."""
    _active.add(run_id)
    conn = None
    try:
        conn = connect(str(db_path))
        run = get_run(conn, run_id)
        if run is None or run["state"] != "running":
            return run or {}
        try:
            await _follow_up(conn, run)
        except PatchError as exc:
            _finish(conn, get_run(conn, run_id) or run, False, f"{RESTARTED}; following it up: {exc}", counted=False, changed=not isinstance(exc, NothingInstalled))
        except Exception as exc:  # noqa: BLE001 - a run ends with a result, never with a crash
            log.exception("update run %s (follow-up)", run_id)
            _finish(conn, get_run(conn, run_id) or run, False, f"{RESTARTED}; following it up: {type(exc).__name__}: {str(exc)[:200]}", counted=False)
        return get_run(conn, run_id) or {}
    finally:
        _active.discard(run_id)
        if conn is not None:
            conn.close()


async def _follow_up(conn, run: dict[str, Any]) -> None:
    run_id, device_id = run["id"], run["device_id"]
    up = _updater()
    lines = _log(run.get("log"))
    restarting = any("restarting the host" in line for line in lines)
    _note(conn, run_id, RESTARTED + (" (it restarted the host it runs on)" if restarting else "") + "; following the run up")
    since = time.time()
    if not await _wait_back(conn, device_id, since, first=0.0):
        raise PatchError(f"the host did not answer within {REBOOT_WAIT_S // 60} minutes")
    res = await _wait_for_end(conn, device_id, since, run.get("host_before"))
    if not restarting:
        for line in (res.get("log") or [])[-25:]:
            _note(conn, run_id, "│ " + line)
    _check_result(res)
    fresh = await up.refresh(conn, device_id)
    looked = bool(fresh.get("ok"))
    if unread := _unread_sources(res):
        raise PatchError(f"not every package source could be read, so updates may be missing: {unread}")
    pending, security, needs_reboot = _counts(conn, device_id)
    rebooted = restarting
    if restarting:
        _set(conn, run_id, rebooted=1)
        _note(conn, run_id, "The host is back")
    elif bool(needs_reboot) or bool(res.get("reboot")):
        if run.get("reboot") == "if_needed":
            # a restart that may take Netlens down again: the note below lets the next follow-up know it was asked for
            _note(conn, run_id, "A restart is needed to finish: restarting the host")
            since = time.time()
            await up.command(conn, device_id, "reboot", 30.0)
            if not await _wait_back(conn, device_id, since):
                raise PatchError(f"the host did not come back within {REBOOT_WAIT_S // 60} minutes after the restart")
            rebooted = True
            _set(conn, run_id, rebooted=1)
            _note(conn, run_id, f"The host is back after {int(time.time() - since)} seconds")
            fresh = await up.refresh(conn, device_id)
            looked = bool(fresh.get("ok"))
            pending, security, needs_reboot = _counts(conn, device_id)
        else:
            _note(conn, run_id, "A restart is needed to finish, but this run was not allowed to restart the host")
    left = (f"{pending} update{'s' if pending != 1 else ''} still waiting" + (f", {security} for security" if security else "")) if pending else "nothing left waiting"
    if not looked:
        left = "the security probe could not look again, so what still waits is not known yet (the next probe tells)"
    _finish(conn, get_run(conn, run_id) or run, True, f"{MODES[run['mode']]} installed (Netlens restarted during the run); {left}"
            + ("; restarted" if rebooted else "; a restart is still needed" if needs_reboot else ""), counted=looked)


def launch_resume(db_path, run_id: int) -> None:
    _active.add(run_id)
    task = asyncio.get_running_loop().create_task(resume(db_path, run_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def loop(db_path) -> None:
    """Start planned runs when their window opens; remove old snapshots once an hour."""
    recovered = False
    last_tidy = 0.0
    while True:
        try:
            conn = connect(str(db_path))
            try:
                if not recovered:                    # inside the loop: a database that is locked for a moment at the start is tried again
                    follow = recover(conn)
                    recovered = True
                    for run_id in follow:
                        launch_resume(db_path, run_id)
                if enabled(conn):
                    for run_id in startable(conn):
                        _active.add(run_id)
                        task = asyncio.get_running_loop().create_task(execute(db_path, run_id))
                        _tasks.add(task)
                        task.add_done_callback(_tasks.discard)
                if time.time() - last_tidy > 3600:
                    last_tidy = time.time()
                    await asyncio.to_thread(_tidy_in_thread, db_path)
            finally:
                conn.close()
        except Exception:  # noqa: BLE001 - the loop must survive anything
            log.exception("update runs")
        await asyncio.sleep(LOOP_S)


def _tidy_in_thread(db_path) -> None:
    conn = connect(str(db_path))
    try:
        tidy(conn)
    finally:
        conn.close()


# ----------------------------------------------------------------------------- what the pages need
def host_view(conn: sqlite3.Connection, device_id: int) -> dict[str, Any]:
    """For the Updates card of one host: is installing possible here, what stops it, the snapshot option, the next window and the newest runs."""
    cfg = settings(conn)
    out: dict[str, Any] = {"enabled": cfg["enabled"], "login": host_state(conn, device_id), "runs": runs(conn, device_id, 5, 80)}
    if not cfg["enabled"]:
        return out
    out["proxmox"] = PROXMOX_ADVICE if proxmox_host(conn, device_id) else None
    guest = guest_of(conn, device_id)
    out["snapshot"] = {"possible": bool(cfg["snapshots"] and guest and guest["snapshots"]), "switched_off": not cfg["snapshots"],
                       "guest": guest["name"] if guest else None, "plugin": guest["plugin"] if guest else None,
                       "why_not": None if guest and guest["snapshots"] else ("not a virtual machine that a hypervisor plugin reports" if guest is None
                                                                               else f"the plugin {guest['plugin']} cannot take snapshots (or is switched off)")}
    from app.hostprobe import updater

    version = str((out["login"] or {}).get("version") or "")
    out["login_outdated"] = bool(version.isdigit() and int(version) < updater.SCRIPT_VERSION)
    found = next_window(conn, device_id)
    out["window"] = {"name": found[1], "starts": _stamp(found[0])} if found else None
    from app.hostmetrics import service as hm

    row = hm.get_monitor(conn, device_id)
    out["can_set_up"] = bool(row is not None and row["method"] == "ssh")
    return out


def summary(conn: sqlite3.Connection) -> dict[str, Any]:
    """For the Updates page, Ask and MCP."""
    cfg = settings(conn)
    last = runs(conn, None, 20)
    return {"settings": cfg, "hosts_ready": sorted(int(k) for k in _hosts(conn) if k.isdigit()), "runs": last,
            "open": sum(1 for r in last if r["state"] in OPEN_STATES), "failed_recently": sum(1 for r in last if r["state"] == "failed")}
