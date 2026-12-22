"""Installing updates from Netlens (app/patchrun.py) and the update login on the host (app/hostprobe/updater.py).

The host script is run for real here (sh, with a fake apt-get on the PATH and the state folder in a temporary directory), so the detached run, the
security selection and the status answer are tested as the host would do them. The Netlens side runs with a fake host and a fake hypervisor plugin.
"""

import asyncio
import json
import os
import shutil
import stat
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import approvals, patches, patchrun, secpolicy
from app.config import load_settings
from app.db import connect, init_db
from app.hostprobe import updater
from app.main import create_app
from app.plugins.contract import ContractError, validate_manifest

AUTH = {"Authorization": "Bearer secret"}


# ----------------------------------------------------------------------------- the host script, run for real
FAKE_APT = r"""#!/bin/sh
echo "apt-get $*" >> "$CALLS"
case "$*" in
  *"-s"*dist-upgrade*)
    if [ -f "$DONE" ]; then exit 0; fi
    echo "Inst libssl3 [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])"
    echo "Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])"
    echo "Inst vim [9.0.1] (9.0.2 Debian:12.5/stable [amd64])" ;;
  *install*--only-upgrade*) echo "Setting up libssl3"; touch "$DONE" ;;
  *upgrade*--with-new-pkgs*) echo "Setting up vim"; touch "$DONE" ;;
  *update*) echo "Hit:1 http://deb.debian.org/debian bookworm InRelease" ;;
esac
exit "${APT_EXIT:-0}"
"""


@pytest.fixture
def host(tmp_path):
    if shutil.which("sh") is None or shutil.which("setsid") is None:
        pytest.skip("needs sh and setsid")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    apt = bin_dir / "apt-get"
    apt.write_text(FAKE_APT)
    apt.chmod(apt.stat().st_mode | stat.S_IEXEC)
    state = tmp_path / "state"
    script = tmp_path / "netlens-update"
    text = updater.wrapper().replace(updater.STATE_DIR, str(state)).replace(updater.WRAPPER_PATH, str(script))
    text = text.replace('PATH="/usr/local/sbin:', f'PATH="{bin_dir}:/usr/local/sbin:')
    text = text.replace('for M in apt-get dnf yum zypper apk pacman; do if command -v "$M"', 'for M in apt-get; do if command -v "$M"')   # only the fake, whatever this machine has
    script.write_text(text)
    script.chmod(0o755)
    env = {**os.environ, "CALLS": str(tmp_path / "calls"), "DONE": str(tmp_path / "done")}

    def run(*args, extra=None):
        r = subprocess.run(["sh", str(script), *args], capture_output=True, text=True, timeout=60, env={**env, **(extra or {})})
        return r, updater.parse(r.stdout)

    return run, tmp_path


def test_security_mode_installs_only_the_security_packages_and_reports(host):
    run, tmp = host
    r, out = run("security")
    assert r.returncode == 0 and out["script_version"] == updater.SCRIPT_VERSION and out["complete"]
    assert out["exit"] == 0 and out["manager"] == "apt-get" and out["mode"] == "security" and out["left"] == 0 and out["reboot"] is False
    calls = (tmp / "calls").read_text()
    assert "install --only-upgrade libssl3 openssl" in calls and "vim" not in calls.split("--only-upgrade", 1)[1].splitlines()[0]
    assert "--force-confold" in calls and "DPkg::Lock::Timeout" in calls
    assert any("Setting up libssl3" in line for line in out["log"])
    _r, st = run("status")
    assert st["running"] is False and st["exit"] == 0 and st["mode"] == "security"


def test_all_mode_never_removes_and_a_failing_package_manager_is_reported(host):
    run, tmp = host
    _r, out = run("all")
    assert "upgrade --with-new-pkgs" in (tmp / "calls").read_text() and "dist-upgrade" not in (tmp / "calls").read_text().replace("-s -q dist-upgrade", "")
    assert out["exit"] == 0
    _r, out = run("all", extra={"APT_EXIT": "100"})
    assert out["exit"] == 100


def test_the_script_refuses_everything_else(host):
    run, _tmp = host
    for bad in ("", "_work", "remove", "security; id", "../x"):
        r, _ = run(bad) if bad else run()
        assert r.returncode == 2 or (bad == "_work" and r.returncode == 0 and not r.stdout), bad
    r, _ = run("_work", "rm")                       # the internal step checks its mode too
    assert r.returncode == 2


def test_status_says_running_while_an_update_is_busy(host, tmp_path):
    run, tmp = host
    state = tmp / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    other = subprocess.Popen(["sleep", "30"])
    sleeper = subprocess.Popen(["sh", "-c", "sleep 30; :", "netlens-update"])
    try:
        (state / "running").write_text(str(other.pid))           # a number left behind by a power cut, now of another program
        assert run("status")[1]["running"] is False
        (state / "running").write_text(str(sleeper.pid))
        _r, st = run("status")
        assert st["running"] is True
        r, out = run("security")
        assert r.returncode == 3 and out.get("busy")
    finally:
        sleeper.kill()
        other.kill()


def test_a_package_source_that_cannot_be_read_is_not_nothing_waiting(host):
    """apt-get update ends with 0 when it could not reach a source; the run must not say that nothing was waiting."""
    run, tmp = host
    apt = tmp / "bin" / "apt-get"
    apt.write_text(apt.read_text().replace('  *update*) echo "Hit:1', """  *" update") echo "W: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease  Temporary failure resolving 'deb.debian.org'"
    echo "W: Some index files failed to download. They have been ignored, or old ones used instead." ;;
  *update*) echo "Hit:1"""))
    _r, out = run("security")
    assert out["exit"] == 100 and out["note"].startswith("nothing was installed") and "http://deb.debian.org/debian/dists/bookworm/InRelease" in out["note"]
    assert "--only-upgrade" not in (tmp / "calls").read_text()


def test_entry_sudoers_and_sshd_block_allow_exactly_the_four_commands():
    e = updater.entry()
    for c in updater.COMMANDS:
        assert f'"netlens-update {c}"' in e
    assert "*) echo \"refused\"" in e and "exec sudo -n /usr/local/sbin/netlens-update" in e
    s = updater.sudoers()
    assert s.count("/usr/local/sbin/netlens-update ") == 4 and "ALL=(root) NOPASSWD:" in s and "*" not in s
    b = updater.sshd_block()
    assert "Match User netlens-upd" in b and "ForceCommand /usr/local/sbin/netlens-update-entry" in b and "PermitTTY no" in b and "AllowTcpForwarding no" in b
    assert b.startswith(updater.BLOCK_BEGIN) and "netlens-probe" not in b


def test_install_script_needs_the_probe_trust_keeps_the_probe_block_and_removes_the_account_on_remove():
    text = updater.install_script("install", "pw", None, False)
    assert "install the locked-down probe first" in text and "TrustedUserCAKeys" in text
    assert "# >>> netlens-update" in text and "netlens-probe" not in text.replace("netlens-probe first", "")
    assert "visudo -cf /etc/sudoers.d/netlens-update" in text and "sshd -t" in text
    assert "userdel -r" in updater.install_script("remove", "pw", None, False)
    for action in ("check", "install", "remove"):
        r = subprocess.run(["sh", "-n"], input=updater.install_script(action, "p'w", None, False), text=True, capture_output=True)
        assert r.returncode == 0, r.stderr


def test_certificates_name_only_the_update_account_and_force_its_entry(tmp_path):
    import asyncssh

    from app.hostprobe import credentials

    c = connect(tmp_path / "t.db")
    init_db(c)
    with pytest.raises(updater.UpdaterError, match="certificate authority"):
        updater.certificate(c)
    credentials.ca_create(c)
    cred = updater.certificate(c)
    cert = asyncssh.import_certificate(cred.certificate)
    assert cert.principals == ["netlens-upd"] and cert._valid_before - cert._valid_after <= updater.CERT_TTL_S + 60
    assert cert.options.get("force-command") == updater.ENTRY_PATH
    c.close()


def test_parse_reads_the_markers():
    out = updater.parse("##netlens-update 1\n##running no\n##manager apt-get\n##version 1\n##mode all\n##exit 0\n##left 3\n##reboot yes\n##note x y\n##log\na\nb\n##end\n")
    assert out == {"log": ["a", "b"], "script_version": 1, "running": False, "manager": "apt-get", "version": 1, "mode": "all", "exit": 0, "left": 3, "reboot": True,
                   "note": "x y", "complete": True}
    assert updater.parse("refused")["log"] == [] and "script_version" not in updater.parse("refused")


def test_only_a_hypervisor_plugin_may_say_it_takes_snapshots():
    base = {"id": "px", "name": "P", "version": "1.0.0", "api_version": 1, "kind": "hypervisor"}
    assert validate_manifest({**base, "snapshots": True})["snapshots"] is True
    assert validate_manifest(base)["snapshots"] is False
    with pytest.raises(ContractError):
        validate_manifest({**base, "kind": "dns", "snapshots": True})
    with pytest.raises(ContractError):
        validate_manifest({**base, "snapshots": "yes"})


# ----------------------------------------------------------------------------- the Netlens side, with a fake host and a fake hypervisor plugin
DEBIAN_PROBE = {"os": {"id": "debian", "version": "12", "name": "Debian GNU/Linux 12"}, "updates": {"manager": "apt", "pending": 3, "security": 2, "reboot": False, "packages": []}}


class FakeHost:
    def __init__(self, after=(0, 0, False), drop=False, exit_code=0, reboot_hint=False, back=True):
        self.calls, self.after, self.drop, self.exit_code, self.reboot_hint, self.back = [], after, drop, exit_code, reboot_hint, back
        self.rebooted = False

    async def command(self, conn, device_id, what, timeout):
        self.calls.append(what)
        if what == "status":
            if self.rebooted and not self.back:
                raise patchrun.PatchError("host unreachable")
            return {"script_version": 1, "running": False, "manager": "apt-get", "complete": self.drop and "security" in self.calls, "exit": self.exit_code, "log": ["done later"]}
        if what in ("security", "all"):
            if self.drop:
                raise patchrun.PatchError("connection lost")
            return {"script_version": 1, "manager": "apt-get", "mode": what, "exit": self.exit_code, "complete": True, "reboot": self.reboot_hint, "left": 0,
                    "log": ["Setting up libssl3"]}
        if what == "reboot":
            self.rebooted = True
            return {"script_version": 1, "rebooting": True}
        raise AssertionError(what)

    async def refresh(self, conn, device_id):
        pending, security, reboot = self.after
        if self.rebooted:
            reboot = False
        patches.record_probe(conn, device_id, {**DEBIAN_PROBE, "updates": {"manager": "apt", "pending": pending, "security": security, "reboot": reboot, "packages": []}})
        conn.commit()
        return {"ok": True}


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (1, 'aa:00:00:00:00:01', '10.0.0.5', 'web1', 1, 'x', 'x')")
    c.execute("INSERT INTO hypervisor_guests (plugin_id, guest_id, name, kind, host_name, status, device_id, updated) VALUES ('proxmox', '101', 'web1', 'qemu', 'pve1', 'running', 1, '2026-12-18T00:00:00Z')")
    c.commit()
    patches.record_probe(c, 1, DEBIAN_PROBE)
    c.commit()
    snaps = []

    def fake_snapshot(plugin, action, config, payload=None, timeout=None):
        snaps.append(payload)
        if payload.get("name") == "fail" or payload["action"] == "create" and payload.get("_fail"):
            raise RuntimeError("no")
        return {"message": f"{payload['action']} {payload['name']}"}

    class Plugin:
        name = "Proxmox VE"
        manifest = {"snapshots": True}

    monkeypatch.setattr(patchrun, "SNAPSHOT_RUNNER", fake_snapshot)
    monkeypatch.setattr(patchrun, "_plugin", lambda conn, pid: Plugin() if pid == "proxmox" else None)
    import app.plugins.service as ps

    monkeypatch.setattr(ps, "get_state", lambda conn, plugin: {"enabled": True, "config": {}})
    monkeypatch.setattr(patchrun, "POLL_S", 0.0)
    monkeypatch.setattr(patchrun, "REBOOT_WAIT_S", 0.5)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    yield c, path, snaps
    c.close()


_real_sleep = asyncio.sleep


async def _no_sleep(s, *a, **k):
    await _real_sleep(0)


def ready(c):
    patchrun.save_settings(c, {"enabled": True})
    patchrun.set_host_state(c, 1, {"version": "1", "manager": "apt-get", "since": "x"})


def go(path, run_id):
    return asyncio.run(patchrun.execute(path, run_id))


def test_off_by_default_and_a_host_needs_its_update_login(db):
    c, path, _ = db
    assert patchrun.settings(c) == {"enabled": False, "snapshots": True, "keep_days": 3, "at_once": 1, "stop_on_failure": True}
    with pytest.raises(patchrun.PatchError, match="switched off"):
        patchrun.request(c, 1, "security", "never", False, "now", "alice")
    patchrun.save_settings(c, {"enabled": True})
    with pytest.raises(patchrun.PatchError, match="no update login"):
        patchrun.request(c, 1, "security", "never", False, "now", "alice")
    with pytest.raises(patchrun.PatchError):
        patchrun.save_settings(c, {"keep_days": 0})
    with pytest.raises(patchrun.PatchError):
        patchrun.save_settings(c, {"enabled": "yes"})


def test_a_run_with_a_snapshot_installs_looks_again_and_records_everything(db, monkeypatch):
    c, path, snaps = db
    ready(c)
    fake = FakeHost(after=(1, 0, False))
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    run = patchrun.request(c, 1, "security", "never", True, "now", "alice", "INC-1")
    assert run["state"] == "queued" and run["before_pending"] == 3 and run["before_security"] == 2
    with pytest.raises(patchrun.PatchError, match="already queued"):
        patchrun.request(c, 1, "all", "never", False, "now", "alice")
    done = go(path, run["id"])
    assert done["state"] == "ok", done["result"]
    assert fake.calls[:2] == ["status", "security"]
    assert snaps[0]["action"] == "create" and snaps[0]["guest_id"] == "101" and snaps[0]["name"].startswith("netlens-upd-") and "alice" in snaps[0]["description"]
    assert done["snapshot_state"] == "taken" and done["after_pending"] == 1 and done["after_security"] == 0
    assert "1 update still waiting" in done["result"]
    assert any("Setting up libssl3" in line for line in done["log"])
    ev = c.execute("SELECT kind, detail FROM events WHERE kind LIKE 'updates_%'").fetchall()
    assert [e["kind"] for e in ev] == ["updates_installed"] and "3 waiting before, 1 now" in ev[0]["detail"]
    assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'Update run%done%'").fetchone()[0] == 1


def test_a_failed_snapshot_installs_nothing(db, monkeypatch):
    c, path, snaps = db
    ready(c)
    fake = FakeHost()
    monkeypatch.setattr(patchrun, "UPDATER", fake)

    def broken(plugin, action, config, payload=None, timeout=None):
        from app.plugins.runner import PluginRunError

        raise PluginRunError("permission denied (the token needs the VM.Snapshot privilege)")

    monkeypatch.setattr(patchrun, "SNAPSHOT_RUNNER", broken)
    done = go(path, patchrun.request(c, 1, "all", "never", True, "now", "alice")["id"])
    assert done["state"] == "failed" and "snapshot failed, so nothing was installed" in done["result"] and "VM.Snapshot" in done["result"]
    assert "all" not in fake.calls and done["snapshot_state"] == "failed"
    assert c.execute("SELECT kind FROM events WHERE kind LIKE 'updates_%'").fetchone()["kind"] == "updates_failed"


def test_a_dropped_connection_waits_for_the_host_to_finish(db, monkeypatch):
    c, path, _ = db
    ready(c)
    fake = FakeHost(drop=True)
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    done = go(path, patchrun.request(c, 1, "security", "never", False, "now", "alice")["id"])
    assert done["state"] == "ok", done["result"]
    assert fake.calls.count("status") >= 2 and any("asking the host how it went" in line for line in done["log"])


def test_a_failing_package_manager_fails_the_run(db, monkeypatch):
    c, path, _ = db
    ready(c)
    monkeypatch.setattr(patchrun, "UPDATER", FakeHost(exit_code=100))
    done = go(path, patchrun.request(c, 1, "all", "never", False, "now", "alice")["id"])
    assert done["state"] == "failed" and "stopped with code 100" in done["result"]


def test_restart_only_when_allowed_and_needed_and_a_host_that_does_not_come_back_fails(db, monkeypatch):
    c, path, _ = db
    ready(c)
    fake = FakeHost(after=(0, 0, True))
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    done = go(path, patchrun.request(c, 1, "all", "never", False, "now", "alice")["id"])
    assert done["state"] == "ok" and "reboot" not in fake.calls and "a restart is still needed" in done["result"]
    fake = FakeHost(after=(0, 0, True))
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    done = go(path, patchrun.request(c, 1, "all", "if_needed", False, "now", "alice")["id"])
    assert done["state"] == "ok" and "reboot" in fake.calls and done["rebooted"] == 1 and "restarted" in done["result"]
    fake = FakeHost(after=(0, 0, True), back=False)
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    done = go(path, patchrun.request(c, 1, "all", "if_needed", False, "now", "alice")["id"])
    assert done["state"] == "failed" and "did not come back" in done["result"]


def test_planned_runs_wait_for_the_maintenance_window(db, monkeypatch):
    from app import maintenance as m

    c, path, _ = db
    ready(c)
    with pytest.raises(patchrun.PatchError, match="no maintenance window"):
        patchrun.request(c, 1, "security", "never", False, "window", "alice")
    start = datetime.now(UTC) + timedelta(hours=2)
    m.save_windows(c, [m.clean_window({"name": "Night", "scope": {"devices": [1]},
                                       "schedule": {"type": "once", "start": start.strftime("%Y-%m-%dT%H:%M:00Z"), "end": (start + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:00Z")}})])
    c.commit()
    run = patchrun.request(c, 1, "security", "never", False, "window", "alice")
    assert run["state"] == "scheduled" and run["window_name"] == "Night" and run["not_before"]
    assert patchrun.due(c) == []
    assert patchrun.due(c, start + timedelta(minutes=5)) == [run["id"]]
    assert patchrun.cancel(c, run["id"], "bella")["state"] == "cancelled"
    with pytest.raises(patchrun.PatchError):
        patchrun.cancel(c, run["id"], "bella")
    run = patchrun.request(c, 1, "security", "never", False, "window", "alice")
    m.save_windows(c, [])
    c.commit()
    patchrun.due(c, start + timedelta(minutes=5))
    assert patchrun.get_run(c, run["id"])["state"] == "failed"


def test_snapshots_of_good_runs_are_removed_after_keep_days_and_failed_ones_stay(db, monkeypatch):
    c, path, snaps = db
    ready(c)
    monkeypatch.setattr(patchrun, "UPDATER", FakeHost())
    good = go(path, patchrun.request(c, 1, "security", "never", True, "now", "alice")["id"])
    monkeypatch.setattr(patchrun, "UPDATER", FakeHost(exit_code=1))
    bad = go(path, patchrun.request(c, 1, "security", "never", True, "now", "alice")["id"])
    assert good["snapshot_state"] == bad["snapshot_state"] == "taken"
    assert patchrun.tidy(c) == 0
    assert patchrun.tidy(c, datetime.now(UTC) + timedelta(days=4)) == 1
    assert patchrun.get_run(c, good["id"])["snapshot_state"] == "removed" and patchrun.get_run(c, bad["id"])["snapshot_state"] == "taken"
    assert snaps[-1]["action"] == "delete" and snaps[-1]["name"] == good["snapshot_name"]


def test_rollback_goes_back_to_the_runs_snapshot(db, monkeypatch):
    c, path, snaps = db
    ready(c)
    monkeypatch.setattr(patchrun, "UPDATER", FakeHost())
    done = go(path, patchrun.request(c, 1, "all", "never", True, "now", "alice")["id"])
    out = patchrun.rollback(c, done["id"], "bella")
    assert out["snapshot_state"] == "rolled_back" and snaps[-1] == {"guest_id": "101", "host": "pve1", "action": "rollback", "name": done["snapshot_name"], "wait_s": patchrun.SNAPSHOT_WAIT_S}
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'updates_rolled_back'").fetchone()[0] == 1
    with pytest.raises(patchrun.PatchError, match="no snapshot"):
        patchrun.rollback(c, done["id"], "bella")


def test_no_snapshot_offered_when_the_plugin_cannot_or_the_setting_is_off(db, monkeypatch):
    c, path, _ = db
    ready(c)
    assert patchrun.host_view(c, 1)["snapshot"]["possible"] is True
    patchrun.save_settings(c, {"snapshots": False})
    assert patchrun.host_view(c, 1)["snapshot"]["possible"] is False
    with pytest.raises(patchrun.PatchError, match="switched off"):
        patchrun.request(c, 1, "all", "never", True, "now", "alice")
    patchrun.save_settings(c, {"snapshots": True})
    c.execute("DELETE FROM hypervisor_guests")
    c.commit()
    with pytest.raises(patchrun.PatchError, match="no snapshot is possible"):
        patchrun.request(c, 1, "all", "never", True, "now", "alice")


class EndedHost(FakeHost):
    """The host after Netlens restarted: the detached update has ended there."""

    def __init__(self, needs_reboot=False, **kw):
        super().__init__(**kw)
        self.needs_reboot = needs_reboot

    async def command(self, conn, device_id, what, timeout):
        if what == "status":
            self.calls.append(what)
            return {"script_version": 1, "running": False, "manager": "apt-get", "complete": True, "exit": self.exit_code,
                    "reboot": self.needs_reboot and not self.rebooted, "log": ["Setting up docker-ce"]}
        return await super().command(conn, device_id, what, timeout)


def _busy(c, run_id, *notes):
    c.execute("UPDATE patch_runs SET state = 'running' WHERE id = ?", (run_id,))
    c.commit()
    for n in notes:
        patchrun._note(c, run_id, n)


def test_a_run_that_had_not_started_installing_when_netlens_restarted_installed_nothing(db):
    c, path, _ = db
    ready(c)
    run = patchrun.request(c, 1, "all", "never", False, "now", "alice")
    _busy(c, run["id"], "The host answers (package manager: apt-get)")
    assert patchrun.recover(c) == []
    got = patchrun.get_run(c, run["id"])
    assert got["state"] == "failed" and "Netlens restarted" in got["result"] and "nothing was installed" in got["result"]


def test_a_run_on_the_host_netlens_runs_on_is_followed_up_after_the_restart(db, monkeypatch):
    """Seen live: updating the Docker host Netlens runs on upgraded docker-ce (which restarts the container) and then restarted the host;
    both runs ended as "Netlens restarted while this run was busy" although the update went fine. Now the run is followed up."""
    c, path, _ = db
    ready(c)
    host = EndedHost(needs_reboot=True, after=(0, 0, True))
    monkeypatch.setattr(patchrun, "UPDATER", host)
    run = patchrun.request(c, 1, "all", "if_needed", False, "now", "alice")
    _busy(c, run["id"], "Installing all updates")                       # docker-ce restarted Netlens here
    assert patchrun.recover(c) == [run["id"]]
    assert patchrun.get_run(c, run["id"])["state"] == "running"
    done = asyncio.run(patchrun.resume(path, run["id"]))
    assert done["state"] == "ok", done["result"]
    assert "reboot" in host.calls and done["rebooted"] and "restarted" in done["result"] and "Netlens restarted during the run" in done["result"]
    assert any("Setting up docker-ce" in line for line in done["log"])


def test_a_run_that_restarted_netlens_own_host_ends_ok_without_a_second_restart(db, monkeypatch):
    c, path, _ = db
    ready(c)
    host = EndedHost(after=(0, 0, False))
    monkeypatch.setattr(patchrun, "UPDATER", host)
    run = patchrun.request(c, 1, "all", "if_needed", False, "now", "alice")
    _busy(c, run["id"], "Installing all updates", "A restart is needed to finish: restarting the host")
    assert patchrun.recover(c) == [run["id"]]
    done = asyncio.run(patchrun.resume(path, run["id"]))
    assert done["state"] == "ok" and "reboot" not in host.calls and done["rebooted"] and "nothing left waiting" in done["result"]
    assert any("it restarted the host it runs on" in line for line in done["log"])


def test_a_followed_up_run_reports_a_failed_update(db, monkeypatch):
    c, path, _ = db
    ready(c)
    monkeypatch.setattr(patchrun, "UPDATER", EndedHost(exit_code=100))
    run = patchrun.request(c, 1, "all", "never", False, "now", "alice")
    _busy(c, run["id"], "Installing all updates")
    patchrun.recover(c)
    done = asyncio.run(patchrun.resume(path, run["id"]))
    assert done["state"] == "failed" and "code 100" in done["result"] and done["after_pending"] is None


def test_a_proxmox_host_is_updated_in_the_proxmox_interface(db):
    c, path, _ = db
    ready(c)
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (2, 'aa:00:00:00:00:02', '10.0.0.2', 'pve1', 1, 'x', 'x')")
    c.execute("UPDATE hypervisor_guests SET host_device_id = 2")
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (3, 'aa:00:00:00:00:03', '10.0.0.3', 'pmg', 1, 'x', 'x')")
    c.execute("INSERT INTO ports (device_id, proto, port, state, updated) VALUES (3, 'tcp', 8006, 'open', 'x')")
    c.commit()
    patchrun.set_host_state(c, 2, {"version": "1", "manager": "apt-get", "since": "x"})
    patchrun.set_host_state(c, 3, {"version": "1", "manager": "apt-get", "since": "x"})
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (4, 'aa:00:00:00:00:04', '10.0.0.4', 'pbs', 1, 'x', 'x')")
    c.execute("INSERT INTO ports (device_id, proto, port, state, updated) VALUES (4, 'tcp', 8007, 'open', 'x')")
    c.commit()
    patchrun.set_host_state(c, 4, {"version": "1", "manager": "apt-get", "since": "x"})
    for dev in (2, 3, 4):
        with pytest.raises(patchrun.PatchError, match="Proxmox web interface"):
            patchrun.request(c, dev, "security", "never", False, "now", "alice")
        assert "Proxmox web interface" in patchrun.host_view(c, dev)["proxmox"]
    assert not patchrun.proxmox_host(c, 1) and patchrun.host_view(c, 1)["proxmox"] is None   # its guest is not


# ----------------------------------------------------------------------------- the API: administrators only, off by default, four-eyes
@pytest.fixture
def api(tmp_path, monkeypatch):
    from app import licence

    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)
    secpolicy.forget()
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (1, 'aa:00:00:00:00:01', '10.0.0.5', 'web1', 1, 'x', 'x')")
    c.commit()
    patches.record_probe(c, 1, DEBIAN_PROBE)
    c.commit()
    c.close()
    monkeypatch.setattr(patchrun, "launch", lambda db_path, run_id: None)
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=path)
    with TestClient(app, headers=AUTH) as tc:
        yield tc, app, path
    secpolicy.forget()


def signin(app, name):
    u = TestClient(app)
    assert u.post("/api/login", json={"username": name, "password": "longenough1"}).status_code == 200
    return u


def test_api_off_by_default_admin_only_and_operators_can_read(api):
    admin, app, path = api
    body = {"mode": "security", "reboot": "never", "when": "now"}
    r = admin.post("/api/updates/1/install", json=body)
    assert r.status_code == 409 and "switched off" in r.json()["detail"]
    assert admin.get("/api/updates/1/install").json() == {"enabled": False, "login": None, "runs": []}
    assert admin.get("/api/updates").json()["install"]["enabled"] is False
    assert admin.post("/api/updates/1/updater", json={"action": "install", "username": "root", "password": "x"}).status_code == 409
    assert admin.put("/api/updates/install-settings", json={"enabled": True}).json()["enabled"] is True
    assert admin.put("/api/updates/install-settings", json={"keep_days": 99}).status_code == 422
    r = admin.post("/api/updates/1/install", json=body)
    assert r.status_code == 409 and "no update login" in r.json()["detail"]
    c = connect(path)
    patchrun.set_host_state(c, 1, {"version": "1", "manager": "apt-get", "since": "x"})
    c.close()
    assert admin.post("/api/updates/1/install", json={**body, "mode": "everything"}).status_code == 422
    run = admin.post("/api/updates/1/install", json={**body, "reason": "INC-7"}).json()
    assert run["state"] == "queued" and run["requested_by"]
    c = connect(path)
    line = c.execute("SELECT action FROM audit_log WHERE path = '/api/updates/1/install'").fetchone()["action"]
    assert "Asked to install security updates on web1" in line and "INC-7" in line
    c.close()
    for role in ("viewer", "operator"):
        assert admin.post("/api/users", json={"username": role, "password": "longenough1", "role": role}).status_code == 201
        u = signin(app, role)
        assert u.post("/api/updates/1/install", json=body).status_code == 403
        assert u.put("/api/updates/install-settings", json={"enabled": False}).status_code == 403
        assert u.post(f"/api/updates/runs/{run['id']}/cancel").status_code == 403
        assert u.get("/api/updates/runs").status_code == (200 if role == "operator" else 403)
        assert u.get("/api/updates/1/install").status_code == (200 if role == "operator" else 403)
    assert admin.post(f"/api/updates/runs/{run['id']}/cancel").json()["state"] == "cancelled"


def test_api_four_eyes_for_installing_and_rolling_back(api):
    admin, app, path = api
    for name in ("alice", "bella"):
        assert admin.post("/api/users", json={"username": name, "password": "longenough1", "role": "admin"}).status_code == 201
    c = connect(path)
    patchrun.save_settings(c, {"enabled": True})
    patchrun.set_host_state(c, 1, {"version": "1", "manager": "apt-get", "since": "x"})
    secpolicy.save(c, {"four_eyes": ["updates", "rollback"]}, may_mfa=True, may_privileged=True)
    c.close()
    secpolicy.forget()
    alice, bella = signin(app, "alice"), signin(app, "bella")
    body = {"mode": "all", "reboot": "if_needed", "when": "now"}
    r = alice.post("/api/updates/1/install", json=body)
    assert r.status_code == 403 and r.json()["detail"] == "approval_required:updates:1"
    ask = alice.post("/api/approvals", json={"action": "updates", "target": "1", "reason": "monthly patching"}).json()
    assert bella.post(f"/api/approvals/{ask['id']}/decide", json={"approve": True}).status_code == 200
    assert alice.post("/api/updates/1/install", json=body).json()["state"] == "queued"
    assert "updates" in approvals.ACTIONS and "rollback" in approvals.ACTIONS


def test_ai_change_tokens_cannot_install_or_roll_back():
    from app import assistant

    for path in ("/api/updates/1/install", "/api/updates/1/updater", "/api/updates/install-settings", "/api/updates/runs/4/rollback", "/api/updates/runs/4/snapshot/remove"):
        assert assistant.READ_ONLY_FOR_CHANGE.match(path), path
    assert not assistant.READ_ONLY_FOR_CHANGE.match("/api/updates/settings")
    assert json.dumps(sorted(patchrun.MODES)) == '["all", "security"]'


def test_when_the_probe_cannot_look_again_the_run_does_not_claim_counts(db, monkeypatch):
    c, path, _ = db
    ready(c)

    class Blind(FakeHost):
        async def refresh(self, conn, device_id):
            return {"ok": False, "error": "the answer from the host was cut off"}

    monkeypatch.setattr(patchrun, "UPDATER", Blind())
    done = go(path, patchrun.request(c, 1, "all", "never", False, "now", "alice")["id"])
    assert done["state"] == "ok" and "could not look again" in done["result"] and done["after_pending"] is None
    assert "waiting before" not in c.execute("SELECT detail FROM events WHERE kind = 'updates_installed'").fetchone()["detail"]


def test_sudoers_falls_back_to_the_rule_alone_for_sudo_rs():
    """sudo-rs (Ubuntu 25.10 and newer) refuses `Defaults:<user> !requiretty` ("unknown setting"), seen on Ubuntu 26.04: the install then
    tries the rule alone, and only gives up (with visudo's own message) when that is refused too."""
    assert updater.sudoers(requiretty=False) == updater.sudoers().split("\n", 1)[1]
    assert "requiretty" not in updater.sudoers(requiretty=False)
    text = updater.install_script("install", "pw", None, False)
    assert text.index('"$W/sudoers" /etc/sudoers.d/netlens-update') < text.index('"$W/sudoers_plain" /etc/sudoers.d/netlens-update')
    assert 'refused by visudo and removed: $(head -c 300 "$W/visudo.out"' in text


def test_after_a_rollback_the_host_is_looked_at_again(db, monkeypatch):
    """Seen on the first real roll back (Ubuntu 26.04 on Proxmox): the packages were back, but Netlens kept showing the counts from after
    the update ("0 waiting") because nothing looked again. recheck() waits for the host, lets the security probe look and notes the counts."""
    c, path, _ = db
    ready(c)
    host = FakeHost(after=(0, 0, False))
    monkeypatch.setattr(patchrun, "UPDATER", host)
    done = go(path, patchrun.request(c, 1, "all", "never", True, "now", "alice")["id"])
    patchrun.rollback(c, done["id"], "bella")
    host.after = (112, 102, False)                          # the snapshot brought the old packages back
    asyncio.run(patchrun.recheck(path, done["id"], first=0))
    log = patchrun.get_run(c, done["id"])["log"]
    assert "Looked again after the roll back: 112 updates waiting, 102 for security" in log[-1]
    assert patchrun.runs(c, 1)[0]["rechecking"] is False

    host.back, host.rebooted = False, True                  # the host does not come back: say so, keep the old status
    monkeypatch.setattr(patchrun, "REBOOT_WAIT_S", 0)
    asyncio.run(patchrun.recheck(path, done["id"], first=0))
    assert "did not answer" in patchrun.get_run(c, done["id"])["log"][-1]


# ----------------------------------------------------------------------------- what went wrong before 0.5.32
OLD_RESULT = {"script_version": 1, "running": False, "manager": "apt-get", "complete": True, "exit": 0, "reboot": True,
              "started": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:01:00Z", "log": ["the previous run"]}


class NeverStarts(FakeHost):
    """The host still holds the result of an earlier run, and the connection fails before the new update starts."""

    async def command(self, conn, device_id, what, timeout):
        self.calls.append(what)
        if what == "status":
            return dict(OLD_RESULT)
        raise patchrun.PatchError("could not connect")


def test_the_result_of_an_earlier_run_is_never_taken_for_this_one(db, monkeypatch):
    c, path, _ = db
    ready(c)
    fake = NeverStarts()
    monkeypatch.setattr(patchrun, "UPDATER", fake)
    done = go(path, patchrun.request(c, 1, "security", "if_needed", False, "now", "alice")["id"])
    assert done["state"] == "failed" and "never started" in done["result"] and "nothing was installed" in done["result"]
    assert "reboot" not in fake.calls and not any("the previous run" in line for line in done["log"])
    run = patchrun.request(c, 1, "security", "if_needed", False, "now", "alice")          # the same after a restart of Netlens
    _busy(c, run["id"], "Installing security updates")
    patchrun._set(c, run["id"], host_before=patchrun._mark(OLD_RESULT))
    done = asyncio.run(patchrun.resume(path, run["id"]))
    assert done["state"] == "failed" and "never started" in done["result"] and "reboot" not in fake.calls


def test_a_new_result_after_a_dropped_connection_counts(db, monkeypatch):
    c, path, _ = db
    ready(c)

    class Drops(NeverStarts):
        async def command(self, conn, device_id, what, timeout):
            if what == "status" and "security" in self.calls:
                return {**OLD_RESULT, "started": "2026-02-01T00:00:00Z", "finished": "2026-02-01T00:01:00Z", "reboot": False, "log": ["this run"]}
            return await super().command(conn, device_id, what, timeout)

    monkeypatch.setattr(patchrun, "UPDATER", Drops())
    done = go(path, patchrun.request(c, 1, "security", "never", False, "now", "alice")["id"])
    assert done["state"] == "ok" and any("this run" in line for line in done["log"])


def test_an_update_cut_short_on_the_host_ends_the_run(db, monkeypatch):
    c, path, _ = db
    ready(c)

    class CutShort(NeverStarts):
        async def command(self, conn, device_id, what, timeout):
            if what == "status" and "all" in self.calls:
                return {"script_version": 1, "running": False, "manager": "apt-get", "log": []}
            return await super().command(conn, device_id, what, timeout)

    monkeypatch.setattr(patchrun, "UPDATER", CutShort())
    done = go(path, patchrun.request(c, 1, "all", "never", False, "now", "alice")["id"])
    assert done["state"] == "failed" and "cut short" in done["result"]


def test_unread_sources_fail_the_run_also_with_an_older_update_login(db, monkeypatch):
    c, path, _ = db
    ready(c)

    class NoMirror(FakeHost):
        async def command(self, conn, device_id, what, timeout):
            out = await super().command(conn, device_id, what, timeout)
            return {**out, "note": "no security updates were waiting", "log": ["W: Failed to fetch http://mirror/InRelease  Temporary failure resolving 'mirror'"]} if what == "security" else out

    monkeypatch.setattr(patchrun, "UPDATER", NoMirror())
    done = go(path, patchrun.request(c, 1, "security", "never", False, "now", "alice")["id"])
    assert done["state"] == "failed" and "http://mirror/InRelease" in done["result"]


def _window_of(c, n, monkeypatch):
    """n more hosts, each with a run planned for the window that is open now."""
    from app import maintenance

    ready(c)
    monkeypatch.setattr(maintenance, "covered", lambda conn, now=None: {i: "Night" for i in range(1, 100)})
    ids = []
    for i in range(2, 2 + n):
        c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (?, ?, ?, ?, 1, 'x', 'x')", (i, f"aa:00:00:00:01:{i:02x}", f"10.0.1.{i}", f"h{i}"))
        ids.append(c.execute("INSERT INTO patch_runs (device_id, mode, state, created, not_before, window_name) VALUES (?, 'security', 'scheduled', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'Night')", (i,)).lastrowid)
    c.commit()
    return ids


def test_a_window_updates_its_hosts_one_after_the_other(db, monkeypatch):
    c, path, _ = db
    ids = _window_of(c, 4, monkeypatch)
    assert patchrun.startable(c) == ids[:1]
    patchrun._set(c, ids[0], state="running")
    assert patchrun.startable(c) == []
    patchrun.save_settings(c, {"at_once": 3})
    assert patchrun.startable(c) == ids[1:3]
    for bad in (0, 21, True, "2"):
        with pytest.raises(patchrun.PatchError):
            patchrun.save_settings(c, {"at_once": bad})


def test_a_failed_update_holds_back_the_rest_of_its_window_only(db, monkeypatch):
    c, path, _ = db
    ids = _window_of(c, 3, monkeypatch)
    later = c.execute("INSERT INTO patch_runs (device_id, mode, state, created, not_before, window_name) VALUES (1, 'all', 'scheduled', 'x', '2099-01-01T00:00:00Z', 'Night')").lastrowid
    c.commit()
    monkeypatch.setattr(patchrun, "UPDATER", NeverStarts())
    go(path, ids[0])                                        # the host was not changed: the others go on
    assert [patchrun.get_run(c, i)["state"] for i in ids] == ["failed", "scheduled", "scheduled"]
    monkeypatch.setattr(patchrun, "UPDATER", FakeHost(exit_code=100))
    go(path, ids[1])
    held = patchrun.get_run(c, ids[2])
    assert held["state"] == "cancelled" and "h3" in held["result"] and patchrun.get_run(c, later)["state"] == "scheduled"
    assert any("1 more host of the maintenance window" in r["detail"] for r in c.execute("SELECT detail FROM events WHERE kind = 'updates_failed'"))


def test_a_locked_database_at_the_start_does_not_end_planned_updates(db, monkeypatch):
    import sqlite3

    c, path, _ = db
    ready(c)
    tries = []

    def recover(conn):
        tries.append(1)
        if len(tries) < 3:
            raise sqlite3.OperationalError("database is locked")
        return []

    monkeypatch.setattr(patchrun, "recover", recover)

    async def main():
        task = asyncio.create_task(patchrun.loop(path))
        for _ in range(500):
            await _real_sleep(0.005)
            if len(tries) >= 3:
                break
        assert not task.done()
        task.cancel()

    asyncio.run(main())
    assert len(tries) == 3


def test_recover_leaves_the_runs_of_this_process_alone(db):
    c, path, _ = db
    ready(c)
    run = patchrun.request(c, 1, "all", "never", False, "now", "alice")["id"]
    patchrun._active.add(run)
    try:
        patchrun.recover(c)
        assert patchrun.get_run(c, run)["state"] == "queued"
    finally:
        patchrun._active.discard(run)
    patchrun.recover(c)                                     # left behind by a process that is gone: it must not block the host for ever
    assert patchrun.get_run(c, run)["state"] == "failed"


def test_an_older_update_login_is_said(db):
    c, _, _ = db
    ready(c)
    assert patchrun.host_view(c, 1)["login_outdated"] is True
    patchrun.set_host_state(c, 1, {"version": str(updater.SCRIPT_VERSION), "manager": "apt-get", "since": "x"})
    assert patchrun.host_view(c, 1)["login_outdated"] is False
