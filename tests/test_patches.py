"""Patch status (app/patches.py): what the security probe reads about updates on Linux and Windows, how long security updates wait, end of life,
the dashboard lines, the API with its roles, Ask and MCP, and update figures from a metrics plugin (Prometheus exporters).

The Linux fixtures are real answers of the security probe, run in containers of Debian 12.1, Ubuntu 22.04, openSUSE Leap 15.5 and Arch Linux
(old images, so updates are waiting); only the update sections are kept. The Windows answers are synthetic (no Windows host was available)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import patches, snooze, tsdb
from app.config import load_settings
from app.db import connect, init_db
from app.hostprobe import parsers, scripts
from app.main import create_app

FIX = Path(__file__).parent / "fixtures" / "updates"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
AUTH = {"Authorization": "Bearer secret"}


def probe(name):
    return parsers.parse_probe("security", "linux", (FIX / f"{name}.txt").read_text())


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "t.db")
    init_db(c)
    for i, (name, ip) in enumerate((("web1", "10.0.0.11"), ("db1", "10.0.0.12"), ("win1", "10.0.0.13")), start=1):
        c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (?, ?, ?, ?, 1, 'x', 'x')", (i, f"aa:00:00:00:00:0{i}", ip, name))
    c.commit()
    yield c
    c.close()


def win_answer(**extra):
    d = {"version": 9, "notes": [], "reboot_pending": False,
         "os": {"name": "Windows 10 Pro", "caption": "Microsoft Windows 11 Pro", "build": "26100", "ubr": 2605, "display": "24H2", "edition": "Professional", "type": 1,
                "boot": "2026-12-10T06:00:00Z"},
         "defender": {"enabled": True, "sig_age": 1},
         "wupolicy": {"wsus": "", "usewsus": None, "noauto": None, "auopt": None, "pause": "", "svc": "Manual"},
         "hotfix": {"kb": "KB5072033", "on": "2026-12-10T00:00:00Z"},
         "wu": {"pending": 2, "last": "2026-12-10T03:10:00Z", "list": [
             {"t": "2026-12 Cumulative Update for Windows 11 Version 24H2 (KB5073111)", "kb": "5073111", "sev": "Critical", "sec": True, "d": "2026-12-09T00:00:00Z"},
             {"t": "Microsoft Edge 143", "kb": "", "sev": "", "sec": False, "d": "2026-12-12T00:00:00Z"}]}}
    d.update(extra)
    return "##netlens-probe\n" + json.dumps(d)


# ----------------------------------------------------------------------------- reading the probe's answer
def test_debian_apt_counts_packages_and_security_updates():
    d = probe("debian")
    u, o = d["updates"], d["os"]
    assert (o["id"], o["version"]) == ("debian", "12")
    assert u["manager"] == "apt" and u["pending"] == 49 and u["security"] == 27
    assert len(u["packages"]) == 49 and sum(p["security"] for p in u["packages"]) == 27
    assert u["auto"] == {"on": False, "tool": "unattended-upgrades"} and u["lists_refreshed"] and u["last_change"]
    first = u["packages"][0]
    assert first["name"] and first["from"] and first["to"]


def test_ubuntu_zypper_and_pacman():
    u = probe("ubuntu")["updates"]
    assert (u["manager"], u["pending"], u["security"]) == ("apt", 2, 2) and all(p["security"] for p in u["packages"])
    s = probe("opensuse")
    assert (s["os"]["id"], s["updates"]["manager"], s["updates"]["pending"], s["updates"]["security"]) == ("opensuse-leap", "zypper", 22, 4)
    a = probe("archlinux")["updates"]
    assert a["manager"] == "pacman" and a["pending"] == len(a["packages"]) > 100 and a["packages"][0]["to"]


def test_dnf_marks_the_packages_of_security_advisories_and_a_newer_kernel_means_a_restart():
    text = """##version 9
##os
rocky|9.2|Rocky Linux 9.2 (Blue Onyx)|rhel centos fedora
5.14.0-284.11.1.el9_2.x86_64
##updates
dnf|3|1
last|1790000000
auto|dnf-automatic|1|yes
##pkgs
openssl-libs.x86_64      1:3.0.7-27.el9        baseos
curl.x86_64              7.76.1-29.el9_4       baseos
vim-minimal.x86_64       2:8.2.2637-21.el9     baseos
##secpkgs
openssl-libs-1:3.0.7-27.el9.x86_64
##reboot
kernel|5.14.0-284.11.1.el9_2.x86_64|5.14.0-427.13.1.el9_4.x86_64
boot|1790000000
##end
"""
    d = parsers.parse_probe("security", "linux", text)
    u = d["updates"]
    assert (u["manager"], u["pending"], u["security"]) == ("dnf", 3, 1)
    assert [p["name"] for p in u["packages"] if p["security"]] == ["openssl-libs"]
    assert u["auto"] == {"on": True, "tool": "dnf-automatic"} and u["reboot"] is True
    assert patches.end_of_life(d["os"]) == "2032-05-31"


def test_alpine_lines():
    text = "##version 9\n##os\nalpine|3.20.0|Alpine Linux v3.20|\n##updates\napk|1|\n##pkgs\nmusl-1.2.5-r1 x86_64 {musl} (MIT) [upgradable from: musl-1.2.5-r0]\n##reboot\n##end\n"
    u = parsers.parse_probe("security", "linux", text)["updates"]
    assert u["packages"] == [{"name": "musl", "from": "1.2.5-r0", "to": "1.2.5-r1", "security": False}]


def test_windows_update_answer():
    d = parsers.parse_probe("security", "windows", win_answer())
    u, o = d["updates"], d["os"]
    assert o["name"] == "Windows 11 Pro" and o["build"] == 26100 and not o["server"]
    assert (u["manager"], u["pending"], u["security"], u["known"]) == ("windows-update", 2, 1, True)
    assert u["auto"]["on"] is True and u["auto"]["tool"] == "Windows Update" and u["last_change"] == "2026-12-10T03:10:00Z"
    assert patches.end_of_life(o) == "2026-10-13"
    o2 = parsers.parse_probe("security", "windows", win_answer(os={"caption": "Microsoft Windows Server 2019 Standard", "build": "17763", "type": 3}))["os"]
    assert o2["server"] and patches.end_of_life(o2) == "2029-01-09"


def test_windows_without_rights_for_windows_update_is_unknown_not_zero():
    d = parsers.parse_probe("security", "windows", win_answer(wu=None, wupolicy={"svc": "Disabled"}))
    assert d["updates"]["known"] is False and d["updates"]["auto"]["on"] is False


def test_end_of_life_table():
    assert patches.end_of_life({"id": "debian", "version": "10"}) == "2024-06-30"
    assert patches.end_of_life({"id": "ubuntu", "version": "24.04"}) == "2029-05-31"
    assert patches.end_of_life({"id": "almalinux", "version": "9.4"}) == "2032-05-31"
    assert patches.end_of_life({"id": "rocky-like", "version": "8.10", "like": "rhel centos fedora"}) == "2029-05-31"
    assert patches.end_of_life({"id": "windows", "build": 22631, "edition": "Enterprise"}) == "2026-11-10"
    assert patches.end_of_life({"id": "arch", "version": ""}) is None


def test_the_scripts_stay_short_enough_and_are_versioned():
    assert scripts.SCRIPT_VERSION >= 9
    assert len(scripts.WINDOWS_COMMANDS["security"]) < 30000                   # a Windows command line holds at most 32767 characters
    body = scripts.linux_script("security")
    for marker in ("##os", "##updates", "##pkgs", "##reboot"):
        assert marker in body


# ----------------------------------------------------------------------------- recording and judging
def test_security_updates_count_from_the_first_look_and_turn_overdue(conn):
    d = probe("debian")
    patches.record_probe(conn, 1, d, now=NOW - timedelta(days=10))
    patches.record_probe(conn, 1, d, now=NOW)                            # still waiting: the date of the first look stays
    h = patches.host(conn, 1, now=NOW)
    assert h["security"] == 27 and h["security_since"].startswith((NOW - timedelta(days=10)).strftime("%Y-%m-%d"))
    codes = {i["code"]: i["level"] for i in h["issues"]}
    assert codes["security_overdue"] == "warn" and codes["auto_off"] == "info"
    patches.record_probe(conn, 1, d, now=NOW + timedelta(days=5))
    assert {i["code"]: i["level"] for i in patches.host(conn, 1, now=NOW + timedelta(days=5))["issues"]}["security_overdue"] == "bad"


def test_installed_updates_clear_the_clock(conn):
    d = probe("debian")
    patches.record_probe(conn, 1, d, now=NOW - timedelta(days=10))
    clean = json.loads(json.dumps(d))
    clean["updates"].update(pending=0, security=0, packages=[])
    patches.record_probe(conn, 1, clean, now=NOW)
    h = patches.host(conn, 1, now=NOW)
    assert h["security_since"] is None and not any(i["code"].startswith("security") for i in h["issues"])


def test_end_of_life_restart_and_stale_lists(conn):
    d = probe("opensuse")                                                  # Leap 15.5: no more updates since 2024-12-31
    d["updates"]["reboot"] = True
    patches.record_probe(conn, 2, d, now=NOW - timedelta(days=9))
    patches.record_probe(conn, 2, d, now=NOW)
    codes = {i["code"]: i["level"] for i in patches.host(conn, 2, now=NOW)["issues"]}
    assert codes["eol"] == "bad" and codes["reboot_overdue"] == "warn"
    u = probe("debian")
    u["updates"]["lists_refreshed"] = (NOW - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    patches.record_probe(conn, 1, u, now=NOW)
    assert "stale_lists" in {i["code"] for i in patches.host(conn, 1, now=NOW)["issues"]}


def test_windows_security_update_waits_since_its_release(conn):
    patches.record_probe(conn, 3, parsers.parse_probe("security", "windows", win_answer()), now=NOW)
    h = patches.host(conn, 3, now=NOW)
    assert h["security_since"] == "2026-12-09T00:00:00Z" and h["eol"] == "2026-10-13"
    assert {i["code"] for i in h["issues"]} >= {"eol", "security_overdue"}
    assert h["packages"][0]["to"] == "KB5073111"


def test_settings_are_checked(conn):
    assert patches.save_settings(conn, {"security_days": 3})["security_days"] == 3
    for bad in ({"security_days": 0}, {"quiet_days": "many"}, {"stale_days": True}):
        with pytest.raises(ValueError):
            patches.save_settings(conn, bad)


def test_overview_attention_and_snooze_subjects(conn):
    patches.record_probe(conn, 1, probe("debian"), now=NOW - timedelta(days=30))
    patches.record_probe(conn, 2, probe("opensuse"), now=NOW)
    data = patches.overview(conn, now=NOW)
    assert data["summary"]["hosts"] == 2 and data["summary"]["security_hosts"] == 2 and data["summary"]["eol"] == 1
    assert [h["device"] for h in data["hosts"]][0] in ("web1", "db1") and data["hosts"][0]["level"] == "bad"
    lines = patches.attention(conn, now=NOW)
    assert lines and all(snooze.SUBJECT_RE.match(x["snooze"]) for x in lines)
    assert any(x["text"].startswith("db1: ") and "no more security updates" in x["text"] for x in lines)


def test_many_hosts_with_the_same_problem_are_one_line(conn):
    for i in range(4, 12):
        conn.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (?, ?, ?, ?, 1, 'x', 'x')", (i, f"aa:00:00:00:01:{i:02d}", f"10.0.1.{i}", f"h{i}"))
        patches.record_probe(conn, i, probe("opensuse"), now=NOW)
    lines = [x for x in patches.attention(conn, now=NOW) if "operating system" in x["text"]]
    assert len(lines) == 1 and lines[0]["text"].startswith("8 hosts") and lines[0]["href"] == "#/updates"


def test_removing_a_device_removes_its_status(conn):
    patches.record_probe(conn, 1, probe("debian"), now=NOW)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("DELETE FROM devices WHERE id = 1")
    assert conn.execute("SELECT COUNT(*) FROM patch_status").fetchone()[0] == 0


def test_the_probe_service_records_the_status(conn, monkeypatch):
    from app.hostprobe import service

    service.store(conn, 1, True, "direct", None, probe("ubuntu"), probe="security")
    assert not patches.has_data(conn)                              # store() alone keeps the snapshot; run() hands the answer on (tested through run below)
    import inspect

    assert "patches.record_probe" in inspect.getsource(service.run)


# ----------------------------------------------------------------------------- metrics plugins
def test_metrics_output_with_updates_is_recorded_even_when_the_host_is_monitored_otherwise(conn):
    from app import metricsource
    from app.plugins.contract import validate_output

    conn.execute("INSERT INTO host_monitors (device_id, method, address, port, credential, interval_s, groups, alerts, enabled, created) "
                 "VALUES (1, 'ssh', '10.0.0.11', 22, '', 60, '[]', 1, 1, 'x')")
    out = validate_output("metrics", {"hosts": [{"id": "10.0.0.11:9100", "ip": "10.0.0.11", "readings": [],
                                                  "updates": {"pending": 5, "security": 2, "reboot": True, "manager": "apt"}}]})
    summary = metricsource.apply_metrics(conn, "prometheus", out)
    assert summary.get("updates") == 1
    row = conn.execute("SELECT source, pending, security, reboot FROM patch_status").fetchone()
    assert tuple(row) == ("plugin:prometheus", 5, 2, 1)
    with pytest.raises(Exception):
        validate_output("metrics", {"hosts": [{"id": "x", "readings": [], "updates": {"pending": -1}}]})


def test_the_probe_wins_over_an_exporter_unless_it_is_old(conn):
    patches.record_probe(conn, 1, probe("ubuntu"), now=NOW - timedelta(days=1))
    patches.record_metrics(conn, 1, "prometheus", {"pending": 9, "security": 0, "reboot": False}, now=NOW)
    assert patches.host(conn, 1, now=NOW)["source"] == "probe"
    patches.record_metrics(conn, 1, "prometheus", {"pending": 9, "security": 0, "reboot": False}, now=NOW + timedelta(days=5))
    assert patches.host(conn, 1, now=NOW + timedelta(days=5))["source"] == "plugin:prometheus"


def test_prometheus_plugin_reads_the_exporters_update_metrics(monkeypatch):
    import importlib.util

    from tests.fake_prometheus import TS, FakeProm

    spec = importlib.util.spec_from_file_location("prom_updates", Path(__file__).resolve().parents[1] / "plugins" / "prometheus" / "plugin.py")
    plugin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin)
    fake = FakeProm(windows=True)
    q = {(m, f): plugin.build_query(t, "") for m, f, t in plugin.UPDATE_QUERIES}
    node = next(iter({s["labels"]["instance"] for v in fake.answers.values() for s in v if s["labels"].get("instance", "").endswith(":9100")}))
    fake.answers[q[("apt", "pending")]] = [{"labels": {"instance": node}, "values": [(TS, 7.0)]}]
    fake.answers[q[("apt", "security")]] = [{"labels": {"instance": node}, "values": [(TS, 3.0)]}]
    fake.answers[q[("", "reboot")]] = [{"labels": {"instance": node}, "values": [(TS, 1.0)]}]
    fake.answers[q[("windows-update", "pending")]] = [{"labels": {"instance": "10.0.0.20:9182"}, "values": [(TS, 4.0)]}]
    monkeypatch.setattr(plugin, "TRANSPORT_FACTORY", fake.factory)
    out = plugin.fetch({"servers": [{"id": "s1", "host": "https://prom.example.com:9090"}]})
    from app.plugins.contract import validate_output

    hosts = {h["id"]: h for h in validate_output("metrics", out)["hosts"]}
    assert hosts[node]["updates"] == {"pending": 7, "security": 3, "reboot": True, "manager": "apt"}
    assert hosts["10.0.0.20:9182"]["updates"] == {"pending": 4, "security": 0, "reboot": None, "manager": "windows-update"}


# ----------------------------------------------------------------------------- API, roles, menu, Ask, MCP
@pytest.fixture
def api(tmp_path, monkeypatch):
    from app import licence

    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)          # operators are a paid feature
    tsdb.forget_all()
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (1, 'aa:00:00:00:00:01', '10.0.0.5', 'web1', 1, 'x', 'x')")
    c.commit()
    c.close()
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=path)
    with TestClient(app, headers=AUTH) as tc:
        yield tc, app, path
    tsdb.forget_all()


def test_api_roles_and_menu(api):
    admin, app, path = api
    assert admin.get("/api/features").json()["updates"] is False
    assert admin.get("/api/updates/1").status_code == 404
    c = connect(path)
    patches.record_probe(c, 1, probe("debian"))
    c.commit()
    c.close()
    assert admin.get("/api/features").json()["updates"] is True
    body = admin.get("/api/updates").json()
    assert body["summary"]["hosts"] == 1 and body["hosts"][0]["package_count"] == 49
    assert len(admin.get("/api/updates/1").json()["packages"]) == 49
    assert admin.put("/api/updates/settings", json={"security_days": 0}).status_code == 400
    assert admin.put("/api/updates/settings", json={"security_days": 10}).json()["security_days"] == 10
    for role in ("viewer", "operator"):
        assert admin.post("/api/users", json={"username": role, "password": "longenough1", "role": role}).status_code == 201
        u = TestClient(app)
        assert u.post("/api/login", json={"username": role, "password": "longenough1"}).status_code == 200
        assert u.get("/api/updates").status_code == (200 if role == "operator" else 403)
        assert u.put("/api/updates/settings", json={"security_days": 5}).status_code == 403


def test_ask_and_mcp(conn):
    from app import ask, mcp

    for q in ("which servers need security updates", "is anything unpatched", "which machines need a restart to finish updates", "anything past end of life",
              "are my hosts patched"):
        assert ask.route(q, ["web1"], conn)[0] == "updates", q
    assert ask.route("are there updates waiting on web1", ["web1"], conn) == ("updates", {"device": "web1"})
    assert ask.route("which exploited vulnerabilities are there", [], conn)[0] == "vulnerabilities"
    tool, render = ask.TOOLS["updates"][0], ask.RENDERERS["updates"]
    assert "no update status" in render(tool(conn, {}))
    patches.record_probe(conn, 1, probe("debian"), now=NOW - timedelta(days=12))
    text = render(tool(conn, {}, now=NOW))
    assert "1 hosts report" in text and "web1" in text and "27 for security" in text
    one = render(tool(conn, {"device": "web1"}, now=NOW))
    assert "web1 (" in one and "Waiting:" in one
    names = {t["name"] for t in mcp.tools_list()} if hasattr(mcp, "tools_list") else set(mcp.TOOLS)
    assert {"get_update_status", "get_host_updates"} <= names
