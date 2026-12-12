"""The storage map: one tree from the storage and backup plugins, the health monitors and the host probes; no double counting; growth, backup state, privacy."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from app import storage, storagemap, tsdb
from app.config import load_settings
from app.db import connect, init_db
from app.hostprobe import service as probes
from app.main import create_app
from app.plugins.contract import validate_output

DAY = 86400
NOW = int(time.time())
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def stamp(ts):
    return time.strftime(STAMP, time.gmtime(ts))


@pytest.fixture
def conn(tmp_path):
    tsdb.forget_all()
    c = connect(tmp_path / "t.db")
    init_db(c)
    for i, (ip, name) in enumerate((("10.0.0.5", "nas"), ("10.0.0.6", "web"), ("10.0.0.7", "pbs"), ("10.0.0.8", "files")), start=1):
        c.execute("INSERT INTO devices (id, primary_ip, mac, hostname, first_seen, last_seen) VALUES (?, ?, ?, ?, 'x', 'x')", (i, ip, f"aa:00:00:00:00:0{i}", name))
    c.commit()
    yield c
    c.close()
    tsdb.forget_all()


def nas_plugin(conn, used=600, vol_used=(300, 100)):
    data = validate_output("storage", {
        "systems": [{"id": "s1", "name": "truenas", "ip": "10.0.0.5", "vendor": "TrueNAS", "health": "ok"}],
        "pools": [{"id": "tank", "system_id": "s1", "name": "tank", "total": 1000, "used": used, "avail": 1000 - used, "health": "ok"}],
        "volumes": [{"id": "v1", "system_id": "s1", "pool_id": "tank", "name": "tank/media", "kind": "filesystem", "size": 1000, "used": vol_used[0]},
                    {"id": "v2", "system_id": "s1", "pool_id": "tank", "name": "tank/backups", "kind": "filesystem", "size": 1000, "used": vol_used[1]}],
    })
    storage.apply_storage(conn, "truenas", data)


def monitor(conn, device_id, label, total, used_from, used_to, days=10):
    conn.execute("INSERT INTO host_monitors (device_id, method, address, port, credential, interval_s, groups, alerts, enabled, created) VALUES (?, 'snmp', 'x', 161, '', 60, '[]', 1, 1, 'x')", (device_id,))
    conn.commit()
    store = tsdb.for_conn(conn)
    start = NOW - days * DAY
    for t in range(start, NOW + 1, 6 * 3600):
        used = used_from + (used_to - used_from) * (t - start) / (days * DAY)
        store.record([("device", device_id, "disk_pct", used / total * 100, label, "%"), ("device", device_id, "disk_free_b", total - used, label, "B")], ts=t)
    store.rollup(NOW)


def snapshot(conn, device_id, ts, data_bytes):
    data = {"platform": "linux", "partial": False, "docker": {"usage": [], "containers": []}, "deleted": [],
            "mounts": [{"mount": "/", "fs": "ext4", "size": 100_000, "used": 60_000, "files": [],
                        "dirs": [{"path": "/", "bytes": 60_000}, {"path": "/srv", "bytes": data_bytes + 5_000}, {"path": "/srv/data", "bytes": data_bytes},
                                 {"path": "/var", "bytes": 10_000}, {"path": "/var/log", "bytes": 4_000}]}]}
    probes.store(conn, device_id, True, "ssh", None, data, now=ts)


def by_name(node):
    return {c["name"]: c for c in node["children"]}


def test_empty_network_gives_an_empty_map(conn):
    out = storagemap.build(conn, NOW)
    assert out["root"]["children"] == [] and out["summary"]["used"] == 0 and out["largest"] == [] and out["worth_a_look"] == []


def test_plugin_pools_and_shares_with_the_rest_of_the_pool(conn):
    nas_plugin(conn)
    root = storagemap.build(conn, NOW)["root"]
    nas = by_name(root)["nas"]                        # named after the device it matched by IP
    assert nas["device_id"] == 1 and nas["size"] == 600 and nas["total"] == 1000
    tank = by_name(nas)["tank"]
    parts = by_name(tank)
    assert parts["tank/media"]["size"] == 300 and parts["tank/media"]["content"] == "media"
    assert parts["tank/backups"]["content"] == "backup"
    assert parts["Outside the shares"]["size"] == 200          # 600 used in the pool, 400 in its shares
    assert nas["backup"]["state"] == "none"


def test_pool_growth_comes_from_the_recorded_history(conn):
    # history is read in half-day buckets, so the day count can be up to half a day longer depending on the time of day
    store = tsdb.for_conn(conn)
    nas_plugin(conn, used=400)
    store.record([("device", 1, storagemap.USED_METRIC, 400, "pool:tank", "B")], ts=NOW - 20 * DAY)
    store.record([("device", 1, storagemap.USED_METRIC, 600, "pool:tank", "B")], ts=NOW)
    store.rollup(NOW)
    nas_plugin(conn, used=600)
    tank = by_name(by_name(storagemap.build(conn, NOW)["root"])["nas"])["tank"]
    assert tank["growth"] == 200 and tank["growth_days"] == pytest.approx(20.25, abs=0.3)     # what really changed, not stretched to a month
    assert tank["days_to_full"] == pytest.approx(40, abs=2)         # 400 free at 10 a day


def test_monitor_disks_grow_and_fill_up(conn):
    monitor(conn, 2, "/data", 1_000_000, 500_000, 600_000)
    out = storagemap.build(conn, NOW)
    disk = by_name(by_name(out["root"])["web"])["/data"]
    assert disk["source"] == "Health monitor" and disk["total"] == pytest.approx(1_000_000, rel=0.01)
    assert disk["growth"] == pytest.approx(100_000, rel=0.05) and disk["growth_days"] == pytest.approx(10.25, abs=0.3)
    assert 30 < disk["days_to_full"] < 50
    assert out["summary"]["first_full"]["name"] == "/data" and out["summary"]["first_full"]["device"] == "web"
    assert any("/data on web is full in about" in w["text"] for w in out["worth_a_look"])


def test_probe_folders_are_private_with_growth_and_monitor_disks_are_not_counted_twice(conn):
    monitor(conn, 2, "/", 100_000, 55_000, 60_000)
    snapshot(conn, 2, NOW - 20 * DAY, 20_000)
    snapshot(conn, 2, NOW - 3600, 30_000)
    web = by_name(storagemap.build(conn, NOW)["root"])["web"]
    assert list(by_name(web)) == ["/"]                              # the monitor's "/" is the probe's "/": one block
    root_disk = by_name(web)["/"]
    srv = by_name(root_disk)["srv"]
    data = by_name(srv)["data"]
    assert data["private"] and data["path"] == "/srv/data" and data["size"] == 30_000
    assert data["growth"] == 10_000 and data["growth_days"] == pytest.approx(20, abs=0.1)
    assert by_name(root_disk)["Files and smaller folders"]["size"] == 60_000 - 35_000 - 10_000
    assert root_disk["growth"] is not None                          # the monitor's history still tells the disk's growth


def test_a_plugin_device_is_not_also_shown_from_its_probe(conn):
    nas_plugin(conn)
    snapshot(conn, 1, NOW - 3600, 10_000)
    nas = by_name(storagemap.build(conn, NOW)["root"])["nas"]
    assert list(by_name(nas)) == ["tank"]


def test_backups_count_per_device_and_backup_servers_are_backup_data(conn):
    monitor(conn, 2, "/", 100_000, 50_000, 50_000)
    monitor(conn, 4, "C:\\", 100_000, 70_000, 70_000)
    conn.execute("INSERT INTO backup_servers (plugin_id, server_id, name, device_id, updated) VALUES ('pbs', 'p1', 'pbs', 3, 'x')")
    conn.execute("INSERT INTO backup_stores (plugin_id, store_id, server_id, name, total, used, updated) VALUES ('pbs', 'st', 'p1', 'store1', 5000, 3000, 'x')")
    conn.execute("INSERT INTO backup_targets (plugin_id, target_id, server_id, type, backup_id, name, last_backup, last_state, device_id, updated) "
                 "VALUES ('pbs', 't1', 'p1', 'vm', '100', 'web', ?, 'ok', 2, 'x')", (stamp(NOW - 3600),))
    conn.execute("INSERT INTO backup_targets (plugin_id, target_id, server_id, type, backup_id, name, last_backup, last_state, device_id, updated) "
                 "VALUES ('pbs', 't2', 'p1', 'vm', '101', 'files', ?, 'ok', 4, 'x')", (stamp(NOW - 9 * DAY),))
    conn.commit()
    out = storagemap.build(conn, NOW)
    devs = by_name(out["root"])
    assert devs["web"]["backup"]["state"] == "ok" and devs["web"]["backup"]["copies"] == 1
    assert devs["files"]["backup"]["state"] == "failing"            # its last backup is 9 days old
    assert devs["pbs"]["backup"]["state"] == "is_backup" and by_name(devs["pbs"])["store1"]["content"] == "backup"
    assert out["summary"]["backup_data"] == 3000
    assert out["summary"]["no_backup"] == pytest.approx(70_000, rel=0.01)       # only "files": web is backed up, the store is itself a backup


def test_content_is_guessed_from_names():
    assert storagemap.content_of("/var/lib/docker") == "containers"
    assert storagemap.content_of("D:\\Shares\\Finance") == "documents"
    assert storagemap.content_of("rbd/vm-disks") == "vm"
    assert storagemap.content_of("/volume1/surveillance") == "media"
    assert storagemap.content_of("veeam") == "backup"
    assert storagemap.content_of("/var/log") == "logs"
    assert storagemap.content_of("xyz") == "other"


def test_the_model_gets_no_folder_names_unless_allowed(conn):
    snapshot(conn, 2, NOW - 3600, 30_000)
    text = json.dumps(storagemap.for_model(conn, names=False, now=NOW))
    assert "/srv/data" not in text and "names are withheld" in text
    assert "/srv/data" in json.dumps(storagemap.for_model(conn, names=True, now=NOW))


def test_api_is_for_administrators_and_a_view_of_folder_names_is_audited(tmp_path):
    db = tmp_path / "a.db"
    c = connect(db)
    init_db(c)
    c.execute("INSERT INTO devices (id, primary_ip, hostname, first_seen, last_seen) VALUES (2, '10.0.0.6', 'web', 'x', 'x')")
    c.commit()
    snapshot(c, 2, NOW - 3600, 30_000)
    client = TestClient(create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=db), headers={"Authorization": "Bearer secret"})
    assert client.get("/api/storage/map").status_code == 403                    # off until an administrator turns it on
    assert client.get("/api/features").json()["storagemap"] is False
    assert client.get("/api/storage/map/settings").json() == {"enabled": False}
    assert client.put("/api/storage/map/settings", json={"enabled": True}).json() == {"enabled": True}
    assert c.execute("SELECT action FROM audit_log WHERE path = '/api/storage/map/settings'").fetchone()[0].startswith("Changed the storage map setting")
    r = client.get("/api/storage/map")
    assert r.status_code == 200 and r.json()["root"]["children"][0]["name"] == "web"
    assert c.execute("SELECT COUNT(*) FROM audit_log WHERE path = '/api/storage/map'").fetchone()[0] == 1
    client.get("/api/storage/map")
    assert c.execute("SELECT COUNT(*) FROM audit_log WHERE path = '/api/storage/map'").fetchone()[0] == 1     # one line per 10 minutes
    assert client.get("/api/features").json()["storagemap"] is True
    assert TestClient(client.app).get("/api/storage/map").status_code == 401
    assert TestClient(client.app).put("/api/storage/map/settings", json={"enabled": False}).status_code == 401


def test_ask_routes_data_questions_to_the_map_and_keeps_disk_questions_elsewhere():
    from app import ask_extra

    assert ask_extra.route("where does my data live?", [])[0] == "storage_map"
    assert ask_extra.route("which storage fills up first?", [])[0] == "storage_map"
    assert ask_extra.route("what is using the disk space on web?", ["web"])[0] == "storage_use"
    assert (ask_extra.route("which disk is the fullest?", []) or ("",))[0] != "storage_map"


def test_ask_refuses_the_map_while_it_is_off(conn):
    from app import ask_extra

    snapshot(conn, 2, NOW - 3600, 30_000)
    assert "off" in ask_extra.t_storage_map(conn, {}, now=NOW)["error"]
    storagemap.set_enabled(conn, True)
    assert "devices" in ask_extra.t_storage_map(conn, {}, now=NOW)
