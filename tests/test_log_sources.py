"""Device logs that Netlens fetches: the `logs` plugin kind (contract, cursor, licence, the plugin service), the log file reader, and the Loki,
Elasticsearch/OpenSearch and Graylog plugins against small local servers that answer like the real APIs (Loki /loki/api/v1/query_range,
OpenSearch _search/_count, Graylog's message export as CSV). The fakes follow what Loki 3.5, OpenSearch 2.19 and Graylog 7.2 answered in a lab run."""

import csv
import importlib.util
import io
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from app import licence, logsource, logstore
from app.db import connect, get_or_create_device, init_db, set_setting
from app.plugins.contract import ContractError, validate_manifest, validate_output

PLUGINS = Path(__file__).resolve().parents[1] / "plugins"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "plugins" / "lib"))
import netlens_logs as nl  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(f"{name}_logs_plugin", PLUGINS / name / "plugin.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


loki, opensearch, graylog = load("loki"), load("opensearch"), load("graylog")
T0 = 1_797_415_200_000          # 2026-12-16T10:00:00Z


@pytest.fixture(autouse=True)
def fresh():
    logstore.forget_all()
    yield
    logstore.forget_all()


@pytest.fixture
def main_db(tmp_path):
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    get_or_create_device(c, "aa:bb:cc:00:00:01", "10.0.0.1")
    c.execute("UPDATE devices SET hostname = 'fw1' WHERE primary_ip = '10.0.0.1'")
    c.commit()
    yield path, c
    c.close()


# ------------------------------------------------------------------------------------------------ the contract
def test_the_logs_contract_is_strict_on_shape_and_kind_on_text():
    out = validate_output("logs", {"lines": [{"ts": "2026-12-16T10:00:00+01:00", "message": "x" * 9000, "severity": "err", "facility": "auth", "address": "10.0.0.1",
                                              "host": "fw1", "app": "sshd"}, {"ts": T0, "message": "plain"}], "cursor": "c1", "more": True})
    a, b = out["lines"]
    assert (a["ts"], len(a["message"]), a["severity"], a["facility"], a["address"]) == (T0 - 3600_000, logstore.MAX_LINE, 3, 4, "10.0.0.1")
    assert (b["severity"], b["facility"], b["host"]) == (6, 1, "")
    assert out["cursor"] == "c1" and out["more"] is True
    assert validate_output("logs", {"lines": [{"message": "m", "address": "not-an-ip"}]})["lines"][0]["address"] == ""
    for bad in ({"lines": "x"}, {"lines": [{"ts": T0}]}, {"lines": [{"message": "m", "ts": "yesterday"}]}, {"lines": [{"message": "m", "host": ["a"]}]},
                {"lines": [], "cursor": 5}, {"lines": [{"message": "m"}] * 5001}, []):
        with pytest.raises(ContractError):
            validate_output("logs", bad)


def test_times_severities_and_facilities_in_every_usual_spelling():
    assert logsource.to_ms("2026-12-16T10:00:00Z") == T0 == logsource.to_ms(T0) == logsource.to_ms(T0 / 1000) == logsource.to_ms(str(T0))
    assert logsource.to_ms("2026-12-16 11:00:00.5+01:00") == T0 + 500 and logsource.to_ms("Dec 16") is None
    assert [logsource.severity_of(x) for x in ("err", "WARN", "informational", 2, "7", "crit", "loud", None, True)] == [3, 4, 6, 2, 7, 2, 6, 6, 6]
    assert [logsource.facility_of(x) for x in ("auth", "local7", 23, "4", "nope")] == [4, 23, 23, 4, 1]
    assert nl.to_ms(T0 * 1_000_000) == T0 and nl.to_ms(T0 * 1000) == T0 and nl.to_ms("2026-12-16 10:00:00.000") == T0


def test_the_cursor_neither_loses_nor_doubles_lines_that_share_a_time():
    c = nl.Cursor.load({"start": T0})
    assert c.is_new(T0, "a")
    c.advance(T0, "a")
    c.advance(T0, "b")
    again = nl.Cursor.load({"cursor": c.dump(), "start": 0})
    assert not again.is_new(T0, "a") and not again.is_new(T0, "b") and again.is_new(T0, "c") and again.is_new(T0 + 1, "a") and not again.is_new(T0 - 1, "z")
    assert nl.Cursor.load({"cursor": "garbage", "start": 5}).ts == 5


def test_the_logs_plugins_have_valid_manifests():
    for name in ("loki", "opensearch", "graylog"):
        manifest = validate_manifest(json.loads((PLUGINS / name / "plugin.json").read_text()))
        assert manifest["kind"] == "logs" and manifest["id"] == name
    assert {"loki", "opensearch", "graylog"} == logsource.LICENSED


# ------------------------------------------------------------------------------------------------ storing what was fetched
def test_fetched_lines_follow_the_store_rules_and_find_their_device(main_db):
    path, c = main_db
    lines = [{"ts": T0, "message": "by address", "address": "10.0.0.1", "host": "", "severity": 3, "facility": 4},
             {"ts": T0 + 1, "message": "by name", "address": "", "host": "FW1", "severity": 6, "facility": 1},
             {"ts": T0 + 2, "message": "stranger", "address": "10.9.9.9", "host": "", "severity": 6, "facility": 1},
             {"ts": T0 + 3, "message": "chatter", "address": "10.0.0.1", "host": "", "severity": 7, "facility": 1},
             {"ts": None, "message": "no time", "address": "10.0.0.1", "host": "", "severity": 6, "facility": 1},
             {"ts": int(time.time() * 1000) + 86400_000, "message": "from the future", "address": "10.0.0.1", "host": "", "severity": 6, "facility": 1}]
    logstore.save_policy(c, {"min_severity": "info"})
    assert logsource.store_lines(c, "plugin:loki", lines) == {"stored": 5, "skipped": 1}
    got = {x["message"]: x for x in logstore.for_path(path).search(limit=50)["lines"]}
    dev = c.execute("SELECT id FROM devices WHERE primary_ip = '10.0.0.1'").fetchone()[0]
    assert got["by address"]["device_id"] == dev == got["by name"]["device_id"] and got["stranger"]["device_id"] is None
    assert got["by address"]["source"] == "plugin:loki" and "chatter" not in got
    assert logsource.to_ms(got["from the future"]["ts"]) <= int(time.time() * 1000) + 1000 and logsource.to_ms(got["no time"]["ts"]) > T0
    logstore.save_policy(c, {"unknown": "drop"})
    assert logsource.store_lines(c, "plugin:loki", lines[2:3])["stored"] == 0
    logstore.save_policy(c, {"keep": False})
    assert logsource.store_lines(c, "plugin:loki", lines[:1])["stored"] == 0


# ------------------------------------------------------------------------------------------------ the plugin service
def _install(tmp_path, name):
    """Install a plugin as an uploaded one (in the data folder)."""
    import shutil

    dest = tmp_path / "data" / "plugins" / name
    shutil.copytree(PLUGINS / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path / "data"


def test_the_service_passes_the_cursor_stores_lines_and_asks_for_a_licence(main_db, tmp_path, monkeypatch):
    from app.plugins import service as svc

    path, c = main_db
    calls = []

    def runner(plugin, action, config, payload=None):
        calls.append(config)
        start = json.loads(config["cursor"])["ts"] if config.get("cursor") else config["start"]
        return {"lines": [{"ts": start + 1000, "message": "fetched", "address": "10.0.0.1", "severity": "warning"}], "cursor": json.dumps({"ts": start + 1000}), "more": False}

    data_dir = _install(tmp_path, "loki")
    service = svc.PluginService(str(path), data_dir, runner)
    plugin = service.plugins()["loki"]
    svc.save_state(c, "loki", True, {"url": "http://127.0.0.1:1", "allow_http": True})
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: False)
    import asyncio

    result = asyncio.run(service.sync("loki"))
    assert result.get("licence") and "Small business" in result["error"] and not calls
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)
    result = asyncio.run(service.sync("loki"))
    assert result == {"lines": 1, "stored": 1, "more": False}
    assert calls[0]["cursor"] is None and abs(calls[0]["start"] - (time.time() - 3600) * 1000) < 60_000
    asyncio.run(service.sync("loki"))
    assert json.loads(calls[1]["cursor"])["ts"] == calls[0]["start"] + 1000
    assert logstore.for_path(path).stats()["lines"] == 2
    from app.db import get_setting

    assert get_setting(c, svc._key("loki", "data")) is None                     # the lines are not kept as a snapshot
    assert plugin.manifest["kind"] == "logs"


def test_a_plugin_people_write_themselves_needs_no_licence(main_db, tmp_path, monkeypatch):
    from app.plugins import service as svc

    path, c = main_db
    data_dir = _install(tmp_path, "loki")
    (data_dir / "plugins" / "loki").rename(data_dir / "plugins" / "mylogs")
    manifest = json.loads((data_dir / "plugins" / "mylogs" / "plugin.json").read_text())
    (data_dir / "plugins" / "mylogs" / "plugin.json").write_text(json.dumps({**manifest, "id": "mylogs", "name": "My logs"}))
    service = svc.PluginService(str(path), data_dir, lambda plugin, action, config, payload=None: {"lines": [], "cursor": None})
    svc.save_state(c, "mylogs", True, {"url": "http://127.0.0.1:1", "allow_http": True})
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: False)
    import asyncio

    assert asyncio.run(service.sync("mylogs")) == {"lines": 0, "stored": 0, "more": False}


# ------------------------------------------------------------------------------------------------ the log file reader
def test_file_patterns_stay_inside_the_log_folder(tmp_path):
    root = tmp_path / "logs"
    (root / "remote").mkdir(parents=True)
    (root / "remote" / "fw1.log").write_text("x\n")
    (root / "remote" / "old.log.1.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "secret.txt").write_text("no\n")
    os.symlink(tmp_path / "secret.txt", root / "remote" / "escape.log")
    assert [p.name for p in logsource.matching_files(["remote/*"], root)] == ["fw1.log"]
    for bad in (["../secret.txt"], ["remote/../../x"], [".hidden"], ["a;b"]):
        with pytest.raises(logsource.FileSourceError):
            logsource.clean_files({"enabled": True, "patterns": bad})
    assert logsource.clean_files({"enabled": True, "patterns": "/remote/*.log\nremote/*.log\n"})["patterns"] == ["remote/*.log"]
    with pytest.raises(logsource.FileSourceError):
        logsource.clean_files({"enabled": True, "patterns": []})


def test_file_lines_of_the_usual_formats():
    a = logsource.parse_file_line("2026-12-16T11:00:00.250+01:00 fw1 sshd[42]: Failed password for root")
    assert (a["ts"], a["host"], a["app"], a["message"], a["severity"]) == (T0 + 250, "fw1", "sshd", "Failed password for root", 3)
    b = logsource.parse_file_line("Dec 16 10:00:00 10.0.0.7 kernel: eth0 link up", now=T0 / 1000 + 60)
    assert (b["ts"], b["address"], b["app"], b["severity"]) == (T0, "10.0.0.7", "kernel", 6)
    c = logsource.parse_file_line("<12>Dec 16 10:00:00 sw1 app: kept raw", now=T0 / 1000)
    assert (c["ts"], c["severity"], c["host"]) == (T0, 4, "sw1")
    assert logsource.parse_file_line("Dec 31 23:59:00 x y: new year", now=T0 / 1000 - 350 * 86400)["ts"] < T0
    assert logsource.parse_file_line("   \n") is None
    assert logsource.parse_file_line("no stamp at all")["message"] == "no stamp at all"


def test_the_file_reader_follows_appends_rotation_and_half_lines(main_db, tmp_path):
    path, c = main_db
    root = tmp_path / "logs"
    root.mkdir()
    log = root / "fw1.log"
    log.write_text("Dec 16 09:00:00 fw1 app: before Netlens looked\n")
    logsource.save_files(c, {"enabled": True, "patterns": ["*.log"]})
    reader = logsource.FileReader(str(path), root)
    store = logstore.for_path(path)
    assert reader.run_once()["lines"] == 0                       # a new file is read from now on
    with open(log, "a") as f:
        f.write("Dec 16 10:00:00 fw1 app: one\nDec 16 10:00:01 fw1 app: two\nDec 16 10:00:02 fw1 app: hal")
    assert reader.run_once()["lines"] == 2
    with open(log, "a") as f:
        f.write("f a line\n")
    assert reader.run_once()["lines"] == 1
    assert [x["message"] for x in store.search(limit=10)["lines"]] == ["half a line", "two", "one"]
    assert store.search(limit=1)["lines"][0]["source"] == "file:fw1.log"
    log.rename(root / "fw1.log.1")                               # rotated: the new file is read from the top
    (root / "fw1.log").write_text("Dec 16 10:01:00 fw1 app: after rotation\n")
    assert reader.run_once()["lines"] == 1
    (root / "fw1.log").write_text("Dec 16 10:02:00 fw1 app: emptied and written again\n")
    assert reader.run_once()["lines"] == 1
    assert reader.run_once()["lines"] == 0
    logsource.save_files(c, {"enabled": True, "patterns": ["*.log"], "from_start": True})
    (root / "new.log").write_text("Dec 16 10:03:00 fw1 app: old content read too\n")
    assert reader.run_once()["lines"] == 1
    assert reader.status()["root_exists"] and reader.status()["error"] is None
    gone = logsource.FileReader(str(path), tmp_path / "missing")
    gone.run_once()
    assert "does not exist" in gone.status()["error"]


def test_file_settings_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import load_settings
    from app.main import create_app

    root = tmp_path / "logs"
    root.mkdir()
    (root / "a.log").write_text("x\n")
    monkeypatch.setenv("NETLENS_LOG_FILES", str(root))
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=tmp_path / "t.db")
    with TestClient(app) as client:
        h = {"Authorization": "Bearer secret"}
        r = client.put("/api/device-logs/files", json={"enabled": True, "patterns": ["*.log"]}, headers=h)
        assert r.status_code == 200 and r.json()["matching"] == ["a.log"] and r.json()["status"]["root"] == str(root)
        assert client.put("/api/device-logs/files", json={"enabled": True, "patterns": ["../x"]}, headers=h).status_code == 422
        assert client.get("/api/device-logs/files").status_code == 401
        fetched = client.get("/api/device-logs/status", headers=h).json()["fetched_from"]
        assert fetched[0]["source"] == "files" and fetched[0]["name"] == "Log files *.log"


# ------------------------------------------------------------------------------------------------ fake servers
class Fake:
    """A local HTTP server; `handle(method, path, query, body, headers)` returns (status, content type, bytes)."""

    def __init__(self, handle):
        outer = self
        self.requests = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                outer.requests.append((method, u.path, parse_qs(u.query), body, dict(self.headers)))
                status, ctype, data = handle(method, u.path, parse_qs(u.query), json.loads(body) if body else None, dict(self.headers))
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._go("GET")

            def do_POST(self):
                self._go("POST")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()


def js(obj, status=200):
    return status, "application/json", json.dumps(obj).encode()


# ------------------------------------------------------------------------------------------------ Loki
def loki_server(entries, token="t0k"):
    """entries: (ns, labels, line). Answers query_range like Loki: streams, forward from start (inclusive), at most `limit` entries."""
    def handle(method, path, q, body, headers):
        if headers.get("Authorization") != f"Bearer {token}":
            return 401, "text/plain", b"no org id\n"
        if path == "/loki/api/v1/labels":
            return js({"status": "success", "data": ["host", "job", "level"]})
        if path == "/loki/api/v1/query_range":
            start, end, limit = int(q["start"][0]), int(q["end"][0]), int(q["limit"][0])
            assert q["direction"] == ["forward"] and q["query"][0].startswith("{")
            hit = sorted([e for e in entries if start <= e[0] <= end], key=lambda e: e[0])[:limit]
            streams = {}
            for ns, labels, line in hit:
                streams.setdefault(json.dumps(labels, sort_keys=True), []).append([str(ns), line])
            return js({"status": "success", "data": {"resultType": "streams", "result": [{"stream": json.loads(k), "values": v} for k, v in streams.items()]}})
        return 404, "text/plain", b"404 page not found\n"
    return Fake(handle)


def test_loki_reads_in_order_with_labels_or_raw_syslog_and_resumes():
    now = time.time()
    base = int((now - 600) * 1e9)
    entries = [(base + i * 10**9, {"host": "fw1", "job": "syslog", "level": "warning"}, f"plain line {i}") for i in range(5)]
    entries.append((base + 2 * 10**9, {"job": "syslog", "host": "10.0.0.1:514"}, "<11>1 2026-12-16T10:00:00Z sw1 dhcpd - - - raw with its own fields"))
    srv = loki_server(entries)
    try:
        cfg = {"url": srv.url, "allow_http": True, "token": "t0k", "query": '{job="syslog"}', "start": int((now - 3600) * 1000), "max_lines": 4}
        out = validate_output("logs", loki.fetch(cfg))
        assert [x["message"] for x in out["lines"]] == ["plain line 0", "plain line 1", "plain line 2", "raw with its own fields"] and out["more"]
        assert (out["lines"][0]["host"], out["lines"][0]["severity"], out["lines"][0]["app"]) == ("fw1", 4, "syslog")
        raw = out["lines"][3]
        assert (raw["host"], raw["app"], raw["severity"], raw["facility"], raw["address"]) == ("sw1", "dhcpd", 3, 1, "10.0.0.1")
        again = validate_output("logs", loki.fetch({**cfg, "cursor": out["cursor"]}))
        assert [x["message"] for x in again["lines"]] == ["plain line 3", "plain line 4"]      # the page held the two seen at the cursor's time as well
        assert validate_output("logs", loki.fetch({**cfg, "cursor": again["cursor"]}))["lines"] == []
        assert "Connected to Loki (3 labels). 6 lines" in loki.test(cfg)["message"]
        assert loki.diagnose(cfg)["steps"]["query"]["lines"] == 6
        with pytest.raises(nl.LogSourceAuthError):
            loki.fetch({**cfg, "token": "wrong"})
        with pytest.raises(nl.LogSourceError, match="stream selector"):
            loki.fetch({**cfg, "query": "count_over_time(x[5m])"})
        with pytest.raises(nl.LogSourceError, match="unencrypted"):
            loki.fetch({**cfg, "allow_http": False})
        lower = lambda h: {k.lower(): v for k, v in h.items()}  # noqa: E731
        assert "x-scope-orgid" not in lower(srv.requests[0][4])
        loki.fetch({**cfg, "tenant": "team-a"})
        assert lower(srv.requests[-1][4])["x-scope-orgid"] == "team-a"
    finally:
        srv.close()


# ------------------------------------------------------------------------------------------------ Elasticsearch / OpenSearch
def os_server(docs, user="reader", password="pw", info_refused=False):
    import base64

    good = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def matches(doc, body):
        rng = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
        ts = nl.to_ms(doc["_source"]["@timestamp"])
        return rng["gte"] <= ts <= rng["lte"]

    def handle(method, path, q, body, headers):
        if headers.get("Authorization") != good:
            return js({"error": {"type": "security_exception"}}, 401)
        if path == "/":
            if info_refused:        # a user with only index read rights, as found on a real OpenSearch 2.19
                return js({"error": {"type": "security_exception", "reason": "no permissions for [cluster:monitor/main]"}}, 403)
            return js({"version": {"distribution": "opensearch", "number": "3.10.1"}})
        if path.endswith("/_count"):
            return js({"count": sum(1 for d in docs if matches(d, body))})
        if path.endswith("/_search"):
            assert path.startswith("/logs-*,syslog-*/")
            hit = sorted([d for d in docs if matches(d, body)], key=lambda d: nl.to_ms(d["_source"]["@timestamp"]))[: body["size"]]
            return js({"hits": {"hits": [{**d, "sort": [nl.to_ms(d["_source"]["@timestamp"])]} for d in hit]}})
        return js({"error": "no handler"}, 400)
    return Fake(handle)


def test_opensearch_reads_ecs_documents_and_resumes():
    now_ms = int(time.time() * 1000)
    iso = lambda ms: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ms / 1000)) + f".{ms % 1000:03d}Z"  # noqa: E731
    docs = [{"_index": "logs-1", "_id": f"d{i}", "_source": {"@timestamp": iso(now_ms - 600_000 + i * 1000), "message": f"ecs line {i}",
                                                             "host": {"hostname": "fw1", "ip": ["10.0.0.1"]}, "log": {"syslog": {"severity": {"code": 4}, "appname": "filterlog"}}}}
            for i in range(3)]
    docs.append({"_index": "logs-1", "_id": "same-time", "_source": {"@timestamp": iso(now_ms - 600_000 + 2000), "message": "same time, other doc", "hostname": "sw1",
                                                                       "log.level": "error"}})
    srv = os_server(docs)
    try:
        cfg = {"url": srv.url, "allow_http": True, "username": "reader", "password": "pw", "index": "logs-*,syslog-*", "start": now_ms - 3600_000, "max_lines": 3}
        out = validate_output("logs", opensearch.fetch(cfg))
        assert [x["message"] for x in out["lines"]] == ["ecs line 0", "ecs line 1", "ecs line 2"] and out["more"]
        first = out["lines"][0]
        assert (first["host"], first["address"], first["app"], first["severity"]) == ("fw1", "10.0.0.1", "filterlog", 4)
        again = validate_output("logs", opensearch.fetch({**cfg, "cursor": out["cursor"]}))
        assert [x["message"] for x in again["lines"]] == ["same time, other doc"] and again["lines"][0]["severity"] == 3 and again["lines"][0]["host"] == "sw1"
        assert "Connected to OpenSearch 3.10.1: 4 lines in the last hour" in opensearch.test(cfg)["message"]
        assert "log.syslog.severity.code" in opensearch.diagnose(cfg)["steps"]["sample"]["fields"]
        with pytest.raises(nl.LogSourceAuthError):
            opensearch.fetch({**cfg, "password": "bad"})
        for bad in ({"index": "_all"}, {"index": "a b"}, {"message_fields": "x;y"}):
            with pytest.raises(nl.LogSourceError):
                opensearch.fetch({**cfg, **bad})
    finally:
        srv.close()


def test_opensearch_user_that_may_only_read_the_log_indices():
    now_ms = int(time.time() * 1000)
    iso = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(now_ms / 1000 - 60))
    srv = os_server([{"_index": "logs-1", "_id": "a", "_source": {"@timestamp": iso, "message": "hi", "host": {"name": "sw1"}}}], info_refused=True)
    try:
        cfg = {"url": srv.url, "allow_http": True, "username": "reader", "password": "pw", "index": "logs-*,syslog-*"}
        assert opensearch.test(cfg)["message"].startswith("Connected to the cluster: 1 line in the last hour")
        assert opensearch.diagnose(cfg)["steps"]["read"]["lines"] == 1
        with pytest.raises(nl.LogSourceAuthError) as bad:
            opensearch.test({**cfg, "password": "bad"})        # a wrong password still fails (401)
        assert bad.value.status == 401
    finally:
        srv.close()


def test_graylog_lines_as_graylog_7_stores_them():
    row = {"source": "fw1", "message": "fw1 dnsmasq[812]: DHCPACK(br0) 10.0.0.9", "application_name": "", "level": "6", "facility": "system daemon",
           "gl2_remote_ip": "10.0.0.1"}
    line = graylog.to_line(row, 1)
    assert (line["app"], line["message"], line["address"]) == ("dnsmasq", "DHCPACK(br0) 10.0.0.9", "10.0.0.1")
    assert graylog.to_line({**row, "message": "other-host x: y"}, 1)["message"] == "other-host x: y"      # only the device's own name is taken off
    assert graylog.to_line({**row, "application_name": "sshd"}, 1)["message"] == row["message"]
    assert (logsource.severity_of("6"), logsource.facility_of("system daemon"), logsource.facility_of("security/authorization")) == (6, 3, 4)
    assert graylog._request({}, 0, 1000, 50)["query_string"]["query_string"] == ""          # Graylog 7 refuses a lone "*"


def test_opensearch_logins():
    assert opensearch._client({"url": "https://x", "login": "apikey", "token": "abc=="}).headers["Authorization"] == "ApiKey abc=="
    assert opensearch._client({"url": "https://x", "login": "bearer", "token": "t"}).headers["Authorization"] == "Bearer t"
    assert opensearch._client({"url": "https://x", "username": "u", "password": "p", "token": "ignored"}).headers["Authorization"].startswith("Basic ")


# ------------------------------------------------------------------------------------------------ Graylog
def graylog_server(messages, token="gltoken"):
    import base64

    good = "Basic " + base64.b64encode(f"{token}:token".encode()).decode()

    def handle(method, path, q, body, headers):
        if headers.get("Authorization") != good:
            return 401, "text/plain", b""
        if path == "/api/system":
            return js({"version": "7.2.3+abc", "hostname": "graylog"})
        if path == "/api/views/search/messages" and method == "POST":
            assert headers.get("X-Requested-By") and headers.get("Accept") == "text/csv"
            known = {"timerange", "streams", "query_string", "fields_in_order", "limit", "time_zone", "chunk_size"}     # as Graylog 7.2 answers
            if set(body) - known:
                return 400, "application/json", json.dumps({"type": "RequestError", "message": f"Unable to map property {sorted(set(body) - known)[0]}."}).encode()
            assert body["query_string"]["type"] == "elasticsearch"
            since, until = nl.to_ms(body["timerange"]["from"]), nl.to_ms(body["timerange"]["to"])
            chunk = body.get("chunk_size", 1000)               # Graylog stops at the end of a chunk, so the limit is rounded up to whole chunks
            rows = sorted([m for m in messages if since <= nl.to_ms(m["timestamp"]) <= until], key=lambda m: m["timestamp"])[: -(-body["limit"] // chunk) * chunk]
            out = io.StringIO()
            w = csv.DictWriter(out, fieldnames=body["fields_in_order"], extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
            return 200, "text/csv", out.getvalue().encode()
        return 404, "text/plain", b""
    return Fake(handle)


def test_graylog_reads_the_export_and_resumes():
    now_ms = int(time.time() * 1000)
    iso = lambda ms: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ms / 1000)) + f".{ms % 1000:03d}Z"  # noqa: E731
    msgs = [{"timestamp": iso(now_ms - 300_000 + i), "source": "fw1", "gl2_remote_ip": "10.0.0.1", "application_name": "sshd", "level": "3", "facility": "auth",
             "message": f"gl line {i}, with a comma"} for i in range(3)]
    srv = graylog_server(msgs)
    try:
        cfg = {"url": srv.url, "allow_http": True, "token": "gltoken", "start": now_ms - 3600_000, "max_lines": 2}
        out = validate_output("logs", graylog.fetch(cfg))
        assert [x["message"] for x in out["lines"]] == ["gl line 0, with a comma", "gl line 1, with a comma"] and out["more"]
        assert (out["lines"][0]["address"], out["lines"][0]["severity"], out["lines"][0]["facility"], out["lines"][0]["app"]) == ("10.0.0.1", 3, 4, "sshd")
        again = validate_output("logs", graylog.fetch({**cfg, "cursor": out["cursor"]}))
        assert [x["message"] for x in again["lines"]] == ["gl line 2, with a comma"]
        assert graylog.test(cfg)["message"].startswith("Connected to Graylog 7.2.3+abc. 3 lines")
        with pytest.raises(nl.LogSourceAuthError):
            graylog.fetch({**cfg, "token": "bad"})
        with pytest.raises(nl.LogSourceError, match="24 hexadecimal"):
            graylog.fetch({**cfg, "streams": "not-a-stream"})
        graylog.fetch({**cfg, "streams": "000000000000000000000001"})
        assert json.loads(srv.requests[-1][3])["streams"] == ["000000000000000000000001"]
    finally:
        srv.close()


def test_diagnose_reports_leave_out_the_server_address():
    text = nl.problem(nl.LogSourceError("cannot reach loki.corp.example:3100: refused by 10.1.2.3"), {"url": "https://loki.corp.example:3100"})
    assert "loki.corp.example" not in text and "10.1.2.3" not in text
