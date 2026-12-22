import asyncio
import json
import logging
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from app import background, dashboard, heartbeat
from app.config import load_settings
from app.db import add_event, connect, get_setting, init_db, set_setting
from app.main import create_app

AUTH = {"Authorization": "Bearer secret"}
HC = "https://hc-ping.com/0c1e2f3a-1111-2222-3333-444455556666"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "netlens.db"
    conn = connect(path)
    init_db(conn)
    yield conn, str(path)
    conn.close()


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    background._beats.clear()
    background._failures.clear()
    heartbeat._said.clear()
    monkeypatch.setattr(heartbeat.safenet, "check_host", lambda *a, **k: None)
    yield
    background._beats.clear()
    background._failures.clear()


@pytest.fixture
def server():
    """A heartbeat service: keeps what it was asked and answers what the test sets."""
    seen, answer = [], {"code": 200, "body": "OK"}

    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
            seen.append((self.command, self.path, body, self.headers.get("user-agent")))
            self.send_response(answer["code"])
            self.end_headers()
            self.wfile.write(answer["body"].encode())

        do_GET = do_POST = _serve

        def log_message(self, *a):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen, answer
    httpd.shutdown()
    httpd.server_close()


# ---- the settings
def test_off_by_default_and_needs_an_address(db):
    conn, _ = db
    assert heartbeat.config(conn)["enabled"] is False
    with pytest.raises(heartbeat.HeartbeatError, match="enter the address"):
        heartbeat.save(conn, {"enabled": True})
    with pytest.raises(heartbeat.HeartbeatError, match="intervals"):
        heartbeat.save(conn, {"every": 7})


def test_address_is_encrypted_and_never_returned(db):
    conn, _ = db
    heartbeat.save(conn, {"enabled": True, "url": HC, "every": 300})
    stored = conn.execute("SELECT value FROM settings WHERE key = ?", (heartbeat.KEY,)).fetchone()[0]
    assert stored.startswith("enc:v1:") and "hc-ping" not in stored
    shown = heartbeat.public(conn)
    assert "0c1e2f3a" not in json.dumps(shown)
    assert (shown["host"], shown["service"], shown["every"], shown["enabled"]) == ("hc-ping.com", "healthchecks.io", 300, True)


def test_leaving_the_address_out_keeps_it_and_an_empty_one_removes_it(db):
    conn, _ = db
    heartbeat.save(conn, {"enabled": True, "url": HC})
    heartbeat.save(conn, {"every": 300})
    assert heartbeat.config(conn) == {"enabled": True, "url": HC, "every": 300}
    heartbeat.save(conn, {"url": ""})
    assert heartbeat.config(conn)["enabled"] is False and heartbeat.config(conn)["url"] == ""


def test_plain_http_only_on_the_own_network(monkeypatch):
    assert heartbeat.clean_url("http://192.168.0.9:3001/api/push/abc") == "http://192.168.0.9:3001/api/push/abc"
    monkeypatch.setattr(heartbeat.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    with pytest.raises(heartbeat.HeartbeatError, match="https"):
        heartbeat.clean_url("http://example.com/x")
    for bad in ("file:///etc/passwd", "ftp://x/y", "https://user:pw@hc-ping.com/x", "https://a b/x", "nonsense"):
        with pytest.raises(heartbeat.HeartbeatError):
            heartbeat.clean_url(bad)


def test_metadata_service_is_refused(monkeypatch):
    monkeypatch.undo()
    with pytest.raises(heartbeat.HeartbeatError, match="refused"):
        heartbeat.clean_url("http://169.254.169.254/latest")


# ---- what is called
@pytest.mark.parametrize("url, well, wrong", [
    (HC, (HC, None), (HC + "/fail", b"the checks are late")),
    ("https://hc.example.org/ping/0c1e2f3a-1111-2222-3333-444455556666", ("https://hc.example.org/ping/0c1e2f3a-1111-2222-3333-444455556666", None),
     ("https://hc.example.org/ping/0c1e2f3a-1111-2222-3333-444455556666/fail", b"the checks are late")),
    ("https://kuma.example.org/api/push/Tok3n?status=up&msg=OK&ping=", ("https://kuma.example.org/api/push/Tok3n?ping=&status=up&msg=OK", None),
     ("https://kuma.example.org/api/push/Tok3n?ping=&status=down&msg=the+checks+are+late", None)),
    ("https://uptime.betterstack.com/api/v1/heartbeat/abc", ("https://uptime.betterstack.com/api/v1/heartbeat/abc", None), ("https://uptime.betterstack.com/api/v1/heartbeat/abc/fail", None)),
    ("https://cronitor.link/p/key/netlens", ("https://cronitor.link/p/key/netlens?state=complete", None), ("https://cronitor.link/p/key/netlens?state=fail", None)),
    ("https://example.org/my/ping?x=1", ("https://example.org/my/ping?x=1", None), None),
])
def test_each_service_is_told_in_its_own_way(url, well, wrong):
    assert heartbeat.request_for(url, None) == well
    assert heartbeat.request_for(url, heartbeat.CHECKS_LATE) == wrong


def test_a_real_call_and_its_answers(server):
    base, seen, answer = server
    url = base + "/ping/0c1e2f3a-1111-2222-3333-444455556666"
    assert heartbeat.deliver(url) == "ok"
    assert heartbeat.deliver(url, heartbeat.NOT_WRITABLE) == "fail"
    assert [s[:3] for s in seen] == [("GET", url[len(base):], ""), ("POST", url[len(base):] + "/fail", "the database cannot be written")]
    assert seen[0][3] == "Netlens"                               # nothing that says whose it is
    answer["body"] = "OK (not found)"
    with pytest.raises(heartbeat.HeartbeatError, match="does not know this address"):
        heartbeat.deliver(url)
    answer.update(code=503, body="x")
    with pytest.raises(heartbeat.HeartbeatError, match="HTTP 503"):
        heartbeat.deliver(url)


def test_errors_never_hold_the_address(server):
    base, _, answer = server
    answer["code"] = 404
    for url in (base + "/api/push/T0pSecret", "http://127.0.0.1:9/api/push/T0pSecret"):
        with pytest.raises(heartbeat.HeartbeatError) as exc:
            heartbeat.deliver(url)
        assert "T0pSecret" not in str(exc.value) and "127.0.0.1" not in str(exc.value)


# ---- is Netlens well?
def test_well_and_the_reasons_it_is_not(db, monkeypatch):
    conn, path = db
    assert heartbeat.unwell(path) is None
    background.beat("service checks")
    background.beat("something else")                            # not essential: not remembered
    assert list(background._beats) == ["service checks"] and heartbeat.unwell(path) is None
    background._beats["service checks"] = (background.time.monotonic() - 1000, 900.0)
    assert heartbeat.unwell(path) == heartbeat.CHECKS_LATE
    assert background.silent()[0]["minutes"] == 16
    background._beats.clear()
    background._failures["planned updates"] = [(background.time.monotonic(), "KeyError")] * 3
    assert heartbeat.unwell(path) is None                        # shown under Needs attention, no reason to raise the alarm outside
    background._failures["scans"] = [(background.time.monotonic(), "KeyError")] * 3
    assert heartbeat.unwell(path) == heartbeat.KEEPS_STOPPING


def test_a_database_that_cannot_be_written(db, monkeypatch):
    conn, path = db
    other = sqlite3.connect(path)
    other.execute("BEGIN IMMEDIATE")
    real = heartbeat.opened

    def quick(p):
        cm = real(p)

        class Short:
            def __enter__(self):
                c = cm.__enter__()
                c.execute("PRAGMA busy_timeout = 50")
                return c

            def __exit__(self, *a):
                return cm.__exit__(*a)
        return Short()

    monkeypatch.setattr(heartbeat, "opened", quick)
    assert heartbeat.unwell(path) == heartbeat.NOT_WRITABLE
    other.rollback()
    other.close()
    assert heartbeat.unwell(path) is None


def test_alerts_are_stuck_only_when_no_channel_works(db):
    conn, path = db
    old = "2026-01-01T00:00:00Z"
    add_event(conn, "device_offline", "x", now=old)
    bad = {"id": "a", "type": "webhook", "name": "A", "enabled": True, "events": [], "settings": {}, "last_event_id": 0, "status": {"ok": False}}
    good = {**bad, "id": "b", "status": {"ok": True}}
    set_setting(conn, "notify.channels", json.dumps([bad]))
    assert heartbeat.unwell(path) == heartbeat.ALERTS_STUCK
    set_setting(conn, "notify.channels", json.dumps([bad, good]))
    assert heartbeat.unwell(path) is None
    set_setting(conn, "notify.channels", json.dumps([{**bad, "last_event_id": 10 ** 6}]))         # nothing is waiting
    assert heartbeat.unwell(path) is None


# ---- the task
def _run(path, calls, seconds=0.12, **kw):
    async def go():
        task = asyncio.create_task(heartbeat.loop(path, look=0.02, **kw))
        await asyncio.sleep(seconds)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())


def test_loop_calls_once_per_interval_and_stores_the_result(db):
    conn, path = db
    calls = []
    _run(path, calls, call=lambda u, b: (calls.append(u), (200, "OK"))[1])
    assert calls == []                                           # off
    heartbeat.save(conn, {"enabled": True, "url": HC})
    _run(path, calls, call=lambda u, b: (calls.append(u), (200, "OK"))[1])
    assert calls == [HC]
    st = heartbeat.status(conn)
    assert st["sent"] == "ok" and st["error"] is None and st["last_ok"] == st["at"]


def test_something_wrong_for_a_moment_is_not_an_alarm(db, monkeypatch):
    conn, path = db
    looks = iter([heartbeat.NOT_WRITABLE, None])
    monkeypatch.setattr(heartbeat, "unwell", lambda p: next(looks))
    calls = []
    asyncio.run(heartbeat.one_round(path, {"url": HC}, call=lambda u, b: (calls.append(u), (200, "OK"))[1], again=0))
    assert calls == [HC]
    monkeypatch.setattr(heartbeat, "unwell", lambda p: heartbeat.NOT_WRITABLE)
    asyncio.run(heartbeat.one_round(path, {"url": HC}, call=lambda u, b: (calls.append(u), (200, "OK"))[1], again=0))
    assert calls[-1] == HC + "/fail"


def test_loop_goes_on_with_the_known_settings_when_the_database_is_gone(db, monkeypatch):
    conn, path = db
    heartbeat.save(conn, {"enabled": True, "url": HC})
    calls, broken = [], {"on": False}
    real = heartbeat.opened

    def opened(p):
        if broken["on"]:
            raise sqlite3.OperationalError("disk I/O error")
        return real(p)

    monkeypatch.setattr(heartbeat, "opened", opened)
    monkeypatch.setattr(heartbeat, "EVERY", (1, 300))
    heartbeat.save(conn, {"every": 1})

    async def go():
        task = asyncio.create_task(heartbeat.loop(path, look=0.02, call=lambda u, b: (calls.append(u), (200, "OK"))[1]))
        await asyncio.sleep(0.1)
        broken["on"] = True
        for _ in range(100):
            await asyncio.sleep(0.05)
            if len(calls) > calls.count(HC):
                break
        task.cancel()

    monkeypatch.setattr(heartbeat, "one_round", _quick_round(heartbeat.one_round))
    asyncio.run(go())
    assert calls[0] == HC and calls[-1] == HC + "/fail"


def _quick_round(real):
    async def quick(path, cfg, *, call):
        return await real(path, cfg, call=call, again=0)
    return quick


def test_undelivered_calls_show_under_needs_attention_and_the_log_says_it_once(db, caplog):
    conn, path = db
    heartbeat.save(conn, {"enabled": True, "url": HC})

    def down(u, b):
        raise OSError(111, "Connection refused")

    with caplog.at_level(logging.INFO):
        for n in range(3):
            assert heartbeat.attention(conn) == [], n
            asyncio.run(heartbeat.one_round(path, heartbeat.config(conn), call=down))
    items = [i for i in dashboard._extra_attention(conn) if i["href"] == "#/settings/heartbeat"]
    assert len(items) == 1 and "Connection refused" in items[0]["text"] and "hc-ping" not in items[0]["text"]
    assert sum("did not arrive" in r.message for r in caplog.records) == 1 and "0c1e2f3a" not in caplog.text
    asyncio.run(heartbeat.one_round(path, heartbeat.config(conn), call=lambda u, b: (200, "OK")))
    assert heartbeat.attention(conn) == []


# ---- the API
def test_api(tmp_path, server):
    base, seen, answer = server
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=tmp_path / "t.db")
    with TestClient(app) as c:
        assert c.get("/api/heartbeat").status_code == 401
        assert c.get("/api/heartbeat", headers=AUTH).json()["enabled"] is False
        assert c.put("/api/heartbeat", json={"enabled": True}, headers=AUTH).status_code == 422
        assert c.post("/api/heartbeat/test", json={}, headers=AUTH).status_code == 422
        url = base + "/api/push/T0pSecret"
        assert c.post("/api/heartbeat/test", json={"url": url}, headers=AUTH).json() == {"ok": True}
        r = c.put("/api/heartbeat", json={"enabled": True, "url": url}, headers=AUTH)
        assert r.status_code == 200 and "T0pSecret" not in r.text and r.json()["service"] == "Uptime Kuma"
        assert c.post("/api/heartbeat/test", json={}, headers=AUTH).status_code == 200
        assert c.get("/api/heartbeat", headers=AUTH).json()["status"]["sent"] == "ok"
        answer["code"] = 404
        r = c.post("/api/heartbeat/test", json={}, headers=AUTH)
        assert r.status_code == 422 and "T0pSecret" not in r.text
        actions = [r[0] for r in connect(tmp_path / "t.db").execute("SELECT action FROM audit_log")]
        assert "Changed the outside heartbeat" in actions
    assert get_setting(connect(tmp_path / "t.db"), heartbeat.KEY)
    assert len(seen) == 3


def test_ask_says_whether_anything_outside_is_watching(db):
    from app import ask_more

    conn, _ = db
    text = ask_more.r_system(ask_more.t_system(conn, {}))
    assert "Nothing outside Netlens" in text
    heartbeat.save(conn, {"enabled": True, "url": HC})
    heartbeat.note(conn, "ok")
    text = ask_more.r_system(ask_more.t_system(conn, {}))
    assert "healthchecks.io" in text and "0c1e2f3a" not in text
