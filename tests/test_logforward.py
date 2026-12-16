"""Passing device syslog on to other syslog servers (app/logforward.py): the settings, the line as it is sent, the queue and real sockets."""

import asyncio
import socket
import ssl
import threading
import time

import pytest
from fastapi.testclient import TestClient

from app import inbound, licence, logforward, logstore, tls
from app.config import load_settings
from app.db import connect, get_or_create_device, init_db
from app.main import create_app

ADMIN = {"Authorization": "Bearer secret"}


@pytest.fixture(autouse=True)
def fresh():
    logstore.forget_all()
    yield
    logstore.forget_all()


def free_port(kind=socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------------------------------------------------------ settings
def test_destinations_are_checked():
    d = logforward.clean([{"host": "logs.example.lan", "port": "1514", "protocol": "tcp", "name": " central ", "min_severity": "warning"}])[0]
    assert (d["host"], d["port"], d["protocol"], d["name"], d["min_severity"], d["enabled"], d["verify"], d["origin"]) == ("logs.example.lan", 1514, "tcp", "central", "warning", True, True, False)
    assert len(d["id"]) == 12 and logforward.clean([{**d}])[0]["id"] == d["id"]              # an id is kept
    for bad in ([{"host": ""}], [{"host": "bad host!"}], [{"host": "169.254.169.254"}], [{"host": "metadata.google.internal"}], [{"host": "x", "port": 0}],
                [{"host": "x", "protocol": "ftp"}], [{"host": "x", "min_severity": "loud"}], [{"host": "x", "protocol": "tls", "ca": "not a cert"}],
                [{"host": "x"}] * 6, {"host": "x"}, ["x"]):
        with pytest.raises(logforward.ForwardError):
            logforward.clean(bad)
    with pytest.raises(logforward.ForwardError, match="Netlens itself"):
        logforward.clean([{"host": "127.0.0.1", "port": 1514}], own_ports={1514})
    assert logforward.clean([{"host": "127.0.0.1", "port": 1515}], own_ports={1514})
    assert logforward.clean([{"host": "x", "protocol": "udp", "ca": "anything"}])[0]["ca"] == ""      # a CA only matters for TLS


# ------------------------------------------------------------------------------------------------ the line
def test_the_line_goes_on_unchanged_or_with_its_origin():
    raw = b"<12>Dec 16 10:00:00 sw1 kernel: link down\n"
    assert logforward.prepare(raw, "10.0.0.5", False) == b"<12>Dec 16 10:00:00 sw1 kernel: link down"
    parsed = inbound.parse_syslog(raw)
    assert logforward.prepare(raw, "10.0.0.5", True, parsed) == b'<12>1 - sw1 kernel - - [origin ip="10.0.0.5"] link down'
    r5424 = b"<165>1 2026-12-16T10:00:00Z fw1 sshd 42 AUTH - Failed password"
    assert logforward.prepare(r5424, "10.0.0.9", True) == b'<165>1 2026-12-16T10:00:00Z fw1 sshd 42 AUTH [origin ip="10.0.0.9"] Failed password'
    with_sd = b'<165>1 2026-12-16T10:00:00Z fw1 sshd 42 AUTH [x a="b"] Failed'
    assert logforward.prepare(with_sd, "10.0.0.9", True) == b'<165>1 2026-12-16T10:00:00Z fw1 sshd 42 AUTH [origin ip="10.0.0.9"][x a="b"] Failed'
    already = b'<165>1 - fw1 sshd - - [origin ip="1.2.3.4"] x'
    assert logforward.prepare(already, "10.0.0.9", True) == already
    assert logforward.prepare(raw, "not-an-ip", True) == raw.rstrip()


def test_which_lines_a_destination_wants():
    d = logforward.clean([{"host": "x", "min_severity": "warning", "known_only": True}])[0]
    assert logforward.wanted(d, 3, 1) and logforward.wanted(d, 4, 1) and not logforward.wanted(d, 5, 1) and not logforward.wanted(d, 3, None)
    assert not logforward.wanted({**d, "enabled": False}, 0, 1)


# ------------------------------------------------------------------------------------------------ the queue
@pytest.fixture
def main_db(tmp_path):
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    get_or_create_device(c, "aa:bb:cc:00:00:01", "10.0.0.1")
    yield path, c
    c.close()


def test_the_queue_survives_and_loses_only_its_oldest_when_too_long(main_db):
    path, _ = main_db
    store = logstore.for_path(path)
    store.outbox_add([("a", f"line {i}".encode()) for i in range(10)] + [("b", b"other")])
    assert store.outbox_count("a") == 10 and store.outbox_count("b") == 1
    assert store.outbox_trim("a", 6) == 4
    got = store.outbox_take("a", 3)
    assert [x for _, x in got] == [b"line 4", b"line 5", b"line 6"]
    store.outbox_ack("a", got[-1][0])
    assert store.outbox_count("a") == 3 and store.outbox_count("b") == 1
    store.outbox_drop("a")
    assert store.outbox_count("a") == 0 and store.outbox_count("b") == 1


def test_the_receiver_queues_what_each_destination_wants(main_db):
    path, c = main_db
    logforward.save(c, [{"id": "all", "host": "10.9.9.9"}, {"id": "bad", "host": "10.9.9.8", "min_severity": "error", "known_only": True, "origin": True},
                        {"id": "off", "host": "10.9.9.7", "enabled": False}])
    r = inbound.Receiver(str(path))
    r.refresh()
    r.handle_syslog(b"<14>Dec 16 10:00:00 sw1 app: info line", "10.0.0.1")
    r.handle_syslog(b"<11>Dec 16 10:00:00 sw1 app: error line", "10.0.0.1")
    r.handle_syslog(b"<11>Dec 16 10:00:00 stranger app: error from a stranger", "10.5.5.5")
    r.flush()
    store = logstore.for_path(path)
    assert [x for _, x in store.outbox_take("all", 10)] == [b"<14>Dec 16 10:00:00 sw1 app: info line", b"<11>Dec 16 10:00:00 sw1 app: error line",
                                                            b"<11>Dec 16 10:00:00 stranger app: error from a stranger"]
    assert [x for _, x in store.outbox_take("bad", 10)] == [b'<11>1 - sw1 app - - [origin ip="10.0.0.1"] error line']
    assert store.outbox_count("off") == 0
    logforward.save(c, [{"id": "all", "host": "10.9.9.9"}])                  # a removed destination takes its queue with it
    assert store.outbox_count("bad") == 0 and store.outbox_count("all") == 3


def test_forwarding_works_without_keeping_lines(main_db):
    path, c = main_db
    logstore.save_policy(c, {"keep": False})
    logforward.save(c, [{"id": "d", "host": "10.9.9.9"}])
    r = inbound.Receiver(str(path))
    r.refresh()
    r.handle_syslog(b"<14>Dec 16 10:00:00 sw1 app: pass me on", "10.0.0.1")
    r.flush()
    store = logstore.for_path(path)
    assert store.outbox_count("d") == 1 and store.stats()["lines"] == 0


# ------------------------------------------------------------------------------------------------ real sockets
class UdpSink:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(3)
        self.port = self.sock.getsockname()[1]

    def read(self, n):
        return [self.sock.recv(65535) for _ in range(n)]


class TcpSink(threading.Thread):
    def __init__(self, ctx=None):
        super().__init__(daemon=True)
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen()
        self.port = self.srv.getsockname()[1]
        self.ctx, self.data, self.conns = ctx, b"", 0
        self.start()

    def run(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            self.conns += 1
            if self.ctx:
                try:
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError):
                    continue
            while True:
                try:
                    chunk = conn.recv(65535)
                except OSError:
                    break
                if not chunk:
                    break
                self.data += chunk

    def frames(self):
        out, rest = [], self.data
        while rest:
            n, _, rest = rest.partition(b" ")
            out.append(rest[: int(n)])
            rest = rest[int(n):]
        return out


def run_forwarder(path, rounds=1):
    f = logforward.Forwarder(str(path))
    f.refresh()
    sent = sum(f.run_once(now=time.monotonic() + 1000 * i) for i in range(rounds))
    return f, sent


def test_udp_tcp_and_tls_destinations_receive_the_lines(main_db, tmp_path):
    path, c = main_db
    udp, tcp = UdpSink(), TcpSink()
    data_dir = tmp_path / "certs"
    data_dir.mkdir()
    tls.make_self_signed(data_dir, ["127.0.0.1"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert, key = tls.paths(data_dir)
    ctx.load_cert_chain(str(cert), str(key))
    secure = TcpSink(ctx)
    logforward.save(c, [{"id": "u", "host": "127.0.0.1", "port": udp.port}, {"id": "t", "host": "127.0.0.1", "port": tcp.port, "protocol": "tcp"},
                        {"id": "s", "host": "127.0.0.1", "port": secure.port, "protocol": "tls", "ca": cert.read_text()}])
    store = logstore.for_path(path)
    lines = [b"<14>Dec 16 10:00:00 sw1 app: one", b"<14>Dec 16 10:00:00 sw1 app: two\nwith a newline"]
    store.outbox_add([(d, x) for d in ("u", "t", "s") for x in lines])
    f, sent = run_forwarder(path)
    assert sent == 6, f.status()
    assert udp.read(2) == lines
    time.sleep(0.3)
    assert tcp.frames() == lines and secure.frames() == lines
    assert all(s["queued"] == 0 and s["sent"] == 2 and s["ok"] for s in f.status())
    store.outbox_add([("t", b"<14>three")])                         # the TCP connection stays open between batches
    f.run_once(now=time.monotonic() + 5000)
    time.sleep(0.3)
    assert tcp.frames()[-1] == b"<14>three" and tcp.conns == 1
    f.stop()


def test_tls_refuses_a_server_it_cannot_verify(main_db, tmp_path):
    path, c = main_db
    data_dir = tmp_path / "certs"
    data_dir.mkdir()
    tls.make_self_signed(data_dir, ["127.0.0.1"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert, key = tls.paths(data_dir)
    ctx.load_cert_chain(str(cert), str(key))
    secure = TcpSink(ctx)
    logforward.save(c, [{"id": "s", "host": "127.0.0.1", "port": secure.port, "protocol": "tls"}])          # no CA given: the self-signed one is not trusted
    logstore.for_path(path).outbox_add([("s", b"<14>secret line")])
    f, sent = run_forwarder(path)
    st = f.status()[0]
    assert sent == 0 and st["queued"] == 1 and st["ok"] is False and "certificate" in st["error"].lower()
    assert secure.data == b""
    logforward.save(c, [{"id": "s", "host": "127.0.0.1", "port": secure.port, "protocol": "tls", "verify": False}])   # the person chose not to verify
    f.refresh()
    assert f.run_once(now=time.monotonic() + 1000) == 1


def test_a_server_that_is_down_only_delays_the_lines(main_db):
    path, c = main_db
    port = free_port(socket.SOCK_STREAM)
    logforward.save(c, [{"id": "t", "host": "127.0.0.1", "port": port, "protocol": "tcp"}])
    store = logstore.for_path(path)
    store.outbox_add([("t", b"<14>waits")])
    f = logforward.Forwarder(str(path))
    f.refresh()
    t0 = time.monotonic()
    assert f.run_once(now=t0) == 0
    st = f.status()[0]
    assert st["queued"] == 1 and "cannot send" in st["error"]
    assert f.run_once(now=t0 + 1) == 0                              # it waits before trying again
    sink = socket.socket()
    sink.bind(("127.0.0.1", port))
    sink.listen()
    assert f.run_once(now=t0 + 120) == 1 and f.status()[0]["queued"] == 0 and f.status()[0]["ok"]
    sink.close()
    f.stop()


def test_end_to_end_udp_in_tcp_out(main_db):
    path, c = main_db
    in_port = free_port()
    out = TcpSink()
    inbound.save_policy(c, {"syslog": {"enabled": True, "port": in_port}})
    logforward.save(c, [{"id": "t", "host": "127.0.0.1", "port": out.port, "protocol": "tcp", "origin": True}])

    async def scenario():
        r = inbound.Receiver(str(path))
        await r.apply()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(5):
                s.sendto(f"<14>Dec 16 10:00:00 sw1 app: relayed {i}".encode(), ("127.0.0.1", in_port))
        for _ in range(40):
            await asyncio.sleep(0.2)
            if len(out.frames()) >= 5:
                break
        r.stop()

    asyncio.run(scenario())
    assert out.frames() == [f'<14>1 - sw1 app - - [origin ip="127.0.0.1"] relayed {i}'.encode() for i in range(5)]


# ------------------------------------------------------------------------------------------------ the API
def test_api_destinations_status_and_test_line(tmp_path, monkeypatch):
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=tmp_path / "t.db", scheduler=True)
    udp = UdpSink()
    with TestClient(app) as client:
        r = client.put("/api/device-logs/forward", json={"destinations": [{"host": "127.0.0.1", "port": udp.port, "name": "lab"}]}, headers=ADMIN)
        assert r.status_code == 200, r.text
        dest = r.json()["destinations"][0]
        assert dest["name"] == "lab" and r.json()["status"][0]["queued"] == 0
        assert client.put("/api/device-logs/forward", json={"destinations": [{"host": "169.254.169.254"}]}, headers=ADMIN).status_code == 422
        assert client.post(f"/api/device-logs/forward/{dest['id']}/test", headers=ADMIN).json() == {"ok": True}
        assert b"Netlens test line" in udp.read(1)[0]
        assert client.post("/api/device-logs/forward/nope/test", headers=ADMIN).status_code == 404
        assert client.get("/api/device-logs/forward", headers=ADMIN).json()["destinations"][0]["id"] == dest["id"]
        assert client.get("/api/device-logs/forward").status_code == 401
        passed = client.get("/api/device-logs/status", headers=ADMIN).json()["passed_on"]
        assert passed[0]["name"] == "lab" and passed[0]["queued"] == 0 and "host" not in passed[0]
        c = connect(tmp_path / "t.db")
        assert "Changed where device syslog is passed on" in [x[0] for x in c.execute("SELECT action FROM audit_log")]
        c.close()


def test_a_server_that_takes_nothing_for_ten_minutes_needs_attention(main_db):
    from app import dashboard

    path, c = main_db
    logforward.save(c, [{"id": "t", "host": "10.9.9.9", "name": "SIEM"}, {"id": "off", "host": "10.9.9.8", "enabled": False}])
    store = logstore.for_path(path)
    assert dashboard._logforward_attention(c) == []
    store.outbox_add([("t", b"<14>a"), ("t", b"<14>b"), ("off", b"<14>c")])
    now = int(time.time() * 1000)
    assert dashboard._logforward_attention(c, now + 60_000) == []                 # a minute late is not a problem yet
    items = dashboard._logforward_attention(c, now + 700_000)
    assert items == [{"level": "warn", "text": "Device syslog is not reaching SIEM: 2 lines waiting", "href": "#/settings/devicelogs", "snooze": "logforward:t"}]


def test_operators_see_whether_passing_on_works_but_not_the_error_text(main_db):
    from app.api import devicelogs

    path, c = main_db
    logforward.save(c, [{"id": "t", "host": "10.9.9.9", "name": "SIEM"}])

    class R:
        forwarder = logforward.Forwarder(str(path))

    R.forwarder.refresh(c)
    R.forwarder.state["t"] = {"ok": False, "error": "cannot send to 10.9.9.9:514 (udp): refused", "sent": 0, "dropped": 0}
    assert devicelogs._passed_on(c, R, True)[0]["error"].startswith("cannot send to 10.9.9.9")
    op = devicelogs._passed_on(c, R, False)[0]
    assert op["ok"] is False and op["error"] is None and op["name"] == "SIEM"
