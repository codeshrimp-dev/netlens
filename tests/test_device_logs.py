"""Device logs: the syslog lines kept to be searched (app/logstore.py), how the listeners feed them (app/inbound.py) and the API (app/api/devicelogs.py)."""

import asyncio
import socket
import ssl
import time

import pytest
from fastapi.testclient import TestClient

from app import inbound, licence, logstore, tls
from app.config import load_settings
from app.db import connect, get_or_create_device, init_db
from app.main import create_app

ADMIN = {"Authorization": "Bearer secret"}
T0 = 1_765_000_000_000          # a fixed moment, in milliseconds


@pytest.fixture(autouse=True)
def fresh():
    logstore.forget_all()
    yield
    logstore.forget_all()


@pytest.fixture
def store(tmp_path):
    return logstore.for_path(tmp_path / "t.db")


def line(msg, ts=T0, sender="10.0.0.1", device_id=1, severity=6, host="sw1", app="kernel", source="udp"):
    return {"ts": ts, "sender": sender, "device_id": device_id, "severity": severity, "host": host, "app": app, "message": msg, "source": source}


# ------------------------------------------------------------------------------------------------ parsing
def test_parser_keeps_the_whole_message_time_msgid_and_structured_data():
    m = inbound.parse_syslog(b'<165>1 2026-12-16T10:00:00.003Z fw1 sshd 4242 AUTH [origin ip="10.0.0.9"][meta x="a\\]b"] \xef\xbb\xbfFailed   password for root from 10.0.0.66')
    assert (m["host"], m["app"], m["msgid"], m["dev_ts"]) == ("fw1", "sshd", "AUTH", "2026-12-16T10:00:00.003Z")
    assert m["full"] == '[origin ip="10.0.0.9"][meta x="a\\]b"] Failed   password for root from 10.0.0.66'      # spacing kept, the byte order mark gone
    assert m["message"] == "Failed password for root from 10.0.0.66"                                           # the event text as before
    m = inbound.parse_syslog(b"<12>Oct 11 22:14:15 sw1 kernel[12]: link  lost")
    assert (m["dev_ts"], m["host"], m["app"], m["full"], m["msgid"]) == ("Oct 11 22:14:15", "sw1", "kernel", "link  lost", "")
    long = inbound.parse_syslog(b"<14>Oct 11 22:14:15 sw1 app: " + b"x" * 20000)
    assert len(long["full"]) == logstore.MAX_LINE and len(long["message"]) == inbound.MAX_DETAIL


# ------------------------------------------------------------------------------------------------ the search text
@pytest.mark.parametrize("text,must,must_not", [
    ("fan failed", '"fan" AND "failed"', None),
    ('"link down" -eth0', '"link down"', '"eth0"'),
    ("auth* -\"from 10.0.0.1\"", '"auth" *', '"from 10 0 0 1"'),
    ("10.0.0.66", '"10 0 0 66"', None),
    ("aa:bb:cc:dd:ee:ff", '"aa bb cc dd ee ff"', None),
    ('NEAR( "x OR ) AND * ^ :', '"NEAR" AND "x" AND "OR" AND "AND"', None),      # an unclosed quote is just a character
    ("", None, None),
    ("-only", None, '"only"'),
    ("a*", '"a"', None),              # a one-letter prefix would match half the index: searched as a word
])
def test_what_is_typed_becomes_safe_fts_terms(text, must, must_not):
    assert logstore.parse_query(text) == (must, must_not)


def test_times_are_read_in_a_few_shapes():
    assert logstore.parse_time("2026-12-16T10:00:00Z") == logstore.parse_time("2026-12-16 10:00") == 1_797_415_200_000
    assert logstore.parse_time("123") == 123 and logstore.parse_time("") is None
    with pytest.raises(logstore.LogStoreError):
        logstore.parse_time("yesterday")


# ------------------------------------------------------------------------------------------------ the store
def test_search_filters_paging_and_the_live_view(store):
    store.write([line(f"port {i} up", ts=T0 + i * 1000) for i in range(120)])
    store.write([line("Failed password for root from 10.0.0.66", ts=T0 + 200_000, severity=3, sender="10.0.0.2", device_id=None, host="fw1", app="sshd"),
                 line("fan failed", ts=T0 + 201_000, severity=2, device_id=7, sender="10.0.0.7", source="tcp")])
    page = store.search(limit=50)
    assert len(page["lines"]) == 50 and page["more"] and page["lines"][0]["message"] == "fan failed"
    older = store.search(limit=50, before_id=page["lines"][-1]["id"])
    assert older["lines"][0]["id"] == page["lines"][-1]["id"] - 1
    assert [x["message"] for x in store.search(q="10.0.0.66")["lines"]] == ["Failed password for root from 10.0.0.66"]
    assert [x["message"] for x in store.search(q="fail*")["lines"]] == ["fan failed", "Failed password for root from 10.0.0.66"]
    assert [x["message"] for x in store.search(q="fail* -fan")["lines"]] == ["Failed password for root from 10.0.0.66"]
    assert [x["message"] for x in store.search(q='"password for root"')["lines"]] == ["Failed password for root from 10.0.0.66"]
    assert store.search(q='"root for password"')["lines"] == []
    assert store.search(q="sshd")["lines"][0]["app"] == "sshd"                      # the app and host are searched too
    assert len(store.search(q="-port", limit=500)["lines"]) == 2
    assert [x["severity"] for x in store.search(severity="error")["lines"]] == ["critical", "error"]
    assert store.search(device_id=7)["lines"][0]["source"] == "tcp"
    assert store.search(unknown=True)["lines"][0]["host"] == "fw1"
    assert len(store.search(sender="10.0.0.1", limit=500)["lines"]) == 120
    assert len(store.search(since=T0 + 100_000, until=T0 + 119_000, limit=500)["lines"]) == 20
    assert store.search(devices={7})["lines"][0]["device_id"] == 7 and store.search(devices=set())["lines"] == []
    newest = page["lines"][0]["id"]
    assert store.search(after_id=newest)["lines"] == []
    store.write([line("new one", ts=T0 + 300_000)])
    assert [x["message"] for x in store.search(after_id=newest)["lines"]] == ["new one"]
    first = store.search(q="fan")["lines"][0]
    assert first["ts"] == logstore.stamp_ms(T0 + 201_000) and first["severity"] == "critical"
    with pytest.raises(logstore.LogStoreError):
        store.search(severity="loud")


def test_odd_search_text_never_breaks_the_query(store):
    store.write([line('he said "hi" (AND) OR NOT * ^ NEAR/3 col:x')])
    for text in ['"', "(", "AND", "OR NOT", "*", "^", "col:x", "NEAR/3", '"unclosed', "-", "--x", "\\", "'; DROP TABLE lines; --", "é ü 中文"]:
        store.search(q=text)                                                          # no exception
    assert store.search(q="col:x")["lines"] and store.search(q="'; DROP TABLE lines; --")["lines"] == []
    assert store.stats()["lines"] == 1


def test_histogram_counts_per_slot_and_the_serious_ones(store):
    store.write([line("a", ts=T0 + i * 60_000, severity=3 if i % 2 else 6) for i in range(10)])
    h = store.histogram(buckets=10, since=T0, until=T0 + 600_000)
    assert sum(h["counts"]) == 10 and sum(h["serious"]) == 5 and h["width_s"] == 60
    assert sum(store.histogram(buckets=10, since=T0, until=T0 + 600_000, severity="error")["counts"]) == 5


def test_context_shows_the_neighbours_from_the_same_sender(store):
    store.write([line(f"a{i}", ts=T0 + i, sender="10.0.0.1") if i % 2 else line(f"b{i}", ts=T0 + i, sender="10.0.0.2") for i in range(20)])
    mid = store.search(q="a9")["lines"][0]
    ctx = store.context(mid["id"], around=2)
    assert [x["message"] for x in ctx["lines"]] == ["a13", "a11", "a9", "a7", "a5"]
    assert store.context(99999)["lines"] == []


def test_senders_and_stats(store):
    assert store.stats() == {"lines": 0, "bytes": 0, "oldest": None, "newest": None}
    store.write([line("x", sender="10.0.0.1"), line("y", sender="10.0.0.2", ts=T0 + 5), line("z", sender="10.0.0.2", ts=T0 + 9)])
    assert [(s["sender"], s["lines"]) for s in store.senders()] == [("10.0.0.2", 2), ("10.0.0.1", 1)]
    st = store.stats()
    assert st["lines"] == 3 and st["bytes"] > 0 and st["oldest"] == logstore.stamp_ms(T0)


def test_old_lines_go_after_the_days_to_keep(store):
    day = 86400_000
    store.write([line("old", ts=T0 - 20 * day), line("older", ts=T0 - 30 * day), line("fresh", ts=T0 - day)])
    assert store.prune(days=14, max_bytes=10**9, now_ms=T0)["removed"] == 2
    assert [x["message"] for x in store.search()["lines"]] == ["fresh"]
    assert store.search(q="old")["lines"] == []                                      # gone from the index too
    assert store.prune(days=14, max_bytes=10**9, now_ms=T0 + 100 * day)["removed"] == 1


def test_the_oldest_lines_go_when_the_file_is_too_big_and_the_disk_gets_the_space_back(store):
    text = "interface GigabitEthernet1/0/{n} changed state to down because the peer went away " * 3
    for b in range(10):
        store.write([line(text.format(n=i), ts=T0 + b * 10_000 + i) for i in range(2000)])
    before = store.stats()
    assert before["bytes"] > 4_000_000
    limit = 1_500_000
    result = store.prune(days=3650, max_bytes=limit, now_ms=T0 + 10**6)
    after = store.stats()
    assert result["removed"] > 0 and after["bytes"] <= limit and after["lines"] > 0
    assert after["oldest"] > before["oldest"] and after["newest"] == before["newest"]   # the oldest went, the newest stayed
    assert after["file_bytes"] < before["file_bytes"]                                     # incremental vacuum gave space back
    assert len(store.search(q="GigabitEthernet1", limit=500)["lines"]) == 500


def test_lines_to_leave_out_can_be_removed_and_everything_cleared(store):
    store.write([line("00:08:22:74:E7:91 not mesh client, can't delete it", severity=4), line("fan failed", severity=4)])
    assert store.delete_where(inbound.skip_matcher(["not mesh client"])) == 1
    assert [x["message"] for x in store.search()["lines"]] == ["fan failed"] and store.search(q="mesh")["lines"] == []
    assert store.delete_where(inbound.skip_matcher(["[warning] kernel: fan*"])) == 1           # matched in the shape of the event text
    store.write([line("a"), line("b")])
    assert store.clear() == 2 and store.stats()["lines"] == 0 and store.search(q="a")["lines"] == []


def test_a_store_that_was_never_written_answers_empty(store):
    assert store.search()["lines"] == [] and store.context(1)["lines"] == [] and store.senders() == [] and store.prune(14, 10**9)["removed"] == 0
    assert sum(store.histogram()["counts"]) == 0 and store.get(1) is None and store.clear() == 0 and not store.exists()


def test_policy_validation():
    assert logstore.clean_policy({}) == logstore.DEFAULTS
    assert logstore.clean_policy({"days": "30", "max_mb": 50, "unknown": "DROP", "min_severity": "Info"})["unknown"] == "drop"
    for bad in ({"days": 0}, {"days": 4000}, {"max_mb": 5}, {"rate": 1}, {"days": "x"}, {"min_severity": "loud"}, {"unknown": "maybe"}):
        with pytest.raises(logstore.LogStoreError):
            logstore.clean_policy(bad)


# ------------------------------------------------------------------------------------------------ the receiver feeds the store
@pytest.fixture
def main_db(tmp_path):
    path = tmp_path / "t.db"
    c = connect(path)
    init_db(c)
    get_or_create_device(c, "aa:bb:cc:00:00:01", "10.0.0.1")
    yield path, c
    c.close()


def receiver_for(path, **logs):
    c = connect(path)
    if logs:
        logstore.save_policy(c, logs)
    c.close()
    r = inbound.Receiver(str(path))
    r.refresh()
    return r


def test_every_line_is_stored_but_only_serious_ones_become_events(main_db):
    path, c = main_db
    inbound.save_policy(c, {"syslog": {"enabled": True, "min_severity": "warning", "skip": ["not mesh client"]}})
    r = receiver_for(path)
    r.handle_syslog(b"<14>Dec 16 10:00:00 sw1 kernel: all fine", "10.0.0.1")
    r.handle_syslog(b"<11>Dec 16 10:00:01 sw1 kernel: fan failed", "10.0.0.1")
    r.handle_syslog(b"<12>Dec 16 10:00:02 sw1 kernel: aa not mesh client", "10.0.0.1")         # left out: neither stored nor an event
    r.handle_syslog(b"<11>Dec 16 10:00:03 stranger app: hello", "10.9.9.9")                     # unknown: stored, marked, no event
    r.handle_syslog(b"not syslog", "10.0.0.1")
    assert r.flush() == 3
    lines = logstore.for_path(path).search()["lines"]
    assert [(x["message"], x["device_id"]) for x in lines] == [("hello", None), ("fan failed", 1), ("all fine", 1)]
    assert [e["detail"] for e in c.execute("SELECT detail FROM events WHERE kind = 'device_log'")] == ["[error] kernel: fan failed"]
    assert r.stats["syslog"]["skipped"] == 1 and r.stats["ignored"] == 1 and r.stats["syslog"]["stored"] == 3


def test_unknown_senders_can_be_dropped_and_the_lowest_severity_to_keep(main_db):
    path, _ = main_db
    r = receiver_for(path, unknown="drop", min_severity="notice")
    r.handle_syslog(b"<11>Dec 16 10:00:03 stranger app: hello", "10.9.9.9")
    r.handle_syslog(b"<15>Dec 16 10:00:03 sw1 app: debug noise", "10.0.0.1")
    r.handle_syslog(b"<13>Dec 16 10:00:03 sw1 app: a notice", "10.0.0.1")
    r.flush()
    assert [x["message"] for x in logstore.for_path(path).search()["lines"]] == ["a notice"]
    assert r.stats["syslog"]["not_stored"] == 1


def test_nothing_is_stored_when_keeping_is_off_and_a_chatty_sender_is_cut(main_db):
    path, _ = main_db
    r = receiver_for(path, keep=False)
    r.handle_syslog(b"<11>Dec 16 10:00:03 sw1 app: x", "10.0.0.1")
    assert r.flush() == 0
    r = receiver_for(path, rate=10)
    for i in range(25):
        r.handle_syslog(f"<14>Dec 16 10:00:03 sw1 app: line {i}".encode(), "10.0.0.1")
    assert r.flush() == 10 and r.stats["syslog"]["not_stored"] == 15


def test_a_full_buffer_drops_instead_of_eating_memory(main_db, monkeypatch):
    path, _ = main_db
    monkeypatch.setattr(inbound, "BUFFER_MAX", 5)
    r = receiver_for(path)
    for i in range(8):
        r.handle_syslog(f"<14>Dec 16 10:00:03 sw1 app: line {i}".encode(), "10.0.0.1")
    assert len(r.buffer) == 5 and r.stats["syslog"]["not_stored"] == 3


def test_allowed_senders(main_db):
    path, c = main_db
    p = inbound.clean_policy({"syslog": {"allowed": "10.0.0.0/24, 192.168.1.5\n2001:db8::/32"}})
    assert p["syslog"]["allowed"] == ["10.0.0.0/24", "192.168.1.5/32", "2001:db8::/32"]
    assert inbound.sender_allowed(p, "10.0.0.77") and inbound.sender_allowed(p, "::ffff:10.0.0.77") and inbound.sender_allowed(p, "2001:db8::1")
    assert not inbound.sender_allowed(p, "10.0.1.1") and not inbound.sender_allowed(p, "garbage")
    assert inbound.sender_allowed(inbound.clean_policy({}), "8.8.8.8")                       # an empty list allows everyone
    for bad in ({"syslog": {"allowed": ["not a net"]}}, {"syslog": {"allowed": [f"10.0.{i}.0/24" for i in range(101)]}},
                {"syslog": {"tcp_enabled": True, "tls_enabled": True, "tcp_port": 7000, "tls_port": 7000}}, {"syslog": {"tls_port": 0}}):
        with pytest.raises(inbound.InboundError):
            inbound.clean_policy(bad)
    inbound.save_policy(c, {"syslog": {"enabled": True, "allowed": ["10.0.0.0/24"]}})
    r = receiver_for(path)
    r.handle_syslog(b"<11>Dec 16 10:00:03 sw1 app: let in", "10.0.0.1")
    r.handle_syslog(b"<11>Dec 16 10:00:03 evil app: keep out", "172.16.0.1")
    r.flush()
    assert [x["message"] for x in logstore.for_path(path).search()["lines"]] == ["let in"] and r.stats["refused"] == 1


def test_removing_matching_messages_removes_stored_lines_too(main_db):
    path, c = main_db
    r = receiver_for(path)
    r.handle_syslog(b"<12>Dec 16 10:00:02 sw1 kernel: aa not mesh client", "10.0.0.1")
    r.handle_syslog(b"<12>Dec 16 10:00:02 sw1 kernel: fan failed", "10.0.0.1")
    r.flush()
    assert inbound.remove_matching_lines(c, ["not mesh client"]) == 1
    assert [x["message"] for x in logstore.for_path(path).search()["lines"]] == ["fan failed"]
    assert inbound.remove_matching_lines(c, []) == 0


# ------------------------------------------------------------------------------------------------ TCP framing and real sockets
def frames_of(data: bytes, max_len=logstore.MAX_LINE):
    async def run():
        reader = asyncio.StreamReader(limit=max_len * 2)
        reader.feed_data(data)
        reader.feed_eof()
        out = []
        try:
            async for f in inbound.read_frames(reader, max_len=max_len, idle=2):
                out.append(f)
        except ValueError as exc:
            out.append(f"error: {exc}")
        return out
    return asyncio.run(run())


def test_tcp_framing():
    assert frames_of(b"<14>a one\n<14>a two\r\n\n<14>three") == [b"<14>a one", b"<14>a two", b"<14>three"]
    assert frames_of(b"9 <14>a one10 <14>a two!") == [b"<14>a one", b"<14>a two!"]                      # octet counting, no separator
    assert frames_of(b"<14>x\x00<14>y\x00") == [b"<14>x", b"<14>y"]
    assert frames_of(b"99999 <14>x") == ["error: message too long"]
    assert frames_of(b"12x") == ["error: not a length"]
    long = frames_of(b"<14>" + b"y" * 30000 + b"\n<14>after\n", max_len=100)
    assert len(long[0]) == 100 and long[1] == b"<14>after"


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_real_tcp_and_tls_listeners(tmp_path, main_db):
    path, c = main_db
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    tls.make_self_signed(data_dir, ["localhost"])
    tcp_port, tls_port = free_port(), free_port()
    inbound.save_policy(c, {"syslog": {"tcp_enabled": True, "tcp_port": tcp_port, "tls_enabled": True, "tls_port": tls_port}})

    async def scenario():
        r = inbound.Receiver(str(path), data_dir)
        await r.apply()
        assert r.errors == {} and set(r.servers) == {"tcp", "tls"}
        _, w = await asyncio.open_connection("127.0.0.1", tcp_port)
        counted = b"<11>Dec 16 10:00:00 sw1 app: counted"
        w.write(b"<11>Dec 16 10:00:00 sw1 app: over tcp\n" + str(len(counted)).encode() + b" " + counted)
        await w.drain()
        w.close()
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        _, w = await asyncio.open_connection("127.0.0.1", tls_port, ssl=ctx)
        w.write(b"<11>Dec 16 10:00:00 sw1 app: over tls\n")
        await w.drain()
        w.close()
        _, w = await asyncio.open_connection("127.0.0.1", tls_port)              # plain text to the TLS port: refused by the handshake, nothing stored
        w.write(b"<11>Dec 16 10:00:00 sw1 app: plain to tls\n")
        await w.drain()
        w.close()
        for _ in range(50):
            await asyncio.sleep(0.1)
            if r.stats["syslog"]["received"] >= 3 and not r.buffer:
                break
        await asyncio.sleep(1.2)
        status = r.status(c)
        r.stop()
        return status

    status = asyncio.run(scenario())
    lines = logstore.for_path(path).search()["lines"]
    assert sorted((x["message"], x["source"]) for x in lines) == [("counted", "tcp"), ("over tcp", "tcp"), ("over tls", "tls")]
    assert status["tcp"]["listening"] and status["tls"]["listening"]


def test_tls_without_a_certificate_says_what_to_do(tmp_path, main_db):
    path, c = main_db
    inbound.save_policy(c, {"syslog": {"tls_enabled": True, "tls_port": free_port()}})

    async def scenario():
        r = inbound.Receiver(str(path), tmp_path / "empty")
        await r.apply()
        r.stop()
        return r.errors

    assert "Settings → HTTPS" in asyncio.run(scenario())["tls"]


def test_tcp_refuses_senders_that_are_not_allowed(main_db):
    path, c = main_db
    port = free_port()
    inbound.save_policy(c, {"syslog": {"tcp_enabled": True, "tcp_port": port, "allowed": ["10.99.0.0/16"]}})

    async def scenario():
        r = inbound.Receiver(str(path))
        await r.apply()
        reader, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"<11>Dec 16 10:00:00 sw1 app: hi\n")
        await w.drain()
        try:
            closed = await asyncio.wait_for(reader.read(), 3) == b""
        except ConnectionResetError:
            closed = True
        r.stop()
        return closed, r.stats["refused"]

    assert asyncio.run(scenario()) == (True, 1)
    assert logstore.for_path(path).search()["lines"] == []


def test_udp_lines_reach_the_store(main_db):
    path, c = main_db
    port = free_port(socket.SOCK_DGRAM)
    inbound.save_policy(c, {"syslog": {"enabled": True, "port": port}})

    async def scenario():
        r = inbound.Receiver(str(path))
        await r.apply()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(200):
                s.sendto(f"<14>Dec 16 10:00:00 sw1 app: udp line {i}".encode(), ("127.0.0.1", port))
        await asyncio.sleep(1.5)
        r.stop()
        return r.stats["syslog"]

    stats = asyncio.run(scenario())
    assert stats["stored"] == 200 and logstore.for_path(path).stats()["lines"] == 200


# ------------------------------------------------------------------------------------------------ the API
@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)
    path = tmp_path / "t.db"
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=path, scheduler=True)
    with TestClient(app) as client:
        c = connect(path)
        get_or_create_device(c, "aa:bb:cc:00:00:01", "10.0.0.1")
        c.execute("UPDATE devices SET custom_name = 'core-switch' WHERE id = 1")
        c.commit()
        c.close()
        now = int(time.time() * 1000)
        logstore.for_path(path).write([line("fan failed", ts=now - 5000, severity=2), line("=HYPERLINK(\"http://x\")", ts=now - 4000, device_id=None, sender="10.0.0.9"),
                                       line("all fine", ts=now - 3000)])
        yield client, app, path


def users(client, app):
    out = {}
    for name, role in (("olga", "operator"), ("vic", "viewer")):
        assert client.post("/api/users", json={"username": name, "password": "longenough1", "role": role}, headers=ADMIN).status_code == 201
        c = TestClient(app)
        assert c.post("/api/login", json={"username": name, "password": "longenough1"}).status_code == 200
        out[role] = c
    return out


def test_api_search_histogram_context_and_status(api):
    client, _, _ = api
    r = client.get("/api/device-logs", params={"q": "fan"}, headers=ADMIN).json()
    assert [(x["message"], x["device"]) for x in r["lines"]] == [("fan failed", "core-switch")]
    assert client.get("/api/device-logs", params={"severity": "critical"}, headers=ADMIN).json()["lines"][0]["severity"] == "critical"
    assert client.get("/api/device-logs", params={"since": "yesterday"}, headers=ADMIN).status_code == 422
    assert client.get("/api/device-logs", params={"severity": "loud"}, headers=ADMIN).status_code == 422
    assert client.get("/api/device-logs", params={"q": "x" * 501}, headers=ADMIN).status_code == 422
    assert sum(client.get("/api/device-logs/histogram", headers=ADMIN).json()["counts"]) == 3
    first = r["lines"][0]["id"]
    assert len(client.get(f"/api/device-logs/{first}/context", headers=ADMIN).json()["lines"]) == 2       # same sender: fan failed + all fine
    assert client.get("/api/device-logs/99999/context", headers=ADMIN).status_code == 404
    st = client.get("/api/device-logs/status", headers=ADMIN).json()
    assert st["stats"]["lines"] == 3 and st["policy"] == logstore.DEFAULTS and {s["sender"] for s in st["senders"]} == {"10.0.0.1", "10.0.0.9"}
    assert client.get("/api/device-logs").status_code == 401


def test_api_export_is_audited_and_safe_for_spreadsheets(api):
    client, _, path = api
    r = client.get("/api/device-logs/export", headers=ADMIN)
    assert r.status_code == 200 and r.headers["content-disposition"].endswith('"device-logs.csv"')
    assert "'=HYPERLINK" in r.text and "core-switch" in r.text and r.text.count("\n") == 4
    txt = client.get("/api/device-logs/export", params={"format": "txt", "q": "fan"}, headers=ADMIN).text
    assert txt.strip().endswith("critical kernel: fan failed") and txt.count("\n") == 1
    c = connect(path)
    actions = [x["action"] for x in c.execute("SELECT action FROM audit_log ORDER BY id")]
    c.close()
    assert "Downloaded 3 device log lines" in actions and "Downloaded 1 device log lines (q=fan)" in actions


def test_api_settings_are_for_administrators_and_a_smaller_limit_applies_at_once(api):
    client, app, path = api
    r = client.put("/api/device-logs/settings", json={"days": 30, "max_mb": 10, "min_severity": "info", "unknown": "drop", "rate": 100, "keep": True}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["policy"]["days"] == 30
    assert client.get("/api/device-logs/settings", headers=ADMIN).json()["policy"]["unknown"] == "drop"
    assert app.state.inbound.logs["unknown"] == "drop" and app.state.inbound.store_limiter.rate == 100       # the receiver follows at once
    assert client.put("/api/device-logs/settings", json={"days": 0}, headers=ADMIN).status_code == 422
    c = connect(path)
    assert c.execute("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()[0] == "Changed how long device logs are kept"
    c.close()
    old = int(time.time() * 1000) - 2 * 86400_000
    logstore.for_path(path).write([line("two days old", ts=old)])
    client.put("/api/device-logs/settings", json={"days": 1}, headers=ADMIN)
    assert client.get("/api/device-logs", params={"q": "two days"}, headers=ADMIN).json()["lines"] == []
    assert client.post("/api/device-logs/clear", headers=ADMIN).json() == {"removed": 3}


def test_operators_read_viewers_do_not(api):
    client, app, _ = api
    who = users(client, app)
    op, viewer = who["operator"], who["viewer"]
    assert op.get("/api/device-logs").status_code == 200 and op.get("/api/device-logs/histogram").status_code == 200
    assert op.get("/api/device-logs/export").status_code == 200 and op.get("/api/device-logs/status").status_code == 200
    assert op.get("/api/device-logs/settings").status_code == 403 and op.put("/api/device-logs/settings", json={}).status_code == 403
    assert op.post("/api/device-logs/clear").status_code == 403
    for p in ("/api/device-logs", "/api/device-logs/histogram", "/api/device-logs/export", "/api/device-logs/status", "/api/device-logs/settings"):
        assert viewer.get(p).status_code == 403, p


# ------------------------------------------------------------------------------------------------ what reaches an AI
@pytest.mark.parametrize("text,masked", [
    ("Failed password for root from 10.0.0.1", "Failed password for root from 10.0.0.1"),
    ("Accepted password for bob from 10.0.0.2", "Accepted password for bob from 10.0.0.2"),
    ("login user=bob password=hunter22 ok", "login user=bob password=*** ok"),
    ("snmp community public2024x set", "snmp community *** set"),
    ("Authorization: Bearer abc.def.ghi", "Authorization: ***"),
    ('token="a b c" x', "token=*** x"),
    ("api_key: 12345678", "api_key: ***"),
    ("psk SuperSecret99 applied", "psk *** applied"),
    ("password changed for admin", "password changed for admin"),
    ("session opened for user root", "session opened for user root"),
    ("auth failure; wpa passphrase mismatch", "auth failure; wpa passphrase mismatch"),
])
def test_passwords_and_keys_are_masked_for_an_ai(text, masked):
    assert logstore.mask_secrets(text) == masked


def test_an_assistant_token_reads_masked_lines(api):
    client, app, path = api
    logstore.for_path(path).write([line("set password=Sup3rSecret! on vlan 4", ts=int(time.time() * 1000))])
    assert client.post("/api/users", json={"username": "boss", "password": "longenough1", "role": "admin"}, headers=ADMIN).status_code == 201
    boss = TestClient(app)
    assert boss.post("/api/login", json={"username": "boss", "password": "longenough1"}).status_code == 200
    tok = {"Authorization": "Bearer " + boss.post("/api/assistant/token", json={"name": "t", "mode": "read"}).json()["token"]}
    first = client.get("/api/device-logs", params={"q": "vlan"}, headers=tok).json()["lines"][0]
    assert first["message"] == "set password=*** on vlan 4"
    assert client.get(f"/api/device-logs/{first['id']}/context", headers=tok).json()["lines"][0]["message"] == "set password=*** on vlan 4"
    assert "Sup3rSecret" not in client.get("/api/device-logs/export", headers=tok).text
    assert client.get("/api/device-logs", params={"q": "vlan"}, headers=ADMIN).json()["lines"][0]["message"] == "set password=Sup3rSecret! on vlan 4"   # people see it as sent
    assert client.put("/api/device-logs/settings", json={}, headers=tok).status_code == 403


def test_ask_answers_from_the_device_logs(main_db):
    from app import ask, ask_extra  # noqa: F401 - ask registers the extra tools

    path, c = main_db
    c.execute("UPDATE devices SET custom_name = 'core-sw' WHERE id = 1")
    c.commit()
    now = time.time()
    logstore.for_path(path).write([line("Failed password for admin from 10.0.0.66 port 22 password=abc12345", ts=int(now * 1000) - 60_000, severity=4, app="sshd"),
                                   line("Interface Gi1/0/3 changed state to down", ts=int(now * 1000) - 30_000, severity=3),
                                   line("way too old", ts=int(now * 1000) - 3 * 86400_000)])
    assert ask_extra.route("any failed ssh logins on core-sw?", ["core-sw"]) == ("device_logs", {"device": "core-sw", "text": "failed password", "hours": 24})
    assert ask_extra.route("search the logs for gi1/0/3", []) == ("device_logs", {"text": "gi1/0/3", "hours": 24})
    assert (ask_extra.route("were there failed logins", []) or ("",))[0] != "device_logs"   # Netlens' own sign-ins: the security answer
    assert ask_extra.route("errors in the netlens log", [])[0] == "system_log"
    r = ask_extra.t_device_logs(c, {"device": "core-sw"})
    assert r["total"] == 2 and r["serious"] == 1 and "password=***" in r["lines"][1] and "abc12345" not in " ".join(r["lines"])
    text = ask_extra.r_device_logs(r)
    assert text.startswith("Device log lines from core-sw in the last 24 hours: 2, of which 1 errors or worse.") and "changed state to down" in text
    assert ask_extra.t_device_logs(c, {"text": "failed password", "hours": 1})["total"] == 1
    assert ask_extra.t_device_logs(c, {"hours": 96})["total"] == 3
    assert "no device called" in ask_extra.t_device_logs(c, {"device": "nope"})["error"]
    assert ask_extra.r_device_logs(ask_extra.t_device_logs(c, {"text": "nothing like this"})) == 'Device log lines matching "nothing like this" in the last 24 hours: 0.'
    got = ask.answer(c, "what did core-sw log?", mode="rules")
    assert "changed state to down" in (got.get("answer") or got.get("text") or str(got))


def test_ask_says_how_to_start_when_nothing_is_kept(main_db):
    from app import ask, ask_extra  # noqa: F401

    _, c = main_db
    assert "Settings → Device messages" in ask_extra.t_device_logs(c, {})["error"]


def test_mcp_offers_the_device_log_tools():
    from app import mcp

    for name, path in (("search_device_logs", "/api/device-logs"), ("count_device_logs", "/api/device-logs/histogram"),
                       ("get_device_log_context", "/api/device-logs/{line_id}/context"), ("get_device_log_status", "/api/device-logs/status")):
        assert mcp.TOOLS[name]["path"] == path and mcp.TOOLS[name]["method"] == "GET" and not mcp.TOOLS[name]["write"]
