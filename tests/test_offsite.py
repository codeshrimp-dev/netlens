import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import asyncssh
import pytest
from fastapi.testclient import TestClient

from app import backup_schedule as bs
from app import dashboard, offsite, restoretest, sealed, vault
from app.config import load_settings
from app.db import connect, init_db, set_setting
from app.main import create_app

AUTH = {"Authorization": "Bearer secret"}
T0 = dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.UTC)
PW = "a long passphrase"


@pytest.fixture(autouse=True)
def cheap(monkeypatch):
    monkeypatch.setattr(sealed, "LOG_N", 14)


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "data" / "netlens.db"
    conn = connect(path)
    init_db(conn)
    bs.set_schedule(conn, {"enabled": True})
    yield conn, path
    conn.close()


@pytest.fixture
def other_disk(tmp_path, monkeypatch):
    """A folder that counts as another disk (everything in a test is on one)."""
    folder = tmp_path / "elsewhere"
    folder.mkdir()
    real = Path.stat

    def stat(self, **kw):
        st = real(self, **kw)
        if self == folder:
            class Other:
                st_dev = -1

                def __getattr__(self, name):
                    return getattr(st, name)
            return Other()
        return st

    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(offsite, "file_system", lambda p: "cifs")
    return folder


def on(conn, path, folder, **more):
    return offsite.save(conn, {"enabled": True, "kind": "folder", "folder": {"path": str(folder)}, "passphrase": PW, **more}, path.parent)


# ---- a small S3 service that checks the signature the way the real ones do
@pytest.fixture
def s3():
    store, state = {}, {"secret": "SECRET", "page": 1000, "deny_delete": False}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, code, body=b""):
            self.send_response(code)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, code, word):
            self._answer(code, f"<?xml version='1.0'?><Error><Code>{word}</Code><Message>m</Message></Error>".encode())

        def _serve(self):
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            raw, _, query = self.path.partition("?")
            auth = dict(p.strip().split("=", 1) for p in self.headers["authorization"].split(" ", 1)[1].split(","))
            _, day, region, service, _ = auth["Credential"].split("/")
            names = auth["SignedHeaders"].split(";")
            assert hashlib.sha256(body).hexdigest() == self.headers["x-amz-content-sha256"]
            canonical = "\n".join([self.command, raw, query, *(f"{n}:{self.headers[n]}" for n in names), "", ";".join(names), self.headers["x-amz-content-sha256"]])
            text = "\n".join(["AWS4-HMAC-SHA256", self.headers["x-amz-date"], f"{day}/{region}/{service}/aws4_request", hashlib.sha256(canonical.encode()).hexdigest()])
            key = ("AWS4" + state["secret"]).encode()
            for part in (day, region, service, "aws4_request"):
                key = hmac.new(key, part.encode(), hashlib.sha256).digest()
            if hmac.new(key, text.encode(), hashlib.sha256).hexdigest() != auth["Signature"]:
                return self._refuse(403, "SignatureDoesNotMatch")
            _, bucket, *rest = urllib.parse.unquote(raw).split("/", 2)
            if bucket != "backups":
                return self._refuse(404, "NoSuchBucket")
            name = rest[0] if rest else ""
            if self.command == "PUT":
                store[name] = body
                return self._answer(200)
            if self.command == "DELETE":
                if state["deny_delete"]:
                    return self._refuse(403, "AccessDenied")
                store.pop(name, None)
                return self._answer(204)
            if name:
                return self._answer(200, store[name]) if name in store else self._refuse(404, "NoSuchKey")
            args = dict(urllib.parse.parse_qsl(query))
            found = sorted(k for k in store if k.startswith(args["prefix"]) and k > args.get("continuation-token", ""))
            page = found[:state["page"]]
            more = f"<NextContinuationToken>{page[-1]}</NextContinuationToken>" if len(found) > len(page) else ""
            items = "".join(f"<Contents><Key>{k}</Key><Size>{len(store[k])}</Size></Contents>" for k in page)
            self._answer(200, f'<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{items}{more}</ListBucketResult>'.encode())

        do_GET = do_PUT = do_DELETE = _serve

        def log_message(self, *a):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"endpoint": f"http://127.0.0.1:{httpd.server_port}", "bucket": "backups", "prefix": "my net/lens", "key_id": "ID", "secret": "SECRET"}, store, state
    httpd.shutdown()
    httpd.server_close()


def test_the_signature_is_the_one_from_the_aws_documentation():
    """"Example: GET Bucket (List Objects)" of the Signature Version 4 documentation."""
    h = offsite.sign("GET", "examplebucket.s3.amazonaws.com", "/", {"max-keys": "2", "prefix": "J"}, hashlib.sha256(b"").hexdigest(), "us-east-1", "AKIAIOSFODNN7EXAMPLE",
                     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", dt.datetime(2013, 5, 24, tzinfo=dt.UTC))
    assert h["authorization"].endswith("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")


def test_s3_whole_round(db, s3):
    conn, path = db
    cfg, store, state = s3
    assert offsite.try_target(conn, offsite.merged(conn, {"kind": "s3", "s3": cfg}), path.parent) == ""
    assert store == {}                                                       # the test file is gone again
    offsite.save(conn, {"enabled": True, "kind": "s3", "s3": cfg, "passphrase": PW, "keep": 2}, path.parent)
    store["my net/lens/netlens-ffffffff-20200101-000000.nlb"] = b"another installation"
    store["my net/lens/holiday.jpg"] = b"x"
    state["page"] = 1                                                        # every list comes in pages
    for i in range(3):
        bs.run_backup(conn, path, T0 + dt.timedelta(hours=i))
        assert offsite.is_due(conn, path)
        r = offsite.copy_now(conn, path, T0 + dt.timedelta(hours=i))
        assert r["ok"], r
        assert not offsite.is_due(conn, path)
    mine = [k for k in store if offsite._mine(conn) in k]
    assert len(mine) == 2 and r["copies"] == 2 and all(k.endswith(("130000.nlb", "140000.nlb")) for k in mine)
    assert "my net/lens/holiday.jpg" in store and "my net/lens/netlens-ffffffff-20200101-000000.nlb" in store          # only its own copies are ever removed
    assert b"SQLite" not in store[mine[0]]
    assert not list(bs.backup_dir(path).glob(".offsite*"))
    state["deny_delete"] = True                                              # a bucket that keeps files on purpose
    bs.run_backup(conn, path, T0 + dt.timedelta(hours=4))
    r = offsite.copy_now(conn, path)
    assert r["ok"] and "could not be removed" in r["warning"] and r["copies"] == 3


def test_s3_errors_are_sentences_without_secrets(db, s3):
    conn, path = db
    cfg, _, _ = s3
    for change, text in (({"secret": "WRONG-SECRET"}, "secret key is not right"), ({"bucket": "nothere"}, "does not exist"), ({"endpoint": "http://127.0.0.1:9"}, "cannot be reached")):
        with pytest.raises(offsite.OffsiteError, match=text) as exc:
            offsite.try_target(conn, offsite.merged(conn, {"kind": "s3", "s3": {**cfg, **change}}), path.parent)
        assert "SECRET" not in str(exc.value)


# ---- SFTP against a real server
@pytest.fixture
def sftp(tmp_path):
    root = tmp_path / "sftproot"
    (root / "backups").mkdir(parents=True)
    keys = [asyncssh.generate_private_key("ssh-ed25519")]
    ready, stop, out = threading.Event(), threading.Event(), {}

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return (username, password) == ("backup", "pw")

    async def main():
        srv = await asyncssh.listen("127.0.0.1", 0, server_host_keys=keys, server_factory=Server, sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(root)))
        out["port"] = srv.sockets[0].getsockname()[1]
        ready.set()
        while not stop.is_set():
            await asyncio.sleep(0.02)
        srv.close()

    t = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    t.start()
    assert ready.wait(10)
    yield {"host": "127.0.0.1", "port": out["port"], "username": "backup", "password": "pw", "path": "/backups"}, root / "backups"
    stop.set()
    t.join(5)


def test_sftp_whole_round_and_a_pinned_host_key(db, sftp):
    conn, path = db
    cfg, folder = sftp
    seen = offsite.try_target(conn, offsite.merged(conn, {"kind": "sftp", "sftp": cfg}), path.parent)
    assert seen.startswith("SHA256:") and not list(folder.iterdir())
    offsite.save(conn, {"enabled": True, "kind": "sftp", "sftp": cfg, "passphrase": PW, "keep": 1}, path.parent)
    for i in range(2):
        bs.run_backup(conn, path, T0 + dt.timedelta(hours=i))
        r = offsite.copy_now(conn, path)
        assert r["ok"], r
    assert [p.name for p in folder.iterdir()] == [r["name"]]
    assert offsite.config(conn)["sftp"]["fingerprint"] == seen               # remembered by the first copy
    assert offsite.status(conn)["ok"]
    offsite.save(conn, {"sftp": {"fingerprint": "SHA256:" + "A" * 43}}, path.parent)
    r = offsite.copy_now(conn, path)
    assert not r["ok"] and "another host key" in r["error"]
    offsite.save(conn, {"sftp": {"fingerprint": ""}}, path.parent)
    assert offsite.copy_now(conn, path)["ok"]
    for change, text in (({"password": "no"}, "refused the login"), ({"path": "/nowhere"}, "does not exist")):
        with pytest.raises(offsite.OffsiteError, match=text):
            offsite.try_target(conn, offsite.merged(conn, {"kind": "sftp", "sftp": change}), path.parent)


def test_a_server_that_accepts_the_login_and_then_hangs(db, sftp, monkeypatch):
    conn, path = db
    cfg, _ = sftp
    monkeypatch.setattr(offsite, "STALLED_S", 0.4)
    monkeypatch.setattr(asyncssh.SSHClientConnection, "start_sftp_client", lambda self: Hanging())
    with pytest.raises(offsite.OffsiteError, match="stopped answering"):
        offsite.try_target(conn, offsite.merged(conn, {"kind": "sftp", "sftp": cfg}), path.parent)


class Hanging:
    async def __aenter__(self):
        await asyncio.sleep(3600)

    async def __aexit__(self, *a):
        pass


# ---- the settings
def test_a_folder_on_the_same_disk_is_refused(db, tmp_path, monkeypatch):
    conn, path = db
    (tmp_path / "here").mkdir()
    monkeypatch.setattr(offsite, "file_system", lambda p: "ext4")
    cfg = offsite.merged(conn, {"kind": "folder", "folder": {"path": str(tmp_path / "here")}})
    with pytest.raises(offsite.OffsiteError, match="same disk"):
        offsite.try_target(conn, cfg, path.parent)
    for bad, text in ((str(path.parent / "x"), "inside the data folder"), ("relative", "full path"), ("/a/../b", "full path")):
        with pytest.raises(offsite.OffsiteError, match=text):
            offsite.save(conn, {"enabled": True, "kind": "folder", "folder": {"path": bad}, "passphrase": PW}, path.parent)


def test_a_folder_inside_the_container_is_refused(db, tmp_path, monkeypatch):
    info = """540 420 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/x
541 540 0:60 / /tmp rw - tmpfs tmpfs rw
542 540 8:1 /var/lib/docker/volumes/d/_data /data rw - ext4 /dev/sda1 rw
543 540 0:70 / /off\\040site rw - cifs //nas/backup rw
"""
    kinds = {p: offsite.file_system(Path(p), info) for p in ("/offsite", "/tmp/x", "/data/y", "/off site", "/off site/a", "/")}
    assert kinds == {"/offsite": "overlay", "/tmp/x": "tmpfs", "/data/y": "ext4", "/off site": "cifs", "/off site/a": "cifs", "/": "overlay"}
    conn, path = db
    monkeypatch.setattr(offsite, "file_system", lambda p: "overlay")
    with pytest.raises(offsite.OffsiteError, match="inside the container itself"):
        offsite.try_target(conn, offsite.merged(conn, {"kind": "folder", "folder": {"path": str(tmp_path)}}), path.parent)


def test_what_is_needed_to_switch_it_on(db, other_disk):
    conn, path = db
    with pytest.raises(offsite.OffsiteError, match="passphrase"):
        offsite.save(conn, {"enabled": True, "kind": "folder", "folder": {"path": str(other_disk)}}, path.parent)
    with pytest.raises(offsite.OffsiteError, match="12 characters"):
        on(conn, path, other_disk, passphrase="short")
    bs.set_schedule(conn, {"enabled": False})
    with pytest.raises(offsite.OffsiteError, match="scheduled backups on first"):
        on(conn, path, other_disk)
    for field, value in (("endpoint", "http://169.254.169.254"), ("endpoint", "https://s3.example.com/bucket"), ("bucket", "a/b"), ("prefix", "../x"), ("key_id", "")):
        with pytest.raises(offsite.OffsiteError):
            offsite.save(conn, {"enabled": True, "kind": "s3", "passphrase": PW, "s3": {"endpoint": "https://192.168.0.9", "bucket": "abc", "key_id": "k", "secret": "s", field: value}}, path.parent)


def test_secrets_stay_secret_and_do_not_follow_to_another_address(db):
    conn, path = db
    offsite.save(conn, {"kind": "s3", "passphrase": PW, "s3": {"endpoint": "https://a.example", "bucket": "abc", "key_id": "k", "secret": "TOPSECRET"}}, path.parent)
    raw = conn.execute("SELECT value FROM settings WHERE key = ?", (offsite.KEY,)).fetchone()[0]
    assert raw.startswith("enc:v1:")
    shown = json.dumps(offsite.public(conn))
    assert "TOPSECRET" not in shown and PW not in shown and offsite.public(conn)["s3"]["secret_set"] is True
    assert offsite.merged(conn, {"s3": {"bucket": "other", "secret": ""}})["s3"]["secret"] == "TOPSECRET"
    assert offsite.merged(conn, {"s3": {"endpoint": "https://evil.example"}})["s3"]["secret"] == ""
    offsite.save(conn, {"kind": "sftp", "sftp": {"host": "a", "username": "u", "password": "p", "fingerprint": "SHA256:x"}}, path.parent)
    moved = offsite.merged(conn, {"sftp": {"host": "b"}})["sftp"]
    assert moved["password"] == "" and moved["fingerprint"] == ""


@pytest.mark.parametrize("url, region", [("s3.eu-central-003.backblazeb2.com", "eu-central-003"), ("https://s3.eu-west-1.amazonaws.com", "eu-west-1"), ("https://abc.r2.cloudflarestorage.com", "auto"), ("https://192.168.0.9:9000", "us-east-1")])
def test_the_region_is_found_by_itself(url, region, monkeypatch):
    monkeypatch.setattr(offsite.safenet, "check_host", lambda *a, **k: None)
    c = {"endpoint": url, "region": "", "bucket": "abc", "prefix": "", "key_id": "k", "secret": "s"}
    offsite._check("s3", c, Path("/nowhere"))
    assert c["region"] == region


# ---- failures
def test_a_failure_is_one_event_is_tried_again_and_shows(db, other_disk, monkeypatch):
    conn, path = db
    on(conn, path, other_disk)
    bs.run_backup(conn, path, T0)
    real = offsite.Folder.put
    monkeypatch.setattr(offsite.Folder, "put", lambda *a: (_ for _ in ()).throw(offsite.OffsiteError("the folder is full")))
    assert not offsite.copy_now(conn, path, T0)["ok"]
    assert not offsite.is_due(conn, path, T0 + dt.timedelta(minutes=30)) and offsite.is_due(conn, path, T0 + dt.timedelta(minutes=61))
    offsite.copy_now(conn, path, T0 + dt.timedelta(hours=1))
    assert [r[0] for r in conn.execute("SELECT detail FROM events WHERE kind = 'backup_copy_failed'")] == ["the folder is full"]
    assert any("off-site copy" in i["text"] and i["href"] == "#/settings/offsite" for i in dashboard._extra_attention(conn))
    monkeypatch.setattr(offsite.Folder, "put", real)
    assert offsite.copy_now(conn, path, T0 + dt.timedelta(hours=2))["ok"]
    assert offsite.attention(conn, T0 + dt.timedelta(hours=3)) == []
    assert "days old" in offsite.attention(conn, T0 + dt.timedelta(days=4))[0]["text"]


def test_two_copies_at_once_do_not_get_in_each_others_way(db, other_disk, monkeypatch):
    conn, path = db
    on(conn, path, other_disk)
    bs.run_backup(conn, path, T0)
    busy, most, real = [], [], offsite.Folder.put

    def slow(self, src, name):
        busy.append(1)
        most.append(len(busy))
        threading.Event().wait(0.15)
        real(self, src, name)
        busy.pop()

    monkeypatch.setattr(offsite.Folder, "put", slow)
    results = []

    def one():
        c = connect(path)
        results.append(offsite.copy_now(c, path))
        c.close()

    threads = [threading.Thread(target=one) for _ in range(3)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert [r["ok"] for r in results] == [True] * 3 and max(most) == 1


# ---- the test of a restore, for real: in its own process
def filled(conn):
    for i in range(12):
        conn.execute("INSERT INTO devices (primary_ip, hostname, first_seen, last_seen) VALUES (?, ?, '2026-12-01T00:00:00Z', '2026-12-22T00:00:00Z')", (f"192.168.0.{i + 1}", f"host{i}"))
    conn.commit()
    set_setting(conn, "notify.channels", json.dumps([{"id": "a", "type": "webhook", "name": "x", "enabled": False, "events": ["backup_failed"], "settings": {"url": "https://hook.example/TOKEN"}}]))


def test_restore_test_of_the_off_site_copy(db, other_disk):
    conn, path = db
    filled(conn)
    on(conn, path, other_disk)
    bs.run_backup(conn, path, T0)
    assert not restoretest.is_due(conn, path)                                # waits for the first copy
    assert offsite.copy_now(conn, path)["ok"] and restoretest.is_due(conn, path)
    before = sorted(p.name for p in path.parent.iterdir())
    r = restoretest.run(conn, path)
    assert r["ok"], r
    assert r["what"] == "offsite" and r["counts"]["devices"] == 12 and r["counts"] == {**r["counts"], "users": 0}
    assert sorted(p.name for p in path.parent.iterdir()) == before           # nothing left behind, nothing live changed
    assert not restoretest.is_due(conn, path)
    name = offsite.status(conn)["name"]
    raw = bytearray((other_disk / name).read_bytes())
    raw[len(raw) // 2] ^= 1                                                  # one bit changed at the storage
    (other_disk / name).write_bytes(raw)
    r = restoretest.run(conn, path)
    assert not r["ok"] and "off-site copy cannot be used" in r["error"] and "damaged" in r["error"]
    assert conn.execute("SELECT COUNT(*) FROM events WHERE kind = 'restore_test_failed'").fetchone()[0] == 1
    assert any("test restore" in i["text"] for i in dashboard._extra_attention(conn))


def test_restore_test_of_a_local_backup_and_a_damaged_one(db):
    conn, path = db
    filled(conn)
    assert not restoretest.is_due(conn, path)                                # no backup yet
    bs.run_backup(conn, path, T0)
    r = restoretest.run(conn, path)
    assert r["ok"] and r["what"] == "local", r
    f = bs.backup_dir(path) / r["name"]
    raw = bytearray(f.read_bytes())
    raw[4096:4096 + 3000] = b"\xff" * 3000
    f.write_bytes(raw)
    assert not restoretest.run(conn, path)["ok"]
    bs.set_schedule(conn, {"restore_test": False})
    assert not restoretest.is_due(conn, path) and restoretest.attention(conn) == []


def test_the_restore_test_notices_passwords_that_cannot_be_read(db):
    conn, path = db
    filled(conn)
    bs.run_backup(conn, path, T0)
    (path.parent / vault.KEY_FILE).write_text(vault.encode_key(b"\x01" * 32) + "\n")
    vault.forget_cached_key(conn)
    r = restoretest.run(conn, path)
    assert not r["ok"] and "password" in r["error"]


# ---- the whole point: one copy and one passphrase on an empty machine
def test_restore_on_an_empty_machine(db, other_disk, tmp_path):
    conn, path = db
    filled(conn)
    on(conn, path, other_disk)
    bs.run_backup(conn, path, T0)
    copy = (other_disk / offsite.copy_now(conn, path)["name"]).read_bytes()
    new = tmp_path / "newhost"
    new.mkdir()
    app = create_app(load_settings({"NETLENS_TOKEN": "secret", "NETLENS_DATA_DIR": str(new)}), db_path=new / "netlens.db")
    pw = {"X-Netlens-Passphrase": base64.b64encode(PW.encode()).decode()}
    with TestClient(app) as c:
        own = connect(new / "netlens.db")
        set_setting(own, "engineer.api_key", "x")                            # makes a key of its own first
        assert vault.status(own)["encrypted"] == 1
        r = c.post("/api/restore", content=copy, headers=AUTH)
        assert r.status_code == 422 and "encrypted" in r.json()["detail"]
        r = c.post("/api/restore", content=copy, headers={**AUTH, "X-Netlens-Passphrase": base64.b64encode(b"wrong wrong wrong").decode()})
        assert r.status_code == 422 and "passphrase is wrong" in r.json()["detail"]
        assert c.post("/api/restore", content=copy, headers={**AUTH, "X-Netlens-Passphrase": "%%%"}).status_code == 422
        r = c.post("/api/restore", content=copy, headers={**AUTH, **pw})
        assert r.status_code == 200 and r.json()["devices"] == 12, r.text
        state = c.get("/api/vault", headers=AUTH).json()
        assert state["unreadable"] == 0 and state["encrypted"] >= 1
        assert "TOKEN" in vault.decrypt(own, own.execute("SELECT value FROM settings WHERE key = 'notify.channels'").fetchone()[0])
    assert (new / "secret.key").read_text() == (path.parent / "secret.key").read_text() and (new / "secret.key.pre-restore").exists()
    assert not [p.name for p in new.iterdir() if p.name.startswith("netlens-restore-")]


# ---- the API
def test_api_and_who_may_choose_the_passphrase(tmp_path, other_disk):
    app = create_app(load_settings({"NETLENS_TOKEN": "secret"}), db_path=tmp_path / "data" / "netlens.db")
    with TestClient(app, client=("192.168.0.5", 5000)) as c:
        assert c.get("/api/offsite").status_code == 401
        assert c.get("/api/offsite", headers=AUTH).json()["enabled"] is False
        c.put("/api/backups/schedule", json={"enabled": True}, headers=AUTH)
        body = {"enabled": True, "kind": "folder", "folder": {"path": str(other_disk)}, "passphrase": PW}
        r = c.put("/api/offsite", json=body, headers={**AUTH, "X-Forwarded-For": "1.2.3.4"})
        assert r.status_code == 403 and "direct connection" in r.json()["detail"]
        assert c.post("/api/offsite/run", headers=AUTH).status_code == 422
        r = c.put("/api/offsite", json=body, headers=AUTH)
        assert r.status_code == 200 and PW not in r.text and r.json()["passphrase_set"]
        assert c.post("/api/offsite/test", json={"kind": "folder"}, headers=AUTH).json()["ok"]
        c.post("/api/backups/run", headers=AUTH)
        r = c.post("/api/offsite/run", headers=AUTH)
        assert r.status_code == 200 and r.json()["status"]["ok"], r.text
        r = c.post("/api/backups/restore-test", headers=AUTH)
        assert r.status_code == 200 and r.json()["result"]["ok"], r.text
        view = c.get("/api/backups", headers=AUTH).json()
        assert view["restore_test"]["ok"] and view["offsite"]["enabled"] and "passphrase" not in json.dumps(view)


def test_channels_that_tell_about_failed_backups_also_tell_about_copies_once(db):
    from app.notify import channels as ch

    conn, _ = db
    filled(conn)
    ch.add_backup_events(conn)
    assert ch.load_channels(conn)[0]["events"] == ["backup_failed", "backup_copy_failed", "restore_test_failed"]
    saved = ch.load_channels(conn)
    saved[0]["events"] = ["backup_failed"]
    ch.save_channels(conn, saved)
    ch.add_backup_events(conn)                                               # somebody took them out again: they stay out
    assert ch.load_channels(conn)[0]["events"] == ["backup_failed"]


def test_loop_copies_and_tests(db, other_disk):
    conn, path = db
    filled(conn)
    on(conn, path, other_disk)
    bs.run_backup(conn, path, T0)

    async def go():
        task = asyncio.create_task(offsite.loop(str(path), every=0.05))
        for _ in range(400):
            await asyncio.sleep(0.05)
            if restoretest.status(conn).get("at"):
                break
        task.cancel()

    asyncio.run(go())
    assert offsite.status(conn)["ok"] and restoretest.status(conn)["ok"] and restoretest.status(conn)["what"] == "offsite"
