"""The off-site copy: every scheduled backup is also sealed with a passphrase (app/sealed.py) and stored somewhere else, because the backups in the data folder are lost
together with the disk they are on.

Where to: an S3-compatible bucket (Backblaze B2, Cloudflare R2, AWS, MinIO ...), a server over SFTP (a NAS, a rented box), or a folder of this host that lies on another disk
(a mounted share). A small task in the background (`loop`) looks every minute whether there is a backup that has not been copied yet, so a slow upload never holds up the checks.

The settings hold the logins and the passphrase, and are stored encrypted (vault.SECRET_KEYS). Copies carry the short id of this installation in their name, and only its own
copies are ever counted or removed: several installations may share a bucket.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import shutil
import sqlite3
import ssl
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Protocol

import asyncssh

from app import safenet, safexml, sealed
from app import backup_schedule as bs
from app.db import add_event, get_setting, opened, set_setting
from app.stamps import STAMP
from app.stamps import parse as parse_stamp

log = logging.getLogger(__name__)

KEY = "backup.offsite"                       # secret
STATUS = "backup.offsite.status"
KINDS = {"s3": "S3-compatible bucket", "sftp": "Server over SFTP", "folder": "Folder on another disk"}
FIELDS: dict[str, dict[str, Any]] = {        # what each kind needs; "" is the default of a text
    "s3": {"endpoint": "", "region": "", "bucket": "", "prefix": "", "key_id": "", "secret": ""},
    "sftp": {"host": "", "port": 22, "username": "", "password": "", "private_key": "", "path": "", "fingerprint": ""},
    "folder": {"path": ""},
}
SECRETS = {"s3": ("secret",), "sftp": ("password", "private_key"), "folder": ()}
DEFAULT_KEEP = 14
RETRY_S = 3600                               # after a failure
TIMEOUT_S = 60
STALLED_S = 120                              # an SFTP server that does nothing for this long


class OffsiteError(Exception):
    """A sentence for the user. Never holds a login or the passphrase."""


class Target(Protocol):
    def put(self, src: Path, name: str) -> None: ...
    def get(self, name: str, dest: Path) -> None: ...
    def names(self) -> dict[str, int]: ...
    def remove(self, name: str) -> None: ...


# ----------------------------------------------------------------------------- a folder
FLEETING = {"overlay", "aufs", "tmpfs", "ramfs", "devtmpfs"}           # the container's own files, or memory: gone when the container is re-created


def file_system(path: Path, mountinfo: str | None = None) -> str:
    """The kind of file system a folder is on ("" when that cannot be told)."""
    try:
        text = mountinfo if mountinfo is not None else Path("/proc/self/mountinfo").read_text()
    except OSError:
        return ""
    best, kind = -1, ""
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        fields = left.split(" ")
        if len(fields) < 5 or not right:
            continue
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        if (path == Path(mount) or Path(mount) in path.parents) and len(mount) >= best:        # the longest one, and of two on the same place the last
            best, kind = len(mount), right.split(" ")[0]
    return kind


class Folder:
    def __init__(self, cfg: dict[str, Any], data_dir: Path) -> None:
        self.path = Path(cfg["path"])
        if not self.path.is_dir():
            raise OffsiteError("the folder does not exist inside the container (mount it as a volume first)")
        if file_system(self.path.resolve()) in FLEETING:
            raise OffsiteError("the folder is inside the container itself and disappears with it: give the container a volume or a mounted share for it")
        if self.path.stat().st_dev == data_dir.stat().st_dev:              # also catches a share that is not mounted: then it is a plain folder on this disk
            raise OffsiteError("the folder is on the same disk as the data of Netlens, or the share is not mounted: a copy there is lost together with the original")

    def put(self, src: Path, name: str) -> None:
        part = self.path / (name + ".part")
        try:
            with open(src, "rb") as f, open(part, "wb") as out:
                shutil.copyfileobj(f, out, 1024 * 1024)
                out.flush()
                os.fsync(out.fileno())
            os.replace(part, self.path / name)
        except OSError as exc:
            part.unlink(missing_ok=True)
            raise OffsiteError(f"the folder cannot be written: {exc.strerror or type(exc).__name__}") from None

    def get(self, name: str, dest: Path) -> None:
        try:
            shutil.copyfile(self.path / name, dest)
        except OSError as exc:
            raise OffsiteError(f"the copy cannot be read: {exc.strerror or type(exc).__name__}") from None

    def names(self) -> dict[str, int]:
        try:
            return {p.name: p.stat().st_size for p in self.path.iterdir() if p.is_file()}
        except OSError as exc:
            raise OffsiteError(f"the folder cannot be read: {exc.strerror or type(exc).__name__}") from None

    def remove(self, name: str) -> None:
        try:
            (self.path / name).unlink(missing_ok=True)
        except OSError as exc:
            raise OffsiteError(f"an old copy cannot be removed: {exc.strerror or type(exc).__name__}") from None


# ----------------------------------------------------------------------------- SFTP
class Sftp:
    """The host key is pinned: the first connection remembers it, another one is refused until an administrator clears it."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.seen = ""
        self.moved = 0.0

    async def _with(self, work) -> Any:
        cfg, outer = self.cfg, self

        class Client(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key) -> bool:
                outer.seen = key.get_fingerprint("sha256")
                return not cfg["fingerprint"] or outer.seen == cfg["fingerprint"]

        try:
            keys = [asyncssh.import_private_key(cfg["private_key"])] if cfg["private_key"] else None
        except (asyncssh.Error, ValueError):
            raise OffsiteError("the private key cannot be read (paste it whole, without a passphrase)") from None
        try:
            async with asyncssh.connect(cfg["host"], port=cfg["port"], username=cfg["username"], password=cfg["password"] or None, client_keys=keys, client_factory=Client,
                                        known_hosts=(), agent_path=None, config=None, login_timeout=20, connect_timeout=20, keepalive_interval=15) as conn:
                async with conn.start_sftp_client() as sftp:
                    return await work(sftp)
        except asyncssh.HostKeyNotVerifiable:
            raise OffsiteError(f"the server shows another host key than before ({self.seen}); if that is right, clear the remembered key in the settings") from None
        except asyncssh.PermissionDenied:
            raise OffsiteError("the server refused the login") from None
        except asyncssh.SFTPNoSuchFile:
            raise OffsiteError("the folder does not exist on the server") from None
        except asyncssh.SFTPPermissionDenied:
            raise OffsiteError("the login may not read or write the folder on the server") from None
        except (asyncssh.SFTPError, asyncssh.Error) as exc:
            raise OffsiteError(f"the server answered with an error ({type(exc).__name__})") from None
        except (OSError, TimeoutError) as exc:
            raise OffsiteError(f"the server cannot be reached ({getattr(exc, 'strerror', None) or type(exc).__name__})") from None

    def _run(self, work) -> Any:
        return asyncio.run(self._watched(work))                           # called from a worker thread, which has no loop of its own

    async def _watched(self, work) -> Any:
        """Give up when nothing moves for a while: a server that accepts the login and then hangs must not hold the task for ever."""
        self.moved = time.monotonic()
        job = asyncio.ensure_future(self._with(work))
        while True:
            done, _ = await asyncio.wait({job}, timeout=min(5.0, STALLED_S / 4))
            if done:
                return job.result()
            if time.monotonic() - self.moved > STALLED_S:
                job.cancel()
                await asyncio.wait({job}, timeout=5)
                raise OffsiteError("the server stopped answering")

    def _moving(self, *_: Any) -> None:
        self.moved = time.monotonic()

    def _at(self, name: str) -> str:
        return f"{self.cfg['path'].rstrip('/') or '.'}/{name}" if self.cfg["path"] != "/" else f"/{name}"

    def put(self, src: Path, name: str) -> None:
        async def work(sftp):
            part = self._at(name + ".part")
            await sftp.put(str(src), part, progress_handler=self._moving)
            if await sftp.exists(self._at(name)):
                await sftp.remove(self._at(name))
            await sftp.rename(part, self._at(name))
        self._run(work)

    def get(self, name: str, dest: Path) -> None:
        self._run(lambda sftp: sftp.get(self._at(name), str(dest), progress_handler=self._moving))

    def names(self) -> dict[str, int]:
        async def work(sftp):
            return {str(e.filename): int(e.attrs.size or 0) for e in await sftp.readdir(self.cfg["path"] or ".")}
        return self._run(work)

    def remove(self, name: str) -> None:
        self._run(lambda sftp: sftp.remove(self._at(name)))


# ----------------------------------------------------------------------------- S3
def _hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign(method: str, host: str, path: str, query: dict[str, str], payload_hash: str, region: str, key_id: str, secret: str, now: dt.datetime) -> dict[str, str]:
    """The headers of an AWS Signature Version 4 request. `path` is already percent-encoded."""
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": stamp}
    names = ";".join(sorted(headers))
    canonical = "\n".join([method, path, canonical_query(query), *(f"{k}:{headers[k]}" for k in sorted(headers)), "", names, payload_hash])
    scope = f"{day}/{region}/s3/aws4_request"
    key = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, "\n".join(["AWS4-HMAC-SHA256", stamp, scope, _hex(canonical.encode())]).encode(), hashlib.sha256).hexdigest()
    return {**headers, "authorization": f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={names}, Signature={signature}"}


def canonical_query(query: dict[str, str]) -> str:
    return "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in sorted(query.items()))


_S3_WORDS = {
    "SignatureDoesNotMatch": "the secret key is not right",
    "InvalidAccessKeyId": "the key id is not known",
    "AccessDenied": "the key may not do this in the bucket (it needs to list, read, write and delete files)",
    "NoSuchBucket": "the bucket does not exist",
    "NoSuchKey": "the copy is not in the bucket any more",
    "AuthorizationHeaderMalformed": "the region is not right",
    "RequestTimeTooSkewed": "the clock of this server is wrong",
}


class S3:
    def __init__(self, cfg: dict[str, Any], extra_ca: str = "") -> None:
        self.cfg = cfg
        parts = urllib.parse.urlsplit(cfg["endpoint"])
        self.tls, self.host = parts.scheme == "https", parts.netloc
        self.context = ssl.create_default_context() if self.tls else None
        if self.context is not None and extra_ca:                          # the certificate authorities added under Settings → Integrations count here too
            self.context.load_verify_locations(cadata=extra_ca)

    def _ask(self, method: str, name: str = "", query: dict[str, str] | None = None, body: Path | None = None, dest: Path | None = None) -> bytes:
        try:
            safenet.check_url(self.cfg["endpoint"], what="the address of the storage service")
        except safenet.BlockedAddress as exc:
            raise OffsiteError(str(exc)) from None
        path = urllib.parse.quote("/" + "/".join(p for p in (self.cfg["bucket"], (self.cfg["prefix"] + name) if name else "") if p), safe="/-_.~")
        digest, size = _hex(b""), 0
        if body is not None:
            with open(body, "rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            size = body.stat().st_size
        headers = sign(method, self.host, path, query or {}, digest, self.cfg["region"], self.cfg["key_id"], self.cfg["secret"], dt.datetime.now(dt.UTC))
        headers["user-agent"] = "Netlens"
        if body is not None:
            headers["content-length"] = str(size)
        conn = (http.client.HTTPSConnection(self.host, timeout=TIMEOUT_S, context=self.context) if self.tls else http.client.HTTPConnection(self.host, timeout=TIMEOUT_S))
        try:
            with (open(body, "rb") if body is not None else open(os.devnull, "rb")) as f:
                conn.request(method, path + ("?" + canonical_query(query) if query else ""), body=f if body is not None else None, headers=headers)
                resp = conn.getresponse()
            if resp.status // 100 != 2:
                raise OffsiteError(self._why(resp.status, resp.read(20_000)))
            if dest is not None:
                with open(dest, "wb") as out:
                    shutil.copyfileobj(resp, out, 1024 * 1024)
                if resp.length:                                                 # the connection ended before everything came
                    raise OffsiteError("the copy did not come back whole")
                return b""
            return resp.read(safexml.MAX_BYTES)
        except ssl.SSLCertVerificationError:
            raise OffsiteError("the certificate of the storage service is not accepted") from None
        except (OSError, http.client.HTTPException) as exc:
            raise OffsiteError(f"the storage service cannot be reached ({getattr(exc, 'strerror', None) or type(exc).__name__})") from None
        finally:
            conn.close()

    @staticmethod
    def _why(status: int, body: bytes) -> str:
        code = ""
        try:
            code = next((e.text or "" for e in safexml.fromstring(body).iter() if e.tag.rsplit("}", 1)[-1] == "Code"), "")
        except (safexml.UnsafeXml, SyntaxError):
            pass
        code = re.sub(r"[^A-Za-z0-9]", "", code)[:60]
        if status // 100 == 3:
            return "the storage service sends the request to another address: check the address and the region"
        return _S3_WORDS.get(code) or f"the storage service answered with an error (HTTP {status}{', ' + code if code else ''})"

    def put(self, src: Path, name: str) -> None:
        self._ask("PUT", name, body=src)

    def get(self, name: str, dest: Path) -> None:
        self._ask("GET", name, dest=dest)

    def names(self) -> dict[str, int]:
        out: dict[str, int] = {}
        token = ""
        for _ in range(50):
            query = {"list-type": "2", "prefix": self.cfg["prefix"], "max-keys": "1000"}
            if token:
                query["continuation-token"] = token
            try:
                root = safexml.fromstring(self._ask("GET", query=query))
            except (safexml.UnsafeXml, SyntaxError):
                raise OffsiteError("the answer of the storage service is not what an S3-compatible service sends; check the address") from None
            token = ""
            for e in root:
                tag = e.tag.rsplit("}", 1)[-1]
                if tag == "NextContinuationToken":
                    token = e.text or ""
                if tag == "Contents":
                    item = {c.tag.rsplit("}", 1)[-1]: c.text or "" for c in e}
                    out[item.get("Key", "")[len(self.cfg["prefix"]):]] = int(item.get("Size") or 0)
            if not token:
                break
        return out

    def remove(self, name: str) -> None:
        self._ask("DELETE", name)


# ----------------------------------------------------------------------------- the settings
def config(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        doc = json.loads(get_setting(conn, KEY) or "{}")
    except ValueError:
        doc = {}
    doc = doc if isinstance(doc, dict) else {}
    kind = doc.get("kind") if doc.get("kind") in KINDS else "s3"
    out: dict[str, Any] = {"enabled": bool(doc.get("enabled")), "kind": kind, "keep": doc.get("keep") if isinstance(doc.get("keep"), int) else DEFAULT_KEEP, "passphrase": str(doc.get("passphrase") or "")}
    for k, fields in FIELDS.items():
        have = doc.get(k) if isinstance(doc.get(k), dict) else {}
        out[k] = {f: have.get(f, default) for f, default in fields.items()}
    return out


def public(conn: sqlite3.Connection) -> dict[str, Any]:
    cfg = config(conn)
    return {
        "enabled": cfg["enabled"], "kind": cfg["kind"], "keep": cfg["keep"], "kinds": KINDS, "passphrase_set": bool(cfg["passphrase"]), "min_passphrase": sealed.MIN_PASSPHRASE,
        **{k: {f: v for f, v in cfg[k].items() if f not in SECRETS[k]} | {f + "_set": bool(cfg[k][f]) for f in SECRETS[k]} for k in KINDS},
        "status": status(conn), "schedule_on": bs.get_schedule(conn)["enabled"],
    }


def _text(value: Any, what: str, limit: int = 300) -> str:
    text = str(value or "").strip()
    if len(text) > limit or re.search(r"[\x00-\x1f]", text):
        raise OffsiteError(f"{what} is not valid")
    return text


def _check(kind: str, c: dict[str, Any], data_dir: Path) -> None:
    """Clean the settings of one kind in place; OffsiteError when something is missing or wrong."""
    if kind == "s3":
        from app.heartbeat import HeartbeatError, clean_url

        try:                                                       # the same rules as any address Netlens calls: https, or http on the own network, and never the metadata service
            url = clean_url(c["endpoint"] if "://" in c["endpoint"] else "https://" + c["endpoint"])
        except HeartbeatError as exc:
            raise OffsiteError(f"the address of the storage service: {exc}") from None
        parts = urllib.parse.urlsplit(url)
        if parts.path.strip("/") or parts.query:
            raise OffsiteError("give the address of the service only, without the bucket or a path (for example https://s3.eu-central-003.backblazeb2.com)")
        c["endpoint"] = f"{parts.scheme}://{parts.netloc}"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,62}", c["bucket"]):
            raise OffsiteError("the name of the bucket is missing or not valid")
        c["prefix"] = c["prefix"].strip("/")
        if c["prefix"]:
            if not re.fullmatch(r"[A-Za-z0-9._/ -]{1,200}", c["prefix"]) or ".." in c["prefix"]:
                raise OffsiteError("the folder in the bucket may only hold letters, digits, dots, dashes and slashes")
            c["prefix"] += "/"
        if not c["region"]:
            found = re.match(r"^s3[.-]([a-z0-9-]+)\.(backblazeb2|amazonaws)\.com$", parts.hostname or "")
            c["region"] = found.group(1) if found else "auto" if (parts.hostname or "").endswith(".r2.cloudflarestorage.com") else "us-east-1"
        if not re.fullmatch(r"[a-z0-9-]{1,40}", c["region"]):
            raise OffsiteError("the region is not valid")
        if not c["key_id"] or not c["secret"]:
            raise OffsiteError("enter the key id and the secret key")
    elif kind == "sftp":
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", c["host"]):
            raise OffsiteError("the address of the server is missing or not valid")
        try:
            safenet.check_host(c["host"])
        except safenet.BlockedAddress as exc:
            raise OffsiteError(f"the address of the server is refused: {exc}") from None
        if not isinstance(c["port"], int) or isinstance(c["port"], bool) or not 1 <= c["port"] <= 65535:
            raise OffsiteError("the port is between 1 and 65535")
        if not c["username"]:
            raise OffsiteError("enter the user name")
        if not c["password"] and not c["private_key"]:
            raise OffsiteError("enter a password or a private key")
        if c["private_key"]:
            try:
                asyncssh.import_private_key(c["private_key"])
            except (asyncssh.Error, ValueError):
                raise OffsiteError("the private key cannot be read (paste it whole, without a passphrase)") from None
        if ".." in c["path"].split("/"):
            raise OffsiteError("the folder on the server is not valid")
    else:
        path = Path(c["path"])
        if not path.is_absolute() or ".." in path.parts:
            raise OffsiteError("enter the full path of the folder, for example /offsite")
        if path.resolve() == data_dir.resolve() or data_dir.resolve() in path.resolve().parents:
            raise OffsiteError("the folder is inside the data folder of Netlens: a copy there is lost together with the original")
        c["path"] = str(path)


def merged(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    """The stored settings with `data` over them. A secret that is left out (or None) keeps its value; so does one that is empty, unless its login was changed."""
    cfg = config(conn)
    if data.get("kind") is not None:
        if data["kind"] not in KINDS:
            raise OffsiteError("choose where the copies go")
        cfg["kind"] = data["kind"]
    if data.get("keep") is not None:
        if not isinstance(data["keep"], int) or isinstance(data["keep"], bool) or not 1 <= data["keep"] <= 365:
            raise OffsiteError("keep between 1 and 365 copies")
        cfg["keep"] = data["keep"]
    if data.get("passphrase"):
        if len(str(data["passphrase"])) < sealed.MIN_PASSPHRASE:
            raise OffsiteError(f"the passphrase needs at least {sealed.MIN_PASSPHRASE} characters")
        cfg["passphrase"] = str(data["passphrase"])
    for kind in KINDS:
        new = data.get(kind)
        if not isinstance(new, dict):
            continue
        cur = cfg[kind]
        before = dict(cur)
        for f, default in FIELDS[kind].items():
            if new.get(f) is None or (f in SECRETS[kind] and new[f] == ""):
                continue
            cur[f] = new[f] if isinstance(default, int) else str(new[f]).strip() + "\n" if f == "private_key" else _text(new[f], f.replace("_", " "))
        # a stored secret is only ever sent to the place it was entered for: another address needs it again
        where = {"s3": ("endpoint",), "sftp": ("host", "port")}.get(kind, ())
        if any(before[w] and before[w] != cur[w] and not (w == "endpoint" and before[w].split("://")[-1] == cur[w].split("://")[-1].rstrip("/")) for w in where):
            for f in SECRETS[kind]:
                if not new.get(f):
                    cur[f] = ""
            if kind == "sftp":
                cur["fingerprint"] = ""
        if kind == "sftp" and new.get("password") and not new.get("private_key"):
            cur["private_key"] = ""
        elif kind == "sftp" and new.get("private_key"):
            cur["password"] = ""
    if data.get("enabled") is not None:
        cfg["enabled"] = bool(data["enabled"])
    return cfg


def save(conn: sqlite3.Connection, data: dict[str, Any], data_dir: Path) -> dict[str, Any]:
    before, cfg = config(conn), merged(conn, data)
    if cfg["enabled"]:
        _check(cfg["kind"], cfg[cfg["kind"]], data_dir)
        if not cfg["passphrase"]:
            raise OffsiteError("choose a passphrase: the copies are encrypted with it")
        if not bs.get_schedule(conn)["enabled"]:
            raise OffsiteError("switch scheduled backups on first (Settings → Backup): this copies them")
    set_setting(conn, KEY, json.dumps(cfg))
    if any(before[k] != cfg[k] for k in ("kind", "passphrase", cfg["kind"])):          # another place or passphrase: the newest backup goes there too, and old results say nothing
        set_setting(conn, STATUS, "{}")
    return cfg


def status(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        doc = json.loads(get_setting(conn, STATUS) or "{}")
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def target(conn: sqlite3.Connection, cfg: dict[str, Any], data_dir: Path) -> Target:
    if cfg["kind"] == "folder":
        return Folder(cfg["folder"], data_dir)
    if cfg["kind"] == "sftp":
        return Sftp(cfg["sftp"])
    from app.api.plugins import CA_KEY

    return S3(cfg["s3"], get_setting(conn, CA_KEY) or "")


# ----------------------------------------------------------------------------- copying
def _mine(conn: sqlite3.Connection) -> str:
    from app import licence

    return hashlib.sha256(("netlens-offsite:" + licence.installation_id(conn)).encode()).hexdigest()[:8]


def remote_name(conn: sqlite3.Connection, local: str) -> str:
    return f"netlens-{_mine(conn)}-{local[len('netlens-'):-len('.db')]}{sealed.SUFFIX}"


def own_copies(conn: sqlite3.Connection, names: dict[str, int]) -> list[str]:
    """The copies of this installation, newest first."""
    rx = re.compile(rf"^netlens-{_mine(conn)}-\d{{8}}-\d{{6}}{re.escape(sealed.SUFFIX)}$")
    return sorted((n for n in names if rx.match(n)), reverse=True)


def facts(conn: sqlite3.Connection) -> dict[str, Any]:
    """What goes into the sealed file besides the backup: the key of the stored passwords, when it is a file here. (One that comes from outside is kept outside.)"""
    from app import vault
    from app.version import VERSION

    source = vault.key_source(conn)
    return {"version": VERSION, "made": dt.datetime.now(dt.UTC).strftime(STAMP), "key_source": source, "key": vault.encode_key(vault._key(conn)) if source == "file" else None}


def try_target(conn: sqlite3.Connection, cfg: dict[str, Any], data_dir: Path) -> str:
    """Write, list, read back and remove a small file. Returns the host key fingerprint of an SFTP server ("" otherwise)."""
    _check(cfg["kind"], cfg[cfg["kind"]], data_dir)
    t = target(conn, cfg, data_dir)
    name, text = f"netlens-test-{os.urandom(4).hex()}.txt", os.urandom(64)
    with tempfile.TemporaryDirectory() as tmp:
        src, back = Path(tmp) / "a", Path(tmp) / "b"
        src.write_bytes(text)
        t.put(src, name)
        try:
            if t.names().get(name) != len(text):
                raise OffsiteError("the test file was written but is not in the list")
            t.get(name, back)
            if back.read_bytes() != text:
                raise OffsiteError("the test file did not come back the way it was written")
        finally:
            t.remove(name)
    return getattr(t, "seen", "")


_copying = threading.Lock()


def copy_now(conn: sqlite3.Connection, db_path: "str | os.PathLike", now: dt.datetime | None = None) -> dict[str, Any]:
    """One copy at a time: the button and the background task may want to at the same moment."""
    with _copying:
        return _copy(conn, db_path, now)


def _copy(conn: sqlite3.Connection, db_path: "str | os.PathLike", now: dt.datetime | None = None) -> dict[str, Any]:
    """Seal the newest scheduled backup and store it; then remove the oldest copies over the limit. Remembers the outcome; the first failure in a row is an event."""
    now = now or dt.datetime.now(dt.UTC)
    cfg, before = config(conn), status(conn)
    data_dir = Path(db_path).resolve().parent
    result: dict[str, Any] = {"at": now.strftime(STAMP), "ok": True, "error": None, "warning": None, "name": before.get("name"), "size": before.get("size"), "last_ok": before.get("last_ok"),
                              "copies": before.get("copies"), "source": None}
    work = bs.backup_dir(db_path) / f".offsite-{os.getpid()}{sealed.SUFFIX}"
    try:
        newest = next(iter(bs.list_backups(db_path)), None)
        if newest is None:
            raise OffsiteError("there is no scheduled backup yet")
        result["source"] = newest["name"]
        if shutil.disk_usage(data_dir).free < newest["size"] + 200 * 1024 * 1024:
            raise OffsiteError("there is not enough free disk space to prepare the copy")
        t = target(conn, cfg, data_dir)
        name = remote_name(conn, newest["name"])
        sealed.seal(bs.backup_dir(db_path) / newest["name"], work, cfg["passphrase"], facts(conn))
        size = work.stat().st_size
        t.put(work, name)
        names = t.names()
        if names.get(name) != size:
            raise OffsiteError("the copy did not arrive whole")
        result.update(name=name, size=size, last_ok=result["at"])
        if cfg["kind"] == "sftp" and not cfg["sftp"]["fingerprint"]:
            remember_host_key(conn, cfg, getattr(t, "seen", ""))
        copies = own_copies(conn, names)
        try:
            for old in copies[cfg["keep"]:]:
                t.remove(old)
            result["copies"] = min(len(copies), cfg["keep"])
        except OffsiteError as exc:                                        # a bucket that keeps files for a set time on purpose: the copy itself is fine
            result.update(copies=len(copies), warning=f"old copies could not be removed: {exc}")
    except (OffsiteError, sealed.SealError) as exc:
        result.update(ok=False, error=str(exc)[:300])
    except Exception as exc:  # noqa: BLE001 - whatever it is, it is a failed copy; the details are for the log
        log.exception("the off-site copy failed")
        result.update(ok=False, error=f"unexpected error ({type(exc).__name__}); the system log has the details")
    finally:
        work.unlink(missing_ok=True)
    if config(conn) != cfg and not (cfg["kind"] == "sftp" and config(conn)["sftp"]["fingerprint"]):
        return result                                                      # the settings were changed meanwhile: this says nothing about the new ones
    set_setting(conn, STATUS, json.dumps(result))
    if not result["ok"] and before.get("ok") is not False:
        add_event(conn, "backup_copy_failed", result["error"])
    return result


def remember_host_key(conn: sqlite3.Connection, cfg: dict[str, Any], fingerprint: str) -> None:
    now = config(conn)
    if fingerprint and now["sftp"]["host"] == cfg["sftp"]["host"] and now["sftp"]["port"] == cfg["sftp"]["port"] and not now["sftp"]["fingerprint"]:
        now["sftp"]["fingerprint"] = fingerprint
        set_setting(conn, KEY, json.dumps(now))


def is_due(conn: sqlite3.Connection, db_path: "str | os.PathLike", now: dt.datetime | None = None) -> bool:
    if not config(conn)["enabled"]:
        return False
    newest = next(iter(bs.list_backups(db_path)), None)
    if newest is None:
        return False
    st = status(conn)
    if st.get("source") != newest["name"]:
        return True
    if st.get("ok"):
        return False
    return ((now or dt.datetime.now(dt.UTC)) - parse_stamp(st["at"])).total_seconds() >= RETRY_S


def attention(conn: sqlite3.Connection, now: dt.datetime | None = None) -> list[dict[str, str]]:
    cfg, st = config(conn), status(conn)
    if not cfg["enabled"]:
        return []
    if st.get("ok") is False:
        return [{"level": "bad", "text": f"The off-site copy of the backup failed: {st['error']}", "href": "#/settings/offsite"}]
    if st.get("last_ok"):
        age = ((now or dt.datetime.now(dt.UTC)) - parse_stamp(st["last_ok"])).total_seconds()
        if age > max(2 * 86400, 2 * 3600 * bs.get_schedule(conn)["every_hours"]):
            return [{"level": "warn", "text": f"The newest off-site copy of the backup is {int(age // 86400)} days old", "href": "#/settings/offsite"}]
    return []


# ----------------------------------------------------------------------------- the task: copies, and the weekly test of a restore
async def loop(db_path: str, *, every: float = 60.0) -> None:
    from app import restoretest

    def copy_step() -> dict[str, Any] | None:
        with opened(db_path) as conn:
            if not is_due(conn, db_path):
                return None
            with _copying:                                  # looked again once it is our turn: the button may just have made this copy
                return _copy(conn, db_path) if is_due(conn, db_path) else None

    def test_step() -> dict[str, Any] | None:
        with opened(db_path) as conn:
            return restoretest.run(conn, db_path) if restoretest.is_due(conn, db_path) else None

    while True:
        await asyncio.sleep(every)
        for step in (copy_step, test_step):
            try:
                outcome = await asyncio.to_thread(step)
                if outcome is not None and not outcome["ok"]:
                    from app.notify.channels import notify_soon

                    notify_soon(db_path)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("the copy or the test of a backup failed")
