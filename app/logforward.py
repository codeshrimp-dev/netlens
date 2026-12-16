"""Pass device syslog on: every syslog line Netlens receives can also go to one or more other syslog servers (rsyslog, syslog-ng, Graylog,
a SIEM), so devices only need one destination and the central log server still gets everything.

This is separate from log forwarding (app/siem.py, a paid feature), which sends Netlens' own events and audit log. Here the devices' own
lines are passed on as they came: the original text, unchanged. Optionally the sender's address is added as RFC 5424 structured data
(`[origin ip="..."]`), because the receiving server otherwise sees Netlens as the sender; a line in the older RFC 3164 format is then
rewritten as RFC 5424 to carry it.

Lines wait in a queue in the log store's file (`outbox` in logs.db), so a receiving server that is down or a restart of Netlens only
delays them; a queue that grows beyond QUEUE_MAX (the server is gone for days) loses its oldest lines, which are counted. Each destination
has a filter: the lowest severity, and whether only lines from known devices go.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from app import logstore, safenet
from app.stamps import STAMP

log = logging.getLogger(__name__)

KEY = "logs.forward"
MAX_DESTINATIONS = 5
QUEUE_MAX = 100_000
BATCH = 500
PROTOCOLS = ("udp", "tcp", "tls")
SEVERITIES = logstore.SEVERITIES
DEFAULT = {"name": "", "enabled": True, "host": "", "port": 514, "protocol": "udp", "verify": True, "ca": "", "min_severity": "debug", "known_only": False, "origin": False}
_HOST = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


class ForwardError(ValueError):
    pass


# ------------------------------------------------------------------------------------------------ the destinations
def clean(data: Any, own_ports: set[int] | None = None) -> list[dict]:
    if not isinstance(data, list):
        raise ForwardError("the destinations must be a list")
    if len(data) > MAX_DESTINATIONS:
        raise ForwardError(f"at most {MAX_DESTINATIONS} syslog servers")
    out = []
    for item in data:
        if not isinstance(item, dict):
            raise ForwardError("each destination is an object")
        d = {**DEFAULT, **{k: item[k] for k in DEFAULT if k in item}}
        d["id"] = str(item.get("id") or uuid.uuid4().hex[:12])[:32]
        d["name"] = str(d["name"] or "").strip()[:60]
        host = str(d["host"] or "").strip().strip("[]")
        if not _HOST.match(host):
            raise ForwardError("enter the address of the syslog server (a name or an IP address)")
        try:
            safenet.check_host(host, resolve=False)
        except safenet.BlockedAddress as exc:
            raise ForwardError(f"{host}: {exc}") from None
        port = d["port"]
        if isinstance(port, str) and port.isdigit():
            port = int(port)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ForwardError("the port is a number from 1 to 65535")
        if d["protocol"] not in PROTOCOLS:
            raise ForwardError("the protocol is udp, tcp or tls")
        if d["min_severity"] not in SEVERITIES:
            raise ForwardError("the lowest severity must be one of " + ", ".join(SEVERITIES))
        if host.lower() in _LOCAL and own_ports and port in own_ports:
            raise ForwardError("that is Netlens itself: the lines would go round in a circle")
        ca = str(d["ca"] or "").strip()
        if ca:
            if d["protocol"] != "tls":
                ca = ""
            else:
                try:
                    ssl.create_default_context(cadata=ca)
                except (ssl.SSLError, ValueError):
                    raise ForwardError("the CA certificate is not a PEM certificate") from None
        d.update(host=host, port=port, ca=ca[:20000], enabled=bool(d["enabled"]), verify=bool(d["verify"]), known_only=bool(d["known_only"]), origin=bool(d["origin"]))
        out.append(d)
    return out


def get(conn) -> list[dict]:
    from app.db import get_setting

    try:
        return clean(json.loads(get_setting(conn, KEY) or "[]"))
    except (ValueError, ForwardError):
        return []


def save(conn, data: Any, own_ports: set[int] | None = None) -> list[dict]:
    from app.db import set_setting

    dests = clean(data, own_ports)
    before = {d["id"] for d in get(conn)}
    set_setting(conn, KEY, json.dumps(dests))
    gone = before - {d["id"] for d in dests}
    store = logstore.for_conn(conn)
    if store is not None:
        for dest_id in gone:                                  # a removed destination takes its queue with it
            store.outbox_drop(dest_id)
    return dests


# ------------------------------------------------------------------------------------------------ what is sent
_PRI = re.compile(rb"^<(\d{1,3})>")


def prepare(raw: bytes, sender: str, origin: bool, parsed: dict | None = None) -> bytes:
    """The line as it is passed on: the original, or with the sender's address added as [origin ip="..."] (RFC 5424)."""
    raw = raw.rstrip(b"\r\n\x00")
    if not origin:
        return raw
    try:
        ipaddress.ip_address(sender)
    except ValueError:
        return raw
    sd = f'[origin ip="{sender}"]'.encode()
    m = _PRI.match(raw)
    if not m:
        return raw
    rest = raw[m.end():]
    if rest.startswith(b"1 "):                                # RFC 5424: VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG
        parts = rest.split(b" ", 6)
        if len(parts) == 7:
            if b'[origin ' in parts[6][:200]:
                return raw
            tail = parts[6]
            tail = sd + tail[1:] if tail.startswith(b"-") else sd + tail
            return m.group(0) + b" ".join(parts[:6]) + b" " + tail
        return raw
    p = parsed or {}
    host = (p.get("host") or "-").encode("utf-8", "replace")
    app = (p.get("app") or "-").encode("utf-8", "replace")
    body = (p.get("full") or rest.decode("utf-8", "replace")).encode("utf-8", "replace")
    return m.group(0) + b"1 - " + host + b" " + app + b" - - " + sd + b" " + body


def wanted(dest: dict, severity: int, device_id: int | None) -> bool:
    return dest["enabled"] and severity <= SEVERITIES.index(dest["min_severity"]) and (device_id is not None or not dest["known_only"])


# ------------------------------------------------------------------------------------------------ sending
class Sender:
    """One destination's connection; TCP and TLS stay open between batches."""

    def __init__(self, dest: dict, timeout: float = 8.0) -> None:
        self.dest, self.timeout, self.sock = dest, timeout, None

    def _context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cadata=self.dest["ca"]) if self.dest["ca"] else ssl.create_default_context()
        if not self.dest["verify"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def send(self, lines: list[bytes]) -> None:
        d = self.dest
        try:
            safenet.check_host(d["host"])
            if d["protocol"] == "udp":
                family = socket.AF_INET6 if ":" in d["host"] else socket.AF_INET
                with socket.socket(family, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.timeout)
                    for line in lines:
                        s.sendto(line, (d["host"], d["port"]))
                return
            if self.sock is None:
                sock = socket.create_connection((d["host"], d["port"]), timeout=self.timeout)
                self.sock = self._context().wrap_socket(sock, server_hostname=d["host"]) if d["protocol"] == "tls" else sock
            self.sock.sendall(b"".join(str(len(x)).encode() + b" " + x for x in lines))      # octet counting (RFC 6587): a line may hold a newline
        except (OSError, ssl.SSLError, safenet.BlockedAddress) as exc:
            self.close()
            raise ForwardError(f"cannot send to {d['host']}:{d['port']} ({d['protocol']}): {exc}") from None

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


class Forwarder:
    """Empties the queues: per destination, the oldest lines first, in batches; a failure waits longer each time (up to a minute)."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.dests: list[dict] = []
        self.senders: dict[str, Sender] = {}
        self.state: dict[str, dict] = {}
        self._task = None

    def refresh(self, conn=None) -> None:
        from app.db import opened

        if conn is None:
            with opened(self.db_path) as c:
                self.dests = get(c)
        else:
            self.dests = get(conn)
        ids = {d["id"] for d in self.dests}
        for dest_id in list(self.senders):
            if dest_id not in ids or self.senders[dest_id].dest != next(d for d in self.dests if d["id"] == dest_id):
                self.senders.pop(dest_id).close()

    def _sender(self, dest: dict) -> Sender:
        s = self.senders.get(dest["id"])
        if s is None:
            s = self.senders[dest["id"]] = Sender(dest)
        return s

    def run_once(self, now: float | None = None) -> int:
        """Send what waits, for every destination that is due. Returns how many lines went out."""
        now = now or time.monotonic()
        store = logstore.for_path(self.db_path)
        if not store.exists():
            return 0
        sent = 0
        for d in self.dests:
            st = self.state.setdefault(d["id"], {"sent": 0, "dropped": 0, "ok": None, "error": None, "last": None, "wait": 0.0, "next": 0.0})
            if not d["enabled"] or now < st["next"]:
                continue
            st["dropped"] += store.outbox_trim(d["id"], QUEUE_MAX)
            while True:
                batch = store.outbox_take(d["id"], BATCH)
                if not batch:
                    break
                try:
                    self._sender(d).send([x for _, x in batch])
                except ForwardError as exc:
                    st.update(ok=False, error=str(exc), wait=min(60.0, max(2.0, st["wait"] * 2)))
                    st["next"] = now + st["wait"]
                    break
                store.outbox_ack(d["id"], batch[-1][0])
                sent += len(batch)
                st.update(ok=True, error=None, wait=0.0, last=datetime.now(UTC).strftime(STAMP))
                st["sent"] += len(batch)
                if len(batch) < BATCH:
                    break
        return sent

    async def loop(self) -> None:
        while True:
            await asyncio.sleep(1.0)
            if not self.dests:
                continue
            try:
                await asyncio.to_thread(self.run_once)
            except Exception:  # noqa: BLE001 - keep passing lines on
                log.exception("device log forwarding failed")

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self.loop())

    def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            self._task = None
        for s in self.senders.values():
            s.close()
        self.senders.clear()

    def status(self) -> list[dict]:
        store = logstore.for_path(self.db_path)
        out = []
        for d in self.dests:
            st = self.state.get(d["id"], {})
            out.append({"id": d["id"], "queued": store.outbox_count(d["id"]) if store.exists() else 0, "sent": st.get("sent", 0), "dropped": st.get("dropped", 0),
                        "ok": st.get("ok"), "error": st.get("error"), "last": st.get("last")})
        return out


def test_line(dest: dict) -> None:
    """Send one line to a destination now (Settings: Send a test line)."""
    stamp = datetime.now(UTC).strftime(STAMP)
    host = (socket.gethostname().split(".")[0] or "netlens")[:60]
    line = f"<14>1 {stamp} {host} netlens - TEST - Netlens test line: device syslog forwarding to {dest['host']} works".encode()
    s = Sender(dest)
    try:
        s.send([line])
    finally:
        s.close()
