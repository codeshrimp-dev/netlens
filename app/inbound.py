"""Messages that devices send on their own: SNMP traps and syslog.

A switch that loses a link, a UPS that goes on battery or a router that logs an error does not wait to be asked. Netlens can listen for those messages
and turn them into events on the device they came from, so they show up on the device page, in the alert channels and in the log forwarding.

    SNMP traps   v1 and v2c over UDP (v2c informs are acknowledged); the community must be one of the listed ones. SNMPv3 traps are not supported.
    syslog       RFC 3164 and RFC 5424 over UDP, TCP (RFC 6587: octet counting or one message per line) and TLS (RFC 5425); only messages at or
                 above the chosen severity become events. Every syslog line is also kept in the device logs (app/logstore.py) to be searched.

Each listener is off until switched on in Settings, and they use high ports (1162, 1514, 6514) because the standard ones (162 and 514) need extra
privileges; point the devices at those ports. The sender is matched to a device by its IP address (or the host name in the line). A sender is limited to
60 events a minute, and to its own number of stored lines a minute, so a noisy or spoofed source cannot flood the log. Syslog can be limited to the
senders in a list of addresses and networks: UDP is easy to fake, so that list is the way to keep strangers out.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import ssl
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

from app import logforward, logstore
from app.db import add_event, get_setting, opened, set_setting
from app.hostmetrics import snmp
from app.stamps import STAMP

log = logging.getLogger(__name__)
KEY = "inbound.policy"
RATE_PER_MINUTE = 60
MAX_DETAIL = 400

SEVERITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
DEFAULTS = {
    "traps": {"enabled": False, "port": 1162, "communities": ["public"]},
    "syslog": {"enabled": False, "port": 1514, "tcp_enabled": False, "tcp_port": 1514, "tls_enabled": False, "tls_port": 6514,
               "allowed": [], "min_severity": "warning", "skip": []},
}
MAX_SKIP, MAX_SKIP_LEN = 50, 200
MAX_ALLOWED = 100
MAX_CONNECTIONS, MAX_PER_SENDER, IDLE_SECONDS = 200, 20, 300
BUFFER_MAX = 20000          # lines waiting to be written; beyond this they are counted and dropped (the disk cannot keep up)
FLUSH_SECONDS = 1.0
DEVICE_CACHE_SECONDS = 300

TRAP_V1, TRAP_V2, INFORM = 0xA4, 0xA7, 0xA6
SNMP_TRAP_OID = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
STD = "1.3.6.1.6.3.1.1.5."
KNOWN_TRAPS = {
    STD + "1": ("device_restarted", "restarted (cold start)"),
    STD + "2": ("device_restarted", "restarted (warm start)"),
    STD + "3": ("link_down", "link down"),
    STD + "4": ("link_up", "link up"),
    STD + "5": ("snmp_trap", "SNMP authentication failure (a wrong community was used)"),
    "1.3.6.1.2.1.17.0.1": ("snmp_trap", "spanning tree: new root bridge"),
    "1.3.6.1.2.1.17.0.2": ("snmp_trap", "spanning tree: topology changed"),
    "1.3.6.1.2.1.33.2.1": ("snmp_trap", "UPS is running on battery"),
    "1.3.6.1.2.1.33.2.2": ("snmp_trap", "UPS test completed"),
    "1.3.6.1.2.1.33.2.3": ("snmp_trap", "UPS alarm raised"),
    "1.3.6.1.2.1.33.2.4": ("snmp_trap", "UPS alarm cleared"),
}
V1_GENERIC = {0: STD + "1", 1: STD + "2", 2: STD + "3", 3: STD + "4", 4: STD + "5"}
IF_INDEX, IF_DESCR, IF_NAME = "1.3.6.1.2.1.2.2.1.1.", "1.3.6.1.2.1.2.2.1.2.", "1.3.6.1.2.1.31.1.1.1.1."


class InboundError(ValueError):
    pass


# ----------------------------------------------------------------------------------------------- policy
def _port(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise InboundError(f"{what}: the port must be a number from 1 to 65535")
    return value


def clean_policy(data: dict) -> dict:
    traps, syslog = data.get("traps") or {}, data.get("syslog") or {}
    communities = [str(c).strip() for c in (traps.get("communities") or DEFAULTS["traps"]["communities"]) if str(c).strip()]
    if not communities or len(communities) > 10 or any(len(c) > 64 for c in communities):
        raise InboundError("SNMP traps: give one to ten community names of at most 64 characters")
    severity = str(syslog.get("min_severity") or DEFAULTS["syslog"]["min_severity"]).lower()
    if severity not in SEVERITIES:
        raise InboundError("syslog: the lowest severity must be one of " + ", ".join(SEVERITIES))
    skip = syslog.get("skip") or []
    if isinstance(skip, str):
        skip = skip.splitlines()
    if not isinstance(skip, list):
        raise InboundError("syslog: the messages to leave out must be a list of texts")
    skip = list(dict.fromkeys(" ".join(str(x).split()) for x in skip if str(x).strip() and str(x).strip("* ")))
    if len(skip) > MAX_SKIP or any(len(x) > MAX_SKIP_LEN for x in skip):
        raise InboundError(f"syslog: give at most {MAX_SKIP} texts to leave out, each at most {MAX_SKIP_LEN} characters")
    allowed = syslog.get("allowed") or []
    if isinstance(allowed, str):
        allowed = allowed.replace(",", "\n").splitlines()
    if not isinstance(allowed, list):
        raise InboundError("syslog: the allowed senders must be a list of addresses or networks")
    nets = []
    for item in allowed:
        text = str(item).strip()
        if not text:
            continue
        try:
            nets.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            raise InboundError(f"syslog: {text[:60]} is not an address or a network (like 192.168.1.0/24)") from None
    nets = list(dict.fromkeys(nets))
    if len(nets) > MAX_ALLOWED:
        raise InboundError(f"syslog: give at most {MAX_ALLOWED} allowed senders")
    out = {
        "traps": {"enabled": bool(traps.get("enabled")), "port": _port(traps.get("port", 1162), "SNMP traps"), "communities": communities},
        "syslog": {"enabled": bool(syslog.get("enabled")), "port": _port(syslog.get("port", 1514), "syslog"),
                   "tcp_enabled": bool(syslog.get("tcp_enabled")), "tcp_port": _port(syslog.get("tcp_port", 1514), "syslog over TCP"),
                   "tls_enabled": bool(syslog.get("tls_enabled")), "tls_port": _port(syslog.get("tls_port", 6514), "syslog over TLS"),
                   "allowed": nets, "min_severity": severity, "skip": skip},
    }
    if out["traps"]["enabled"] and out["syslog"]["enabled"] and out["traps"]["port"] == out["syslog"]["port"]:
        raise InboundError("traps and syslog need different ports")
    if out["syslog"]["tcp_enabled"] and out["syslog"]["tls_enabled"] and out["syslog"]["tcp_port"] == out["syslog"]["tls_port"]:
        raise InboundError("syslog over TCP and over TLS need different ports")
    return out


def own_ports(policy: dict) -> set[int]:
    """The ports Netlens listens on for syslog (a destination there would send the lines round in a circle)."""
    sp = policy["syslog"]
    return {sp["port"], sp["tcp_port"], sp["tls_port"]}


def sender_allowed(policy: dict, sender: str) -> bool:
    """True when the list of allowed senders is empty or the address is in it."""
    nets = policy["syslog"]["allowed"]
    if not nets:
        return True
    try:
        ip = ipaddress.ip_address(sender)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in ipaddress.ip_network(n) for n in nets)


def get_policy(conn) -> dict:
    try:
        return clean_policy(json.loads(get_setting(conn, KEY) or "{}"))
    except (ValueError, InboundError):
        return clean_policy({})


def save_policy(conn, data: dict) -> dict:
    policy = clean_policy(data)
    set_setting(conn, KEY, json.dumps(policy))
    conn.commit()
    return policy


# ----------------------------------------------------------------------------------------------- SNMP traps
def _text(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
            if text.isprintable():
                return text
        except UnicodeDecodeError:
            pass
        return value.hex()
    if isinstance(value, tuple):
        return ".".join(str(n) for n in value)
    if value is None or isinstance(value, snmp.NoSuch):
        return ""
    return str(value)


def _dotted(oid: tuple) -> str:
    return ".".join(str(n) for n in oid)


def parse_trap(data: bytes) -> dict:
    """The parts of a v1 trap, v2c trap or v2c inform that Netlens uses. Raises SnmpError for anything else."""
    tag, start, end = snmp._read(data, 0)
    if tag != 0x30:
        raise snmp.SnmpError("this is not an SNMP message")
    pos = start
    _, a, b = snmp._read(data, pos)
    version = snmp._decode_int(data[a:b])
    pos = b
    _, a, b = snmp._read(data, pos)
    community = bytes(data[a:b]).decode("latin-1")
    pos = b
    pdu, ps, pe = snmp._read(data, pos)
    if version not in (0, 1) or pdu not in (TRAP_V1, TRAP_V2, INFORM):
        raise snmp.SnmpError("not a v1 or v2c trap")
    out: dict[str, Any] = {"version": version, "community": community, "pdu": pdu, "request_id": 0, "agent": None, "generic": None, "specific": None, "enterprise": ""}
    pos = ps
    if pdu == TRAP_V1:
        t, a, b = snmp._read(data, pos)
        out["enterprise"] = _dotted(snmp._decode_oid(data[a:b]))
        pos = b
        t, a, b = snmp._read(data, pos)
        out["agent"] = ".".join(str(x) for x in data[a:b]) if b - a == 4 else None
        pos = b
        for key in ("generic", "specific"):
            t, a, b = snmp._read(data, pos)
            out[key] = snmp._decode_int(data[a:b])
            pos = b
        t, a, b = snmp._read(data, pos)                      # time stamp
        pos = b
    else:
        for i in range(3):                                   # request id, error status, error index
            t, a, b = snmp._read(data, pos)
            if i == 0:
                out["request_id"] = snmp._decode_int(data[a:b])
            pos = b
    t, a, b = snmp._read(data, pos)
    out["raw_binds"] = bytes(data[a:b])
    binds, pos = [], a
    while pos < b and len(binds) < 64:
        _, vs, ve = snmp._read(data, pos)
        _, os_, oe = snmp._read(data, vs)
        vtag, vs2, ve2 = snmp._read(data, oe)
        binds.append((snmp._decode_oid(data[os_:oe]), snmp._decode_value(vtag, data[vs2:ve2])))
        pos = ve
    out["binds"] = binds
    return out


def ack_inform(trap: dict) -> bytes:
    """The response a v2c inform wants, so the sender stops repeating it."""
    pdu = snmp._tlv(snmp.RESPONSE, snmp._int(trap["request_id"]) + snmp._int(0) + snmp._int(0) + snmp._tlv(0x30, trap["raw_binds"]))
    return snmp._tlv(0x30, snmp._int(trap["version"]) + snmp._tlv(0x04, trap["community"].encode("latin-1")) + pdu)


def classify_trap(trap: dict) -> tuple[str, str]:
    """(event kind, readable text) of a parsed trap."""
    if trap["pdu"] == TRAP_V1:
        generic = trap["generic"]
        trap_oid = V1_GENERIC.get(generic) or f"{trap['enterprise']}.0.{trap['specific']}"
    else:
        trap_oid = ""
        for oid, value in trap["binds"]:
            if oid == SNMP_TRAP_OID:
                trap_oid = _text(value)
                break
    kind, text = KNOWN_TRAPS.get(trap_oid, ("snmp_trap", f"trap {trap_oid or 'without an identifier'}"))
    interface = ""
    for oid, value in trap["binds"]:
        name = _dotted(oid)
        if name.startswith(IF_NAME) or name.startswith(IF_DESCR):
            interface = _text(value)
            break
        if name.startswith(IF_INDEX) and not interface:
            interface = f"interface {_text(value)}"
    if kind in ("link_down", "link_up") and interface:
        text = f"{text}: {interface}"
    if kind == "snmp_trap" and trap_oid not in KNOWN_TRAPS:
        extra = "; ".join(f"{_dotted(o)} = {_text(v)}" for o, v in trap["binds"] if o != SNMP_TRAP_OID and _dotted(o) != "1.3.6.1.2.1.1.3.0" and _text(v))
        text = f"{text}" + (f" ({extra})" if extra else "")
    return kind, text[:MAX_DETAIL]


# ----------------------------------------------------------------------------------------------- syslog
_PRI = re.compile(r"^<(\d{1,3})>")
_RFC5424 = re.compile(r"^(\d) (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$", re.S)
_RFC3164 = re.compile(r"^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) (?:([^\s:\[]+)(?:\[\d+\])?: ?)?(.*)$", re.S)


def parse_syslog(raw: bytes) -> dict | None:
    text = raw.decode("utf-8", "replace").strip("\x00\r\n ")
    m = _PRI.match(text)
    if not m or int(m.group(1)) > 191:
        return None
    pri = int(m.group(1))
    rest = text[m.end():]
    host = app = stamp = msgid = sd = ""
    body = rest
    m5 = _RFC5424.match(rest)
    if m5:
        stamp, host, app, msgid, sd, body = m5.group(2), m5.group(3), m5.group(4), m5.group(6), m5.group(7), m5.group(8)
    else:
        m3 = _RFC3164.match(rest)
        if m3:
            stamp, host, app, body = m3.group(1), m3.group(2), m3.group(3) or "", m3.group(4)
    clean = lambda s: "" if s in ("-", "") else s  # noqa: E731
    body = body.removeprefix("\ufeff")                         # RFC 5424 allows a byte order mark before a UTF-8 message
    full = (f"{clean(sd)} {body}" if clean(sd) else body).rstrip()
    return {"facility": pri >> 3, "severity": pri & 7, "host": clean(host), "app": clean(app), "message": " ".join(body.split())[:MAX_DETAIL],
            "full": full[:logstore.MAX_LINE], "dev_ts": clean(stamp), "msgid": clean(msgid)}


# ----------------------------------------------------------------------------------------------- events
def device_for(conn, ip: str, host: str = "") -> int | None:
    row = conn.execute("SELECT id FROM devices WHERE primary_ip = ? ORDER BY online DESC LIMIT 1", (ip,)).fetchone()
    if row is None:
        row = conn.execute("SELECT device_id AS id FROM device_ips WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
    if row is None and host:
        row = conn.execute("SELECT id FROM devices WHERE lower(hostname) = lower(?) OR lower(custom_name) = lower(?) LIMIT 1", (host, host)).fetchone()
    return row["id"] if row else None


class Limiter:
    """At most `rate` (RATE_PER_MINUTE) events per sender and minute."""

    def __init__(self, clock=time.monotonic, rate: int = RATE_PER_MINUTE) -> None:
        self.clock, self.windows, self.rate = clock, {}, rate

    def allow(self, sender: str) -> bool:
        now = self.clock()
        start, count = self.windows.get(sender, (now, 0))
        if now - start >= 60:
            start, count = now, 0
        self.windows[sender] = (start, count + 1)
        if len(self.windows) > 2000:
            self.windows = {k: v for k, v in self.windows.items() if now - v[0] < 60}
        return count < self.rate


def record_trap(conn, trap: dict, sender: str, now: str | None = None) -> int:
    kind, text = classify_trap(trap)
    device = device_for(conn, trap["agent"] or sender) if trap["pdu"] == TRAP_V1 and trap["agent"] and trap["agent"] != "0.0.0.0" else device_for(conn, sender)
    detail = text if device is not None else f"{sender}: {text}"
    return add_event(conn, kind, detail, device, now)


def event_text(message: dict) -> str:
    """The text of the event a syslog message becomes: "[warning] kernel: ..."."""
    source = f"{message['app']}: " if message["app"] else ""
    return f"[{SEVERITIES[message['severity']]}] {source}{message['message']}"[:MAX_DETAIL]


def skip_matcher(patterns: list[str]):
    """A test for the texts to leave out: each pattern is found anywhere in the event text, case ignored; * stands for any text. None without patterns."""
    if not patterns:
        return None
    parts = [".*?".join(re.escape(" ".join(x.split())) for x in p.split("*")) for p in patterns]
    rx = re.compile("|".join(f"(?:{p})" for p in parts), re.I | re.S)
    return lambda text: rx.search(" ".join(text.split())) is not None


def record_syslog(conn, message: dict, sender: str, min_severity: str, now: str | None = None) -> int | None:
    if message["severity"] > SEVERITIES.index(min_severity):
        return None
    device = device_for(conn, sender, message["host"])
    if device is None:
        return None                                       # an unknown sender: syslog is too chatty to keep what we cannot place
    return add_event(conn, "device_log", event_text(message), device, now)


def remove_matching(conn, patterns: list[str]) -> int:
    """Delete the device log events already recorded whose text matches the texts to leave out. Returns how many (see also remove_matching_lines)."""
    match = skip_matcher(patterns)
    if match is None:
        return 0
    ids = [r[0] for r in conn.execute("SELECT id, detail FROM events WHERE kind = 'device_log'").fetchall() if match(r[1] or "")]
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        conn.execute(f"DELETE FROM events WHERE id IN ({','.join('?' * len(chunk))})", chunk)       # noqa: S608 - placeholders only
    conn.commit()
    return len(ids)


def remove_matching_lines(conn, patterns: list[str]) -> int:
    """Delete the stored device log lines that match the texts to leave out. Returns how many."""
    match = skip_matcher(patterns)
    store = logstore.for_conn(conn)
    return store.delete_where(match) if match is not None and store is not None else 0


# ----------------------------------------------------------------------------------------------- the listeners
class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: Receiver, which: str) -> None:
        self.receiver, self.which, self.transport = receiver, which, None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            self.receiver.handle(self.which, data, addr[0], self.transport, addr)
        except Exception:  # noqa: BLE001 - a bad datagram must never stop the listener
            log.exception("could not handle a %s message from %s", self.which, addr[0])


async def read_frames(reader: asyncio.StreamReader, max_len: int = logstore.MAX_LINE, idle: float = IDLE_SECONDS):
    """The syslog messages of one TCP stream (RFC 6587): "<length> <message>" (octet counting) or one message per line (LF or NUL).
    A message longer than max_len ends the connection (octet counting) or is cut (a line)."""
    while True:
        first = await asyncio.wait_for(reader.read(1), idle)
        if not first:
            return
        if first in b"\r\n\x00 ":
            continue
        if first.isdigit():
            digits = first
            while True:
                ch = await asyncio.wait_for(reader.readexactly(1), idle)
                if ch == b" ":
                    break
                if not ch.isdigit() or len(digits) >= 6:
                    raise ValueError("not a length")
                digits += ch
            length = int(digits)
            if length > max_len:
                raise ValueError("message too long")
            yield await asyncio.wait_for(reader.readexactly(length), idle)
            continue
        try:
            rest = await asyncio.wait_for(reader.readuntil(b"\n"), idle)
        except asyncio.LimitOverrunError as exc:         # a line longer than the reader's limit: keep the start, skip to its end
            part = await reader.read(exc.consumed)
            while True:
                try:
                    await asyncio.wait_for(reader.readuntil(b"\n"), idle)
                    break
                except asyncio.LimitOverrunError as more:
                    await reader.read(more.consumed)
            yield (first + part)[:max_len]
            continue
        except asyncio.IncompleteReadError as exc:       # the sender closed the connection after a last line without LF
            rest, ended = exc.partial, True
        else:
            ended = False
        for piece in (first + rest).rstrip(b"\r\n").split(b"\x00"):        # some senders end a message with NUL instead of LF
            if piece.strip(b"\r\n "):
                yield piece.rstrip(b"\r")[:max_len]
        if ended:
            return


class Receiver:
    """Owns the listeners (traps over UDP; syslog over UDP, TCP and TLS); `apply()` makes them match the saved policy.

    Syslog lines that pass the allowed senders and the texts to leave out are put in a buffer and written to the log store by a
    background task, once a second, in one transaction: a busy network never waits for the disk. Events are made as before."""

    def __init__(self, db_path: str, data_dir=None) -> None:
        self.db_path = db_path
        self.data_dir = data_dir
        self.limiter = Limiter()
        self.store_limiter = Limiter(rate=logstore.DEFAULTS["rate"])
        self.transports: dict[str, Any] = {}
        self.servers: dict[str, Any] = {}
        self.ports: dict[str, int] = {}
        self.errors: dict[str, str] = {}
        self.stats = {"traps": {"received": 0, "last": None}, "syslog": {"received": 0, "kept": 0, "skipped": 0, "last": None, "stored": 0, "not_stored": 0},
                      "dropped": 0, "ignored": 0, "refused": 0}
        self._skip = (None, None)                       # (patterns, matcher): compiled once per change of the list
        self.policy = clean_policy({})
        self.logs = dict(logstore.DEFAULTS)
        self.buffer: deque = deque()
        self.fbuffer: deque = deque()                   # lines to pass on to other syslog servers (app/logforward.py)
        self.forwarder = logforward.Forwarder(db_path)
        self.devices: dict[str, tuple[int | None, float]] = {}
        self.connections: dict[str, int] = {}
        self._flusher = None

    # ---------------------------------------------------------------- one message
    def handle(self, which: str, data: bytes, sender: str, transport, addr, source: str = "udp") -> None:
        if which == "traps":
            policy = self.policy
            try:
                trap = parse_trap(data)
            except snmp.SnmpError:
                self.stats["ignored"] += 1
                return
            if trap["community"] not in policy["traps"]["communities"]:
                self.stats["ignored"] += 1
                return
            if trap["pdu"] == INFORM and transport is not None:
                transport.sendto(ack_inform(trap), addr)
            if not self.limiter.allow(sender):
                self.stats["dropped"] += 1
                return
            with opened(self.db_path) as conn:
                record_trap(conn, trap, sender)
            self.stats["traps"]["received"] += 1
            self.stats["traps"]["last"] = _now()
        else:
            self.handle_syslog(data, sender, source)

    def handle_syslog(self, data: bytes, sender: str, source: str = "udp") -> None:
        policy = self.policy
        if sender.startswith("::ffff:"):
            sender = sender[7:]
        message = parse_syslog(data)
        if message is None:
            self.stats["ignored"] += 1
            return
        if not sender_allowed(policy, sender):
            self.stats["refused"] += 1
            return
        self.stats["syslog"]["received"] += 1
        self.stats["syslog"]["last"] = _now()
        if self._skips(policy["syslog"]["skip"])(event_text(message)):
            self.stats["syslog"]["skipped"] += 1
            return
        self._keep(message, sender, source)
        if self.forwarder.dests:
            if len(self.fbuffer) >= BUFFER_MAX:
                self.stats["syslog"]["not_forwarded"] = self.stats["syslog"].get("not_forwarded", 0) + 1
            else:
                self.fbuffer.append((data, sender, message))
        if message["severity"] > SEVERITIES.index(policy["syslog"]["min_severity"]):
            return
        if not self.limiter.allow(sender):
            self.stats["dropped"] += 1
            return
        with opened(self.db_path) as conn:
            if record_syslog(conn, message, sender, policy["syslog"]["min_severity"]) is not None:
                self.stats["syslog"]["kept"] += 1

    def _keep(self, message: dict, sender: str, source: str) -> None:
        logs = self.logs
        if not logs["keep"] or message["severity"] > SEVERITIES.index(logs["min_severity"]):
            return
        if len(self.buffer) >= BUFFER_MAX or not self.store_limiter.allow(sender):
            self.stats["syslog"]["not_stored"] += 1
            return
        self.buffer.append({"ts": int(time.time() * 1000), "dev_ts": message.get("dev_ts", ""), "sender": sender, "facility": message["facility"],
                            "severity": message["severity"], "host": message["host"], "app": message["app"], "msgid": message.get("msgid", ""),
                            "message": message.get("full", message["message"]), "source": source})

    def _device(self, conn, sender: str, host: str, now: float) -> int | None:
        key = f"{sender}|{host}"
        known = self.devices.get(key)
        if known is None or known[1] < now:
            known = (device_for(conn, sender, host), now + DEVICE_CACHE_SECONDS)
            self.devices[key] = known
            if len(self.devices) > 5000:
                self.devices = {k: v for k, v in self.devices.items() if v[1] >= now}
        return known[0]

    def flush(self) -> int:
        """Write the buffered lines, and queue the ones to pass on (in a worker thread). Returns how many lines were handled."""
        batch, passing = [], []
        while self.buffer and len(batch) < 5000:
            batch.append(self.buffer.popleft())
        while self.fbuffer and len(passing) < 5000:
            passing.append(self.fbuffer.popleft())
        if not batch and not passing:
            return 0
        now = time.monotonic()
        keep, outbox = [], []
        with opened(self.db_path) as conn:
            for line in batch:
                device_id = self._device(conn, line["sender"], line["host"], now)
                if device_id is None and self.logs["unknown"] == "drop":
                    self.stats["syslog"]["not_stored"] += 1
                    continue
                line["device_id"] = device_id
                keep.append(line)
            for raw, sender, message in passing:
                device_id = self._device(conn, sender, message["host"], now)
                for d in self.forwarder.dests:
                    if logforward.wanted(d, message["severity"], device_id):
                        outbox.append((d["id"], logforward.prepare(raw, sender, d["origin"], message)))
        store = logstore.for_path(self.db_path)
        try:
            store.write(keep, outbox)
        except Exception:  # noqa: BLE001 - a full disk or a locked file: count and go on
            log.exception("device logs: could not store %s lines", len(keep))
            self.stats["syslog"]["not_stored"] += len(keep)
            return 0
        self.stats["syslog"]["stored"] += len(keep)
        return len(batch) + len(passing)

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_SECONDS)
            try:
                while self.buffer or self.fbuffer:
                    if not await asyncio.to_thread(self.flush):
                        break
            except Exception:  # noqa: BLE001 - keep flushing
                log.exception("device logs: flushing failed")

    def _skips(self, patterns: list[str]):
        if self._skip[0] != patterns:
            self._skip = (list(patterns), skip_matcher(patterns) or (lambda _text: False))
        return self._skip[1]

    # ---------------------------------------------------------------- TCP and TLS
    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, source: str) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        total = sum(self.connections.values())
        if not sender_allowed(self.policy, peer) or total >= MAX_CONNECTIONS or self.connections.get(peer, 0) >= MAX_PER_SENDER:
            self.stats["refused"] += 1
            writer.close()
            return
        self.connections[peer] = self.connections.get(peer, 0) + 1
        try:
            async for frame in read_frames(reader):
                try:
                    self.handle_syslog(frame, peer, source)
                except Exception:  # noqa: BLE001 - one bad message does not end the stream
                    log.exception("could not handle a syslog message from %s", peer)
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, ValueError, ssl.SSLError, OSError):
            pass
        finally:
            self.connections[peer] -= 1
            if not self.connections[peer]:
                del self.connections[peer]
            writer.close()

    def _tls_context(self) -> ssl.SSLContext:
        from app import tls

        found = tls.paths(self.data_dir) if self.data_dir is not None else None
        if not found:
            raise InboundError("syslog over TLS needs a certificate: add one under Settings → HTTPS")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(found[0]), str(found[1]))
        return ctx

    # ---------------------------------------------------------------- start, stop, follow the settings
    def refresh(self) -> None:
        with opened(self.db_path) as conn:
            self.policy = get_policy(conn)
            self.logs = logstore.get_policy(conn)
            self.forwarder.refresh(conn)
        self.store_limiter.rate = self.logs["rate"]

    async def apply(self) -> None:
        self.refresh()
        policy = self.policy
        loop = asyncio.get_running_loop()
        if self._flusher is None:
            self._flusher = asyncio.create_task(self._flush_loop())
        self.forwarder.start()
        for which in ("traps", "syslog"):
            wanted = policy[which]["port"] if policy[which]["enabled"] else None
            if which in self.transports and self.ports.get(which) != wanted:
                self.transports.pop(which).close()
                self.ports.pop(which, None)
            if wanted is None:
                self.errors.pop(which, None)
                continue
            if which in self.transports:
                continue
            try:
                transport, _ = await loop.create_datagram_endpoint(lambda w=which: _Protocol(self, w), local_addr=("0.0.0.0", wanted))
            except OSError as exc:
                self.errors[which] = f"cannot listen on UDP port {wanted}: {exc.strerror or exc}"
                log.warning("inbound %s: %s", which, self.errors[which])
                continue
            self.transports[which], self.ports[which] = transport, wanted
            self.errors.pop(which, None)
        for which in ("tcp", "tls"):
            sp = policy["syslog"]
            wanted = sp[f"{which}_port"] if sp[f"{which}_enabled"] else None
            if which in self.servers and (self.ports.get(which) != wanted or which == "tls"):
                self.servers.pop(which).close()               # TLS is restarted on every change, so a new certificate is picked up
                self.ports.pop(which, None)
            if wanted is None:
                self.errors.pop(which, None)
                continue
            if which in self.servers:
                continue
            try:
                ctx = self._tls_context() if which == "tls" else None
                server = await asyncio.start_server(lambda r, w, s=which: self._client(r, w, s), host=None, port=wanted, ssl=ctx,
                                                    limit=logstore.MAX_LINE * 2, reuse_address=True)
            except InboundError as exc:
                self.errors[which] = str(exc)
                continue
            except (OSError, ssl.SSLError) as exc:
                self.errors[which] = f"cannot listen on TCP port {wanted}: {getattr(exc, 'strerror', None) or exc}"
                log.warning("inbound %s: %s", which, self.errors[which])
                continue
            self.servers[which], self.ports[which] = server, wanted
            self.errors.pop(which, None)

    def stop(self) -> None:
        for transport in self.transports.values():
            transport.close()
        for server in self.servers.values():
            server.close()
        self.transports.clear()
        self.servers.clear()
        self.ports.clear()
        if self._flusher is not None:
            self._flusher.cancel()
            self._flusher = None
        self.forwarder.stop()
        try:
            while self.flush():                           # what is still in the buffer is written before Netlens stops
                pass
        except Exception:  # noqa: BLE001
            log.exception("device logs: could not write the last lines")

    def status(self, conn) -> dict:
        policy = get_policy(conn)
        return {
            "policy": policy,
            "severities": SEVERITIES,
            "traps": {**self.stats["traps"], "listening": "traps" in self.transports, "error": self.errors.get("traps")},
            "syslog": {**self.stats["syslog"], "listening": "syslog" in self.transports, "error": self.errors.get("syslog")},
            "tcp": {"listening": "tcp" in self.servers, "error": self.errors.get("tcp")},
            "tls": {"listening": "tls" in self.servers, "error": self.errors.get("tls")},
            "connections": sum(self.connections.values()),
            "own_ports": sorted(own_ports(policy)),
            "dropped": self.stats["dropped"],
            "ignored": self.stats["ignored"],
            "refused": self.stats["refused"],
        }


def _now() -> str:
    return datetime.now(UTC).strftime(STAMP)
