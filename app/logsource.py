"""Device log lines that Netlens fetches instead of receiving: from a log server that already holds them (a `logs` plugin: Graylog,
Elasticsearch/OpenSearch, Loki) and from log files that another syslog server writes (the file reader below).

Both end up in the same log store as received syslog (app/logstore.py), with `source` telling where a line came from ("plugin:loki",
"file:remote/fw1.log"), so search, the device pages, Ask and MCP treat them alike. The store's own rules apply: keep on or off, the lowest
severity, and whether lines from senders that are not a known device are kept.

Reading files is limited to one folder that the administrator mounts into the container (NETLENS_LOG_FILES, /logs to start with): the
settings only hold patterns inside it, so the web interface can never be used to read another file of the container.
"""

from __future__ import annotations

import asyncio
import calendar
import fnmatch
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any

from app import logstore

log = logging.getLogger(__name__)

SEVERITIES = logstore.SEVERITIES
FACILITIES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
              "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"]
_SEV_ALIASES = {"emerg": 0, "panic": 0, "crit": 2, "fatal": 2, "err": 3, "warn": 4, "information": 6, "informational": 6, "trace": 7}


def severity_of(value: Any, default: int = 6) -> int:
    """0-7 from a number or a name in any of the usual spellings (err, warn, informational, ...)."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return int(value) if 0 <= value <= 7 else default
    text = str(value or "").strip().lower()
    if text.isdigit():
        return severity_of(int(text), default)
    if text in SEVERITIES:
        return SEVERITIES.index(text)
    return _SEV_ALIASES.get(text, default)


_ISO_TIME = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(\.\d+)?(Z|[+-]\d\d:?\d\d)?$")


def to_ms(value: Any) -> int | None:
    """Milliseconds since 1970 from a number (milliseconds; a number below 10^11 is taken as seconds) or an ISO 8601 / RFC 3339 time with or without a
    zone; None when it is neither."""
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value * 1000) if abs(value) < 1e11 else int(value)
    text = str(value).strip()
    if re.match(r"^\d+(\.\d+)?$", text):
        return to_ms(float(text))
    m = _ISO_TIME.match(text)
    if not m:
        return None
    y, mo, d, hh, mi, ss, frac, zone = m.groups()
    try:
        secs = calendar.timegm((int(y), int(mo), int(d), int(hh), int(mi), int(ss or 0), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if zone and zone != "Z":
        z = zone[1:].replace(":", "")
        secs -= (1 if zone[0] == "+" else -1) * (int(z[:2]) * 3600 + int(z[2:]) * 60)
    return int(secs * 1000 + (round(float(frac) * 1000) if frac else 0))


# Graylog stores the facility as a name of its own
_FAC_ALIASES = {"kernel": 0, "user-level": 1, "mail system": 2, "system daemon": 3, "security/authorization": 4, "syslogd": 5, "line printer": 6,
                "network news": 7, "clock": 9, "log audit": 13, "log alert": 14}


def facility_of(value: Any) -> int:
    if isinstance(value, bool):
        return 1
    if isinstance(value, (int, float)) and 0 <= value <= 23:
        return int(value)
    text = str(value or "").strip().lower()
    if text.isdigit() and int(text) <= 23:
        return int(text)
    return FACILITIES.index(text) if text in FACILITIES else _FAC_ALIASES.get(text, 1)


# ------------------------------------------------------------------------------------------------ storing fetched lines
def _device_cache(conn):
    from app.inbound import device_for

    cache: dict[tuple[str, str], int | None] = {}

    def find(address: str, host: str) -> int | None:
        key = (address, host.lower())
        if key not in cache:
            cache[key] = device_for(conn, address, host) if (address or host) else None
        return cache[key]

    return find


def store_lines(conn, source: str, lines: list[dict], now_ms: int | None = None) -> dict:
    """Store fetched lines (the shape of the `logs` plugin contract: ts in ms, host, address, app, severity 0-7, facility, message, msgid) under the store's
    rules. Returns {'stored': n, 'skipped': n}."""
    store = logstore.for_conn(conn)
    policy = logstore.get_policy(conn)
    if store is None or not policy["keep"]:
        return {"stored": 0, "skipped": len(lines)}
    lowest = SEVERITIES.index(policy["min_severity"])
    find = _device_cache(conn)
    now_ms = now_ms or int(time.time() * 1000)
    keep = []
    for line in lines:
        if line["severity"] > lowest:
            continue
        device_id = find(line.get("address") or "", line.get("host") or "")
        if device_id is None and policy["unknown"] == "drop":
            continue
        ts = line["ts"] if line.get("ts") and line["ts"] <= now_ms + 300_000 else now_ms      # a clock far ahead must not put a line in the future
        keep.append({"ts": ts, "dev_ts": logstore.stamp_ms(line["ts"]) if line.get("ts") else "", "sender": line.get("address") or line.get("host") or "",
                     "device_id": device_id, "facility": line.get("facility", 1), "severity": line["severity"], "host": line.get("host") or "", "app": line.get("app") or "",
                     "msgid": line.get("msgid") or "", "message": line["message"], "source": source})
    store.write(keep)
    return {"stored": len(keep), "skipped": len(lines) - len(keep)}


# ------------------------------------------------------------------------------------------------ `logs` plugins
CURSOR_KEY = "plugin.{}.cursor"           # the same naming as app/plugins/service._key, so removing the plugin forgets it
FIRST_LOOK_BACK_S = 3600          # a new source starts with the last hour, not with everything the server ever kept
LOOP_SECONDS = 60
LICENSED = {"graylog", "opensearch", "loki"}       # the log server plugins of the business editions; the file reader and plugins people write themselves are free


def get_cursor(conn, plugin_id: str) -> str | None:
    from app.db import get_setting

    return get_setting(conn, CURSOR_KEY.format(plugin_id)) or None


def set_cursor(conn, plugin_id: str, cursor: str | None) -> None:
    from app.db import set_setting

    set_setting(conn, CURSOR_KEY.format(plugin_id), cursor or "")


def plugin_extras(conn, plugin_id: str, now: float | None = None) -> dict:
    """What a `logs` plugin gets besides its settings: where it stopped last time, and where to start when it has never run."""
    now = now or time.time()
    return {"cursor": get_cursor(conn, plugin_id), "start": int((now - FIRST_LOOK_BACK_S) * 1000), "max_lines": 5000}


def apply_logs(conn, plugin_id: str, data: dict) -> dict:
    """Store what a `logs` plugin fetched and remember where it stopped."""
    result = store_lines(conn, f"plugin:{plugin_id}", data["lines"])
    if data.get("cursor"):
        set_cursor(conn, plugin_id, data["cursor"])
    return {"lines": len(data["lines"]), "stored": result["stored"], "more": bool(data.get("more"))}


# ------------------------------------------------------------------------------------------------ log files
FILES_KEY = "logs.files"
FILES_STATE_KEY = "logs.files.state"
MAX_PATTERNS = 20
MAX_FILES = 200
READ_PER_RUN = 8 * 1024 * 1024        # per file and run, so one huge file does not hold up the others
FILE_SECONDS = 10
FILE_DEFAULTS = {"enabled": False, "patterns": [], "from_start": False}
_PATTERN = re.compile(r"^[A-Za-z0-9_.*?\[\]/ -]{1,200}$")


def files_root() -> Path:
    return Path(os.environ.get("NETLENS_LOG_FILES", "/logs"))


class FileSourceError(ValueError):
    pass


def clean_files(data: Any) -> dict:
    if not isinstance(data, dict):
        raise FileSourceError("the file settings must be an object")
    out = {**FILE_DEFAULTS}
    out["enabled"] = bool(data.get("enabled", False))
    out["from_start"] = bool(data.get("from_start", False))
    raw = data.get("patterns", [])
    if isinstance(raw, str):
        raw = raw.splitlines()
    if not isinstance(raw, list):
        raise FileSourceError("the files must be a list of patterns")
    patterns = []
    for p in raw:
        p = str(p or "").strip().lstrip("/")
        if not p:
            continue
        if not _PATTERN.match(p) or ".." in p.split("/") or p.startswith("."):
            raise FileSourceError(f"{p[:60]}: a pattern is a path inside the log folder, such as remote/*.log (letters, digits, / . _ - * ? and [ ])")
        if p not in patterns:
            patterns.append(p)
    if len(patterns) > MAX_PATTERNS:
        raise FileSourceError(f"at most {MAX_PATTERNS} patterns")
    if out["enabled"] and not patterns:
        raise FileSourceError("enter at least one file pattern, such as *.log")
    out["patterns"] = patterns
    return out


def get_files(conn) -> dict:
    from app.db import get_setting

    try:
        return clean_files(json.loads(get_setting(conn, FILES_KEY) or "{}"))
    except (ValueError, FileSourceError):
        return {**FILE_DEFAULTS}


def save_files(conn, data: Any) -> dict:
    from app.db import set_setting

    clean = clean_files(data)
    set_setting(conn, FILES_KEY, json.dumps(clean))
    return clean


def matching_files(patterns: list[str], root: Path | None = None) -> list[Path]:
    """The regular files inside the root that match a pattern. A link that leads out of the root is ignored."""
    root = (root or files_root())
    try:
        real_root = root.resolve(strict=True)
    except OSError:
        return []
    found: dict[str, Path] = {}
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            try:
                real = path.resolve(strict=True)
            except OSError:
                continue
            if not real.is_relative_to(real_root) or not real.is_file():
                continue
            if fnmatch.fnmatch(real.name, "*.gz") or fnmatch.fnmatch(real.name, "*.bz2") or fnmatch.fnmatch(real.name, "*.xz") or fnmatch.fnmatch(real.name, "*.zst"):
                continue                                        # rotated and packed: already read while it was the live file
            found.setdefault(str(real), real)
            if len(found) >= MAX_FILES:
                return list(found.values())
    return list(found.values())


_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
_ISO = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(\S+)\s+(.*)$", re.S)
_BSD = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(\S+)\s+(.*)$", re.S)
_APP = re.compile(r"^([^\s:\[]{1,64})(?:\[(\d+)\])?:\s?(.*)$", re.S)


_BSD_TIME = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)$")


def _bsd_ms(text: str, now: float) -> int | None:
    """A classic syslog time (Dec 16 10:00:00, no year, taken as UTC) in the year that puts it closest before now."""
    m = _BSD_TIME.match(text.strip())
    if not m:
        return None
    mon, d, hh, mi, ss = m.groups()
    year = time.gmtime(now).tm_year
    try:
        secs = calendar.timegm((year, _MONTHS.get(mon, 1), int(d), int(hh), int(mi), int(ss), 0, 0, 0))
        if secs > now + 86400 * 2:                           # a December line read in January
            secs = calendar.timegm((year - 1, _MONTHS.get(mon, 1), int(d), int(hh), int(mi), int(ss), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    return secs * 1000


def parse_file_line(text: str, now: float | None = None) -> dict | None:
    """One line of a log file written by rsyslog or syslog-ng: an RFC 3339 or a classic BSD time stamp, the host, the program and the message. A line that
    still holds its <priority> (written with a raw template) is read as syslog. Returns the contract's line shape, or None for an empty line."""
    text = text.rstrip("\r\n\x00")
    if not text.strip():
        return None
    if text.startswith("<"):
        from app.inbound import parse_syslog

        p = parse_syslog(text.encode("utf-8", "replace"))
        if p is not None:
            ts = to_ms(p.get("dev_ts")) or _bsd_ms(str(p.get("dev_ts") or ""), now or time.time())
            return {"ts": ts, "host": p["host"], "address": "", "app": p["app"], "severity": p["severity"], "facility": p["facility"], "message": p.get("full") or p["message"], "msgid": p.get("msgid", "")}
    now = now or time.time()
    ts, host, rest = None, "", text
    m = _ISO.match(text)
    if m:
        stamp, host, rest = m.groups()
        ts = to_ms(stamp)
    else:
        m = _BSD.match(text)
        if m:
            stamp, host, rest = m.groups()
            ts = _bsd_ms(stamp, now)
    app, message = "", rest
    a = _APP.match(rest)
    if a and (m is not None):
        app, message = a.group(1), a.group(3)
    lowered = message[:200].lower()
    severity = 3 if re.search(r"\b(error|failed|failure|fatal|critical)\b", lowered) else 4 if re.search(r"\b(warning|warn)\b", lowered) else 6
    return {"ts": ts, "host": host[:logstore.MAX_FIELD], "address": host if re.match(r"^[\d.]+$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$", host) else "", "app": app[:logstore.MAX_FIELD],
            "severity": severity, "facility": 1, "message": message[:logstore.MAX_LINE], "msgid": ""}


class FileReader:
    """Follows the log files: remembers per file its identity (device and inode) and how far it was read, starts again at the top of a file that was
    rotated or emptied, and only reads whole lines."""

    def __init__(self, db_path: str, root: Path | None = None) -> None:
        self.db_path, self.root = db_path, root
        self.last: dict = {"files": 0, "lines": 0, "stored": 0, "error": None, "at": None}

    def run_once(self) -> dict:
        from app.db import get_setting, opened, set_setting

        with opened(self.db_path) as conn:
            cfg = get_files(conn)
            if not cfg["enabled"]:
                return {"files": 0, "lines": 0, "stored": 0}
            root = self.root or files_root()
            if not root.is_dir():
                self.last.update(error=f"the folder {root} does not exist in the container: mount the log folder there", at=time.time())
                return {"files": 0, "lines": 0, "stored": 0}
            try:
                state = json.loads(get_setting(conn, FILES_STATE_KEY) or "{}")
            except ValueError:
                state = {}
            files = matching_files(cfg["patterns"], root)
            total_lines = total_stored = 0
            new_state = {}
            real_root = root.resolve()
            for path in files:
                key = str(path.relative_to(real_root))
                try:
                    st = path.stat()
                except OSError:
                    continue
                ident = f"{st.st_dev}:{st.st_ino}"
                old = state.get(key)
                if old and old.get("id") == ident and old.get("pos", 0) <= st.st_size:
                    pos = old["pos"]
                elif old:
                    pos = 0                                  # rotated or emptied: the new file is read from the top
                else:
                    pos = 0 if cfg["from_start"] else st.st_size        # a file seen for the first time: only what comes from now on (unless asked otherwise)
                lines: list[dict] = []
                if st.st_size > pos:
                    try:
                        with open(path, "rb") as f:
                            f.seek(pos)
                            chunk = f.read(READ_PER_RUN)
                    except OSError:
                        continue
                    end = chunk.rfind(b"\n")
                    if end < 0 and len(chunk) < READ_PER_RUN:
                        chunk = b""                          # half a line: wait for the rest
                    elif end < 0:
                        end = len(chunk) - 1                 # one line longer than a whole read: take it as it is
                    if chunk:
                        chunk = chunk[: end + 1]
                        pos += len(chunk)
                        for raw in chunk.split(b"\n"):
                            parsed = parse_file_line(raw.decode("utf-8", "replace"))
                            if parsed is not None:
                                lines.append(parsed)
                new_state[key] = {"id": ident, "pos": pos}
                if lines:
                    result = store_lines(conn, f"file:{key}"[:logstore.MAX_FIELD], lines)
                    total_lines += len(lines)
                    total_stored += result["stored"]
            set_setting(conn, FILES_STATE_KEY, json.dumps(new_state))
        self.last = {"files": len(files), "lines": self.last.get("lines", 0) + total_lines, "stored": self.last.get("stored", 0) + total_stored, "error": None, "at": time.time()}
        return {"files": len(files), "lines": total_lines, "stored": total_stored}

    async def loop(self) -> None:
        while True:
            await asyncio.sleep(FILE_SECONDS)
            try:
                await asyncio.to_thread(self.run_once)
            except Exception as exc:  # noqa: BLE001 - keep reading the next time
                log.exception("reading the log files failed")
                self.last.update(error=str(exc)[:300], at=time.time())

    def status(self) -> dict:
        root = self.root or files_root()
        return {"root": str(root), "root_exists": root.is_dir(), **self.last}
