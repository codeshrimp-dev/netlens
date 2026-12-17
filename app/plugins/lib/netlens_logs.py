"""Shared by the `logs` plugins (Graylog, Elasticsearch/OpenSearch, Loki): the cursor that makes sure no line is fetched twice, the HTTP client with
the login and TLS rules every plugin uses, and reading a syslog line that a log server stored as it came.

The cursor is the time of the newest line handed to Netlens plus the ids of the lines at exactly that time. The next call asks the server for
lines from that time on (inclusive) and skips those ids, so lines that share a time stamp are neither lost nor doubled.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from typing import Any

import netlens_http

MAX_SEEN = 500


class LogSourceError(Exception):
    """Human-readable failure talking to the log server."""


class LogSourceAuthError(LogSourceError):
    auth_failed = True      # Netlens stops calling the plugin until the settings are saved again

    def __init__(self, message: str, status: int = 401) -> None:
        super().__init__(message)
        self.status = status     # 401: the login is wrong; 403: the login works but may not do this


# ------------------------------------------------------------------------------------------------ the cursor
class Cursor:
    def __init__(self, ts: int, seen: list[str] | None = None) -> None:
        self.ts, self.seen = int(ts), list(seen or [])

    @classmethod
    def load(cls, config: dict) -> Cursor:
        """From the cursor Netlens hands back, or (the first time) from `start`, which Netlens sets to an hour ago."""
        raw = config.get("cursor")
        if isinstance(raw, str) and raw:
            try:
                data = json.loads(raw)
                return cls(int(data["ts"]), [str(x) for x in data.get("seen", [])][:MAX_SEEN])
            except (ValueError, KeyError, TypeError):
                pass
        start = config.get("start")
        return cls(int(start) if isinstance(start, (int, float)) and not isinstance(start, bool) else 0)

    def is_new(self, ts: int, line_id: str) -> bool:
        return ts > self.ts or (ts == self.ts and line_id not in self.seen)

    def advance(self, ts: int, line_id: str) -> None:
        if ts > self.ts:
            self.ts, self.seen = ts, [line_id]
        elif ts == self.ts and line_id not in self.seen:
            self.seen.append(line_id)
            self.seen = self.seen[-MAX_SEEN:]

    def dump(self) -> str:
        return json.dumps({"ts": self.ts, "seen": self.seen}, separators=(",", ":"))


def line_id(*parts: Any) -> str:
    """An id for a line that has none of its own (Loki): a hash of what makes it unique."""
    return hashlib.sha1("\x1f".join(str(p) for p in parts).encode("utf-8", "replace"), usedforsecurity=False).hexdigest()[:20]


def max_lines(config: dict, default: int = 2000) -> int:
    value = config.get("max_lines")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(1, min(5000, int(value)))


# ------------------------------------------------------------------------------------------------ HTTP
def normalize_base(url: str, allow_http: bool, example: str) -> str:
    """https://host[:port][/prefix] without a trailing slash; a bare address means HTTPS; plain http only when allowed (a login would cross unencrypted)."""
    url = (url or "").strip().rstrip("/")
    if not url:
        raise LogSourceError(f"enter the address of the server, for example {example}")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise LogSourceError(f"the address must look like {example}")
    if parts.query or parts.fragment:
        raise LogSourceError("the address must not contain a query")
    if parts.scheme == "http" and not allow_http:
        raise LogSourceError("an address that starts with http:// would send the login unencrypted; use https://, or switch on 'Allow plain http' for a lab")
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def flag(config: dict, key: str, default: bool) -> bool:
    value = config.get(key, default)
    return value if isinstance(value, bool) else default


class Client:
    """GET and POST of JSON against one server, with a token or a user name and password."""

    def __init__(self, config: dict, example: str, headers: dict | None = None, timeout: float = 30.0) -> None:
        self.base = normalize_base(str(config.get("url") or ""), flag(config, "allow_http", False), example)
        self.label = re.sub(r"^https?://", "", self.base)
        self.headers = {"Accept": "application/json", "User-Agent": "Netlens-logs-plugin", **(headers or {})}
        token = str(config.get("token") or "").strip()
        user = str(config.get("username") or "").strip()
        if token and config.get("token_scheme") == "basic-token":       # Graylog: the token is the user name, the password is the word "token"
            self.headers["Authorization"] = "Basic " + base64.b64encode(f"{token}:token".encode()).decode()
        elif token and config.get("token_scheme") == "apikey":           # Elasticsearch API key (base64 id:key)
            self.headers["Authorization"] = "ApiKey " + token
        elif token:
            self.headers["Authorization"] = "Bearer " + token
        elif user:
            self.headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{config.get('password') or ''}".encode()).decode()
        fingerprint = re.sub(r"[^0-9a-f]", "", str(config.get("fingerprint") or "").lower())
        if config.get("fingerprint") and len(fingerprint) != 64:
            raise LogSourceError("the certificate fingerprint must be 64 hexadecimal digits (SHA-256)")
        self.session = netlens_http.Session(verify_tls=flag(config, "verify_tls", True), timeout=timeout, fingerprint=fingerprint, max_bytes=60_000_000)

    def call(self, method: str, path: str, params: dict | None = None, body: Any = None, headers: dict | None = None, raw: bool = False) -> Any:
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        try:
            resp = self.session.request(method, url, headers={**self.headers, **(headers or {})}, json=body)
        except netlens_http.CertificateError as exc:
            if exc.detail == "fingerprint":
                raise LogSourceError(f"the certificate of {self.label} does not match the fingerprint; nothing was sent") from exc
            raise LogSourceError("the TLS certificate could not be verified: fill in its fingerprint, or turn off 'Verify TLS certificate' for a self-signed one") from exc
        except netlens_http.NetTimeout as exc:
            raise LogSourceError(f"connection to {self.label} timed out") from exc
        except netlens_http.NetError as exc:
            raise LogSourceError(f"cannot reach {self.label}: {exc}") from exc
        if resp.status in (401, 403):
            raise LogSourceAuthError(f"{self.label} refused the login (HTTP {resp.status}): check the token or user name and password, and that the account may read",
                                    resp.status)
        if not resp.ok:
            detail = re.sub(r"\s+", " ", resp.text())[:300]
            raise LogSourceError(f"{self.label} answered HTTP {resp.status}: {detail}")
        if raw:
            return resp.text()
        try:
            return resp.json()
        except ValueError as exc:
            raise LogSourceError(f"{self.label} did not answer with JSON (is this the right address?)") from exc


# ------------------------------------------------------------------------------------------------ a syslog line stored as it came
_PRI = re.compile(r"^<(\d{1,3})>")
_R5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$", re.S)
_R3164 = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+([^\s:\[]{1,64})(?:\[\d+\])?:\s?(.*)$", re.S)


def parse_raw(text: str) -> dict | None:
    """Severity, facility, host, program and message of a line that still begins with <priority>; None for any other line."""
    m = _PRI.match(text)
    if not m or int(m.group(1)) > 191:
        return None
    pri, rest = int(m.group(1)), text[m.end():]
    out = {"severity": pri % 8, "facility": pri // 8, "host": "", "app": "", "message": rest}
    r = _R5424.match(rest)
    if r:
        out.update(host="" if r.group(2) == "-" else r.group(2), app="" if r.group(3) == "-" else r.group(3), msgid="" if r.group(5) == "-" else r.group(5), message=r.group(7).lstrip("\ufeff"))
        return out
    r = _R3164.match(rest)
    if r:
        out.update(host=r.group(1), app=r.group(2), message=r.group(3))
    return out


def dig(doc: Any, path: str) -> Any:
    """A value by a dotted path ("log.syslog.severity.code"), also when the document stores part of the dotted name as one key ({"log.syslog": {...}})."""
    if not isinstance(doc, dict) or not path:
        return None
    if path in doc:
        return doc[path]
    parts = path.split(".")
    for i in range(1, len(parts)):
        key = ".".join(parts[:i])
        if isinstance(doc.get(key), dict):
            found = dig(doc[key], ".".join(parts[i:]))
            if found is not None:
                return found
    return None


def first(doc: Any, paths: list[str]) -> Any:
    for p in paths:
        v = dig(doc, p)
        if v not in (None, "", [], {}):
            return v[0] if isinstance(v, list) and v and not isinstance(v[0], (dict, list)) else v
    return None


def problem(exc: Exception, config: dict) -> str:
    """An error text for a diagnostic report: without the server's address and without IPv4 addresses."""
    text = re.sub(r"https?://\S+", "<url>", str(exc))
    host = urllib.parse.urlparse(str(config.get("url") or "") if "://" in str(config.get("url") or "") else "https://" + str(config.get("url") or "")).hostname or ""
    if host:
        text = text.replace(host, "<server>")
    text = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "<ipv4>", text)
    return type(exc).__name__ + ": " + text[:300]


_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(\.\d+)?(Z|[+-]\d\d:?\d\d)?$")


def to_ms(value: Any) -> int | None:
    """Milliseconds since 1970 from a number (a number below 10^11 is seconds, above 10^14 microseconds or nanoseconds) or an ISO 8601 time; None otherwise."""
    import calendar

    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if abs(v) < 1e11:
            return int(v * 1000)
        if abs(v) > 1e17:
            return int(v // 1_000_000)
        if abs(v) > 1e14:
            return int(v // 1000)
        return int(v)
    text = str(value).strip()
    if re.match(r"^\d+(\.\d+)?$", text):
        return to_ms(float(text) if "." in text else int(text))
    m = _ISO.match(text)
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
    return int(secs * 1000 + (int(float(frac) * 1000) if frac else 0))
