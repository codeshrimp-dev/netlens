"""Graylog plugin (kind "logs"): the device log lines that a Graylog already holds, so they can be searched in Netlens next to the syslog it receives.

It uses Graylog's message export (POST /api/views/search/messages, Graylog 4.0 and newer), which only reads: the lines of a time range that match a
query, optionally in some streams, oldest first, as CSV. GET /api/system tells the version for the connection test. Log in with an access token
(Graylog: the token as user name, the word "token" as password) or a user name and password; the user only needs to read the streams.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import time
from datetime import datetime, timezone
from typing import Any

import netlens_logs as nl

EXAMPLE = "https://graylog.example.com:9000"
STREAM = re.compile(r"^[0-9a-f]{24}$")
COLUMNS = ["timestamp", "source", "gl2_remote_ip", "application_name", "level", "facility", "message"]


def _client(config: dict) -> nl.Client:
    cfg = {**config, "token_scheme": "basic-token"}
    return nl.Client(cfg, EXAMPLE, headers={"X-Requested-By": "netlens"})


def _streams(config: dict) -> list[str]:
    text = str(config.get("streams") or "").strip()
    ids = [x.strip() for x in re.split(r"[,\s]+", text) if x.strip()]
    for i in ids:
        if not STREAM.match(i):
            raise nl.LogSourceError(f"{i[:30]}: a stream id is 24 hexadecimal characters (open the stream in Graylog: the id is in the address)")
    return ids


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def _request(config: dict, since_ms: int, until_ms: int, limit: int) -> dict:
    query = str(config.get("query") or "").strip()       # empty means every message; Graylog 7 refuses a lone "*"
    if len(query) > 2000:
        raise nl.LogSourceError("the query is too long")
    body: dict[str, Any] = {"timerange": {"type": "absolute", "from": _iso(since_ms), "to": _iso(until_ms)},
                            "query_string": {"type": "elasticsearch", "query_string": query},
                            "fields_in_order": COLUMNS, "limit": limit, "chunk_size": limit}
    # The export gives the oldest first and takes no sort (Graylog 7 refuses the field). It stops only at the end of a chunk, so the chunk is the limit.
    streams = _streams(config)
    if streams:
        body["streams"] = streams
    return body


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


_LEAD = re.compile(r"^(\S+) ([^\s:\[]{1,64})(?:\[\d+\])?: (.*)$", re.S)


def to_line(row: dict, ts: int) -> dict:
    message = row.get("message") or ""
    source = row.get("source") or ""
    line = {"ts": ts, "message": message, "host": source, "address": _ip(row.get("gl2_remote_ip") or "") or _ip(source), "app": row.get("application_name") or "",
            "severity": row.get("level") or "info", "facility": row.get("facility") or 1}
    raw = nl.parse_raw(message)
    lead = None if raw or line["app"] else _LEAD.match(message)
    if lead and lead.group(1).lower() == source.lower():         # Graylog keeps "host program[pid]: " in front of an RFC 3164 message
        line.update(app=lead.group(2), message=lead.group(3))
    if raw:
        line.update(message=raw["message"], severity=raw["severity"], facility=raw["facility"], host=raw["host"] or source, app=raw["app"] or line["app"], msgid=raw.get("msgid", ""))
    return line


def read(client: nl.Client, config: dict, cursor: nl.Cursor, now: float | None = None) -> tuple[list[dict], bool]:
    limit = nl.max_lines(config)
    now_ms = int((now or time.time()) * 1000)
    text = client.call("POST", "/api/views/search/messages", body=_request(config, cursor.ts, now_ms, limit), headers={"Accept": "text/csv"}, raw=True)
    rows = list(csv.DictReader(io.StringIO(text or "")))
    entries = []
    for row in rows:
        ts = nl.to_ms(row.get("timestamp"))
        if ts is not None:
            entries.append((ts, row))
    entries.sort(key=lambda e: e[0])          # given oldest first; sorted again so the cursor cannot move past a line
    lines = []
    for ts, row in entries:
        lid = nl.line_id(ts, row.get("source"), row.get("message"), row.get("gl2_remote_ip"))
        if cursor.is_new(ts, lid):
            cursor.advance(ts, lid)
            lines.append(to_line(row, ts))
    return lines, len(rows) >= limit


# ------------------------------------------------------------------------------------------------ the plugin interface
def test(config: dict) -> dict:
    _streams(config)
    client = _client(config)
    system = client.call("GET", "/api/system")
    version = (system or {}).get("version", "?") if isinstance(system, dict) else "?"
    now_ms = int(time.time() * 1000)
    lines, more = read(client, {**config, "max_lines": 1000}, nl.Cursor(now_ms - 3600_000))
    count = f"{len(lines):,}{'+' if more else ''}"
    return {"message": f"Connected to Graylog {version}. {count} line{'s' if len(lines) != 1 else ''} in the last hour match."}


def fetch(config: dict) -> dict:
    client = _client(config)
    cursor = nl.Cursor.load(config)
    lines, more = read(client, config, cursor)
    return {"lines": lines, "cursor": cursor.dump(), "more": more}


def diagnose(config: dict) -> dict:
    """What this Graylog answers, by counts only (no values, no lines), for the plugin's author."""
    report: dict[str, Any] = {"steps": {}}
    try:
        client = _client(config)
        system = client.call("GET", "/api/system")
        report["steps"]["system"] = {"ok": True, "version": (system or {}).get("version") if isinstance(system, dict) else None}
        lines, more = read(client, {**config, "max_lines": 200}, nl.Cursor(int(time.time() * 1000) - 3600_000))
        report["steps"]["read"] = {"ok": True, "lines": len(lines), "more": more, "with_host": sum(1 for x in lines if x["host"]),
                                   "with_address": sum(1 for x in lines if x["address"]), "with_level": sum(1 for x in lines if x["severity"] != "info")}
    except nl.LogSourceError as exc:
        report["error"] = nl.problem(exc, config)
    return report
