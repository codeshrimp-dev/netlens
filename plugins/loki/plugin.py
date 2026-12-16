"""Grafana Loki plugin (kind "logs"): the device log lines that a Loki already holds, so they can be searched in Netlens next to the syslog it receives.

Read-only: GET requests to /loki/api/v1 (labels and query_range). Only lines that match the stream selector in the settings are read, from where the
last call stopped (a new source starts with the last hour). A line stored as it came (beginning with <priority>) gives its own severity, host and
program; otherwise they come from the stream's labels.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

import netlens_logs as nl

EXAMPLE = "https://loki.example.com:3100"
HOST_LABELS = ["host", "hostname", "host_name", "source", "instance", "device"]
APP_LABELS = ["app", "appname", "application", "program", "service_name", "service", "job"]
LEVEL_LABELS = ["level", "severity", "detected_level", "syslog_severity", "severity_text"]
FACILITY_LABELS = ["facility", "syslog_facility"]
ADDRESS_LABELS = ["ip", "address", "source_ip", "remote_ip"]


def _labels(config: dict, key: str, defaults: list[str]) -> list[str]:
    text = str(config.get(key) or "").strip()
    return [x.strip() for x in text.split(",") if x.strip()] or defaults


def _query(config: dict) -> str:
    """The selector, optionally followed by line filters: {job="syslog"} |= "error". A metric query (count_over_time) is refused: it returns no lines."""
    query = str(config.get("query") or "").strip() or '{job=~".+"}'
    if not query.startswith("{") or len(query) > 2000:
        raise nl.LogSourceError('the query must start with a stream selector such as {job="syslog"}')
    return query


def _client(config: dict) -> nl.Client:
    tenant = str(config.get("tenant") or "").strip()
    if tenant and not re.match(r"^[A-Za-z0-9_.|!*'()-]{1,150}$", tenant):
        raise nl.LogSourceError("the tenant (X-Scope-OrgID) holds letters, digits and _ . - | only")
    return nl.Client(config, EXAMPLE, headers={"X-Scope-OrgID": tenant} if tenant else None)


def _ip(value: str) -> str:
    host = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


def to_line(ns: str, text: str, labels: dict, config: dict) -> dict:
    raw = nl.parse_raw(text)
    host = next((str(labels[k]) for k in _labels(config, "host_label", HOST_LABELS) if labels.get(k)), "")
    app = next((str(labels[k]) for k in _labels(config, "app_label", APP_LABELS) if labels.get(k)), "")
    level = next((labels[k] for k in LEVEL_LABELS if labels.get(k)), None)
    facility = next((labels[k] for k in FACILITY_LABELS if labels.get(k)), None)
    address = next((_ip(str(labels[k])) for k in ADDRESS_LABELS if labels.get(k) and _ip(str(labels[k]))), "") or _ip(host)
    line = {"ts": int(ns) // 1_000_000, "message": text, "host": host.split(":")[0] if _ip(host) else host, "address": address, "app": app,
            "severity": level if level is not None else "info", "facility": facility if facility is not None else 1}
    if raw:
        line.update(message=raw["message"], severity=raw["severity"], facility=raw["facility"], host=raw["host"] or line["host"], app=raw["app"] or line["app"],
                    msgid=raw.get("msgid", ""))
    return line


def read(client: nl.Client, config: dict, cursor: nl.Cursor, now: float | None = None) -> tuple[list[dict], bool]:
    """The lines after the cursor, oldest first, and whether more wait."""
    limit = nl.max_lines(config)
    now_ns = int((now or time.time()) * 1e9)
    start_ns = max(cursor.ts * 1_000_000, now_ns - 30 * 86400 * 10**9)         # Loki refuses ranges longer than its limit (30 days by default)
    answer = client.call("GET", "/loki/api/v1/query_range", {"query": _query(config), "start": str(start_ns), "end": str(now_ns), "limit": str(limit),
                                                             "direction": "forward"})
    data = (answer or {}).get("data") or {}
    if data.get("resultType") not in (None, "streams"):
        raise nl.LogSourceError("the query returns numbers, not log lines: use a stream selector with line filters only")
    entries = []
    for stream in data.get("result") or []:
        labels = stream.get("stream") or {}
        for value in stream.get("values") or []:
            if isinstance(value, list) and len(value) >= 2:
                entries.append((int(value[0]), str(value[1]), labels))
    entries.sort(key=lambda e: e[0])
    lines = []
    for ns, text, labels in entries:
        ms = ns // 1_000_000
        lid = nl.line_id(ns, sorted(labels.items()), text)
        if cursor.is_new(ms, lid):
            cursor.advance(ms, lid)
            lines.append(to_line(str(ns), text, labels, config))
    return lines, len(entries) >= limit


# ------------------------------------------------------------------------------------------------ the plugin interface
def test(config: dict) -> dict:
    _query(config)
    client = _client(config)
    labels = client.call("GET", "/loki/api/v1/labels")
    names = labels.get("data") or [] if isinstance(labels, dict) else []
    cursor = nl.Cursor(int((time.time() - 3600) * 1000))
    lines, more = read(client, {**config, "max_lines": 1000}, cursor)
    count = f"{len(lines):,}{'+' if more else ''}"
    return {"message": f"Connected to Loki ({len(names)} labels). {count} line{'s' if len(lines) != 1 else ''} in the last hour match the query."}


def fetch(config: dict) -> dict:
    client = _client(config)
    cursor = nl.Cursor.load(config)
    lines, more = read(client, config, cursor)
    return {"lines": lines, "cursor": cursor.dump(), "more": more}


def diagnose(config: dict) -> dict:
    """What this Loki answers, by label names and counts only (no label values, no lines), for the plugin's author."""
    report: dict[str, Any] = {"steps": {}}
    try:
        client = _client(config)
        labels = client.call("GET", "/loki/api/v1/labels")
        report["steps"]["labels"] = {"ok": True, "names": sorted((labels or {}).get("data") or [])[:60]}
        cursor = nl.Cursor(int((time.time() - 3600) * 1000))
        lines, more = read(client, {**config, "max_lines": 200}, cursor)
        report["steps"]["query"] = {"ok": True, "lines": len(lines), "more": more, "with_host": sum(1 for x in lines if x["host"]),
                                    "with_address": sum(1 for x in lines if x["address"]), "raw_syslog": sum(1 for x in lines if isinstance(x["severity"], int))}
    except nl.LogSourceError as exc:
        report["error"] = nl.problem(exc, config)
    return report
