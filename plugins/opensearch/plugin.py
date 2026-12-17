"""Elasticsearch / OpenSearch plugin (kind "logs"): the device log lines that an Elasticsearch or OpenSearch already holds (Elastic Agent or Filebeat
syslog, Logstash, Fluent Bit, Vector, Graylog's own indices), so they can be searched in Netlens next to the syslog it receives.

Read-only: GET / for the version and POST <index>/_search and _count, which only read. The fields of a line are looked up by a list of usual names
(Elastic Common Schema first), each list can be replaced in the settings.
"""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.parse
from typing import Any

import netlens_logs as nl

EXAMPLE = "https://opensearch.example.com:9200"
INDEX = re.compile(r"^[A-Za-z0-9_.*,+-]{1,300}$")
FIELD = re.compile(r"^[A-Za-z0-9_.@-]{1,120}$")
FIELDS = {
    "time_field": ["@timestamp"],
    "message_fields": ["message", "event.original", "log.original", "msg", "full_message"],
    "host_fields": ["log.syslog.hostname", "host.hostname", "host.name", "hostname", "source", "host"],
    "address_fields": ["host.ip", "source.ip", "log.source.address", "gl2_remote_ip", "ip"],
    "app_fields": ["log.syslog.appname", "process.name", "application_name", "program", "app", "service.name"],
    "severity_fields": ["log.syslog.severity.code", "log.syslog.severity.name", "log.level", "level", "severity", "syslog.severity"],
    "facility_fields": ["log.syslog.facility.code", "log.syslog.facility.name", "facility"],
}


def fields(config: dict, key: str) -> list[str]:
    text = str(config.get(key) or "").strip()
    names = [x.strip() for x in text.split(",") if x.strip()] or FIELDS[key]
    for n in names:
        if not FIELD.match(n):
            raise nl.LogSourceError(f"{n[:40]}: a field name holds letters, digits and _ . @ - only")
    return names


def _index(config: dict) -> str:
    index = str(config.get("index") or "").strip()
    if not INDEX.match(index) or index.startswith(("-", "_", "+")):
        raise nl.LogSourceError("enter the index or index pattern that holds the lines, such as logs-* or filebeat-*,syslog-* (letters, digits, * , . _ -)")
    return index


def _client(config: dict) -> nl.Client:
    login = str(config.get("login") or "basic")
    token_scheme = {"apikey": "apikey", "bearer": "bearer"}.get(login)
    cfg = {**config, "token_scheme": token_scheme} if token_scheme else {**config, "token": ""}
    return nl.Client(cfg, EXAMPLE)


def _filter(config: dict, since_ms: int, until_ms: int) -> dict:
    time_field = fields(config, "time_field")[0]
    must: list[dict] = [{"range": {time_field: {"gte": since_ms, "lte": until_ms, "format": "epoch_millis"}}}]
    text = str(config.get("query") or "").strip()
    if text:
        if len(text) > 2000:
            raise nl.LogSourceError("the query is too long")
        must.append({"query_string": {"query": text}})
    return {"bool": {"filter": must}}


def _ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return ""


def to_line(hit: dict, config: dict, ts: int) -> dict | None:
    src = hit.get("_source") or {}
    message = nl.first(src, fields(config, "message_fields"))
    if message is None:
        return None
    message = message if isinstance(message, str) else str(message)
    host = nl.first(src, fields(config, "host_fields"))
    host = host if isinstance(host, str) else (host.get("name") or host.get("hostname") or "") if isinstance(host, dict) else ""
    address = _ip(nl.first(src, fields(config, "address_fields")) or "") or _ip(host)
    app = nl.first(src, fields(config, "app_fields"))
    line = {"ts": ts, "message": message, "host": host, "address": address, "app": app if isinstance(app, str) else "",
            "severity": nl.first(src, fields(config, "severity_fields")), "facility": nl.first(src, fields(config, "facility_fields"))}
    if line["severity"] is None:
        line["severity"] = "info"
    if line["facility"] is None:
        line["facility"] = 1
    raw = nl.parse_raw(message)
    if raw:
        line.update(message=raw["message"], severity=raw["severity"], facility=raw["facility"], host=raw["host"] or host, app=raw["app"] or line["app"], msgid=raw.get("msgid", ""))
    if isinstance(line["severity"], dict):
        line["severity"] = line["severity"].get("code", "info")
    if isinstance(line["facility"], dict):
        line["facility"] = line["facility"].get("code", 1)
    return line


def read(client: nl.Client, config: dict, cursor: nl.Cursor, now: float | None = None) -> tuple[list[dict], bool]:
    limit = nl.max_lines(config)
    now_ms = int((now or time.time()) * 1000)
    time_field = fields(config, "time_field")[0]
    body = {"size": limit, "sort": [{time_field: {"order": "asc"}}], "query": _filter(config, cursor.ts, now_ms), "track_total_hits": False}
    answer = client.call("POST", f"/{urllib.parse.quote(_index(config), safe='*,')}/_search", {"ignore_unavailable": "true", "allow_no_indices": "true"}, body)
    hits = ((answer or {}).get("hits") or {}).get("hits") or []
    lines = []
    for hit in hits:
        sort = hit.get("sort") or []
        ts = nl.to_ms(sort[0]) if sort and isinstance(sort[0], (int, float)) and not isinstance(sort[0], bool) else None
        if ts is None:
            ts = nl.to_ms(nl.dig(hit.get("_source") or {}, time_field))
        if ts is None:
            continue
        lid = f"{hit.get('_index', '')}/{hit.get('_id', '')}"
        if not cursor.is_new(ts, lid):
            continue
        cursor.advance(ts, lid)
        line = to_line(hit, config, ts)
        if line is not None:
            lines.append(line)
    return lines, len(hits) >= limit


# ------------------------------------------------------------------------------------------------ the plugin interface
def _version(client: nl.Client) -> str:
    """The product and version; a user that may only read log indices is refused this (HTTP 403) and that is fine: the search is what counts."""
    try:
        info = client.call("GET", "/")
    except nl.LogSourceAuthError as exc:
        if exc.status != 403:
            raise
        return "the cluster"
    version = (info or {}).get("version") or {}
    product = "OpenSearch" if version.get("distribution") == "opensearch" else "Elasticsearch"
    return f"{product} {version.get('number', '?')}"


def test(config: dict) -> dict:
    _index(config)
    fields(config, "time_field")
    client = _client(config)
    what = _version(client)
    now_ms = int(time.time() * 1000)
    count = client.call("POST", f"/{urllib.parse.quote(_index(config), safe='*,')}/_count", {"ignore_unavailable": "true", "allow_no_indices": "true"},
                        {"query": _filter(config, now_ms - 3600_000, now_ms)})
    n = int((count or {}).get("count") or 0)
    if not n:
        return {"message": f"Connected to {what}, but no lines of the last hour match (is the index pattern right, and the time field?)"}
    lines, _ = read(client, {**config, "max_lines": 20}, nl.Cursor(now_ms - 3600_000))
    found = sum(1 for x in lines if x["host"] or x["address"])
    return {"message": f"Connected to {what}: {n:,} line{'s' if n != 1 else ''} in the last hour. Of the first {len(lines)}, {found} name a host."}


def fetch(config: dict) -> dict:
    client = _client(config)
    cursor = nl.Cursor.load(config)
    lines, more = read(client, config, cursor)
    return {"lines": lines, "cursor": cursor.dump(), "more": more}


def diagnose(config: dict) -> dict:
    """What this server answers, by field names and counts only (no values, no lines), for the plugin's author."""
    report: dict[str, Any] = {"steps": {}}
    try:
        client = _client(config)
        report["steps"]["version"] = {"ok": True, "text": _version(client)}
        now_ms = int(time.time() * 1000)
        answer = client.call("POST", f"/{urllib.parse.quote(_index(config), safe='*,')}/_search", {"ignore_unavailable": "true", "allow_no_indices": "true"},
                             {"size": 5, "query": _filter(config, now_ms - 3600_000, now_ms)})
        hits = ((answer or {}).get("hits") or {}).get("hits") or []

        def keys(doc: Any, prefix: str = "") -> list[str]:
            out = []
            for k, v in (doc.items() if isinstance(doc, dict) else []):
                out += keys(v, f"{prefix}{k}.") if isinstance(v, dict) else [prefix + k]
            return out

        report["steps"]["sample"] = {"ok": True, "hits": len(hits), "fields": sorted({k for h in hits for k in keys(h.get("_source") or {})})[:120]}
        lines, more = read(client, {**config, "max_lines": 200}, nl.Cursor(now_ms - 3600_000))
        report["steps"]["read"] = {"ok": True, "lines": len(lines), "more": more, "with_host": sum(1 for x in lines if x["host"]),
                                   "with_address": sum(1 for x in lines if x["address"])}
    except nl.LogSourceError as exc:
        report["error"] = nl.problem(exc, config)
    return report
