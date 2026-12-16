"""Scans & events -> Device logs: search the syslog lines devices send (app/logstore.py). Settings -> Device logs: how much is kept.

Logs can hold user names and the odd password typed into the wrong field, so reading them is for administrators and operators (and a
custom role with the "device logs" capability), never for a viewer or a customer view. A download is written to the audit log.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from app import audit, inbound, logforward, logsource, logstore
from app.api.devices import get_conn
from app.auth import client_ip, identify, require_admin

router = APIRouter(prefix="/api/device-logs", tags=["device-logs"])
EXPORT_MAX = 100_000


def _store(request: Request) -> logstore.Store:
    return logstore.for_path(request.app.state.db_path)


def _filters(q: str, device_id: int | None, sender: str, severity: str, since: str, until: str, source: str, unknown: bool) -> dict[str, Any]:
    try:
        return {"q": q, "device_id": device_id, "sender": sender.strip(), "severity": severity, "since": logstore.parse_time(since),
                "until": logstore.parse_time(until), "source": source, "unknown": unknown}
    except logstore.LogStoreError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


def _masked(request: Request, lines: list[dict]) -> list[dict]:
    """An AI assistant's token (MCP, the assistant API) reads the lines with passwords and keys replaced by ***."""
    who = identify(request)
    if who is not None and who.assistant:
        for x in lines:
            x["message"] = logstore.mask_secrets(x["message"])
    return lines


def _names(conn, lines: list[dict]) -> list[dict]:
    ids = sorted({x["device_id"] for x in lines if x["device_id"] is not None})
    names: dict[int, str] = {}
    if ids:
        for r in conn.execute(f"SELECT id, COALESCE(custom_name, hostname, primary_ip) AS n FROM devices WHERE id IN ({','.join('?' * len(ids))})", ids):   # noqa: S608
            names[r["id"]] = r["n"]
    for x in lines:
        x["device"] = names.get(x["device_id"]) if x["device_id"] is not None else None
    return lines


Q = Query("", max_length=500)


@router.get("")
def search(request: Request, conn=Depends(get_conn), q: str = Q, device_id: int | None = None, sender: str = Query("", max_length=64),
           severity: str = Query("", max_length=12), since: str = Query("", max_length=40), until: str = Query("", max_length=40),
           source: str = Query("", max_length=100), unknown: bool = False, before_id: int | None = None, after_id: int | None = None,
           limit: int = Query(50, ge=1, le=logstore.PAGE_MAX)) -> dict:
    """The lines that match, newest first. `before_id` pages back; `after_id` returns only what is newer (the live view)."""
    try:
        out = _store(request).search(limit=limit, before_id=before_id, after_id=after_id, **_filters(q, device_id, sender, severity, since, until, source, unknown))
    except logstore.LogStoreError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    _names(conn, _masked(request, out["lines"]))
    return out


@router.get("/histogram")
def histogram(request: Request, q: str = Q, device_id: int | None = None, sender: str = Query("", max_length=64), severity: str = Query("", max_length=12),
              since: str = Query("", max_length=40), until: str = Query("", max_length=40), source: str = Query("", max_length=100), unknown: bool = False,
              buckets: int = Query(60, ge=10, le=200)) -> dict:
    """How many lines match per time slot (the bars above the list)."""
    try:
        return _store(request).histogram(buckets=buckets, **_filters(q, device_id, sender, severity, since, until, source, unknown))
    except logstore.LogStoreError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.get("/status")
def status(request: Request, conn=Depends(get_conn)) -> dict:
    """What is stored, the limits, whether anything is listening, and who sends."""
    store = _store(request)
    receiver = getattr(request.app.state, "inbound", None)
    pol = inbound.get_policy(conn)["syslog"]
    listening = bool(receiver and (receiver.transports.get("syslog") or receiver.servers))
    senders = _names(conn, store.senders(50))
    return {"stats": store.stats(), "policy": logstore.get_policy(conn), "listening": listening,
            "receiving": {"udp": pol["enabled"], "tcp": pol["tcp_enabled"], "tls": pol["tls_enabled"]}, "senders": senders,
            "severities": logstore.SEVERITIES, "passed_on": _passed_on(conn, receiver, _admin(request)), "fetched_from": _fetched_from(request, conn, _admin(request))}


def _admin(request: Request) -> bool:
    principal = getattr(request.state, "user", None) or identify(request)
    return bool(principal and principal.is_admin)


def _fetched_from(request: Request, conn, admin: bool) -> list[dict]:
    """The log files and log server plugins that lines are read from, and whether that works (no addresses or paths beyond the pattern)."""
    from app.plugins.service import PluginService, get_state, get_status

    out = []
    files = logsource.get_files(conn)
    if files["enabled"]:
        reader = getattr(request.app.state, "logfiles", None)
        st = reader.status() if reader is not None else {}
        out.append({"source": "files", "name": "Log files " + ", ".join(files["patterns"]), "ok": not st.get("error"), "error": st.get("error") if admin else None, "lines": st.get("lines", 0)})
    service = PluginService(request.app.state.db_path, request.app.state.settings.data_dir)
    for plugin in service.plugins().values():
        if plugin.manifest and plugin.manifest.get("kind") == "logs" and get_state(conn, plugin)["enabled"]:
            st = get_status(conn, plugin.id) or {}
            out.append({"source": f"plugin:{plugin.id}", "name": plugin.manifest.get("name", plugin.id), "ok": st.get("ok"), "error": st.get("error") if admin else None, "last": st.get("ts")})
    return out


def _passed_on(conn, receiver, admin: bool) -> list[dict]:
    """Per syslog server that gets a copy: its name, whether sending works, and how much waits. No addresses for operators (an error text names the server)."""
    status = {s["id"]: s for s in (receiver.forwarder.status() if receiver is not None else [])}
    out = []
    for d in logforward.get(conn):
        st = status.get(d["id"], {})
        out.append({"name": d["name"] or d["protocol"].upper() + " server", "enabled": d["enabled"], "ok": st.get("ok"), "error": st.get("error") if st.get("ok") is False and admin else None,
                    "queued": st.get("queued", 0), "sent": st.get("sent", 0), "dropped": st.get("dropped", 0)})
    return out


@router.get("/export")
def export(request: Request, conn=Depends(get_conn), q: str = Q, device_id: int | None = None, sender: str = Query("", max_length=64),
           severity: str = Query("", max_length=12), since: str = Query("", max_length=40), until: str = Query("", max_length=40),
           source: str = Query("", max_length=100), unknown: bool = False, format: str = Query("csv", pattern="^(csv|txt)$")) -> Response:  # noqa: A002
    """The matching lines (at most 100,000, newest first) as CSV or as plain syslog-like text. Written to the audit log."""
    filters = _filters(q, device_id, sender, severity, since, until, source, unknown)
    store = _store(request)
    lines: list[dict] = []
    before = None
    try:
        while len(lines) < EXPORT_MAX:
            page = store.search(limit=logstore.PAGE_MAX, before_id=before, **filters)
            lines.extend(page["lines"])
            if not page["more"] or not page["lines"]:
                break
            before = page["lines"][-1]["id"]
    except logstore.LogStoreError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    lines = _names(conn, _masked(request, lines[:EXPORT_MAX]))
    described = ", ".join(f"{k}={v}" for k, v in {"q": q, "device": device_id, "sender": sender, "severity": severity, "since": since, "until": until}.items() if v)
    audit.record_by(conn, identify(request), client_ip(request), "GET", request.url.path, 200,
                    f"Downloaded {len(lines)} device log lines" + (f" ({described})" if described else ""))
    if format == "txt":
        body = "".join(f"{x['ts']} {x['sender']} {x['host'] or '-'} {x['severity']} {x['app'] + ': ' if x['app'] else ''}{x['message']}\n" for x in lines)
        return Response(body, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="device-logs.txt"'})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "device", "sender", "host", "severity", "facility", "app", "msgid", "device_time", "source", "message"])
    for x in lines:
        w.writerow([x["ts"], x["device"] or "", x["sender"], x["host"], x["severity"], x["facility"], x["app"], x["msgid"], x["dev_ts"], x["source"],
                    _no_formula(x["message"])])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="device-logs.csv"'})


def _no_formula(text: str) -> str:
    """A cell that starts like a formula is opened as text by a spreadsheet (a log line is written by whoever can send syslog)."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/{line_id}/context")
def context(line_id: int, request: Request, conn=Depends(get_conn), around: int = Query(10, ge=1, le=100)) -> dict:
    """The lines just before and after one line, from the same sender."""
    out = _store(request).context(line_id, around)
    if not out["lines"]:
        raise HTTPException(status_code=404, detail="no such line")
    _names(conn, _masked(request, out["lines"]))
    return out


@router.get("/settings")
def get_settings(request: Request, conn=Depends(get_conn)) -> dict:
    require_admin(request)
    return {"policy": logstore.get_policy(conn), "defaults": logstore.DEFAULTS, "severities": logstore.SEVERITIES, "stats": _store(request).stats()}


@router.put("/settings")
async def put_settings(body: dict, request: Request, conn=Depends(get_conn)) -> dict:
    """Save how much is kept. A smaller limit takes effect at once (the oldest lines are removed now)."""
    require_admin(request)
    try:
        policy = logstore.save_policy(conn, body)
    except logstore.LogStoreError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    receiver = getattr(request.app.state, "inbound", None)
    if receiver is not None:
        receiver.refresh()
    import asyncio

    await asyncio.to_thread(_store(request).prune, policy["days"], policy["max_mb"] * 1024 * 1024)
    return {"policy": policy, "defaults": logstore.DEFAULTS, "severities": logstore.SEVERITIES, "stats": _store(request).stats()}


@router.post("/clear")
async def clear(request: Request) -> dict:
    """Remove every stored line."""
    require_admin(request)
    import asyncio

    return {"removed": await asyncio.to_thread(_store(request).clear)}


# ------------------------------------------------------------------------------------------------ passing lines on (app/logforward.py)
def _forward_view(request: Request, conn) -> dict:
    receiver = getattr(request.app.state, "inbound", None)
    dests = logforward.get(conn)
    status = receiver.forwarder.status() if receiver is not None else [{"id": d["id"], "queued": 0, "sent": 0, "dropped": 0, "ok": None, "error": None, "last": None} for d in dests]
    return {"destinations": dests, "status": status, "severities": logstore.SEVERITIES, "max": logforward.MAX_DESTINATIONS}


@router.get("/forward")
def get_forward(request: Request, conn=Depends(get_conn)) -> dict:
    """The syslog servers that get a copy of every line, with what waits and what went wrong."""
    require_admin(request)
    return _forward_view(request, conn)


@router.put("/forward")
def put_forward(body: dict, request: Request, conn=Depends(get_conn)) -> dict:
    require_admin(request)
    try:
        logforward.save(conn, body.get("destinations"), inbound.own_ports(inbound.get_policy(conn)))
    except logforward.ForwardError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    receiver = getattr(request.app.state, "inbound", None)
    if receiver is not None:
        receiver.refresh()
    return _forward_view(request, conn)


@router.post("/forward/{dest_id}/test")
async def test_forward(dest_id: str, request: Request, conn=Depends(get_conn)) -> dict:
    """Send one test line to a saved destination now."""
    require_admin(request)
    dest = next((d for d in logforward.get(conn) if d["id"] == dest_id), None)
    if dest is None:
        raise HTTPException(status_code=404, detail="no such destination: save it first")
    import asyncio

    try:
        await asyncio.to_thread(logforward.test_line, dest)
    except logforward.ForwardError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    return {"ok": True}


# ------------------------------------------------------------------------------------------------ reading log files (app/logsource.py)
def _files_view(request: Request, conn) -> dict:
    reader = getattr(request.app.state, "logfiles", None)
    root = logsource.files_root()
    cfg = logsource.get_files(conn)
    status = reader.status() if reader is not None else {"root": str(root), "root_exists": root.is_dir()}
    found = [str(p.relative_to(root.resolve())) for p in logsource.matching_files(cfg["patterns"], root)][:50] if cfg["patterns"] else []
    return {"settings": cfg, "status": status, "matching": found}


@router.get("/files")
def get_files(request: Request, conn=Depends(get_conn)) -> dict:
    """Which log files in the mounted log folder are read, and what was read."""
    require_admin(request)
    return _files_view(request, conn)


@router.put("/files")
def put_files(body: dict, request: Request, conn=Depends(get_conn)) -> dict:
    require_admin(request)
    try:
        logsource.save_files(conn, body)
    except logsource.FileSourceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return _files_view(request, conn)
