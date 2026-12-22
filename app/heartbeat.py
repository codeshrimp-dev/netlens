"""The outside heartbeat: Netlens calls an address on another service every minute, for as long as it is well. When the calls stop, that service sends the alert.

Netlens cannot tell anyone that its own host, its container or its internet line is down; somebody outside has to notice. This works with every service that watches for a
call that stays away: healthchecks.io (or your own copy of it), an Uptime Kuma "push" monitor on another machine, Better Stack, Cronitor and the like.

A program that is up but no longer watches anything must not keep saying it is fine, so before each call Netlens looks at itself (`unwell`): are the scans and checks still
making their rounds, can the database be written, can alerts still be sent. When something is wrong it says so where the service has a way to hear that, and otherwise stays
silent, which has the same effect a few minutes later.

The address is a secret (whoever has it can keep the alarm quiet): it is stored encrypted, never shown again, and never part of an error or a log line. The call carries no
names, addresses or numbers of the network, only "ok" or one of the fixed reasons below.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from app import background, safenet
from app.db import get_setting, opened, set_setting
from app.stats import utcnow

log = logging.getLogger(__name__)

KEY = "heartbeat.config"             # holds the address: encrypted (vault.SECRET_KEYS)
STATUS = "heartbeat.status"
EVERY = (60, 300)                    # seconds between two calls, as offered
TIMEOUT_S = 10
LOOK_S = 10.0                        # how often the loop looks whether a call is due
AGAIN_S = 20.0                       # something wrong is looked at once more after this long, so that a short lock of the database is not an alarm
LATE_ALERTS_S = 1800                 # alerts that wait longer than this, on every channel, count as stuck
UNDELIVERED = 3                      # calls in a row that did not arrive: worth a line under Needs attention

CHECKS_LATE = "the checks are late"
KEEPS_STOPPING = "a monitoring task keeps stopping"
NOT_WRITABLE = "the database cannot be written"
ALERTS_STUCK = "alerts cannot be sent"

Caller = Callable[[str, bytes | None], tuple[int, str]]


class HeartbeatError(ValueError):
    """A sentence for the user. Never holds the address."""


# ----------------------------------------------------------------------------- the settings
def config(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        doc = json.loads(get_setting(conn, KEY) or "{}")
    except ValueError:
        doc = {}
    doc = doc if isinstance(doc, dict) else {}
    url = str(doc.get("url") or "")
    every = doc.get("every")
    return {"enabled": bool(doc.get("enabled")) and bool(url), "url": url, "every": every if every in EVERY else EVERY[0]}


def service_of(url: str) -> tuple[str, str]:
    """(kind, name) of the service behind an address, from its shape. The kind decides how "something is wrong" is said."""
    parts = urllib.parse.urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path
    if host == "hc-ping.com" or re.search(r"/ping/[0-9a-f-]{36}/?$", path):
        return "healthchecks", "healthchecks.io" if host == "hc-ping.com" else "Healthchecks"
    if re.search(r"/api/push/[^/]+/?$", path):
        return "kuma", "Uptime Kuma"
    if re.search(r"/api/v1/heartbeat/[^/]+/?$", path):
        return "betterstack", "Better Stack"
    if host.endswith("cronitor.link"):
        return "cronitor", "Cronitor"
    return "plain", ""


def _is_local(host: str) -> bool:
    """The host is on a private network (by address, or everything its name points to)."""
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        pass
    try:
        found = {i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return False
    return bool(found) and all(ipaddress.ip_address(a).is_private for a in found)


def clean_url(raw: Any) -> str:
    url = str(raw or "").strip()
    if len(url) > 500 or re.search(r"[\s\x00-\x1f]", url):
        raise HeartbeatError("that is not a valid address")
    try:
        url = safenet.check_url(url, what="the address")
    except safenet.BlockedAddress as exc:
        raise HeartbeatError(str(exc)) from None
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() == "http" and not _is_local(parts.hostname or ""):
        raise HeartbeatError("use the https:// address: over http anyone on the way can read it (http is only accepted for a service on your own network)")
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def save(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    """Change what is given; `url` None keeps the stored address, "" removes it."""
    cur = config(conn)
    if data.get("every") is not None:
        if data["every"] not in EVERY:
            raise HeartbeatError("choose one of the offered intervals")
        cur["every"] = data["every"]
    if data.get("url") is not None:
        cur["url"] = clean_url(data["url"]) if str(data["url"]).strip() else ""
        set_setting(conn, STATUS, "{}")               # what is known about the old address says nothing about this one
    if data.get("enabled") is not None:
        cur["enabled"] = bool(data["enabled"])
        if cur["enabled"] and not cur["url"]:
            raise HeartbeatError("enter the address your heartbeat service gave you")
    if not cur["url"]:
        cur["enabled"] = False
    set_setting(conn, KEY, json.dumps(cur))
    return cur


def status(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        doc = json.loads(get_setting(conn, STATUS) or "{}")
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def public(conn: sqlite3.Connection) -> dict[str, Any]:
    """What the page and the assistant may see: everything but the address (only the host it is on)."""
    cfg = config(conn)
    return {
        "enabled": cfg["enabled"],
        "every": cfg["every"],
        "intervals": list(EVERY),
        "url_set": bool(cfg["url"]),
        "host": (urllib.parse.urlsplit(cfg["url"]).hostname or "") if cfg["url"] else "",
        "service": service_of(cfg["url"])[1] if cfg["url"] else "",
        "status": status(conn),
    }


# ----------------------------------------------------------------------------- is Netlens well?
def _alerts_stuck(conn: sqlite3.Connection, now: float | None = None) -> bool:
    """Every channel that is on failed at its last message and has had one waiting for half an hour. (One broken channel among several is not this: the others still work.)"""
    from datetime import UTC, datetime

    from app.notify.channels import load_channels
    from app.stamps import STAMP

    channels = [c for c in load_channels(conn) if c.get("enabled")]
    if not channels or any((c.get("status") or {}).get("ok") is not False for c in channels):
        return False
    before = datetime.fromtimestamp((now or time.time()) - LATE_ALERTS_S, UTC).strftime(STAMP)
    return all(conn.execute("SELECT 1 FROM events WHERE id > ? AND ts < ? LIMIT 1", (c.get("last_event_id") or 0, before)).fetchone() for c in channels)


def unwell(db_path: str) -> str | None:
    """One of the fixed reasons when Netlens is up but not doing its work; None when all is well."""
    if background.silent():
        return CHECKS_LATE
    if any(p["name"] in background.ESSENTIAL for p in background.problems()):
        return KEEPS_STOPPING
    try:
        with opened(db_path) as conn:
            set_setting(conn, "heartbeat.write_test", str(int(time.time())))
            if _alerts_stuck(conn):
                return ALERTS_STUCK
    except sqlite3.Error:
        return NOT_WRITABLE
    return None


# ----------------------------------------------------------------------------- the call
def _call(url: str, body: bytes | None) -> tuple[int, str]:
    request = urllib.request.Request(url, data=body, headers={"User-Agent": "Netlens"}, method="GET" if body is None else "POST")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as resp:  # noqa: S310 - http(s) only, checked by clean_url and again in deliver
            return resp.status, resp.read(500).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def _with_query(url: str, **values: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k not in values] + list(values.items())
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


def _with_path(url: str, tail: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(parts._replace(path=parts.path.rstrip("/") + tail))


def request_for(url: str, reason: str | None) -> tuple[str, bytes | None] | None:
    """What to call: (address, body), or None when there is nothing to call because this service only understands silence."""
    kind = service_of(url)[0]
    if kind == "healthchecks":
        return (_with_path(url, "/fail"), reason.encode()) if reason else (url, None)
    if kind == "kuma":
        return _with_query(url, status="down" if reason else "up", msg=reason or "OK"), None
    if kind == "betterstack":
        return (_with_path(url, "/fail"), None) if reason else (url, None)
    if kind == "cronitor":
        return _with_query(url, state="fail" if reason else "complete"), None
    return None if reason else (url, None)


def deliver(url: str, reason: str | None = None, call: Caller = _call) -> str:
    """Make the call. Returns "ok", "fail" (told the service something is wrong) or "silent"; HeartbeatError when it did not arrive."""
    what = request_for(url, reason)
    if what is None:
        return "silent"
    try:
        safenet.check_url(what[0], what="the address")
        code, answer = call(*what)
    except safenet.BlockedAddress as exc:
        raise HeartbeatError(str(exc)) from None
    except (OSError, ValueError) as exc:                       # the text of these can hold the address: only the kind of error goes on
        why = getattr(exc, "reason", exc)
        if isinstance(why, socket.gaierror):
            text = "its name cannot be found (DNS)"
        elif isinstance(why, TimeoutError):
            text = "no answer in time"
        elif "CERTIFICATE" in str(why).upper():
            text = "its certificate is not accepted"
        else:
            text = why.strerror if isinstance(why, OSError) and why.strerror else type(why).__name__
        raise HeartbeatError(f"the service cannot be reached: {text}") from None
    if code == 404 or "not found" in answer.lower():            # healthchecks.io answers 200 "OK (not found)" to an address it does not know
        raise HeartbeatError("the service does not know this address (or its monitor is paused)")
    if not 200 <= code < 300:
        raise HeartbeatError(f"the service answered with an error (HTTP {code})")
    return "fail" if reason else "ok"


def note(conn: sqlite3.Connection, sent: str | None, reason: str | None = None, error: str | None = None) -> dict[str, Any]:
    """Remember how the last call went."""
    before = status(conn)
    now = utcnow()
    doc: dict[str, Any] = {"at": now, "sent": sent, "reason": reason, "error": error}
    if error:
        doc.update(times=int(before.get("times") or 0) + 1, since=before.get("since") if before.get("error") else now, last_ok=before.get("last_ok"))
    else:
        doc["last_ok"] = now if sent != "silent" else before.get("last_ok")
    set_setting(conn, STATUS, json.dumps(doc))
    return doc


def attention(conn: sqlite3.Connection) -> list[dict[str, str]]:
    cfg, st = config(conn), status(conn)
    if not cfg["enabled"]:
        return []
    if st.get("error") and (st.get("times") or 0) >= UNDELIVERED:
        return [{"level": "warn", "text": f"The outside heartbeat does not arrive: {st['error']}", "href": "#/settings/heartbeat"}]
    if st.get("reason"):
        return [{"level": "bad", "text": f"Netlens itself: {st['reason']}, so the outside heartbeat reports a problem", "href": "#/settings/heartbeat"}]
    return []


# ----------------------------------------------------------------------------- the task
async def one_round(db_path: str, cfg: dict[str, Any], *, call: Caller = _call, again: float = AGAIN_S) -> None:
    reason = await asyncio.to_thread(unwell, db_path)
    if reason:
        await asyncio.sleep(again)
        reason = await asyncio.to_thread(unwell, db_path)
    sent = error = None
    try:
        sent = await asyncio.to_thread(deliver, cfg["url"], reason, call)
    except HeartbeatError as exc:
        error = str(exc)
    before = _said.get("what")
    _said["what"] = (sent, reason, error)
    if before != _said["what"]:                                 # once per change, not every minute
        if error:
            log.warning("the outside heartbeat did not arrive: %s", error)
        elif reason:
            log.error("the outside heartbeat reports a problem: %s", reason)
        elif before is not None:
            log.info("the outside heartbeat arrives again")

    def store() -> None:
        with opened(db_path) as conn:
            if config(conn)["url"] == cfg["url"]:                # it may have been changed while the call was under way
                note(conn, sent, reason, error)

    try:
        await asyncio.to_thread(store)
    except sqlite3.Error:
        log.debug("could not store the result of the heartbeat", exc_info=True)


_said: dict[str, Any] = {}


async def loop(db_path: str, *, look: float = LOOK_S, call: Caller = _call) -> None:
    """Call every minute (or five) while it is switched on. The settings are read each round; when even that fails, the last known ones are used: a database that cannot be
    read is exactly what the outside should hear about."""
    known: dict[str, Any] | None = None
    last = float("-inf")
    last_url = None

    def read() -> dict[str, Any]:
        with opened(db_path) as conn:
            return config(conn)

    while True:
        try:
            known = await asyncio.to_thread(read)
        except sqlite3.Error:
            log.debug("could not read the heartbeat settings", exc_info=True)
        if known and known["enabled"] and (time.monotonic() - last >= known["every"] - 1 or known["url"] != last_url):
            last, last_url = time.monotonic(), known["url"]
            await one_round(db_path, known, call=call)
        await asyncio.sleep(look)
