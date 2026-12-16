"""Device logs: the syslog lines devices send (or that Netlens reads from another log server), kept so they can be searched.

The lines live in a third SQLite file, `logs.db`, next to the main database (like `metrics.db`), so a chatty network never makes
the main database or its backups big: logs are left out of backups. A full-text index (SQLite FTS5) makes a search over millions
of lines quick. Two limits keep the file in check, whichever is reached first: the number of days to keep and the size of the
file; the oldest lines go first. Both are settings (Settings -> Device logs, `POLICY_KEY` in the main database).

What a user types in the search box is never handed to FTS as it is: `parse_query` turns it into quoted terms, so a stray quote,
bracket or keyword can not cause a syntax error or reach the index's own query language.

    words          every word must be in the line (any order)
    "a phrase"     these words next to each other
    -word          lines without this word (or -"a phrase")
    pref*          a word that starts with "pref"

An address such as 10.0.0.1 or a MAC address is searched as a phrase of its parts, so it is found as written.
"""

from __future__ import annotations

import calendar
import json
import logging
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from app.stamps import STAMP

log = logging.getLogger(__name__)

FILE_NAME = "logs.db"
POLICY_KEY = "logs.policy"
SEVERITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
MAX_LINE = 8192
MAX_FIELD = 200
DEFAULTS: dict[str, Any] = {
    "keep": True,              # store the lines at all (events are made either way)
    "days": 14,                # keep a line this many days
    "max_mb": 1024,            # and the file at most this big
    "min_severity": "debug",   # store lines at or above this severity
    "unknown": "keep",         # lines from a sender that is not a known device: keep (marked unknown) or drop
    "rate": 600,               # lines a sender may store per minute; the rest are counted and dropped
}
LIMITS = {"days": (1, 3650), "max_mb": (10, 1_000_000), "rate": (10, 100_000)}
PAGE_MAX = 500
PRUNE_BATCH = 5000

_stores: dict[str, Store] = {}
_lock = threading.Lock()


class LogStoreError(ValueError):
    pass


# ------------------------------------------------------------------------------------------------ policy
def clean_policy(data: dict) -> dict:
    data = data or {}
    out = dict(DEFAULTS)
    out["keep"] = bool(data.get("keep", DEFAULTS["keep"]))
    for key, (lo, hi) in LIMITS.items():
        try:
            value = int(data.get(key, DEFAULTS[key]))
        except (TypeError, ValueError):
            raise LogStoreError(f"{key}: a whole number is needed") from None
        if not lo <= value <= hi:
            raise LogStoreError({"days": f"keep lines between {lo} and {hi} days", "max_mb": f"the size limit must be between {lo} and {hi} MB",
                                 "rate": f"lines per sender and minute must be between {lo} and {hi}"}[key])
        out[key] = value
    sev = str(data.get("min_severity", DEFAULTS["min_severity"])).lower()
    if sev not in SEVERITIES:
        raise LogStoreError("the lowest severity to keep must be one of " + ", ".join(SEVERITIES))
    out["min_severity"] = sev
    unknown = str(data.get("unknown", DEFAULTS["unknown"])).lower()
    if unknown not in ("keep", "drop"):
        raise LogStoreError("lines from unknown senders: keep or drop")
    out["unknown"] = unknown
    return out


def get_policy(conn: sqlite3.Connection) -> dict:
    from app.db import get_setting

    try:
        return clean_policy(json.loads(get_setting(conn, POLICY_KEY) or "{}"))
    except (ValueError, LogStoreError):
        return dict(DEFAULTS)


def save_policy(conn: sqlite3.Connection, data: dict) -> dict:
    from app.db import set_setting

    policy = clean_policy(data)
    set_setting(conn, POLICY_KEY, json.dumps(policy))
    return policy


# ------------------------------------------------------------------------------------------------ the search text
_TOKEN = re.compile(r'(-?)"([^"]*)"|(-?)(\S+)')
_WORD = re.compile(r"\w+", re.UNICODE)


def _fts_term(text: str, prefix: bool = False) -> str | None:
    words = _WORD.findall(text)
    if not words:
        return None
    phrase = '"' + " ".join(words) + '"'
    return phrase + " *" if prefix and len(words) == 1 else phrase


def parse_query(text: str) -> tuple[str | None, str | None]:
    """(what must match, what must not match) as safe FTS5 expressions; None where there is nothing."""
    must: list[str] = []
    must_not: list[str] = []
    for m in _TOKEN.finditer((text or "")[:500]):
        neg = (m.group(1) or m.group(3)) == "-"
        if m.group(2) is not None:
            term = _fts_term(m.group(2))
        else:
            raw = m.group(4)
            term = _fts_term(raw.rstrip("*"), prefix=raw.endswith("*") and len(raw.rstrip("*")) >= 2)
        if term:
            (must_not if neg else must).append(term)
    return (" AND ".join(must[:20]) or None), (" OR ".join(must_not[:20]) or None)


def stamp_ms(ms: int) -> str:
    return time.strftime(STAMP, time.gmtime(ms / 1000))


def parse_time(value: Any) -> int | None:
    """A moment as milliseconds: a number of milliseconds, or a time like 2026-12-16T10:00:00Z (seconds and Z optional)."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?Z?$", text)
    if not m:
        raise LogStoreError("a time looks like 2026-12-16T10:00:00Z")
    y, mo, d, hh, mi, ss = (int(g or 0) for g in m.groups())
    return calendar.timegm((y, mo, d, hh, mi, ss, 0, 0, 0)) * 1000


# ------------------------------------------------------------------------------------------------ the store
def for_conn(conn: sqlite3.Connection) -> Store | None:
    """The log store that belongs to this main database; None for an in-memory database."""
    from app.db import main_file

    main = main_file(conn)
    return for_path(main) if main else None


def for_path(main_db: str | os.PathLike) -> Store:
    path = str(Path(os.fspath(main_db)).resolve().with_name(FILE_NAME))
    with _lock:
        store = _stores.get(path)
        if store is None:
            store = _stores[path] = Store(path)
        return store


def forget_all() -> None:
    """For tests: drop the cached stores."""
    with _lock:
        _stores.clear()


SCHEMA = """
CREATE TABLE IF NOT EXISTS lines (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,                 -- when Netlens received it, milliseconds since 1970 (UTC)
    dev_ts TEXT NOT NULL DEFAULT '',     -- the time the device wrote in the line, as written
    sender TEXT NOT NULL DEFAULT '',     -- the address it came from
    device_id INTEGER,                   -- the device in the main database; NULL = not a known device
    facility INTEGER NOT NULL DEFAULT 1,
    severity INTEGER NOT NULL DEFAULT 6,
    host TEXT NOT NULL DEFAULT '',
    app TEXT NOT NULL DEFAULT '',
    msgid TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'udp'   -- udp, tcp, tls, or the log source it was read from
);
CREATE INDEX IF NOT EXISTS lines_ts ON lines(ts);
CREATE INDEX IF NOT EXISTS lines_device ON lines(device_id, id);
CREATE INDEX IF NOT EXISTS lines_sender ON lines(sender, id);
CREATE INDEX IF NOT EXISTS lines_sev ON lines(severity, id);
CREATE VIRTUAL TABLE IF NOT EXISTS lines_fts USING fts5(host, app, sender, message, content='lines', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS lines_ai AFTER INSERT ON lines BEGIN
    INSERT INTO lines_fts(rowid, host, app, sender, message) VALUES (new.id, new.host, new.app, new.sender, new.message);
END;
CREATE TRIGGER IF NOT EXISTS lines_ad AFTER DELETE ON lines BEGIN
    INSERT INTO lines_fts(lines_fts, rowid, host, app, sender, message) VALUES ('delete', old.id, old.host, old.app, old.sender, old.message);
END;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, dest TEXT NOT NULL, data BLOB NOT NULL, ts INTEGER NOT NULL DEFAULT 0);     -- lines waiting to be passed on (app/logforward.py)
CREATE INDEX IF NOT EXISTS outbox_dest ON outbox(dest, id);
"""

COLUMNS = "id, ts, dev_ts, sender, device_id, facility, severity, host, app, msgid, message, source"


class Store:
    def __init__(self, path: str) -> None:
        self.path = path
        self._ready = False
        self._guard = threading.Lock()
        self._write = threading.Lock()           # one writer at a time: the batches of the listeners, a log source, the pruning

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if not self._ready:
            with self._guard:
                if not self._ready:
                    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'lines'").fetchone():
                        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")       # only takes effect on an empty file: space freed by pruning goes back to the disk
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.executescript(SCHEMA)
                    conn.commit()
                    self._ready = True
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def exists(self) -> bool:
        return Path(self.path).exists()

    # -------------------------------------------------------------- writing
    def write(self, lines: list[dict], outbox: list[tuple[str, bytes]] | None = None) -> int:
        """Store a batch of lines (dicts with the column names; missing ones get defaults), and the lines to pass on, in one transaction. Returns how many lines."""
        if not lines and not outbox:
            return 0
        rows = [(
            int(x.get("ts") or time.time() * 1000), str(x.get("dev_ts") or "")[:64], str(x.get("sender") or "")[:64], x.get("device_id"),
            int(x.get("facility", 1)), int(x.get("severity", 6)), str(x.get("host") or "")[:MAX_FIELD], str(x.get("app") or "")[:MAX_FIELD],
            str(x.get("msgid") or "")[:MAX_FIELD], str(x.get("message") or "")[:MAX_LINE], str(x.get("source") or "udp")[:MAX_FIELD],
        ) for x in lines]
        with self._write:
            conn = self._connect()
            try:
                conn.executemany("INSERT INTO lines (ts, dev_ts, sender, device_id, facility, severity, host, app, msgid, message, source) "
                                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
                if outbox:
                    now = int(time.time() * 1000)
                    conn.executemany("INSERT INTO outbox (dest, data, ts) VALUES (?, ?, ?)", [(d, x, now) for d, x in outbox])
                conn.commit()
            finally:
                conn.close()
        return len(rows)

    # -------------------------------------------------------------- the queue of lines to pass on (app/logforward.py)
    def outbox_add(self, rows: list[tuple[str, bytes]]) -> None:
        self.write([], rows)

    def outbox_take(self, dest: str, limit: int) -> list[tuple[int, bytes]]:
        conn = self._connect()
        try:
            return [(r[0], bytes(r[1])) for r in conn.execute("SELECT id, data FROM outbox WHERE dest = ? ORDER BY id LIMIT ?", (dest, int(limit)))]
        finally:
            conn.close()

    def outbox_ack(self, dest: str, upto_id: int) -> None:
        with self._write:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM outbox WHERE dest = ? AND id <= ?", (dest, int(upto_id)))
                conn.commit()
            finally:
                conn.close()

    def outbox_count(self, dest: str) -> int:
        conn = self._connect()
        try:
            return conn.execute("SELECT count(*) FROM outbox WHERE dest = ?", (dest,)).fetchone()[0]
        finally:
            conn.close()

    def outbox_oldest(self, dest: str) -> int | None:
        """When the oldest line still waiting for this destination came in (ms), or None."""
        if not self.exists():
            return None
        conn = self._connect()
        try:
            return conn.execute("SELECT min(ts) FROM outbox WHERE dest = ?", (dest,)).fetchone()[0]
        finally:
            conn.close()

    def outbox_trim(self, dest: str, keep: int) -> int:
        """Drop the oldest lines of a queue beyond `keep`. Returns how many were dropped."""
        if self.outbox_count(dest) <= keep:
            return 0
        with self._write:
            conn = self._connect()
            try:
                row = conn.execute("SELECT id FROM outbox WHERE dest = ? ORDER BY id DESC LIMIT 1 OFFSET ?", (dest, int(keep))).fetchone()
                n = conn.execute("DELETE FROM outbox WHERE dest = ? AND id <= ?", (dest, row[0])).rowcount if row else 0
                conn.commit()
                return n
            finally:
                conn.close()

    def outbox_drop(self, dest: str) -> None:
        if not self.exists():
            return
        with self._write:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM outbox WHERE dest = ?", (dest,))
                conn.commit()
            finally:
                conn.close()

    # -------------------------------------------------------------- reading
    @staticmethod
    def _where(q: str = "", device_id: int | None = None, devices: set[int] | None = None, sender: str = "", severity: str = "",
               since: int | None = None, until: int | None = None, source: str = "", unknown: bool = False) -> tuple[list[str], list[Any]]:
        where: list[str] = []
        args: list[Any] = []
        must, must_not = parse_query(q)
        if must:
            where.append("id IN (SELECT rowid FROM lines_fts WHERE lines_fts MATCH ?)")
            args.append(must)
        if must_not:
            where.append("id NOT IN (SELECT rowid FROM lines_fts WHERE lines_fts MATCH ?)")
            args.append(must_not)
        if device_id is not None:
            where.append("device_id = ?")
            args.append(int(device_id))
        if devices is not None:                                  # a user who may only see some devices
            ids = sorted(int(d) for d in devices)[:5000]
            where.append(f"device_id IN ({','.join('?' * len(ids))})" if ids else "0")       # noqa: S608 - placeholders only
            args.extend(ids)
        if unknown:
            where.append("device_id IS NULL")
        if sender:
            where.append("sender = ?")
            args.append(sender)
        if severity:
            if severity not in SEVERITIES:
                raise LogStoreError("unknown severity")
            where.append("severity <= ?")
            args.append(SEVERITIES.index(severity))
        if since is not None:
            where.append("ts >= ?")
            args.append(int(since))
        if until is not None:
            where.append("ts <= ?")
            args.append(int(until))
        if source:
            where.append("source = ?")
            args.append(source)
        return where, args

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        sev = r["severity"]
        return {"id": r["id"], "ts": stamp_ms(r["ts"]), "dev_ts": r["dev_ts"], "sender": r["sender"], "device_id": r["device_id"], "facility": r["facility"],
                "severity": SEVERITIES[sev] if 0 <= sev < len(SEVERITIES) else str(sev), "host": r["host"], "app": r["app"], "msgid": r["msgid"],
                "message": r["message"], "source": r["source"]}

    def search(self, limit: int = 50, before_id: int | None = None, after_id: int | None = None, **filters: Any) -> dict:
        """Lines that match, newest first, at most `limit`; `before_id` pages back, `after_id` asks for what is new (the live view)."""
        if not self.exists():
            return {"lines": [], "more": False}
        limit = max(1, min(int(limit), PAGE_MAX))
        where, args = self._where(**filters)
        if before_id is not None:
            where.append("id < ?")
            args.append(int(before_id))
        if after_id is not None:
            where.append("id > ?")
            args.append(int(after_id))
        sql = f"SELECT {COLUMNS} FROM lines" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"   # noqa: S608 - fixed parts and placeholders
        conn = self._connect()
        try:
            rows = conn.execute(sql, [*args, limit + 1]).fetchall()
        except sqlite3.OperationalError as exc:
            raise LogStoreError(f"the search could not run: {exc}") from None
        finally:
            conn.close()
        return {"lines": [self._row(r) for r in rows[:limit]], "more": len(rows) > limit}

    def histogram(self, buckets: int = 60, **filters: Any) -> dict:
        """How many lines match per time slot between since and until (default: the last 24 hours), split into serious and other."""
        now = int(time.time() * 1000)
        until = filters.get("until") or now
        since = filters.get("since") or until - 86400_000
        filters = {**filters, "since": since, "until": until}
        buckets = max(10, min(int(buckets), 200))
        width = max(1000, -(-(until - since) // buckets))
        out = {"since": stamp_ms(since), "until": stamp_ms(until), "width_s": width // 1000, "counts": [0] * buckets, "serious": [0] * buckets}
        if not self.exists():
            return out
        where, args = self._where(**filters)
        sql = ("SELECT (ts - ?) / ? AS b, count(*) AS n, sum(severity <= 3) AS s FROM lines WHERE " + " AND ".join(where) + " GROUP BY b")    # noqa: S608
        conn = self._connect()
        try:
            for r in conn.execute(sql, [since, width, *args]):
                b = int(r["b"])
                if 0 <= b < buckets:
                    out["counts"][b] += r["n"]
                    out["serious"][b] += r["s"] or 0
        except sqlite3.OperationalError as exc:
            raise LogStoreError(f"the search could not run: {exc}") from None
        finally:
            conn.close()
        return out

    def context(self, line_id: int, around: int = 10) -> dict:
        """The lines just before and after one line, from the same sender."""
        if not self.exists():
            return {"lines": [], "id": line_id}
        around = max(1, min(int(around), 100))
        conn = self._connect()
        try:
            row = conn.execute(f"SELECT {COLUMNS} FROM lines WHERE id = ?", (int(line_id),)).fetchone()    # noqa: S608
            if row is None:
                return {"lines": [], "id": line_id}
            before = conn.execute(f"SELECT {COLUMNS} FROM lines WHERE sender = ? AND id < ? ORDER BY id DESC LIMIT ?", (row["sender"], row["id"], around)).fetchall()   # noqa: S608
            after = conn.execute(f"SELECT {COLUMNS} FROM lines WHERE sender = ? AND id > ? ORDER BY id LIMIT ?", (row["sender"], row["id"], around)).fetchall()       # noqa: S608
        finally:
            conn.close()
        return {"id": line_id, "lines": [self._row(r) for r in [*reversed(after), row, *before]]}       # newest first, like the list

    def get(self, line_id: int) -> dict | None:
        if not self.exists():
            return None
        conn = self._connect()
        try:
            row = conn.execute(f"SELECT {COLUMNS} FROM lines WHERE id = ?", (int(line_id),)).fetchone()    # noqa: S608
        finally:
            conn.close()
        return self._row(row) if row else None

    def senders(self, limit: int = 200) -> list[dict]:
        """Who sent lines, with how many and the last one: the most recent senders first."""
        if not self.exists():
            return []
        conn = self._connect()
        try:
            rows = conn.execute("SELECT sender, max(device_id) AS device_id, count(*) AS n, max(ts) AS last, max(host) AS host FROM lines GROUP BY sender ORDER BY last DESC LIMIT ?",
                                (int(limit),)).fetchall()
        finally:
            conn.close()
        return [{"sender": r["sender"], "device_id": r["device_id"], "lines": r["n"], "last": stamp_ms(r["last"]), "host": r["host"]} for r in rows]

    def stats(self) -> dict:
        if not self.exists():
            return {"lines": 0, "bytes": 0, "oldest": None, "newest": None}
        conn = self._connect()
        try:
            n, lo, hi = conn.execute("SELECT count(*), min(ts), max(ts) FROM lines").fetchone()
            used = self._used(conn)
        finally:
            conn.close()
        return {"lines": n, "bytes": used, "file_bytes": self._file_bytes(), "oldest": stamp_ms(lo) if lo else None, "newest": stamp_ms(hi) if hi else None}

    # -------------------------------------------------------------- keeping it small
    @staticmethod
    def _used(conn: sqlite3.Connection) -> int:
        pages = conn.execute("PRAGMA page_count").fetchone()[0]
        free = conn.execute("PRAGMA freelist_count").fetchone()[0]
        size = conn.execute("PRAGMA page_size").fetchone()[0]
        return (pages - free) * size

    def _file_bytes(self) -> int:
        return sum(p.stat().st_size for p in (Path(self.path), Path(self.path + "-wal")) if p.exists())

    def _delete_ids_below(self, conn: sqlite3.Connection, limit_id: int) -> int:
        removed = 0
        while True:
            cur = conn.execute("DELETE FROM lines WHERE id IN (SELECT id FROM lines WHERE id < ? ORDER BY id LIMIT ?)", (limit_id, PRUNE_BATCH))
            conn.commit()
            removed += cur.rowcount
            if cur.rowcount < PRUNE_BATCH:
                return removed

    def prune(self, days: int, max_bytes: int, now_ms: int | None = None) -> dict:
        """Remove the lines older than `days`, then the oldest until the data fits in `max_bytes`; give the space back to the disk."""
        if not self.exists():
            return {"removed": 0}
        now_ms = now_ms or int(time.time() * 1000)
        removed = 0
        with self._write:
            conn = self._connect()
            try:
                cutoff = now_ms - days * 86400_000
                while True:                                          # by time, not by id: a line read from another log server can arrive late
                    cur = conn.execute("DELETE FROM lines WHERE id IN (SELECT id FROM lines WHERE ts < ? LIMIT ?)", (cutoff, PRUNE_BATCH))
                    conn.commit()
                    removed += cur.rowcount
                    if cur.rowcount < PRUNE_BATCH:
                        break
                for _ in range(20):                                  # over the size limit: remove a share of the oldest lines and measure again
                    used = self._used(conn)
                    if used <= max_bytes:
                        break
                    count = conn.execute("SELECT count(*) FROM lines").fetchone()[0]
                    if not count:
                        break
                    share = min(1.0, 1 - (max_bytes * 0.9) / used)
                    skip = max(1, int(count * share))
                    if skip >= count:
                        limit_id = conn.execute("SELECT max(id) FROM lines").fetchone()[0] + 1
                    else:
                        limit_id = conn.execute("SELECT id FROM lines ORDER BY id LIMIT 1 OFFSET ?", (skip,)).fetchone()[0]
                    removed += self._delete_ids_below(conn, limit_id)
                    conn.execute("INSERT INTO lines_fts(lines_fts) VALUES ('optimize')")      # the index shrinks only once its segments are merged
                    conn.commit()
                if removed:
                    conn.execute("PRAGMA incremental_vacuum")
                    conn.commit()
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
        return {"removed": removed}

    def delete_where(self, match) -> int:
        """Remove the lines whose text `match(text)` says yes to (the texts to leave out). Returns how many."""
        if not self.exists():
            return 0
        removed = 0
        with self._write:
            conn = self._connect()
            try:
                last = 0
                while True:
                    rows = conn.execute("SELECT id, app, severity, message FROM lines WHERE id > ? ORDER BY id LIMIT 5000", (last,)).fetchall()
                    if not rows:
                        break
                    last = rows[-1]["id"]
                    ids = [r["id"] for r in rows if match(line_text(r["severity"], r["app"], r["message"]))]
                    for i in range(0, len(ids), 500):
                        chunk = ids[i:i + 500]
                        conn.execute(f"DELETE FROM lines WHERE id IN ({','.join('?' * len(chunk))})", chunk)       # noqa: S608 - placeholders only
                    conn.commit()
                    removed += len(ids)
                if removed:
                    conn.execute("PRAGMA incremental_vacuum")
                    conn.commit()
            finally:
                conn.close()
        return removed

    def clear(self) -> int:
        """Remove every line."""
        if not self.exists():
            return 0
        with self._write:
            conn = self._connect()
            try:
                n = conn.execute("SELECT count(*) FROM lines").fetchone()[0]
                conn.execute("DELETE FROM lines")
                conn.execute("INSERT INTO lines_fts(lines_fts) VALUES ('rebuild')")
                conn.commit()
                conn.execute("PRAGMA incremental_vacuum")
                conn.commit()
            finally:
                conn.close()
        return n


_SECRET = re.compile(r"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|authorization|community|psk|passphrase|private[_-]?key|cookie)"
                     r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|bearer\s+\S+|basic\s+\S+|\S+)")
_SECRET_WORD = re.compile(r"(?i)\b(password|passwd|community|psk|passphrase)(\s+)(\S{6,})")        # "community s3cr3t!": no = or :
_PLAIN = {"changed", "expired", "failed", "accepted", "invalid", "incorrect", "required", "authentication", "string", "strings", "policy", "length",
          "attempt", "attempts", "mismatch", "verification", "updated", "rejected", "entered", "missing", "denied", "forgotten", "change", "should", "please"}


def mask_secrets(text: str) -> str:
    """A log line with what looks like a password, token or key replaced by ***, for whatever leaves Netlens towards a language model or an
    assistant. Words such as "password" followed by an ordinary word ("Failed password for root") stay readable."""
    text = _SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
    return _SECRET_WORD.sub(lambda m: m.group(0) if m.group(3).lower().strip(".,;") in _PLAIN or m.group(3) == "***" else f"{m.group(1)}{m.group(2)}***", text)


def line_text(severity: int, app: str, message: str) -> str:
    """A stored line as the texts to leave out are matched against it: "[warning] kernel: ..." (the same shape as the event)."""
    name = SEVERITIES[severity] if 0 <= severity < len(SEVERITIES) else str(severity)
    return f"[{name}] " + (f"{app}: " if app else "") + message


async def loop(db_path: str) -> None:
    """Every hour: apply the days and size limits."""
    import asyncio

    from app.db import opened

    await asyncio.sleep(90)
    while True:
        try:
            with opened(db_path) as conn:
                policy = get_policy(conn)
            store = for_path(db_path)
            result = await asyncio.to_thread(store.prune, policy["days"], policy["max_mb"] * 1024 * 1024)
            if result["removed"]:
                log.info("device logs: removed %s old lines", result["removed"])
        except Exception:  # noqa: BLE001 - the pruning must keep running
            log.exception("device logs: pruning failed")
        await asyncio.sleep(3600)
