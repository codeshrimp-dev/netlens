"""A backup nobody has restored is a hope. Once a week Netlens restores its newest backup for real, in a folder of its own, and looks at what comes out.

The newest off-site copy is used when there is one (it is fetched and unsealed with the stored passphrase, so the storage, the passphrase and the file are all tested), otherwise
the newest scheduled backup. The restore runs in a separate process (`python -m app.restoretest <folder>`), with the same code as a real one: check the file, copy the database,
bring it to the current version, put the plugins and the history back. The result is compared with the live database, and the folder is removed. Nothing live is touched.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app import backup_schedule as bs
from app.db import Error, add_event, get_setting, set_setting
from app.stamps import STAMP
from app.stamps import parse as parse_stamp

log = logging.getLogger(__name__)

STATUS = "backup.restore_test"
EVERY_DAYS = 7
RETRY_DAYS = 1
TIMEOUT_S = 1800
COUNTED = {"devices": "devices", "service_checks": "service checks", "users": "users", "events": "events"}


class RestoreTestError(Exception):
    """A sentence for the user."""


def status(conn: sqlite3.Connection) -> dict[str, Any]:
    try:
        doc = json.loads(get_setting(conn, STATUS) or "{}")
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def is_due(conn: sqlite3.Connection, db_path: "str | os.PathLike", now: dt.datetime | None = None) -> bool:
    from app import offsite

    if not bs.get_schedule(conn)["restore_test"] or not bs.list_backups(db_path):
        return False
    if offsite.config(conn)["enabled"] and not offsite.status(conn).get("last_ok"):
        return False                                       # the first copy is still to come: wait for it, that is the one to test
    st = status(conn)
    if not st.get("at"):
        return True
    wait = EVERY_DAYS if st.get("ok") else RETRY_DAYS
    return ((now or dt.datetime.now(dt.UTC)) - parse_stamp(st["at"])).total_seconds() >= wait * 86400


def _counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in COUNTED}


def _judge(live: dict[str, int], back: dict[str, Any]) -> str | None:
    """What is wrong with the restored database, or None."""
    if back.get("plugins_failed"):
        return "these plugins could not be restored: " + ", ".join(back["plugins_failed"][:10])
    for table, label in COUNTED.items():
        if back["counts"][table] != back["in_backup"][table]:
            return f"the backup holds {back['in_backup'][table]} {label}, the restored database {back['counts'][table]}"
    if live["devices"] > 10 and not back["counts"]["devices"]:           # the live one has moved on since the backup, but not from nothing
        return f"the backup holds no devices, this Netlens has {live['devices']}"
    if back.get("unreadable"):
        return f"{back['unreadable']} stored password setting(s) cannot be read after the restore"
    return None


def _fetch(conn: sqlite3.Connection, db_path: "str | os.PathLike", folder: Path) -> tuple[str, str, str | None]:
    """Put the backup to test at folder/backup.db. Returns (what it is, its name, the key of the stored passwords or None)."""
    from app import offsite, sealed, vault

    free = shutil.disk_usage(folder).free
    cfg = offsite.config(conn)
    newest = bs.list_backups(db_path)[0]
    if free < 3 * newest["size"] + 300 * 1024 * 1024:       # the copy, the restored database and the history
        raise RestoreTestError("there is not enough free disk space to test a restore")
    if cfg["enabled"] and offsite.status(conn).get("name"):
        name = offsite.status(conn)["name"]
        packed = folder / "copy.nlb"
        try:
            offsite.target(conn, cfg, Path(db_path).resolve().parent).get(name, packed)
            facts = sealed.unseal(packed, folder / "backup.db", cfg["passphrase"], max_bytes=free // 2)
        except (offsite.OffsiteError, sealed.SealError) as exc:
            raise RestoreTestError(f"the off-site copy cannot be used: {exc}") from None
        packed.unlink()
        return "offsite", name, facts.get("key")
    shutil.copyfile(bs.backup_dir(db_path) / newest["name"], folder / "backup.db")
    return "local", newest["name"], vault.encode_key(vault._key(conn)) if vault.key_source(conn) == "file" else None


def _restore(folder: Path) -> dict[str, Any]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("NETLENS_KMS")}       # the test must never ask a key service to wrap a new key
    try:
        done = subprocess.run([sys.executable, "-m", "app.restoretest", str(folder)], capture_output=True, text=True, timeout=TIMEOUT_S, env=env,
                              cwd=Path(__file__).resolve().parent.parent, check=False)
    except subprocess.TimeoutExpired:
        raise RestoreTestError("the restore took longer than half an hour") from None
    try:
        out = json.loads(done.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        log.error("the restore test ended without an answer (code %s): %s", done.returncode, done.stderr[-2000:])
        raise RestoreTestError("the restore stopped with an error; the system log has the details") from None
    if out.get("error"):
        raise RestoreTestError(out["error"])
    return out


def run(conn: sqlite3.Connection, db_path: "str | os.PathLike", now: dt.datetime | None = None) -> dict[str, Any]:
    """Test a restore now and remember the outcome. The first failure in a row is an event."""
    started, before = time.monotonic(), status(conn)
    result: dict[str, Any] = {"at": (now or dt.datetime.now(dt.UTC)).strftime(STAMP), "ok": True, "error": None, "what": None, "name": None, "last_ok": before.get("last_ok")}
    folder = Path(tempfile.mkdtemp(prefix=".restore-test-", dir=Path(db_path).resolve().parent))          # private (0700), on the data disk: /tmp may be small
    try:
        if not bs.list_backups(db_path):
            raise RestoreTestError("there is no scheduled backup yet")
        live = _counts(conn)
        result["what"], result["name"], key = _fetch(conn, db_path, folder)
        if key:
            (folder / "new").mkdir(mode=0o700)
            (folder / "new" / "secret.key").write_text(key + "\n")
        back = _restore(folder)
        result.update(counts=back["counts"], plugins=back["plugins"], live=live, history=back["metrics"])
        wrong = _judge(live, back)
        if wrong:
            raise RestoreTestError(wrong)
        result["last_ok"] = result["at"]
    except RestoreTestError as exc:
        result.update(ok=False, error=str(exc)[:300])
    except Exception as exc:  # noqa: BLE001
        log.exception("the restore test failed")
        result.update(ok=False, error=f"unexpected error ({type(exc).__name__}); the system log has the details")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    result["seconds"] = round(time.monotonic() - started, 1)
    set_setting(conn, STATUS, json.dumps(result))
    if not result["ok"] and before.get("ok") is not False:
        add_event(conn, "restore_test_failed", result["error"])
    return result


def sweep(db_path: "str | os.PathLike") -> None:
    """At the start: remove what a test or a copy left behind when Netlens was stopped in the middle of it."""
    data = Path(db_path).resolve().parent
    for path in data.glob(".restore-test-*"):
        shutil.rmtree(path, ignore_errors=True)
    for path in (data / "backups").glob(".offsite-*"):
        path.unlink(missing_ok=True)


def attention(conn: sqlite3.Connection) -> list[dict[str, str]]:
    st = status(conn)
    if st.get("ok") is False and bs.get_schedule(conn)["restore_test"]:
        return [{"level": "bad", "text": f"The test restore of the backup failed: {st['error']}", "href": "#/settings/backup"}]
    return []


def main(folder: str) -> int:
    """In the separate process: restore folder/backup.db into folder/new and print what came out."""
    from app import vault
    from app.backup import BackupError, restore_backup, validate_backup
    from app.db import connect

    try:
        os.nice(10)
        new = Path(folder) / "new"
        new.mkdir(mode=0o700, exist_ok=True)
        validate_backup(Path(folder) / "backup.db")
        with contextlib.closing(sqlite3.connect(f"file:{quote(folder)}/backup.db?mode=ro&immutable=1", uri=True)) as src:
            in_backup = _counts(src)
        done = restore_backup(new / "netlens.db", Path(folder) / "backup.db", new)
        conn = connect(new / "netlens.db")
        try:
            has_key = (new / "secret.key").exists() or bool(vault.external_key())
            out = {"counts": _counts(conn), "plugins": len(done["plugins"]), "plugins_failed": done["plugins_failed"], "metrics": done["metrics"], "in_backup": in_backup,
                   "unreadable": vault.status(conn)["unreadable"] if has_key else 0}
        finally:
            conn.close()
    except (BackupError, Error) as exc:
        out = {"error": str(exc)}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
