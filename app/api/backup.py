import asyncio
import base64
import logging
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from app import sealed
from app.api import config as config_api
from app.backup import BackupError, create_backup, restore_backup, validate_backup
from app.db import opened

MAX_UPLOAD = 1024 * 1024 * 1024        # the same as app/security.py allows for this path

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["backup"])


@router.get("/backup")
async def download_backup(request: Request) -> FileResponse:
    """Download a consistent snapshot of the whole database (includes saved SMTP/Proxmox credentials)."""
    fd, tmp = tempfile.mkstemp(prefix="netlens-backup-", suffix=".db")
    os.close(fd)
    try:
        await asyncio.to_thread(create_backup, request.app.state.db_path, tmp, request.app.state.settings.data_dir)
    except BackupError as exc:
        os.unlink(tmp)
        raise HTTPException(status_code=500, detail=str(exc))
    from app.api.backups import note_download

    await asyncio.to_thread(note_download, request, "Downloaded a backup")
    name = "netlens-backup-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + ".db"
    return FileResponse(
        tmp,
        media_type="application/octet-stream",
        filename=name,
        background=BackgroundTask(os.unlink, tmp),
    )


def _passphrase(request: Request) -> str:
    """The passphrase of an encrypted backup comes in a header, as base64 of its UTF-8 text (the body is the file)."""
    try:
        return base64.b64decode(request.headers.get("x-netlens-passphrase", ""), validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=422, detail="the passphrase could not be read") from None


def _use_key(db_path: str, text: str) -> None:
    """An encrypted backup carries the key of the stored passwords in it: put it in place, and keep the one that was here (it belongs to the .pre-restore copy)."""
    from app import vault
    from app.api.vault import _install

    with opened(db_path) as conn:
        if vault.key_source(conn) != "file":
            return                                              # the key comes from outside: the page says so when it is not the right one
        path = Path(vault._db_file(conn)).parent / vault.KEY_FILE
        try:
            raw = vault.parse_key(text)
            if path.exists() and vault.parse_key(path.read_text()) != raw:
                shutil.copyfile(path, path.with_name(vault.KEY_FILE + ".pre-restore"))
                path.with_name(vault.KEY_FILE + ".pre-restore").chmod(0o600)
        except (ValueError, OSError):
            log.warning("could not put the key of the backup in place", exc_info=True)
            return
        _install(conn, raw)


@router.post("/restore")
async def upload_restore(request: Request) -> dict:
    """Replace the database content with an uploaded backup (raw request body)."""
    app = request.app
    if app.state.scan_manager.is_running():
        raise HTTPException(status_code=409, detail="a scan is running; wait for it to finish and try again")

    from app.api.backups import _four_eyes

    _four_eyes(request, "upload")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="backup file is too large")
    passphrase = _passphrase(request)

    db_path = str(app.state.db_path)
    folder = os.path.dirname(os.path.abspath(db_path))
    fd, tmp = tempfile.mkstemp(prefix="netlens-restore-", suffix=".db", dir=folder)
    facts: dict = {}
    try:
        size = 0
        with os.fdopen(fd, "wb") as f:                       # straight to the disk: a backup with a long history is hundreds of megabytes
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(status_code=413, detail="backup file is too large")
                f.write(chunk)
        if not size:
            raise HTTPException(status_code=422, detail="the file is empty")
        if sealed.is_sealed(tmp):
            if not passphrase:
                raise HTTPException(status_code=422, detail="this backup is encrypted: enter its passphrase")
            opened_file = tmp + ".open"
            try:
                facts = await asyncio.to_thread(sealed.unseal, tmp, opened_file, passphrase, shutil.disk_usage(folder).free // 2)
            except sealed.SealError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None
            os.replace(opened_file, tmp)
        try:
            version = await asyncio.to_thread(validate_backup, tmp)
            restored = await asyncio.to_thread(restore_backup, db_path, tmp, app.state.settings.data_dir)
        except BackupError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass

    if facts.get("key"):
        await asyncio.to_thread(_use_key, db_path, facts["key"])
    config_api.apply_overrides(app)  # the restored settings (ranges, intervals, ...) take effect now
    from app import secpolicy

    secpolicy.forget()  # so does the restored sign-in policy (it is cached for a while)
    with opened(db_path) as conn:
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    return {"ok": True, "backup_schema_version": version, "devices": devices, **restored}
