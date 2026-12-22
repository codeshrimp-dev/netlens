"""Settings → Data → Off-site copy (see app/offsite.py). Administrators only; logins and the passphrase are never returned."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import offsite
from app.db import opened
from app.terminal.access import classify

router = APIRouter(prefix="/api", tags=["backup"])
_busy = threading.Lock()


class OffsiteBody(BaseModel):
    enabled: bool | None = None
    kind: str | None = None
    keep: int | None = None
    passphrase: str | None = None
    s3: dict[str, Any] | None = None
    sftp: dict[str, Any] | None = None
    folder: dict[str, Any] | None = None


def _data_dir(request: Request) -> Path:
    return Path(request.app.state.db_path).resolve().parent


@router.get("/offsite")
def get_offsite(request: Request) -> dict[str, Any]:
    with opened(request.app.state.db_path) as conn:
        return offsite.public(conn)


@router.put("/offsite")
def put_offsite(body: OffsiteBody, request: Request) -> dict[str, Any]:
    data = body.model_dump(exclude_none=True)
    if data.get("passphrase") and not classify(request, "off")[0]:
        # the copies hold the key of the stored passwords: whoever chooses the passphrase can read them, so the rule is the one for showing that key
        raise HTTPException(status_code=403, detail="the passphrase can only be set on a direct connection from the local network, not through a reverse proxy: open Netlens by its own address for this step")
    with opened(request.app.state.db_path) as conn:
        try:
            offsite.save(conn, data, _data_dir(request))
        except offsite.OffsiteError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        return offsite.public(conn)


async def _alone(work) -> Any:
    if not _busy.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="a copy or a test is already running")
    try:
        return await asyncio.to_thread(work)
    finally:
        _busy.release()


@router.post("/offsite/test")
async def test_offsite(body: OffsiteBody, request: Request) -> dict[str, Any]:
    """Write, read back and remove a small file with what is on the page (saved or not)."""

    def work() -> dict[str, Any]:
        with opened(request.app.state.db_path) as conn:
            cfg = offsite.merged(conn, body.model_dump(exclude_none=True))
            return {"ok": True, "fingerprint": offsite.try_target(conn, cfg, _data_dir(request))}

    try:
        return await _alone(work)
    except offsite.OffsiteError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.post("/offsite/run")
async def run_offsite(request: Request) -> dict[str, Any]:
    """Copy the newest scheduled backup now."""

    def work() -> dict[str, Any]:
        with opened(request.app.state.db_path) as conn:
            if not offsite.config(conn)["enabled"]:
                raise offsite.OffsiteError("switch the off-site copy on and save first")
            result = offsite.copy_now(conn, request.app.state.db_path)
            if not result["ok"]:
                raise offsite.OffsiteError(result["error"])
            return offsite.public(conn)

    try:
        return await _alone(work)
    except offsite.OffsiteError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
