"""Patch status of the hosts (see app/patches.py): what updates are waiting, for how long, and the limits that decide when that needs attention."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException

from app import patches
from app.api.devices import get_conn

router = APIRouter(prefix="/api", tags=["updates"])


@router.get("/updates")
def get_updates(conn=Depends(get_conn)) -> dict[str, Any]:
    return patches.overview(conn)


@router.get("/updates/{device_id}")
def get_host_updates(device_id: int, conn=Depends(get_conn)) -> dict[str, Any]:
    found = patches.host(conn, device_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Netlens has no update status for this device yet: it comes from the security probe or a metrics plugin")
    return found


@router.put("/updates/settings")
def put_update_settings(body: dict[str, Any] = Body(...), conn=Depends(get_conn)) -> dict[str, Any]:
    try:
        out = patches.save_settings(conn, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    conn.commit()
    return out
