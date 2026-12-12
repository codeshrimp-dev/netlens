"""What a storage plugin (NetApp, Dell, Pure, Ceph ...) reports: systems, pools, volumes with their clients, disks and alerts."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app import audit, storage, storagemap
from app.api.devices import get_conn
from app.auth import client_ip, require_admin

router = APIRouter(prefix="/api", tags=["storage"])


@router.get("/storage")
def get_storage(conn=Depends(get_conn)) -> dict:
    return storage.overview(conn)


@router.get("/storage/map")
def get_storage_map(request: Request, conn=Depends(get_conn)) -> dict:
    """Where the data on the network lives: one tree from the storage and backup plugins, the health monitors and the host probes. Folder names come from
    the host probes, so this is for administrators and a view is an audit line (one per 10 minutes)."""
    require_admin(request)
    if not storagemap.enabled(conn):
        raise HTTPException(status_code=403, detail="The storage map is off (Settings → Monitoring → Storage map).")
    data = storagemap.build(conn)
    if any(n["private"] for n, _ in storagemap._walk(data["root"])):
        audit.record_read(conn, getattr(request.state, "user", None), client_ip(request), request.url.path, "Viewed the storage map (folder names of the inspected hosts)")
    return data


class MapSettings(BaseModel):
    enabled: bool


@router.get("/storage/map/settings")
def get_storage_map_settings(request: Request, conn=Depends(get_conn)) -> dict:
    require_admin(request)
    return {"enabled": storagemap.enabled(conn)}


@router.put("/storage/map/settings")
def put_storage_map_settings(body: MapSettings, request: Request, conn=Depends(get_conn)) -> dict:
    require_admin(request)
    return {"enabled": storagemap.set_enabled(conn, body.enabled)}
