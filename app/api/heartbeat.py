"""Settings → Notifications → Outside heartbeat (see app/heartbeat.py). Administrators only; the address itself is never returned."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app import heartbeat
from app.api.devices import get_conn

router = APIRouter(prefix="/api", tags=["heartbeat"])


class HeartbeatBody(BaseModel):
    enabled: bool | None = None
    every: int | None = None
    url: str | None = None


class TestBody(BaseModel):
    url: str | None = None


@router.get("/heartbeat")
def get_heartbeat(conn=Depends(get_conn)) -> dict[str, Any]:
    return heartbeat.public(conn)


@router.put("/heartbeat")
def put_heartbeat(body: HeartbeatBody, conn=Depends(get_conn)) -> dict[str, Any]:
    try:
        heartbeat.save(conn, body.model_dump(exclude_none=True))
    except heartbeat.HeartbeatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return heartbeat.public(conn)


@router.post("/heartbeat/test")
def test_heartbeat(body: TestBody, conn=Depends(get_conn)) -> dict[str, Any]:
    """One call now, to the address that was typed or else the stored one."""
    typed = (body.url or "").strip()
    try:
        url = heartbeat.clean_url(typed) if typed else heartbeat.config(conn)["url"]
        if not url:
            raise heartbeat.HeartbeatError("enter the address your heartbeat service gave you")
        heartbeat.deliver(url)
    except heartbeat.HeartbeatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if not typed:
        heartbeat.note(conn, "ok")
    return {"ok": True}
