import asyncio

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app import updates
from app.auth import require_admin
from app.db import opened

router = APIRouter(prefix="/api", tags=["update"])


def _getter(request: Request):
    return getattr(request.app.state, "update_getter", updates.http_get)


def _check(request: Request, force: bool) -> dict:
    with opened(request.app.state.db_path) as conn:
        return updates.check(conn, force=force, getter=_getter(request))


@router.get("/update")
async def get_update(request: Request, refresh: bool = False) -> dict:
    """Is a newer Netlens available? Answers from a one-day cache unless `refresh` is set."""
    return await asyncio.to_thread(_check, request, refresh)


class UpdateSettings(BaseModel):
    enabled: bool


@router.put("/update")
def put_update(request: Request, body: UpdateSettings) -> dict:
    with opened(request.app.state.db_path) as conn:
        updates.set_enabled(conn, body.enabled)
        return updates.status(conn)


def _moved(request: Request) -> dict:
    with opened(request.app.state.db_path) as conn:
        return {"notice": updates.moved_notice(conn, getter=_getter(request))}


@router.get("/moved")
async def get_moved(request: Request) -> dict:
    """The one-time notice that the project has a new GitHub address and image name (administrators only; nothing for builds that already run the new image)."""
    require_admin(request)
    return await asyncio.to_thread(_moved, request)


@router.post("/moved/seen")
def post_moved_seen(request: Request) -> dict:
    require_admin(request)
    with opened(request.app.state.db_path) as conn:
        updates.dismiss_moved(conn)
        return {"ok": True}
