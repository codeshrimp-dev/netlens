"""First-run setup: create the first administrator and confirm the scan ranges.

Reachable without signing in until the first user exists (and only on installs without NETLENS_TOKEN: with a token the owner already has
administrator access and creates users under Settings). With NETLENS_SETUP_CODE=on they also ask for the code from Netlens' log (app/setupcode.py).
After that these routes answer 409 / 404.
"""


from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app import networks, setupcode, users
from app.api.auth import _session_cookie
from app.api.config import apply_overrides, normalize_ranges
from app.api.wizard import write_state
from app.auth import client_ip
from app.db import opened
from app.scanner.orchestrator import ScanBusy

router = APIRouter(prefix="/api", tags=["setup"])


def setup_required(request: Request, conn) -> bool:
    return not request.app.state.settings.token and not users.has_users(conn)


class CodeBody(BaseModel):
    code: str = ""


class SetupBody(BaseModel):
    code: str = ""
    username: str
    password: str
    ranges: list[str] | None = None  # None or empty: keep auto-detect
    start_scan: bool = True


def _check_code(request: Request, code: str) -> None:
    if not request.app.state.settings.setup_code:
        return
    limiter, host = request.app.state.login_limiter, client_ip(request)
    if not limiter.allowed(host):
        raise HTTPException(status_code=429, detail="too many attempts, try again in a minute")
    if not setupcode.matches(request.app.state.db_path, code):
        limiter.record_failure(host)
        raise HTTPException(status_code=403, detail="that is not the setup code; it is in the log of Netlens (docker logs netlens)")


def _still_open(request: Request, status: int) -> None:
    with opened(request.app.state.db_path) as conn:
        if not setup_required(request, conn):
            raise HTTPException(status_code=status, detail="setup is already done")


@router.get("/setup")
def get_setup(request: Request) -> dict:
    _still_open(request, 404)
    wants_code = request.app.state.settings.setup_code
    if wants_code:
        setupcode.ensure(request.app.state.db_path)
    return {"required": True, "code_required": wants_code, "min_password": users.MIN_PASSWORD}


@router.post("/setup/check")
async def check_code(request: Request, body: CodeBody) -> dict:
    """The networks this machine is on, for the second step. With NETLENS_SETUP_CODE=on they are only told to somebody who has the code."""
    _still_open(request, 409)
    _check_code(request, body.code)
    try:
        detected = await request.app.state.scan_manager.ranges_provider()
    except Exception:  # noqa: BLE001 - detection is only a suggestion
        detected = []
    return {"ok": True, "detected_ranges": list(detected or [])}


@router.post("/setup")
async def do_setup(request: Request, body: SetupBody) -> JSONResponse:
    app = request.app
    _still_open(request, 409)
    _check_code(request, body.code)
    with opened(app.state.db_path) as conn:
        try:
            ranges = normalize_ranges(body.ranges or [])
            username, password = users.check_username(body.username), users.check_password(body.password)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        if users.create_first_admin(conn, username, password) is None:
            raise HTTPException(status_code=409, detail="setup is already done")
        if ranges:
            networks.set_exact(conn, ranges)
        write_state(conn, "pending")      # a fresh install is sent into the getting-started wizard
        cookie = users.login(conn, username, password)
    setupcode.remove(app.state.db_path)
    apply_overrides(app)
    started = False
    if body.start_scan:
        try:
            await app.state.scan_manager.start("quick")
            started = True
        except ScanBusy:
            pass
    response = JSONResponse({"ok": True, "scan_started": started})
    _session_cookie(response, request, cookie)
    return response
