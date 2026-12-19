"""Patch status of the hosts (see app/patches.py): what updates are waiting, for how long, and the limits that decide when that needs attention.
And installing them from Netlens (app/patchrun.py, off by default): the runs, the update login on a host, snapshots and rolling back. Administrators only for every change."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from app import audit, patches, patchrun
from app.api.devices import get_conn
from app.auth import client_ip, require_admin
from app.db import connect
from app.terminal.access import ensure_allowed

router = APIRouter(prefix="/api", tags=["updates"])


def _who(request: Request):
    return getattr(request.state, "user", None)


def _name(request: Request) -> str:
    return getattr(_who(request), "username", "") or "someone"


def _four_eyes(request: Request, conn, action: str, target: str) -> None:
    from app import approvals, secpolicy
    from app.auth import identify

    try:
        approvals.require(conn, _who(request) or identify(request), secpolicy.get(conn), action, target)
    except approvals.ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


def _device_name(conn, device_id: int) -> str:
    r = conn.execute("SELECT COALESCE(custom_name, hostname, primary_ip) AS name FROM devices WHERE id = ?", (device_id,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="no such device")
    return r["name"] or f"device {device_id}"


@router.get("/updates")
def get_updates(conn=Depends(get_conn)) -> dict[str, Any]:
    return {**patches.overview(conn), "install": {"enabled": patchrun.enabled(conn), "hosts_ready": patchrun.summary(conn)["hosts_ready"]}}


@router.put("/updates/settings")
def put_update_settings(body: dict[str, Any] = Body(...), conn=Depends(get_conn)) -> dict[str, Any]:
    try:
        out = patches.save_settings(conn, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    conn.commit()
    return out


# ----------------------------------------------------------------------------- installing updates from Netlens
@router.get("/updates/runs")
def get_runs(conn=Depends(get_conn)) -> dict[str, Any]:
    return patchrun.summary(conn)


@router.get("/updates/runs/{run_id}")
def get_run(run_id: int, conn=Depends(get_conn)) -> dict[str, Any]:
    run = patchrun.get_run(conn, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="no such run")
    return run


@router.put("/updates/install-settings")
def put_install_settings(request: Request, body: dict[str, Any] = Body(...), conn=Depends(get_conn)) -> dict[str, Any]:
    """The organisation switch (off by default), snapshots before updates, and how long a snapshot of a run that went well is kept."""
    require_admin(request)
    before = patchrun.settings(conn)
    try:
        out = patchrun.save_settings(conn, body)
    except patchrun.PatchError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    changes = [f"{k}: {before[k]} → {out[k]}" for k in out if before.get(k) != out[k]]
    audit.record_by(conn, _who(request), client_ip(request), "PUT", request.url.path, 200,
                    "Changed installing updates from Netlens: " + ("; ".join(changes) if changes else "nothing changed"))
    return out


@router.post("/updates/runs/{run_id}/cancel")
def cancel_run(run_id: int, request: Request, conn=Depends(get_conn)) -> dict[str, Any]:
    require_admin(request)
    try:
        return patchrun.cancel(conn, run_id, _name(request))
    except patchrun.PatchError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/updates/runs/{run_id}/rollback")
async def rollback_run(run_id: int, request: Request) -> dict[str, Any]:
    """Put the virtual machine back to the snapshot taken before this run. Four-eyes approval when the policy asks for it."""
    require_admin(request)
    conn = connect(request.app.state.db_path)
    try:
        run = patchrun.get_run(conn, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="no such run")
        _four_eyes(request, conn, "rollback", str(run["device_id"]))
        try:
            out = await asyncio.to_thread(patchrun.rollback, conn, run_id, _name(request))
            ok, text = True, f"rolled back to snapshot {run['snapshot_name']}"
        except patchrun.PatchError as exc:
            ok, text, out = False, f"FAILED: {str(exc)[:200]}", None
        audit.record_by(conn, _who(request), client_ip(request), "POST", request.url.path, 200 if ok else 502,
                        f"Rolled {run.get('device') or 'a host'} back to the snapshot taken before update run {run_id}: {text}")
        if not ok:
            raise HTTPException(status_code=502, detail=text.removeprefix("FAILED: "))
        patchrun.launch_recheck(request.app.state.db_path, run_id)      # the host has its old packages again: let the security probe look
        return out or {}
    finally:
        conn.close()


@router.post("/updates/runs/{run_id}/snapshot/remove")
async def remove_snapshot(run_id: int, request: Request) -> dict[str, Any]:
    require_admin(request)
    conn = connect(request.app.state.db_path)
    try:
        try:
            return await asyncio.to_thread(patchrun.remove_snapshot, conn, run_id, _name(request))
        except patchrun.PatchError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
    finally:
        conn.close()


@router.get("/updates/{device_id}/install")
def get_install(device_id: int, conn=Depends(get_conn)) -> dict[str, Any]:
    _device_name(conn, device_id)
    return patchrun.host_view(conn, device_id)


@router.post("/updates/{device_id}/install")
async def post_install(device_id: int, request: Request, body: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Install updates now or in the next maintenance window. body: {"mode": "security" | "all", "reboot": "never" | "if_needed", "snapshot": bool, "when": "now" | "window", "reason"}."""
    require_admin(request)
    conn = connect(request.app.state.db_path)
    try:
        name = _device_name(conn, device_id)
        try:
            patchrun.check_ready(conn, device_id)
        except patchrun.PatchError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        if body.get("mode") not in patchrun.MODES or str(body.get("reboot") or "never") not in patchrun.REBOOTS or str(body.get("when") or "now") not in ("now", "window"):
            raise HTTPException(status_code=422, detail="mode is security or all, reboot never or if_needed, when now or window")      # before an approval is used up
        _four_eyes(request, conn, "updates", str(device_id))
        try:
            run = patchrun.request(conn, device_id, str(body.get("mode") or ""), str(body.get("reboot") or "never"), bool(body.get("snapshot")),
                                   str(body.get("when") or "now"), _name(request), str(body.get("reason") or ""))
        except patchrun.PatchError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        audit.record_by(conn, _who(request), client_ip(request), "POST", request.url.path, 200,
                        f"Asked to install {patchrun.MODES[run['mode']]} on {name} (run {run['id']}"
                        + (f", in the maintenance window '{run['window_name']}' from {run['not_before']}" if run["state"] == "scheduled" else ", now")
                        + (", snapshot first" if run["snapshot"] else "") + (", restart when needed" if run["reboot"] == "if_needed" else "")
                        + (f"; reason: {run['reason']}" if run["reason"] else "") + ")")
    finally:
        conn.close()
    if run["state"] == "queued":
        patchrun.launch(request.app.state.db_path, run["id"])
    return run


@router.post("/updates/{device_id}/updater", dependencies=[Depends(ensure_allowed)])
async def post_updater(device_id: int, request: Request, body: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Check, install, update or remove the update login on the host (app/hostprobe/updater.py) with an administrator login that is used once and never stored:
    typed in (`username`, `password` or `private_key`, `sudo_password`) or from the credential store (`admin_credential_id`, with a `reason`)."""
    from app import hosts
    from app.hostprobe import updater

    require_admin(request)
    action = str(body.get("action") or "check")
    conn = connect(request.app.state.db_path)
    try:
        name = _device_name(conn, device_id)
        if action in ("install", "update") and not patchrun.enabled(conn):
            raise HTTPException(status_code=409, detail="installing updates from Netlens is switched off (Settings → Updates)")
        if action == "install" and patchrun.proxmox_host(conn, device_id):
            raise HTTPException(status_code=409, detail=patchrun.PROXMOX_ADVICE)
        opts = {"admin_credential_id": body.get("admin_credential_id"), "reason": body.get("reason"), "admin_username": body.get("username"),
                "admin_password": body.get("password"), "admin_private_key": body.get("private_key")}
        try:
            admin = await hosts._admin_login(conn, _name(request), opts, str(device_id))
        except Exception as exc:  # noqa: BLE001 - installer.InstallError from the store lookup: a sentence for the user
            raise HTTPException(status_code=422, detail=str(exc)) from None
        if body.get("sudo_password"):
            admin["sudo_password"] = body["sudo_password"]
        try:
            result = await updater.administer(conn, device_id, action, admin)
        except updater.UpdaterError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        if result["ok"] and action in ("install", "update") and (result.get("verified") or {}).get("ok"):
            patchrun.set_host_state(conn, device_id, {"version": result.get("installed_version"), "manager": result["verified"].get("manager") or result["state"].get("manager"),
                                                      "since": patchrun._stamp(), "by": _name(request)})
        elif result["ok"] and action == "remove":
            patchrun.set_host_state(conn, device_id, None)
        elif result["ok"] and action == "check":
            installed = result["state"].get("installed_version")
            if installed in (None, "", "none"):
                patchrun.set_host_state(conn, device_id, None)
        login = ("administrator login from the store" if body.get("admin_credential_id") else f"administrator account '{str(body.get('username') or '')[:40]}'") + " (used once, not stored)"
        words = {"check": "Checked the update login on", "install": "Installed the update login on", "update": "Updated the update login on", "remove": "Removed the update login from"}[action]
        audit.record_by(conn, _who(request), client_ip(request), "POST", request.url.path, 200 if result["ok"] else 502,
                        f"{words} {name} with the {login}" + ("" if result["ok"] else f": failed: {str(result.get('error'))[:160]}")
                        + (f"; reason: {str(body.get('reason'))[:120]}" if body.get("reason") else ""))
        return {**result, "login": patchrun.host_state(conn, device_id)}
    finally:
        conn.close()


@router.get("/updates/{device_id}")
def get_host_updates(device_id: int, conn=Depends(get_conn)) -> dict[str, Any]:
    found = patches.host(conn, device_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Netlens has no update status for this device yet: it comes from the security probe or a metrics plugin")
    return found
