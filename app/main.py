"""Netlens application entry point."""

import asyncio
import contextlib
import logging
import os
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import HTTPConnection

from app.api import accessreview as accessreview_api
from app.api import airspace as airspace_api
from app.api import alertrules as alertrules_api
from app.api import analysis as analysis_api
from app.api import approvals as approvals_api
from app.api import assistant as assistant_api
from app.api import audit as audit_api
from app.api import backup as backup_api
from app.api import backups as backups_api
from app.api import central as central_api
from app.api import changelog as changelog_api
from app.api import changes as changes_api
from app.api import channels as channels_api
from app.api import (
    config,
    devices,
    events,
    export,
    ignored,
    mapsettings,
    plugin_index,
    plugins,
    public_share,
    relations,
    scans,
    uptime,
    wifi,
)
from app.api import configchange as configchange_api
from app.api import credentials as credentials_api
from app.api import cvecheck as cvecheck_api
from app.api import dashboard as dashboard_api
from app.api import database as database_api
from app.api import dns as dns_api
from app.api import documentation as documentation_api
from app.api import escalation as escalation_api
from app.api import features as features_api
from app.api import groups as groups_api
from app.api import guest_backups as guest_backups_api
from app.api import heartbeat as heartbeat_api
from app.api import hierarchy as hierarchy_api
from app.api import hostprobe as hostprobe_api
from app.api import hosts as hosts_api
from app.api import devicelogs as devicelogs_api
from app.api import inbound as inbound_api
from app.api import ingest as ingest_api
from app.api import insights as insights_api
from app.api import interface as interface_api
from app.api import inventory as inventory_api
from app.api import ipv6 as ipv6_api
from app.api import layouts as layouts_api
from app.api import licence as licence_api
from app.api import linkgroups as linkgroups_api
from app.api import maintenance as maintenance_api
from app.api import mcp as mcp_api
from app.api import metrics as metrics_api
from app.api import monitors as monitors_api
from app.api import netchecks as netchecks_api
from app.api import networks as networks_api
from app.api import offsite as offsite_api
from app.api import oncall as oncall_api
from app.api import passive as passive_api
from app.api import preferences as preferences_api
from app.api import probes as probes_api
from app.api import recordings as recordings_api
from app.api import reliability as reliability_api
from app.api import remediation as remediation_api
from app.api import remote as remote_api
from app.api import reports as reports_api
from app.api import reporttemplates as reporttemplates_api
from app.api import roles as roles_api
from app.api import sbom as sbom_api
from app.api import scim as scim_api
from app.api import security as security_api
from app.api import services as services_api
from app.api import setup as setup_api
from app.api import shares as shares_api
from app.api import siem as siem_api
from app.api import sites as sites_api
from app.api import siteview as siteview_api
from app.api import snoozes as snoozes_api
from app.api import speedtest as speedtest_api
from app.api import sso as sso_api
from app.api import stats as stats_api
from app.api import storage as storage_api
from app.api import switchports as switchports_api
from app.api import syslog as syslog_api
from app.api import tableviews as tableviews_api
from app.api import timeseries as timeseries_api
from app.api import tls as tls_api
from app.api import totp as totp_api
from app.api import traffic as traffic_api
from app.api import update as update_api
from app.api import usage as usage_api
from app.api import users as users_api
from app.api import vault as vault_api
from app.api import vendor_db as vendor_db_api
from app.api import vulns as vulns_api
from app.api import updates as updates_api
from app.api import webauthn as webauthn_api
from app.api import wizard as wizard_api
from app.api.auth import router as auth_router
from app.api.terminal import router as terminal_router
from app.auth import LoginLimiter, identify, require_auth
from app.config import load_settings
from app.db import connect, init_db, opened
from app.scanner.orchestrator import ScanManager
from app.scanner.scheduler import scheduler_loop
from app.security import BodyLimitMiddleware, SecurityHeadersMiddleware
from app.services import service_loop
from app.terminal.ssh import SSHBackend
from app.terminal.telnet import TelnetBackend
from app.version import FROM_ENV, STALE_ENV, VERSION


async def require_terminal_enabled(conn: HTTPConnection) -> None:
    from app.terminal.access import classify

    if not conn.app.state.settings.terminal_enabled:
        raise HTTPException(status_code=404, detail="web terminal is disabled")
    allowed, why = classify(conn, conn.app.state.settings.terminal_remote)
    if not allowed:
        raise HTTPException(status_code=403, detail=f"the web terminal is not available here: {why}")


def _fold_checks(db_path: str) -> None:
    """After the update that brought the hourly roll-up of the checks: count the history into it, in chunks (see app/checkstats.py)."""

    from app import checkstats

    try:
        with opened(db_path) as main:
            checkstats.backfill(main)
    except Exception:  # noqa: BLE001 - until it is done the pages simply use the slower way
        logging.getLogger(__name__).exception("could not build the hourly roll-up of the checks")


def _backfill_graphs(db_path: str) -> None:
    """Once, after the update that brought the graphs: fill them from the uptime history Netlens already has."""

    from app import tsdb

    try:
        with opened(db_path) as main:
            tsdb.for_path(db_path).backfill(main)
    except Exception:  # noqa: BLE001 - graphs are a convenience
        logging.getLogger(__name__).exception("could not fill the graphs from the history")


async def _ingest_loop(control) -> None:
    """Keeps the agent ingest listeners in line with the settings (closes an enrolment window that ran out) and looks for silent agents."""
    await asyncio.sleep(3)
    while True:
        try:
            await control.tick()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).exception("agent ingest loop failed")
        await asyncio.sleep(10)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    conn = connect(app.state.db_path)
    init_db(conn)
    from app import hardening, secpolicy, vault
    from app.api.plugins import load_extra_ca

    load_extra_ca(conn)          # the certificate authorities the administrator added for plugins
    secpolicy.forget()
    secpolicy.get(conn)          # warm: the per-request checks (the access token, step-up, sessions) then cost no query

    hardening.protect_process()              # other processes of the same user (plugins) cannot read this process's memory or environment

    vault.migrate(conn)                      # passwords and tokens that are still plain text get encrypted (once)
    vault.remove_plaintext_copy(conn)        # and the copy made before that (it holds them as plain text) goes after a week
    try:
        from app import credstore

        credstore.migrate_monitors(conn)     # logins typed into health monitors move into the credential store (once)
        from app.hostmetrics import service as host_metrics
        from app.hostmetrics import winrm as host_winrm

        host_winrm.ALLOW_PLAIN_HTTP = host_metrics.plain_winrm_allowed(conn)          # WinRM over plain http is off unless someone allowed it on purpose
    except Exception:  # noqa: BLE001 - a failed move leaves the monitors as they were
        logging.getLogger(__name__).exception("could not move the monitor logins into the credential store")
    config.apply_overrides(app)
    app.state.scan_manager.ranges_changed = lambda targets: config.apply_ranges(app, targets)      # what is scanned is what the rest of the program uses as scan ranges
    app.state.scan_manager.recover()
    # identification: use the vendor registry copy in the data directory, and apply the current rules to what is already known
    # (new vendor table, new device types), so an update shows its effect without waiting for the next scan
    from app.scanner import vendor as vendor_db
    from app.scanner.store import refresh_identification

    vendor_db.configure(app.state.settings.data_dir)
    try:
        refresh_identification(conn)
    except Exception:  # noqa: BLE001 - never block the start

        logging.getLogger(__name__).exception("could not refresh the device identification")

    from app import background, setupcode, users

    if app.state.settings.setup_code and not app.state.settings.token and not users.has_users(conn):
        setupcode.announce(setupcode.ensure(app.state.db_path, quiet=True))
    else:
        setupcode.remove(app.state.db_path)

    tasks = []
    settings = app.state.settings
    if getattr(settings, "demo", False):
        # demo mode: a made-up network that keeps moving; nothing real is scanned, checked or run
        from app.demo.live import demo_loop
        from app.demo.seed import seed

        seed(conn, settings.data_dir)
        tasks.append(background.start("demo", lambda: demo_loop(app.state.db_path, settings.data_dir, settings.demo_reset)))
    elif getattr(app.state, "scheduler", False):
        tasks.append(background.start(
            "scans", lambda: scheduler_loop(
                app.state.scan_manager,
                lambda: app.state.settings.quick_interval,
                lambda: app.state.settings.deep_interval,
            )
        ))
        tasks.append(background.start("service checks", lambda: service_loop(app.state.db_path)))
        from app import watchdog

        tasks.append(background.start("self check", lambda: watchdog.loop(app.state.db_path)))          # unwell for two minutes (no file descriptors left, no database): end, so the container restarts
        from app import beats

        async def beat_ranges() -> list[str]:                  # the ranges the scans use: the configured ones, else the ones detected
            from app.scanner.netinfo import detect_ranges

            return list(app.state.settings.ranges) or await detect_ranges()

        tasks.append(background.start("presence checks", lambda: beats.loop(app.state.db_path, beat_ranges)))
        tasks.append(asyncio.create_task(asyncio.to_thread(_backfill_graphs, app.state.db_path)))
        tasks.append(asyncio.create_task(asyncio.to_thread(_fold_checks, app.state.db_path)))
        from app.hostmetrics import service as host_monitors

        tasks.append(background.start("health monitoring", lambda: host_monitors.loop(app.state.db_path)))
        from app.hostprobe import service as host_probes

        tasks.append(background.start("host probes", lambda: host_probes.loop(app.state.db_path)))
        from app import analysis as analysis_reports

        tasks.append(background.start("analysis reports", lambda: analysis_reports.loop(app.state.db_path)))
        from app import central, remediation

        tasks.append(background.start("remote sites", lambda: central.loop(app.state.db_path, app.state.scan_manager)))
        tasks.append(background.start("remote site relay", lambda: central.relay_loop(app)))
        tasks.append(background.start("automatic fixes", lambda: remediation.loop(app.state.db_path)))
        from app import patchrun

        tasks.append(background.start("planned updates", lambda: patchrun.loop(app.state.db_path)))
        from app import heartbeat, offsite, restoretest

        restoretest.sweep(app.state.db_path)
        from app.notify.channels import add_backup_events

        add_backup_events(conn)
        tasks.append(background.start("backup copies and tests", lambda: offsite.loop(app.state.db_path)))
        tasks.append(background.start("outside heartbeat", lambda: heartbeat.loop(app.state.db_path)))
        from app import escalation

        tasks.append(background.start("alert escalation", lambda: escalation.loop(app.state.db_path)))
        from app import auditchain, siem

        tasks.append(background.start("event forwarding", lambda: siem.loop(app.state.db_path)))
        tasks.append(background.start("audit log check", lambda: auditchain.loop(app.state.db_path)))
        from app import kev, nethealth

        tasks.append(background.start("known exploited vulnerabilities", lambda: kev.loop(app.state.db_path)))

        tasks.append(background.start("network health", lambda: nethealth.loop(app.state.db_path, lambda: list(app.state.settings.ranges))))
        from app import anomaly

        tasks.append(background.start("unusual behaviour", lambda: anomaly.loop(app.state.db_path)))
        from app import inbound, logstore

        app.state.inbound = inbound.Receiver(app.state.db_path, settings.data_dir)
        await app.state.inbound.apply()
        tasks.append(background.start("device log clean-up", lambda: logstore.loop(app.state.db_path)))
        from app import logsource
        from app.plugins.service import PluginService, logs_loop

        app.state.logfiles = logsource.FileReader(app.state.db_path)
        tasks.append(background.start("log files", lambda: app.state.logfiles.loop()))
        tasks.append(background.start("log servers", lambda: logs_loop(PluginService(app.state.db_path, settings.data_dir, getattr(app.state, "plugin_runner", None)))))
        from app.ingest import server as ingest_server

        app.state.ingest = ingest_server.Control(app.state.db_path)
        tasks.append(background.start("agent ingest", lambda: _ingest_loop(app.state.ingest)))
        from app.scanner.passive import Control

        app.state.passive = Control(app.state.db_path)
        if app.state.passive.enabled():
            app.state.passive.start()

        from app import speedtest as speedtest_mod

        wanted = speedtest_mod.get_iperf_settings(conn)
        if wanted["enabled"]:  # the iperf3 server the owner switched on stays on after a restart
            try:
                app.state.iperf.start(wanted["port"])
            except RuntimeError as exc:
                logging.getLogger(__name__).warning("iperf3 server not started: %s", exc)

    try:
        yield
    finally:
        if getattr(app.state, "passive", None) is not None:
            app.state.passive.stop()
        if getattr(app.state, "inbound", None) is not None:
            app.state.inbound.stop()
        if getattr(app.state, "ingest", None) is not None:
            app.state.ingest.stop()
        app.state.iperf.stop()
        from app import pam

        await asyncio.to_thread(pam.release_all)            # passwords checked out of a PAM are checked in before Netlens stops
        for task in tasks:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        conn.close()


def create_app(
    settings: Any,
    db_path: str | os.PathLike | None = None,
    *,
    scheduler: bool = False,
    scan_manager: ScanManager | None = None,
) -> FastAPI:
    docs = bool(getattr(settings, "api_docs", False))      # the API map is for the owner, not for the internet: off unless NETLENS_API_DOCS=on
    app = FastAPI(title="Netlens", lifespan=lifespan, docs_url="/docs" if docs else None, redoc_url="/redoc" if docs else None,
                  openapi_url="/openapi.json" if docs else None)

    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)     # the JSON lists and the script files shrink to a quarter; streams and images are left alone
    app.add_middleware(BodyLimitMiddleware)             # a request body is capped before the framework reads it (app/security.py)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(OverflowError)
    async def _number_too_large(request, exc):
        """An id or a number that does not fit in the database (more than 63 bits) names nothing: the same answer as for an id that does not exist, not a server error."""
        return JSONResponse({"detail": "not found"}, status_code=404)

    @app.middleware("http")
    async def audit_requests(request, call_next):
        """Write down who changed what (see app/audit.py). It never changes the answer, and a failure to write is only logged."""
        response = await call_next(request)
        try:
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and 200 <= response.status_code < 300 and request.url.path.startswith("/api/"):
                principal = getattr(request.state, "user", None)
                if principal is not None:
                    from app import audit
                    from app.auth import client_ip
                    from app.db import connect as db_connect

                    db = db_connect(request.app.state.db_path)
                    try:
                        audit.log_request(db, principal, client_ip(request), request.method, request.url.path, response.status_code)
                    finally:
                        db.close()
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).exception("could not write the audit log")
        return response
    if getattr(settings, "demo", False):
        from app.demo import guard

        guard.install(app)

    from app import safenet

    safenet.guard_resolver()                  # no name lookup may lead to the cloud metadata service, also not one that changes after it was checked
    safenet.install_redirect_guard()          # an outbound request that is redirected is checked at every step (not to the cloud metadata service, not to a file)
    app.state.settings = settings
    app.state.env_settings = settings
    app.state.overrides = set()
    app.state.db_path = str(db_path) if db_path is not None else str(settings.data_dir / "netlens.db")
    app.state.scheduler = scheduler
    app.state.scan_manager = scan_manager or ScanManager(app.state.db_path, settings)
    from app import iperf

    app.state.iperf = iperf.Server(app.state.db_path)
    app.state.login_limiter = LoginLimiter()
    app.state.user_limiter = LoginLimiter(max_failures=20, window=900.0)
    app.state.share_limiter = LoginLimiter(max_failures=30, window=60.0)
    app.state.share_pin_limiter = LoginLimiter(max_failures=5, window=300.0)   # a PIN is short: five wrong ones per address, then wait
    app.state.share_link_pin_limiter = LoginLimiter(max_failures=20, window=86400.0)   # and twenty per link and day, from wherever they come
    app.state.terminal_backends = {"ssh": SSHBackend, "telnet": TelnetBackend}
    app.state.terminal_sessions = 0

    app.include_router(auth_router)
    app.include_router(setup_api.router)  # public only while no user exists (it checks that itself)
    app.include_router(public_share.router)  # the only routes that need no login: they check the link token themselves

    auth_deps = [Depends(require_auth)]
    app.include_router(devices.router, dependencies=auth_deps)
    app.include_router(linkgroups_api.router, dependencies=auth_deps)
    app.include_router(networks_api.router, dependencies=auth_deps)
    app.include_router(scans.router, dependencies=auth_deps)
    app.include_router(events.router, dependencies=auth_deps)
    app.include_router(config.router, dependencies=auth_deps)
    app.include_router(relations.router, dependencies=auth_deps)
    app.include_router(export.router, dependencies=auth_deps)
    app.include_router(uptime.router, dependencies=auth_deps)
    app.include_router(heartbeat_api.router, dependencies=auth_deps)
    app.include_router(offsite_api.router, dependencies=auth_deps)
    app.include_router(backup_api.router, dependencies=auth_deps)
    app.include_router(backups_api.router, dependencies=auth_deps)
    app.include_router(users_api.router, dependencies=auth_deps)
    app.include_router(netchecks_api.router, dependencies=auth_deps)
    app.include_router(configchange_api.router, dependencies=auth_deps)
    app.include_router(groups_api.router, dependencies=auth_deps)
    app.include_router(vendor_db_api.router, dependencies=auth_deps)
    app.include_router(passive_api.router, dependencies=auth_deps)
    app.include_router(inbound_api.router, dependencies=auth_deps)
    app.include_router(devicelogs_api.router, dependencies=auth_deps)
    app.include_router(oncall_api.router, dependencies=auth_deps)
    app.include_router(dns_api.router, dependencies=auth_deps)
    app.include_router(shares_api.router, dependencies=auth_deps)
    app.include_router(assistant_api.router, dependencies=auth_deps)
    app.include_router(plugin_index.router, dependencies=auth_deps)
    app.include_router(update_api.router, dependencies=auth_deps)
    app.include_router(changelog_api.router, dependencies=auth_deps)
    app.include_router(plugins.router, dependencies=auth_deps)
    app.include_router(stats_api.router, dependencies=auth_deps)
    app.include_router(dashboard_api.router, dependencies=auth_deps)
    app.include_router(wizard_api.router, dependencies=auth_deps)
    app.include_router(vault_api.router, dependencies=auth_deps)
    app.include_router(remote_api.router)         # its routes check the sign-in and the terminal rules themselves (the WebSocket cannot use the dependency)
    app.include_router(timeseries_api.router, dependencies=auth_deps)
    app.include_router(monitors_api.router, dependencies=auth_deps)
    app.include_router(hostprobe_api.router, dependencies=auth_deps)
    app.include_router(analysis_api.router, dependencies=auth_deps)
    app.include_router(credentials_api.router, dependencies=auth_deps)
    app.include_router(hosts_api.router, dependencies=auth_deps)
    app.include_router(ingest_api.router, dependencies=auth_deps)
    app.include_router(totp_api.router, dependencies=auth_deps)
    app.include_router(webauthn_api.router, dependencies=auth_deps)
    app.include_router(roles_api.router, dependencies=auth_deps)
    app.include_router(tls_api.router, dependencies=auth_deps)
    app.include_router(approvals_api.router, dependencies=auth_deps)
    app.include_router(recordings_api.router, dependencies=auth_deps)
    app.include_router(accessreview_api.router, dependencies=auth_deps)
    app.include_router(scim_api.admin, dependencies=auth_deps)
    app.include_router(scim_api.router)                    # SCIM has its own bearer token (app/scim.py), not a user session
    app.include_router(sbom_api.router, dependencies=auth_deps)
    app.include_router(security_api.router, dependencies=auth_deps)
    app.include_router(probes_api.router, dependencies=auth_deps)
    app.include_router(central_api.router, dependencies=auth_deps)
    app.include_router(mcp_api.router, dependencies=auth_deps)
    app.include_router(mcp_api.endpoint)             # /mcp checks its own bearer token (an assistant token), never a browser session
    app.include_router(database_api.router, dependencies=auth_deps)
    app.include_router(syslog_api.router, dependencies=auth_deps)
    app.include_router(licence_api.router, dependencies=auth_deps)
    app.include_router(ipv6_api.router, dependencies=auth_deps)
    app.include_router(vulns_api.router, dependencies=auth_deps)
    app.include_router(updates_api.router, dependencies=auth_deps)
    app.include_router(documentation_api.router, dependencies=auth_deps)
    app.include_router(inventory_api.router, dependencies=auth_deps)
    app.include_router(remediation_api.router, dependencies=auth_deps)
    app.include_router(escalation_api.router, dependencies=auth_deps)
    app.include_router(sso_api.router, dependencies=auth_deps)
    app.include_router(siem_api.router, dependencies=auth_deps)
    app.include_router(sso_api.public_router)        # the browser is not signed in yet on these two
    app.include_router(reports_api.router, dependencies=auth_deps)
    app.include_router(interface_api.router, dependencies=auth_deps)
    app.include_router(traffic_api.router, dependencies=auth_deps)
    app.include_router(preferences_api.router, dependencies=auth_deps)
    app.include_router(snoozes_api.router, dependencies=auth_deps)
    app.include_router(audit_api.router, dependencies=auth_deps)
    app.include_router(changes_api.router, dependencies=auth_deps)
    app.include_router(insights_api.router, dependencies=auth_deps)
    app.include_router(siteview_api.push_router)    # a remote site polls with its own token, like the report
    app.include_router(probes_api.push_router)       # a probe signs in with its own token (checked there), not with a user session
    app.include_router(speedtest_api.router, dependencies=auth_deps)
    app.include_router(cvecheck_api.router, dependencies=auth_deps)
    app.include_router(usage_api.router, dependencies=auth_deps)
    app.include_router(siteview_api.router, dependencies=auth_deps)
    app.include_router(wifi.router, dependencies=auth_deps)
    app.include_router(switchports_api.router, dependencies=auth_deps)
    app.include_router(airspace_api.router, dependencies=auth_deps)
    app.include_router(tableviews_api.router, dependencies=auth_deps)
    app.include_router(alertrules_api.router, dependencies=auth_deps)
    app.include_router(reporttemplates_api.router, dependencies=auth_deps)
    app.include_router(services_api.router, dependencies=auth_deps)
    app.include_router(channels_api.router, dependencies=auth_deps)
    app.include_router(metrics_api.router, dependencies=auth_deps)
    app.include_router(mapsettings.router, dependencies=auth_deps)
    app.include_router(hierarchy_api.router, dependencies=auth_deps)
    app.include_router(ignored.router, dependencies=auth_deps)
    app.include_router(maintenance_api.router, dependencies=auth_deps)
    app.include_router(sites_api.router, dependencies=auth_deps)
    app.include_router(guest_backups_api.router, dependencies=auth_deps)
    app.include_router(storage_api.router, dependencies=auth_deps)
    app.include_router(features_api.router, dependencies=auth_deps)
    app.include_router(reliability_api.router, dependencies=auth_deps)
    app.include_router(layouts_api.router, dependencies=auth_deps)

    # Always mounted; each request is refused (404) while the terminal is switched off,
    # so it can be toggled at runtime from the Settings page.
    app.include_router(terminal_router, dependencies=[Depends(require_terminal_enabled)])

    @app.get("/api/health")
    async def health(request: Request):
        from app import watchdog

        who = identify(request)
        found = await asyncio.to_thread(watchdog.problem, app.state.db_path)
        if found:                           # the container's health check then turns unhealthy; the reason is for people who are signed in only
            return JSONResponse({"status": "unwell", **({"problem": found} if who is not None else {})}, status_code=503)
        if who is None:       # the version tells a stranger which known flaws to try
            return {"status": "ok"}
        return {"status": "ok", "version": VERSION}

    static_dir = Path(__file__).parent / "static"
    if static_dir.exists():
        from app import assets

        @app.get("/", include_in_schema=False)
        @app.get("/index.html", include_in_schema=False)
        async def index_page(request: Request):
            return assets.page_response("index.html", request.headers.get("if-none-match"))

        app.mount("/v", assets.VersionedStatic(directory=static_dir), name="static-versioned")
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")

    return app


def main() -> None:
    settings = load_settings()
    from app import syslog

    syslog.setup(settings.data_dir)
    from app import watchdog

    watchdog.raise_file_limit()
    app = create_app(settings, scheduler=True)
    logging.getLogger("netlens").info("Netlens %s started", VERSION)
    if STALE_ENV:
        logging.getLogger("netlens").warning(
            "The container has NETLENS_VERSION=%s set, but this image is %s. The variable is ignored; remove it from the container or stack settings (Portainer copies it from the old container when you edit one).",
            FROM_ENV,
            VERSION,
        )
    from app import tls

    options = tls.uvicorn_options(settings.data_dir)
    app.state.tls_running = bool(options)
    uvicorn.run(app, host=settings.bind_host, port=settings.bind_port, server_header=False, **options)         # no 'Server: uvicorn' for a scanner to read


if __name__ == "__main__":
    main()