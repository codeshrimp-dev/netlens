import hashlib
import hmac
import ipaddress
import logging
import re
import secrets as _secrets
import time
from collections import defaultdict
from dataclasses import dataclass

from fastapi import HTTPException
from starlette.requests import HTTPConnection

from app import users
from app.db import opened

log = logging.getLogger(__name__)

COOKIE_NAME = "netlens_session"


TOKEN_SESSION_SECONDS = 30 * 24 * 3600         # a sign-in with the access token lasts as long as a user session
TOKEN_GEN_KEY = "auth.token_session_gen"       # raised when somebody signs out of an access-token session: every such cookie ends


def session_value(token: str, issued: int | None = None, generation: str = "0") -> str:
    """The cookie of a sign-in with the access token: when it was made and a signature over that and the current generation. Unlike a fixed value it
    runs out, and signing out (a new generation) ends it everywhere."""
    issued = int(time.time()) if issued is None else int(issued)
    mac = hmac.new(token.encode(), f"netlens-session-v2|{issued}|{generation}".encode(), hashlib.sha256).hexdigest()
    return f"nlt2.{issued}.{mac}"


def _token_cookie_ok(token: str, cookie: str, generation: str, now: float | None = None) -> bool:
    parts = cookie.split(".")
    if len(parts) != 3 or parts[0] != "nlt2" or not parts[1].isdigit():
        return False
    issued, now = int(parts[1]), time.time() if now is None else now
    if issued > now + 300 or now - issued > TOKEN_SESSION_SECONDS:
        return False
    return hmac.compare_digest(cookie.encode(), session_value(token, issued, generation).encode())


def is_authorized(token: str, cookie: str | None, authorization: str | None, generation: str = "0", now: float | None = None) -> bool:
    if not token:  # no access token configured: nothing can match it (an empty cookie or bearer must not)
        return False
    if cookie is not None:
        try:
            if _token_cookie_ok(token, cookie, generation, now):
                return True
        except Exception:
            log.debug("ignored", exc_info=True)

    if authorization is not None:
        try:
            if authorization.startswith("Bearer "):
                rest = authorization[7:]
                if hmac.compare_digest(rest.encode(), token.encode()):
                    return True
        except Exception:
            log.debug("ignored", exc_info=True)

    return False


_gen_cache: dict[str, tuple[float, str]] = {}


def token_generation(db_path) -> str:
    """The current generation of access-token sessions (cached for a few seconds: it is read on every request)."""
    key = str(db_path)
    hit = _gen_cache.get(key)
    if hit and time.monotonic() - hit[0] < 5:
        return hit[1]
    from app.db import get_setting

    with opened(db_path) as db:
        value = get_setting(db, TOKEN_GEN_KEY) or "0"
    _gen_cache[key] = (time.monotonic(), value)
    return value


def end_token_sessions(db_path) -> None:
    """Sign out of every access-token session (they all share the one token, so they end together)."""
    from app.db import set_setting

    with opened(db_path) as db:
        set_setting(db, TOKEN_GEN_KEY, _secrets.token_hex(8))
        db.commit()
    _gen_cache.pop(str(db_path), None)


def client_ip(conn: HTTPConnection) -> str:
    """The address of whoever is really asking. Behind a reverse proxy every request arrives from the proxy's own address, so
    when that address is in NETLENS_TRUSTED_PROXIES the real client is the last X-Forwarded-For entry that is not a trusted proxy
    (entries further left can be made up by the client). Without that setting only the connection's address is used."""
    peer = conn.client.host if conn.client else "unknown"
    nets = []
    for item in getattr(conn.app.state.settings, "trusted_proxies", ()) or ():
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue

    def trusted(text: str) -> bool:
        try:
            ip = ipaddress.ip_address(text.strip())
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip.version == n.version and ip in n for n in nets)

    if not nets or not trusted(peer):
        if conn.headers.get("x-forwarded-for") or conn.headers.get("x-real-ip") or conn.headers.get("forwarded"):
            _note_unlisted_proxy(conn, peer)
        return peer
    for entry in reversed([e.strip() for e in conn.headers.get("x-forwarded-for", "").split(",") if e.strip()]):
        if not trusted(entry):
            try:
                return str(ipaddress.ip_address(entry))
            except ValueError:
                return peer       # not an address: do not let a made-up value become a key
    return peer


def _note_unlisted_proxy(conn: HTTPConnection, peer: str) -> None:
    """Requests come through a reverse proxy that is not in NETLENS_TRUSTED_PROXIES: every client then looks like the proxy's own (local) address, so
    "access token only from the local network" and "administration only from these networks" cannot tell inside from outside. Remembered for Sign-in security."""
    try:
        conn.app.state.unlisted_proxy = {"address": str(peer)[:60], "seen": time.time()}
    except AttributeError:
        pass


def unlisted_proxy(app) -> dict | None:
    """The unlisted proxy seen in the last 7 days, if any."""
    seen = getattr(app.state, "unlisted_proxy", None)
    return seen if seen and time.time() - seen["seen"] < 7 * 86400 else None


class LoginLimiter:
    def __init__(self, max_failures: int = 5, window: float = 60.0, clock=time.monotonic):
        self.max_failures = max_failures
        self.window = window
        self.clock = clock
        self._failures: dict[str, list[float]] = defaultdict(list)

    MAX_KEYS = 5000     # an attacker who invents user names must not grow this without limit

    def _prune(self, cutoff: float) -> None:
        if len(self._failures) > self.MAX_KEYS:
            for k in [k for k, v in self._failures.items() if not v or v[-1] <= cutoff]:
                del self._failures[k]

    def allowed(self, key: str) -> bool:
        now = self.clock()
        cutoff = now - self.window
        failures = self._failures[key]
        # Remove expired entries
        self._failures[key] = [t for t in failures if t > cutoff]
        return len(self._failures[key]) < self.max_failures

    def record_failure(self, key: str) -> None:
        now = self.clock()
        cutoff = now - self.window
        failures = self._failures[key]
        # Remove expired entries
        self._failures[key] = [t for t in failures if t > cutoff]
        self._prune(cutoff)
        # Bound memory by max_failures entries
        if len(self._failures[key]) >= self.max_failures:
            self._failures[key] = self._failures[key][-self.max_failures:]
        self._failures[key].append(now)

    def reached(self, key: str) -> bool:
        """True right after the failure that used up the budget (the moment to raise an alarm, once per window)."""
        return len(self._failures.get(key, ())) == self.max_failures

    def reset(self, key: str) -> None:
        self._failures[key] = []


@dataclass(frozen=True)
class Principal:
    username: str
    role: str  # "admin" | "operator" | "viewer"
    user_id: int | None = None  # None = the built-in NETLENS_TOKEN login
    builtin: bool = False
    scope: tuple | None = None  # group ids a (viewer) user is limited to; None = no limit. () for a customer who sees remote sites only
    sites: tuple | None = None  # remote site ids a (viewer) user is limited to; None = not a site customer
    assistant: str | None = None  # 'read' or 'change' for a token made for an AI assistant (app/assistant.py); it is never a full administrator
    restricted: bool = False  # a second factor is required of this user, the grace period is over and none is set up: only the set-up pages work (app/secpolicy.py)
    mfa: dict | None = None  # {"required", "enrolled", "deadline", "restricted"} for a signed-in user session
    auth_at: str | None = None  # when this session last proved the user's identity (sign-in, or step-up)
    auth_method: str | None = None  # password | totp | recovery | webauthn | oidc
    break_glass: bool = False  # an emergency administrator account: not held to the list of networks administration is limited to (app/secpolicy.py)
    grants: tuple = ()  # the read-only capabilities of a custom role (app/roles.py), already checked against the licence

    @property
    def is_admin(self) -> bool:
        return self.role == "admin" and self.assistant is None and not self.restricted


BUILTIN = Principal(username="access token", role="admin", builtin=True)

# What a viewer may read. Everything else, and every request that changes something, needs an administrator.
VIEWER_READABLE = re.compile(
    r"^/(metrics"
    r"|api/(session|update|changelog|map|map/settings|map-settings|hierarchy|relations|events|uptime|uptime/core|uptime/latest|uptime/replay|scans|scans/current|service-checks|service-checks/\d+/results|monitors|agent-status|monitoring/limits|forecast|reliability|traffic|snoozes|changes|reports/availability|reports/availability\.csv|reports/weekly|probes|probes/\d+|probes/\d+/availability(\.csv)?|timeseries/correlate|timeseries/(device|service|probe)/\d+|timeseries/(device|service|probe)/\d+/[A-Za-z0-9_.-]+"
    r"|me/totp|me/webauthn|me/sessions|me/stepup|stats|stats/summary|dashboard|dashboard/layout|dashboard/default|dashboard/shared|speedtest|speedtest/(status|ping|down)|groups|devices|devices/\d+|devices/\d+/(wifi|uptime|calendar)))$"
)
ME_WRITABLE = re.compile(r"^/api/me/(preferences|table-views/[a-z]+)$")      # what everybody may read and change about themselves
VIEWER_MAY_POST = (
    "/api/logout",
    "/api/me/password",
    "/api/me/totp/begin",
    "/api/me/totp/confirm",
    "/api/me/totp/disable",
    "/api/me/totp/recovery",
    "/api/me/webauthn/begin",
    "/api/me/webauthn/finish",
    "/api/me/webauthn/remove",
    "/api/me/sessions/end",
    "/api/me/sessions/revoke-others",
    "/api/me/stepup",
    "/api/speedtest/up",
    "/api/speedtest/browser",
)  # a viewer may test the line from their own device

# An operator looks like a viewer and may also act on what happens: scan, test, wake, acknowledge, snooze, plan maintenance, approve fixes, edit a device's
# name and group. Settings, users, credentials, backups, plugins, remote access and deleting things stay with the administrator.
OPERATOR_READABLE = re.compile(r"^/api/(maintenance|escalation|oncall|remediation(/(rules|runs|paused|status))?|audit|updates|updates/\d+|updates/\d+/install|updates/runs(/\d+)?|device-logs(/(histogram|status|export|\d+/context))?)$")
OPERATOR_WRITABLE = (
    ("POST", re.compile(r"^/api/(scans|scans/cancel|snoozes|maintenance|maintenance/now|speedtest/internet|speedtest/iperf/run|devices/group|devices/trust)$")),
    ("POST", re.compile(r"^/api/devices/\d+/(scan|ping|trace|wake|monitor/run|flapping/probe)$")),
    ("POST", re.compile(r"^/api/(service-checks/\d+/run|escalation/\d+/ack|remediation/runs/\d+/(decide|ask))$")),
    ("PUT", re.compile(r"^/api/maintenance/\d+$")),
    ("DELETE", re.compile(r"^/api/(snoozes|maintenance/\d+)$")),
    ("PATCH", re.compile(r"^/api/devices/\d+$")),
)
# A viewer limited to some groups (a customer view) reads only the devices of those groups: the device list, a device and its history, the uptime page and the events.
SCOPED_READABLE = re.compile(
    r"^/api/(session|me/totp|me/webauthn|me/sessions|me/stepup|groups|devices|devices/\d+|devices/\d+/(wifi|uptime|calendar)|events|uptime|uptime/latest|uptime/replay|timeseries/device/\d+|timeseries/device/\d+/[A-Za-z0-9_.-]+)$"
)
SCOPED_MAY_POST = (
    "/api/logout",
    "/api/me/password",
    "/api/me/totp/begin",
    "/api/me/totp/confirm",
    "/api/me/totp/disable",
    "/api/me/totp/recovery",
    "/api/me/webauthn/begin",
    "/api/me/webauthn/finish",
    "/api/me/webauthn/remove",
    "/api/me/sessions/end",
    "/api/me/sessions/revoke-others",
    "/api/me/stepup",
)
SCOPED_SITE_READABLE = re.compile(r"^/api/(probes|probes/\d+|probes/\d+/availability(\.csv)?|timeseries/(remote|remote_service)/\d+(/[A-Za-z0-9_.-]+)?)$")
_SITE_IN_PATH = re.compile(r"^/api/probes/(\d+)")
_REMOTE_IN_PATH = re.compile(r"^/api/timeseries/(remote|remote_service)/(\d+)")
_DEVICE_IN_PATH = re.compile(r"^/api/(?:devices|timeseries/device)/(\d+)(?:/|$)")


def scope_of(request: HTTPConnection) -> tuple | None:
    """The group ids the signed-in user is limited to, or None when there is no limit."""
    principal = getattr(request.state, "user", None)
    return principal.scope if principal is not None else None


def sites_of(request: HTTPConnection) -> tuple | None:
    """The remote site ids the signed-in user is limited to, or None when there is no site limit (a user limited to groups only has none: scope_of tells)."""
    principal = getattr(request.state, "user", None)
    if principal is None or principal.scope is None:
        return None
    return principal.sites or ()


def devices_in_scope(conn, scope: tuple) -> set[int]:
    marks = ",".join("?" * len(scope))
    return {r[0] for r in conn.execute(f"SELECT id FROM devices WHERE group_id IN ({marks})", tuple(scope))}


def identify(conn: HTTPConnection) -> Principal | None:
    """Who is making this request (cookie or bearer token), or None."""
    from app import relay

    if relay.is_relay(conn):          # the central Netlens looking at this site: reads only (the relay refuses anything else), never the parts relay.DENIED lists
        return Principal(username="central Netlens", role="admin")
    token = conn.app.state.settings.token
    cookie = conn.cookies.get(COOKIE_NAME)
    authorization = conn.headers.get("authorization")
    db_path = getattr(conn.app.state, "db_path", None)
    generation = token_generation(db_path) if db_path and token and cookie and cookie.startswith("nlt2.") else "0"
    if is_authorized(token, cookie, authorization, generation) and _static_token_allowed(conn):
        return BUILTIN
    bearer = authorization[7:] if authorization and authorization.startswith("Bearer ") else None
    if (cookie and cookie.startswith(users.SESSION_PREFIX)) or (bearer and bearer.startswith(users.TOKEN_PREFIX)):
        with opened(conn.app.state.db_path) as db:
            row = users.user_for_session(db, cookie) if cookie and cookie.startswith(users.SESSION_PREFIX) else None
            token_row = None if row else (users.user_for_token(db, bearer, client_ip(conn)) if bearer else None)
            row = row or token_row
        if row:
            # a read-only token never writes, even when it belongs to an administrator
            role = "viewer" if token_row is not None and token_row["readonly"] else row["role"]
            if token_row is not None and token_row["assistant"]:
                from app import assistant, licence

                with opened(conn.app.state.db_path) as db:
                    mode = assistant.effective_mode(db, token_row["assistant"], row["role"])
                return Principal(username=f"{row['username']} (assistant: {token_row['token_name']})", role="admin" if mode == "change" else "viewer", user_id=row["id"], assistant=mode)
            if role == "operator":
                with opened(conn.app.state.db_path) as db:
                    from app import licence

                    if not licence.allows(db, "teams"):         # without a licence (or the trial) an operator is a viewer again; nothing is deleted
                        role = "viewer"
            groups = tuple(users.parse_scope(row["scope"]) or ()) or None
            sites = tuple(users.parse_scope(row["site_scope"]) or ()) or None
            mfa = None
            if token_row is None:                       # a signed-in user (a person); an API token is not interactive and has no second factor
                from app import secpolicy

                with opened(conn.app.state.db_path) as db:
                    mfa = secpolicy.mfa_state(
                        db,
                        {
                            "role": row["role"],
                            "created": row["user_created"],
                            "oidc_sub": row["oidc_sub"],
                            "totp_enabled": row["totp_enabled"],
                            "webauthn_enabled": row["webauthn_enabled"],
                        },
                    )
            grants: tuple = ()
            if row["custom_role"] and role in ("viewer", "operator") and groups is None and sites is None:
                from app import roles

                with opened(conn.app.state.db_path) as db:
                    grants = roles.grants_of(db, row["custom_role"])
            return Principal(
                username=row["username"],
                role=role,
                user_id=row["id"],
                grants=grants,
                break_glass=bool(row["break_glass"]),
                scope=groups if groups is not None else (() if sites is not None else None),
                sites=sites,
                restricted=bool(mfa and mfa["restricted"]),
                mfa=mfa,
                auth_at=row["auth_at"] if token_row is None else None,
                auth_method=row["auth_method"] if token_row is None else None,
            )
    return None


def secpolicy_enrol_paths() -> tuple[str, ...]:
    from app import secpolicy

    return secpolicy.ENROL_PATHS


def _static_token_allowed(conn: HTTPConnection) -> bool:
    """The access token (NETLENS_TOKEN) may be switched off, or limited to the local network (Settings → Sign-in security, Enterprise)."""
    from app import secpolicy

    mode = secpolicy.get_by_path(getattr(conn.app.state, "db_path", None))["static_token"]
    if mode == "allowed":
        return True
    if mode == "off":
        return False
    from app.terminal.access import _address, is_local_address

    peer = _address(client_ip(conn))
    return peer is not None and is_local_address(peer)


def require_auth(request: HTTPConnection) -> None:
    principal = identify(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    request.state.user = principal
    if principal.restricted and request.url.path not in secpolicy_enrol_paths():
        raise HTTPException(status_code=403, detail="mfa_enrolment_required")       # the administrator requires a second factor; only the set-up pages work until it is set up
    if principal.assistant:
        from app import assistant

        assistant.check(request.scope.get("method", "GET"), request.url.path, principal.assistant)
        return
    admin_policy(request, principal)
    if principal.role != "admin":
        method = request.scope.get("method", "GET")
        path = request.url.path
        if principal.scope is not None:
            _check_scoped(request, principal, method, path)
            return
        allowed = ((method in ("GET", "HEAD") and VIEWER_READABLE.match(path)) or (method == "POST" and path in VIEWER_MAY_POST)
                   or (method in ("PUT", "DELETE") and path == "/api/dashboard/layout")     # everybody arranges their own dashboard
                   or (method in ("GET", "PUT") and ME_WRITABLE.match(path)))          # and chooses the page to start on and the columns of their tables
        if not allowed and principal.grants:
            from app import roles

            allowed = roles.allows(principal.grants, method, path)               # a custom role: more reading, nothing else
        if not allowed and principal.role == "operator":
            allowed = ((method in ("GET", "HEAD") and OPERATOR_READABLE.match(path))
                       or any(method == m and rx.match(path) for m, rx in OPERATOR_WRITABLE))
        if not allowed:
            raise HTTPException(status_code=403, detail="this needs an administrator" if principal.role == "viewer" else "an operator may not do this")


def admin_policy(request: HTTPConnection, principal: Principal) -> None:
    """The rules every administrator request obeys, also on routes and WebSockets that check the user themselves (terminal, remote desktop):
    administration only from the allowed networks, and a fresh confirmation (step-up) for privileged actions."""
    if principal.role == "admin" and not principal.break_glass and principal.username != "central Netlens":
        from app import secpolicy

        pol = secpolicy.get_by_path(getattr(request.app.state, "db_path", None))
        if pol["admin_networks"] and not secpolicy.admin_allowed(pol, client_ip(request)):
            raise HTTPException(status_code=403, detail="administration is limited to certain networks (Settings → Sign-in security); this address is not one of them")
    from app import stepup

    stepup.check(request, principal, request.scope.get("method") or "WS", request.url.path)


def _check_scoped(request: HTTPConnection, principal: Principal, method: str, path: str) -> None:
    site_ok = bool(principal.sites) and method in ("GET", "HEAD") and SCOPED_SITE_READABLE.match(path)
    allowed = ((method in ("GET", "HEAD") and SCOPED_READABLE.match(path)) or site_ok or (method == "POST" and path in SCOPED_MAY_POST)
               or (method in ("GET", "PUT") and ME_WRITABLE.match(path)))
    if not allowed:
        raise HTTPException(status_code=403, detail="this account can only see its own devices")
    if site_ok:
        m = _SITE_IN_PATH.match(path)
        r = _REMOTE_IN_PATH.match(path)
        if m or r:
            with opened(request.app.state.db_path) as db:
                if m:
                    probe_id = int(m.group(1))
                else:
                    table = "remote_devices" if r.group(1) == "remote" else "remote_services"
                    row = db.execute(f"SELECT probe_id FROM {table} WHERE id = ?", (int(r.group(2)),)).fetchone()
                    probe_id = row["probe_id"] if row else -1
                if probe_id not in principal.sites:
                    raise HTTPException(status_code=404, detail="no such remote site")
    m = _DEVICE_IN_PATH.match(path)
    if m:
        with opened(request.app.state.db_path) as db:
            if int(m.group(1)) not in devices_in_scope(db, principal.scope):
                raise HTTPException(status_code=404, detail="no such device")


def require_admin(request: HTTPConnection) -> None:
    """For routes outside require_auth's role filter that must also be administrator-only."""
    principal = getattr(request.state, "user", None) or identify(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="this needs an administrator")
    request.state.user = principal
    admin_policy(request, principal)
