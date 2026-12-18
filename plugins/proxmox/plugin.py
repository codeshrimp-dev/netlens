"""Proxmox VE plugin: lists the VMs and containers and the host each one runs on. Changes something only when asked: power actions (auto-remediation) and snapshots (before updates)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import re
import time
from typing import Any, Callable
from urllib.parse import urlparse
import urllib.parse
import netlens_http


# ----------------------------------------------------------------------------- diagnostic helpers
KEEP_WORDS = {"type", "status", "state", "online", "template", "kind", "version", "release", "role", "model"}
MAC_RE = re.compile(r"(?i)^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SAMPLES = 3


def describe(value: Any, key: str = "") -> Any:
    """The shape of a value: types and sizes, never the content (except a few harmless enumerations)."""
    if isinstance(value, dict):
        macs = [k for k in value if isinstance(k, str) and MAC_RE.match(k)]
        out = {k: describe(v, k) for k, v in value.items() if k not in macs}
        if macs:  # rows keyed by MAC address: the addresses are not written down, one example row is described
            out[f"<mac> x {len(macs)}"] = describe(value[macs[0]])
        return out
    if isinstance(value, list):
        return [describe(v, key) for v in value[:2]] + ([f"... {len(value)} items"] if len(value) > 2 else [])
    if isinstance(value, bool) or value is None:
        return value
    if key in KEEP_WORDS and not isinstance(value, (dict, list)):
        return value
    if isinstance(value, (int, float)):
        return f"<number {'negative' if value < 0 else 'positive' if value > 0 else 'zero'}, {len(str(abs(value)))} digits>"
    if isinstance(value, str):
        if MAC_RE.match(value):
            return "<mac " + ("dashes" if "-" in value else "colons") + (", UPPER" if value.upper() == value and re.search("[A-F]", value) else "") + ">"
        if IPV4_RE.match(value):
            return "<ipv4>"
        return f"<text {len(value)} chars>"
    return f"<{type(value).__name__}>"


def mask(text: str) -> str:
    """A configuration string with its structure kept and MAC / IPv4 addresses hidden (for example `virtio=<mac>,bridge=vmbr0`)."""
    text = re.sub(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", "<mac>", text)
    return re.sub(r"\b\d{1,3}(\.\d{1,3}){3}(/\d+)?\b", "<ipv4>", text)


def problem(exc: Exception) -> str:
    return type(exc).__name__ + ": " + re.sub(r"https?://\S+", "<url>", str(exc))[:300]


def make_step(report: dict) -> Callable[[str, Callable[[], Any]], Any]:
    """step(name, call): run one read, record its shape or its failure, return the raw value (or None)."""

    def step(name: str, call: Callable[[], Any], shape: Callable[[Any], Any] = describe) -> Any:
        try:
            raw = call()
        except Exception as exc:  # noqa: BLE001 - the point is to record what failed
            report["steps"][name] = {"ok": False, "error": problem(exc)}
            return None
        report["steps"][name] = {"ok": True, "shape": shape(raw)}
        return raw

    return step


# ----------------------------------------------------------------------------- configuration
@dataclass
class ProxmoxConfig:
    enabled: bool = False
    url: str = ""
    verify_tls: bool = True
    username: str = ""
    password: str = ""
    token_id: str = ""
    token_secret: str = ""


def uses_token(cfg: ProxmoxConfig) -> bool:
    return bool(cfg.token_id) and bool(cfg.token_secret)


def has_credentials(cfg: ProxmoxConfig) -> bool:
    return uses_token(cfg) or (bool(cfg.username) and bool(cfg.password))


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("invalid Proxmox URL")
    if not parsed.hostname:
        raise ValueError("invalid Proxmox URL")
    if parsed.port is None:
        url = url + ":8006"
    return url


# ----------------------------------------------------------------------------- client
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
# Interfaces that only exist inside a guest (container networks, bridges, tunnels): their addresses
# are not on the LAN and must not be used to identify the guest.
INTERNAL_NIC_RE = re.compile(r"^(lo|docker\d*|br-.*|veth.*|virbr.*|cni.*|flannel.*|cali.*|tun\d*|tap\d*|wg\d*|tailscale.*)$")


class ProxmoxError(Exception):
    """Human-readable failure talking to Proxmox."""


POWER_NEED = "the VM.PowerMgmt privilege, for example the PVEVMAdmin role on the guest"
SNAPSHOT_NEED = "the VM.Snapshot privilege (and VM.Snapshot.Rollback to roll back), for example the PVEVMAdmin role on the guest"
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")


def _ipv4(value: str | None) -> str | None:
    if not value:
        return None
    try:
        addr = ipaddress.ip_address(value.split("/")[0].strip())
    except ValueError:
        return None
    if addr.version != 4 or addr.is_loopback or addr.is_link_local:
        return None
    return str(addr)


def parse_net(value: str) -> tuple[str | None, str | None]:
    """Parse a guest `netN` config value into (mac, static ipv4).

    qemu:  "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0"
    lxc:   "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=192.168.0.5/24,type=veth"
    """
    mac = ip = None
    for part in str(value).split(","):
        key, _, val = part.partition("=")
        key, val = key.strip(), val.strip()
        if key == "ip":
            ip = _ipv4(val)
        elif MAC_RE.match(val) and mac is None:
            mac = val.lower()
    return mac, ip


Transport = Callable[[str, str, dict, bytes | None], tuple[int, bytes]]


class ProxmoxClient:
    def __init__(self, cfg: ProxmoxConfig, *, transport: Transport | None = None, timeout: float = 10.0):
        self.cfg = cfg
        self.base = normalize_url(cfg.url) + "/api2/json"
        self.timeout = timeout
        self._transport = transport or self._urllib_transport
        self._ticket: str | None = None
        self._csrf = ""

    # -- transport ---------------------------------------------------------
    def _urllib_transport(self, method: str, url: str, headers: dict, data: bytes | None) -> tuple[int, bytes]:
        try:
            resp = netlens_http.request(method, url, headers=headers, data=data, timeout=self.timeout, verify_tls=self.cfg.verify_tls)
        except netlens_http.CertificateError as exc:
            raise ProxmoxError(
                "the TLS certificate could not be verified; Proxmox uses a self-signed "
                    "certificate by default, so turn off 'Verify TLS certificate' to continue"
            ) from exc
        except netlens_http.NetTimeout as exc:
            raise ProxmoxError(f"connection to {self.cfg.url} timed out") from exc
        except netlens_http.NetError as exc:
            raise ProxmoxError(f"cannot reach {self.cfg.url}: {exc}") from exc
        return resp.status, resp.body

    # -- auth + requests ---------------------------------------------------
    def _auth_headers(self) -> dict:
        if uses_token(self.cfg):
            return {"Authorization": f"PVEAPIToken={self.cfg.token_id}={self.cfg.token_secret}"}
        if self._ticket is None:
            body = urllib.parse.urlencode({"username": self.cfg.username, "password": self.cfg.password}).encode()
            status, raw = self._transport(
                "POST", self.base + "/access/ticket", {"Content-Type": "application/x-www-form-urlencoded"}, body
            )
            if status in (401, 403):
                raise ProxmoxError("authentication failed (check username and password)")
            data = self._decode(status, raw)
            if not isinstance(data, dict) or not data.get("ticket"):
                raise ProxmoxError("authentication failed (no ticket returned)")
            self._ticket = data["ticket"]
            self._csrf = data.get("CSRFPreventionToken") or ""
        return {"Cookie": f"PVEAuthCookie={self._ticket}", "CSRFPreventionToken": self._csrf}

    @staticmethod
    def _decode(status: int, raw: bytes) -> Any:
        if status >= 400:
            raise ProxmoxError(f"Proxmox returned HTTP {status}")
        try:
            return json.loads(raw.decode("utf-8", errors="replace"))["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProxmoxError("unexpected response from Proxmox (is this a Proxmox VE address?)") from exc

    def get(self, path: str) -> Any:
        status, raw = self._transport("GET", self.base + path, {**self._auth_headers(), "Accept": "application/json"}, None)
        if status == 401:
            raise ProxmoxError("authentication failed (check the credentials or API token)")
        if status == 403:
            raise ProxmoxError("permission denied (the account needs at least the PVEAuditor role)")
        return self._decode(status, raw)

    def post(self, path: str, fields: dict, need: str = POWER_NEED, method: str = "POST") -> Any:
        headers = {**self._auth_headers(), "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        status, raw = self._transport(method, self.base + path, headers, urllib.parse.urlencode(fields).encode() if method == "POST" else None)
        if status == 401:
            raise ProxmoxError("authentication failed (check the credentials or API token)")
        if status == 403:
            raise ProxmoxError(f"permission denied (the token needs {need}, and 'Privilege Separation' off or the role given to the token too)")
        if status == 400:
            raise ProxmoxError("Proxmox refused the request: " + self._reason(raw))
        if status >= 500:
            raise ProxmoxError(f"Proxmox could not do it (HTTP {status}): " + self._reason(raw))
        return self._decode(status, raw)

    def delete(self, path: str, need: str) -> Any:
        return self.post(path, {}, need, method="DELETE")

    @staticmethod
    def _reason(raw: bytes) -> str:
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return raw.decode("utf-8", errors="replace").strip()[:200] or "no reason given"
        errors = data.get("errors") if isinstance(data, dict) else None
        text = "; ".join(f"{k}: {v}" for k, v in errors.items()) if isinstance(errors, dict) else str((data or {}).get("message") or "")
        return text.strip()[:200] or "no reason given"

    def wait_task(self, node: str, upid: Any, limit: float = 540.0, pause: float = 2.0, sleep: Callable[[float], None] | None = None) -> None:
        """Wait for a Proxmox task (a snapshot, a rollback) to end; raises when it failed or took longer than `limit` seconds."""
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            return                                   # an older Proxmox answered at once, without a task
        waited = 0.0
        while True:
            state = self._try(f"/nodes/{node}/tasks/{urllib.parse.quote(upid, safe='')}/status") or {}
            if state.get("status") == "stopped":
                if str(state.get("exitstatus") or "") != "OK":
                    raise ProxmoxError(f"the Proxmox task failed: {str(state.get('exitstatus') or 'unknown error')[:200]}")
                return
            if waited >= limit:
                raise ProxmoxError(f"the Proxmox task did not end within {int(limit)} seconds (it may still be running: see Tasks in Proxmox)")
            (sleep or time.sleep)(pause)
            waited += pause

    def _try(self, path: str) -> Any:
        """GET that returns None instead of raising for per-guest details that may be unavailable."""
        try:
            return self.get(path)
        except ProxmoxError:
            return None

    # -- high level --------------------------------------------------------
    def version(self) -> str:
        data = self.get("/version")
        return str(data.get("version", "unknown")) if isinstance(data, dict) else "unknown"

    def nodes(self) -> list[dict]:
        out: list[dict] = []
        status = self._try("/cluster/status")
        for entry in status or []:
            if entry.get("type") == "node" and entry.get("name"):
                out.append({"name": entry["name"], "ip": _ipv4(entry.get("ip")), "online": bool(entry.get("online", 1))})
        if out:
            return out
        for entry in self.get("/nodes"):  # not clustered / no cluster permission: look up each node's address
            name = entry.get("node")
            if not name:
                continue
            ip = None
            nets = self._try(f"/nodes/{name}/network") or []
            for nic in sorted(nets, key=lambda n: n.get("iface") != "vmbr0"):
                ip = _ipv4(nic.get("address"))
                if ip:
                    break
            out.append({"name": name, "ip": ip, "online": entry.get("status", "online") == "online"})
        return out

    def _guest_details(self, node: str, kind: str, vmid: int, running: bool) -> tuple[list[str], list[str]]:
        macs: list[str] = []
        ips: list[str] = []

        def add(lst: list[str], value: str | None) -> None:
            if value and value not in lst:
                lst.append(value)

        config = self._try(f"/nodes/{node}/{kind}/{vmid}/config") or {}
        for key, value in config.items():
            if re.fullmatch(r"net\d+", key):
                mac, ip = parse_net(value)
                add(macs, mac)
                add(ips, ip)
            elif re.fullmatch(r"ipconfig\d+", key):  # qemu cloud-init
                add(ips, parse_net(value)[1])

        if running:  # live addresses
            if kind == "lxc":
                for nic in self._try(f"/nodes/{node}/lxc/{vmid}/interfaces") or []:
                    if not INTERNAL_NIC_RE.match(str(nic.get("name", ""))):
                        add(ips, _ipv4(nic.get("inet")))
            else:
                agent = self._try(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")
                nics = agent.get("result") if isinstance(agent, dict) else agent
                for nic in nics or []:
                    if INTERNAL_NIC_RE.match(str(nic.get("name", ""))):
                        continue
                    hw = nic.get("hardware-address")
                    if hw and MAC_RE.match(hw) and not hw.startswith("00:00:00:00:00:00"):
                        add(macs, hw.lower())
                    for a in nic.get("ip-addresses", []):
                        if a.get("ip-address-type") == "ipv4":
                            add(ips, _ipv4(a.get("ip-address")))
        return macs, ips

    def inventory(self) -> dict:
        nodes = self.nodes()
        guests = []
        for g in self.get("/cluster/resources?type=vm"):
            if g.get("template") or g.get("type") not in ("qemu", "lxc") or g.get("vmid") is None:
                continue
            running = g.get("status") == "running"
            macs, ips = self._guest_details(g["node"], g["type"], int(g["vmid"]), running)
            config = self._try(f"/nodes/{g['node']}/{g['type']}/{int(g['vmid'])}/config") or {}
            guests.append({
                "cpus": g.get("maxcpu"),
                "memory_mb": int(g["maxmem"] / 1048576) if isinstance(g.get("maxmem"), (int, float)) and g["maxmem"] else None,
                "disk_gb": int(g["maxdisk"] / 1073741824) if isinstance(g.get("maxdisk"), (int, float)) and g["maxdisk"] else None,
                "uptime": g.get("uptime") if running else None,
                "tags": str(g.get("tags") or config.get("tags") or "").replace(";", ", "),
                "os": str(config.get("ostype") or ""),
                "autostart": bool(int(config.get("onboot", 0))) if str(config.get("onboot", "")).isdigit() else None,
                "vmid": int(g["vmid"]),
                "name": g.get("name") or f"{g['type']}-{g['vmid']}",
                "kind": g["type"],
                "node": g["node"],
                "status": g.get("status", "unknown"),
                "macs": macs,
                "ips": ips,
            })
        guests.sort(key=lambda g: g["vmid"])
        return {"nodes": nodes, "guests": guests}


# ----------------------------------------------------------------------------- plugin entry points
CLIENT_FACTORY = ProxmoxClient  # replaced by tests


def _servers(config: dict) -> list[dict]:
    """One flat config per Proxmox: the rows of the server list, or the single url and credentials of an older Netlens."""
    rows = config.get("servers")
    if not isinstance(rows, list):
        return [config]
    keep = ("token_id", "token_secret", "username", "password")
    out = [{"url": r.get("host"), "verify_tls": config.get("verify_tls", True), **{k: r.get(k) or "" for k in keep}}
           for r in rows if isinstance(r, dict) and any(r.get(k) for k in ("host", *keep))]
    if not out:
        raise ValueError("enter the address and credentials of at least one Proxmox server")
    return out


def _each(config: dict, work):
    servers = _servers(config)
    results = []
    for one in servers:
        try:
            results.append(work(one))
        except Exception as exc:  # noqa: BLE001 - keeps its type; only the message gets the server's name
            if len(servers) > 1 and exc.args:
                exc.args = (f"{one.get('url')}: {exc.args[0]}",) + tuple(exc.args[1:])
            raise
    return results


def _client(config: dict):
    cfg = ProxmoxConfig(
        url=config.get("url", ""),
        verify_tls=bool(config.get("verify_tls", True)),
        username=config.get("username", ""),
        password=config.get("password", ""),
        token_id=config.get("token_id", ""),
        token_secret=config.get("token_secret", ""),
    )
    if not has_credentials(cfg):
        raise ValueError("enter either an API token (ID and secret) or a username and password")
    return CLIENT_FACTORY(cfg)


def _details(g: dict) -> dict:
    """Resources, uptime, tags and so on, as the guest details of the plugin contract (empty values left out)."""
    started = None
    if isinstance(g.get("uptime"), (int, float)) and g["uptime"] > 0:
        started = datetime.fromtimestamp(time.time() - g["uptime"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    details = {"cpus": g.get("cpus"), "memory_mb": g.get("memory_mb"), "disk_gb": g.get("disk_gb"), "started": started,
               "tags": g.get("tags"), "os": g.get("os"), "autostart": g.get("autostart")}
    return {k: v for k, v in details.items() if v not in (None, "")}


def _test_one(config: dict) -> str:
    client = _client(config)
    version = client.version()
    inventory = client.inventory()
    return f"Connected: Proxmox VE {version}, {len(inventory['nodes'])} node(s), {len(inventory['guests'])} guest(s)"


def test(config: dict) -> dict:
    messages = _each(config, _test_one)
    return {"message": messages[0] if len(messages) == 1 else f"{len(messages)} Proxmox servers answered. " + " | ".join(messages)}


def fetch(config: dict) -> dict:
    results = _each(config, _fetch_one)
    if len(results) == 1:
        return results[0]
    hosts, guests, taken = [], [], set()
    for out in results:
        hosts += out["hosts"]
        for g in out["guests"]:
            if g["id"] in taken:                      # the same VM number on two clusters: keep both apart
                g = {**g, "id": f"{g['host_id']}/{g['id']}"}
            taken.add(g["id"])
            guests.append(g)
    return {"hosts": hosts, "guests": guests}


def _fetch_one(config: dict) -> dict:
    inventory = _client(config).inventory()
    return {
        "hosts": [
            {"id": n["name"], "name": n["name"], "ip": n.get("ip"), "online": bool(n.get("online", True))}
            for n in inventory["nodes"]
        ],
        "guests": [
            {
                "id": str(g["vmid"]),
                "name": g["name"],
                "kind": g["kind"],
                "host_id": g["node"],
                "status": g["status"],
                "macs": g["macs"],
                "ips": g["ips"],
                "details": _details(g),
            }
            for g in inventory["guests"]
        ],
    }


def diagnose(config: dict) -> dict:
    """What this Proxmox answers, described by field names and types (no names, addresses or MACs), for the plugin's author."""

    client = _client(_servers(config)[0])      # the first server is described
    report: dict = {"steps": {}}
    step = make_step(report)
    step("version", lambda: client.get("/version"))
    step("cluster_status", lambda: client.get("/cluster/status"), lambda v: {"count": len(v), "first": [describe(x) for x in v[:SAMPLES]]})
    step("nodes", lambda: client.get("/nodes"), lambda v: {"count": len(v), "first": [describe(x) for x in v[:SAMPLES]]})
    resources = step("resources", lambda: client.get("/cluster/resources?type=vm"), lambda v: {"count": len(v), "first": [describe(x) for x in v[:SAMPLES]]})
    for kind in ("qemu", "lxc"):
        guest = next((g for g in resources or [] if isinstance(g, dict) and g.get("type") == kind and not g.get("template") and g.get("vmid") is not None), None)
        if guest:
            # the network lines of a guest keep their structure (`virtio=<mac>,bridge=vmbr0`); every other value is only described
            def read_config(guest=guest, kind=kind):
                cfg = client.get(f"/nodes/{guest['node']}/{kind}/{guest['vmid']}/config")
                return {k: (mask(v) if isinstance(v, str) and re.fullmatch(r"(net|ipconfig)\d+", k) else describe(v, k)) for k, v in cfg.items()}

            step(f"{kind}_config", read_config, lambda v: v)
    try:
        inventory = client.inventory()
        report["result"] = {
            "nodes": len(inventory["nodes"]), "nodes_with_ip": sum(1 for n in inventory["nodes"] if n.get("ip")),
            "guests": len(inventory["guests"]), "by_kind": {k: sum(1 for g in inventory["guests"] if g["kind"] == k) for k in ("qemu", "lxc")},
            "guests_with_mac": sum(1 for g in inventory["guests"] if g["macs"]), "guests_with_ip": sum(1 for g in inventory["guests"] if g["ips"]),
        }
    except Exception as exc:  # noqa: BLE001
        report["error"] = problem(exc)
    return report


def _locate(config: dict, payload: dict):
    """(client, guest) for payload {"guest_id": "101" or "pve1/101", "host": "pve1"}: the first configured Proxmox that has this guest."""
    vmid = str(payload.get("guest_id") or "").split("/")[-1]
    node = payload.get("host") or ""
    if not vmid.isdigit():
        raise ValueError("this guest has no Proxmox number")
    problems = []
    for one in _servers(config):
        client = _client(one)
        try:
            found = [g for g in client.get("/cluster/resources?type=vm") if str(g.get("vmid")) == vmid and g.get("type") in ("qemu", "lxc") and (not node or g.get("node") == node)]
        except ProxmoxError as exc:
            problems.append(str(exc))
            continue
        if found:
            return client, found[0]
    raise ProxmoxError(problems[0] if problems else f"guest {vmid} was not found on any configured Proxmox server")


def power(config: dict, payload: dict) -> dict:
    """Reset, reboot, shut down or start one guest. payload: {"guest_id": "101", "host": "pve1", "action": "reset"}. Does not wait for the task to end."""
    action = payload.get("action")
    if action not in ("reset", "reboot", "shutdown", "start"):
        raise ValueError(f"unknown action {action!r}")
    client, guest = _locate(config, payload)
    vmid = guest["vmid"]
    if action == "start" and guest.get("status") == "running":
        return {"message": f"{guest.get('name') or vmid} is already running"}
    verb = "reboot" if action == "reset" and guest["type"] == "lxc" else action      # a container has no reset button
    fields = {"timeout": "60", "forceStop": "1"} if verb == "shutdown" else {}
    client.post(f"/nodes/{guest['node']}/{guest['type']}/{int(guest['vmid'])}/status/{verb}", fields)
    return {"message": f"{verb} sent to {guest.get('name') or vmid} on {guest['node']}"}


def snapshot(config: dict, payload: dict) -> dict:
    """Snapshots of one guest, for Netlens's "snapshot before updates". payload: {"guest_id", "host", "action": "create" | "rollback" | "delete" | "list", "name", "description"}.
    create, rollback and delete wait for the Proxmox task to end. A rollback of a guest that was running starts it again (a snapshot without memory leaves it stopped).
    The token needs VM.Snapshot (create, delete) and VM.Snapshot.Rollback (rollback) on the guest."""
    action = payload.get("action")
    if action not in ("create", "rollback", "delete", "list"):
        raise ValueError(f"unknown snapshot action {action!r}")
    client, guest = _locate(config, payload)
    base = f"/nodes/{guest['node']}/{guest['type']}/{int(guest['vmid'])}"
    label = f"{guest.get('name') or guest['vmid']} on {guest['node']}"
    if action == "list":
        rows = client.get(base + "/snapshot") or []
        return {"snapshots": [{"name": r.get("name"), "description": str(r.get("description") or "")[:200], "taken": r.get("snaptime")}
                              for r in rows if isinstance(r, dict) and r.get("name") and r.get("name") != "current"]}
    name = str(payload.get("name") or "")
    if not SNAPSHOT_NAME_RE.match(name):
        raise ValueError("a snapshot name is 2-40 letters, digits, - or _, starting with a letter")
    limit = float(payload.get("wait_s") or 540)
    if action == "create":
        fields = {"snapname": name, "description": str(payload.get("description") or "")[:200]}
        if guest["type"] == "qemu":
            fields["vmstate"] = "0"                 # the disks only: quick, and enough to go back to before an update
        upid = client.post(base + "/snapshot", fields, SNAPSHOT_NEED)
        client.wait_task(guest["node"], upid, limit)
        return {"message": f"snapshot {name} of {label} taken", "name": name, "guest": label}
    if action == "delete":
        upid = client.delete(f"{base}/snapshot/{name}", SNAPSHOT_NEED)
        client.wait_task(guest["node"], upid, limit)
        return {"message": f"snapshot {name} of {label} removed", "name": name}
    was_running = guest.get("status") == "running"
    upid = client.post(f"{base}/snapshot/{name}/rollback", {}, SNAPSHOT_NEED)
    client.wait_task(guest["node"], upid, limit)
    started = False
    if was_running:
        now = client._try(base + "/status/current") or {}
        if now.get("status") != "running":
            upid = client.post(base + "/status/start", {}, POWER_NEED)
            client.wait_task(guest["node"], upid, 120.0)
            started = True
    return {"message": f"{label} was rolled back to snapshot {name}" + (" and started again" if started else ""), "name": name, "started": started}
