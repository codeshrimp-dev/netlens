import json
import urllib.parse

import pytest

from tests.plugin_modules import load

_px = load("proxmox")
ProxmoxClient, ProxmoxError, parse_net, ProxmoxConfig = _px.ProxmoxClient, _px.ProxmoxError, _px.parse_net, _px.ProxmoxConfig

# Synthetic data shaped like real Proxmox VE 9 responses (documentation addresses only).
DATA = {
    "/version": {"version": "9.2.11", "release": "9.2"},
    "/cluster/status": [
        {"type": "cluster", "name": "lab", "nodes": 1},
        {"type": "node", "name": "pve1", "ip": "10.0.0.5", "online": 1, "local": 1},
    ],
    "/cluster/resources?type=vm": [
        {"vmid": 100, "name": "winvm", "node": "pve1", "type": "qemu", "status": "running", "template": 0},
        {"vmid": 101, "name": "agentvm", "node": "pve1", "type": "qemu", "status": "running", "template": 0},
        {"vmid": 102, "name": "web", "node": "pve1", "type": "lxc", "status": "running", "template": 0},
        {"vmid": 103, "name": "stopped", "node": "pve1", "type": "lxc", "status": "stopped", "template": 0},
        {"vmid": 900, "name": "tmpl", "node": "pve1", "type": "qemu", "status": "stopped", "template": 1},
    ],
    "/nodes/pve1/qemu/100/config": {"name": "winvm", "net0": "virtio=02:00:00:00:00:64,bridge=vmbr0"},
    "/nodes/pve1/qemu/101/config": {"name": "agentvm", "net0": "e1000=02:00:00:00:00:65,bridge=vmbr0", "ipconfig0": "ip=10.0.0.65/24,gw=10.0.0.1"},
    "/nodes/pve1/qemu/101/agent/network-get-interfaces": {"result": [
        {"name": "lo", "hardware-address": "00:00:00:00:00:00", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
        {"name": "eth0", "hardware-address": "02:00:00:00:00:65", "ip-addresses": [
            {"ip-address": "10.0.0.66", "ip-address-type": "ipv4"}, {"ip-address": "fe80::1", "ip-address-type": "ipv6"}]},
        {"name": "docker0", "hardware-address": "02:42:00:00:00:01", "ip-addresses": [{"ip-address": "172.17.0.1", "ip-address-type": "ipv4"}]},
    ]},
    "/nodes/pve1/lxc/102/config": {"hostname": "web", "net0": "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:00:66,ip=10.0.0.66/24,type=veth"},
    "/nodes/pve1/lxc/102/interfaces": [
        {"name": "lo", "inet": "127.0.0.1/8"},
        {"name": "eth0", "inet": "10.0.0.66/24", "hwaddr": "02:00:00:00:00:66"},
        {"name": "docker0", "inet": "172.17.0.1/16"},
        {"name": "br-1234", "inet": "172.18.0.1/16"},
    ],
    "/nodes/pve1/lxc/103/config": {"hostname": "stopped", "net0": "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:00:67,ip=dhcp,type=veth"},
}


class FakeTransport:
    def __init__(self, data=None, status_for=None):
        self.data, self.status_for, self.calls = data or DATA, status_for or {}, []

    def __call__(self, method, url, headers, body):
        path = url.split("/api2/json", 1)[1]
        self.calls.append((method, path, dict(headers), body))
        if path == "/access/ticket":
            return 200, json.dumps({"data": {"ticket": "PVE:ticket", "CSRFPreventionToken": "x"}}).encode()
        if method == "POST" and "/status/" in path and path not in self.status_for:
            return 200, b'{"data":"UPID:pve1:0001"}'
        if path in self.status_for:
            return self.status_for[path], b'{"data":null}'
        if path in self.data:
            return 200, json.dumps({"data": self.data[path]}).encode()
        return 500, b'{"data":null,"message":"no such thing"}'


def _token_cfg(**kw):
    return ProxmoxConfig(enabled=True, url="https://pve.test:8006", token_id="u@pam!nl", token_secret="SEKRET", **kw)


def test_parse_net_formats():
    assert parse_net("virtio=BC:24:11:AA:BB:CC,bridge=vmbr0") == ("bc:24:11:aa:bb:cc", None)
    assert parse_net("name=eth0,hwaddr=02:00:00:00:00:66,ip=10.0.0.66/24,type=veth") == ("02:00:00:00:00:66", "10.0.0.66")
    assert parse_net("name=eth0,hwaddr=02:00:00:00:00:67,ip=dhcp") == ("02:00:00:00:00:67", None)
    assert parse_net("ip=169.254.1.1/16") == (None, None)  # link-local is ignored


def test_inventory_shape_and_filtering():
    inv = ProxmoxClient(_token_cfg(), transport=FakeTransport()).inventory()
    assert inv["nodes"] == [{"name": "pve1", "ip": "10.0.0.5", "online": True}]
    by = {g["vmid"]: g for g in inv["guests"]}
    assert sorted(by) == [100, 101, 102, 103]  # template 900 skipped
    assert by[100]["macs"] == ["02:00:00:00:00:64"] and by[100]["ips"] == []  # no agent configured -> MAC only
    # agent: lo/docker0 ignored, ipv6 ignored, cloud-init ip kept
    assert by[101]["ips"] == ["10.0.0.65", "10.0.0.66"] and by[101]["macs"] == ["02:00:00:00:00:65"]
    # lxc: static ip + live interfaces, internal docker/bridge networks ignored
    assert by[102]["ips"] == ["10.0.0.66"] and by[102]["kind"] == "lxc"
    # stopped guests: config only
    assert by[103]["macs"] == ["02:00:00:00:00:67"] and by[103]["ips"] == [] and by[103]["status"] == "stopped"


def test_token_auth_header_and_password_login_flow():
    t = FakeTransport()
    ProxmoxClient(_token_cfg(), transport=t).version()
    assert t.calls[0][2]["Authorization"] == "PVEAPIToken=u@pam!nl=SEKRET"

    t = FakeTransport()
    cfg = ProxmoxConfig(url="https://pve.test:8006", username="root@pam", password="pw")
    client = ProxmoxClient(cfg, transport=t)
    assert client.version() == "9.2.11"
    client.version()
    methods = [(c[0], c[1]) for c in t.calls]
    assert methods == [("POST", "/access/ticket"), ("GET", "/version"), ("GET", "/version")]  # ticket fetched once
    assert urllib.parse.parse_qs(t.calls[0][3].decode()) == {"username": ["root@pam"], "password": ["pw"]}
    assert t.calls[1][2]["Cookie"] == "PVEAuthCookie=PVE:ticket"


def test_node_fallback_without_cluster_status():
    data = {
        **DATA,
        "/nodes": [{"node": "solo", "status": "online"}],
        "/nodes/solo/network": [{"iface": "nic0", "address": None}, {"iface": "vmbr0", "address": "10.0.0.9"}],
    }
    t = FakeTransport(data, status_for={"/cluster/status": 403})
    assert ProxmoxClient(_token_cfg(), transport=t).nodes() == [{"name": "solo", "ip": "10.0.0.9", "online": True}]


@pytest.mark.parametrize("status, text", [(401, "authentication failed"), (403, "PVEAuditor")])
def test_http_errors_are_explained(status, text):
    t = FakeTransport(status_for={"/version": status})
    with pytest.raises(ProxmoxError, match=text):
        ProxmoxClient(_token_cfg(), transport=t).version()


def test_password_login_rejected_and_non_proxmox_response():
    class Reject(FakeTransport):
        def __call__(self, method, url, headers, body):
            return 401, b"{}"

    cfg = ProxmoxConfig(url="https://pve.test:8006", username="root@pam", password="bad")
    with pytest.raises(ProxmoxError, match="authentication failed"):
        ProxmoxClient(cfg, transport=Reject()).version()

    class Html(FakeTransport):
        def __call__(self, method, url, headers, body):
            return 200, b"<html>router login</html>"

    with pytest.raises(ProxmoxError, match="Proxmox VE address"):
        ProxmoxClient(_token_cfg(), transport=Html()).version()


def test_per_guest_failures_do_not_break_the_inventory():
    t = FakeTransport(status_for={"/nodes/pve1/lxc/102/interfaces": 500, "/nodes/pve1/qemu/101/config": 403})
    inv = ProxmoxClient(_token_cfg(), transport=t).inventory()
    assert len(inv["guests"]) == 4


# ----------------------------------------------------------------------------- power (auto-remediation)
def _power_with(monkeypatch, status_for=None, config=None):
    fake = FakeTransport(status_for=status_for)
    monkeypatch.setattr(_px, "CLIENT_FACTORY", lambda cfg: ProxmoxClient(cfg, transport=fake))
    cfg = config or {"servers": [{"host": "https://pve.test:8006", "token_id": "u@pam!nl", "token_secret": "S"}]}
    return fake, cfg


def test_power_reset_posts_to_the_guest(monkeypatch):
    fake, cfg = _power_with(monkeypatch)
    out = _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "reset"})
    assert "reset sent to winvm" in out["message"]
    method, path, headers, body = fake.calls[-1]
    assert (method, path) == ("POST", "/nodes/pve1/qemu/100/status/reset") and headers["Authorization"].startswith("PVEAPIToken=u@pam!nl=") and body == b""


def test_power_container_reset_becomes_reboot_and_shutdown_is_forced_later(monkeypatch):
    fake, cfg = _power_with(monkeypatch)
    _px.power(cfg, {"guest_id": "102", "host": "pve1", "action": "reset"})
    assert fake.calls[-1][1] == "/nodes/pve1/lxc/102/status/reboot"
    _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "shutdown"})
    assert fake.calls[-1][1] == "/nodes/pve1/qemu/100/status/shutdown" and b"forceStop=1" in fake.calls[-1][3]


def test_power_start_of_a_running_guest_does_nothing(monkeypatch):
    fake, cfg = _power_with(monkeypatch)
    assert "already running" in _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "start"})["message"]
    assert not [c for c in fake.calls if c[0] == "POST"]


def test_power_reports_missing_rights_and_unknown_guests(monkeypatch):
    fake, cfg = _power_with(monkeypatch, status_for={"/nodes/pve1/qemu/100/status/reset": 403})
    with pytest.raises(ProxmoxError, match="VM.PowerMgmt"):
        _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "reset"})
    with pytest.raises(ProxmoxError, match="not found"):
        _px.power(cfg, {"guest_id": "555", "host": "pve1", "action": "reset"})
    with pytest.raises(ValueError):
        _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "format"})


def test_power_with_a_password_login_sends_the_csrf_token(monkeypatch):
    fake, cfg = _power_with(monkeypatch, config={"servers": [{"host": "https://pve.test:8006", "username": "root@pam", "password": "p"}]})
    _px.power(cfg, {"guest_id": "100", "host": "pve1", "action": "reboot"})
    assert fake.calls[-1][2]["CSRFPreventionToken"] == "x" and "PVEAuthCookie" in fake.calls[-1][2]["Cookie"]


# ----------------------------------------------------------------------------- snapshots (before updates)
class SnapshotTransport(FakeTransport):
    """Answers the snapshot calls like Proxmox: a task id at once, the task status after a few looks."""

    def __init__(self, task_ends="OK", looks=2, status_for=None, guest_status=None):
        super().__init__(status_for=status_for)
        self.task_ends, self.looks, self.seen, self.guest_status = task_ends, looks, 0, guest_status or {}

    def __call__(self, method, url, headers, body):
        path = url.split("/api2/json", 1)[1]
        if path in self.status_for:
            self.calls.append((method, path, dict(headers), body))
            return self.status_for[path], b'{"data":null,"errors":{"snapname":"invalid"}}'
        if "/snapshot" in path and method in ("POST", "DELETE"):
            self.calls.append((method, path, dict(headers), body))
            return 200, b'{"data":"UPID:pve1:0002:snap"}'
        if "/tasks/" in path:
            self.calls.append((method, path, dict(headers), body))
            self.seen += 1
            done = self.seen >= self.looks
            return 200, json.dumps({"data": {"status": "stopped" if done else "running", "exitstatus": self.task_ends if done else None}}).encode()
        if path.endswith("/status/current"):
            self.calls.append((method, path, dict(headers), body))
            return 200, json.dumps({"data": {"status": self.guest_status.get(path, "stopped")}}).encode()
        if path.endswith("/snapshot") and method == "GET":
            self.calls.append((method, path, dict(headers), body))
            return 200, json.dumps({"data": [{"name": "netlens-upd-1", "description": "before", "snaptime": 1766000000}, {"name": "current"}]}).encode()
        return super().__call__(method, url, headers, body)


def _snap_with(monkeypatch, **kw):
    fake = SnapshotTransport(**kw)
    monkeypatch.setattr(_px, "CLIENT_FACTORY", lambda cfg: ProxmoxClient(cfg, transport=fake))
    monkeypatch.setattr(_px.time, "sleep", lambda s: None)
    return fake, {"servers": [{"host": "https://pve.test:8006", "token_id": "u@pam!nl", "token_secret": "S"}]}


def test_snapshot_create_of_a_vm_takes_the_disks_only_and_waits_for_the_task(monkeypatch):
    fake, cfg = _snap_with(monkeypatch, looks=3)
    out = _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "create", "name": "netlens-upd-20261218-0400-7", "description": "before updates"})
    assert out["name"] == "netlens-upd-20261218-0400-7" and "taken" in out["message"]
    post = [c for c in fake.calls if c[0] == "POST"][0]
    assert post[1] == "/nodes/pve1/qemu/100/snapshot"
    fields = urllib.parse.parse_qs(post[3].decode())
    assert fields["snapname"] == ["netlens-upd-20261218-0400-7"] and fields["vmstate"] == ["0"] and fields["description"] == ["before updates"]
    assert sum(1 for c in fake.calls if "/tasks/" in c[1]) == 3                    # it waited until the task stopped
    assert "UPID%3Apve1%3A0002%3Asnap" in [c for c in fake.calls if "/tasks/" in c[1]][0][1]


def test_snapshot_of_a_container_has_no_memory_option(monkeypatch):
    fake, cfg = _snap_with(monkeypatch)
    _px.snapshot(cfg, {"guest_id": "102", "host": "pve1", "action": "create", "name": "netlens-a"})
    post = [c for c in fake.calls if c[0] == "POST"][0]
    assert post[1] == "/nodes/pve1/lxc/102/snapshot" and b"vmstate" not in post[3]


def test_a_failed_snapshot_task_and_missing_rights_are_said_plainly(monkeypatch):
    fake, cfg = _snap_with(monkeypatch, task_ends="snapshot feature is not available")
    with pytest.raises(ProxmoxError, match="task failed: snapshot feature is not available"):
        _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "create", "name": "netlens-a"})
    fake, cfg = _snap_with(monkeypatch, status_for={"/nodes/pve1/qemu/100/snapshot": 403})
    with pytest.raises(ProxmoxError, match="VM.Snapshot"):
        _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "create", "name": "netlens-a"})
    with pytest.raises(ValueError, match="snapshot name"):
        _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "create", "name": "../etc"})
    with pytest.raises(ValueError):
        _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "format", "name": "netlens-a"})


def test_a_task_that_never_ends_gives_up_after_the_limit(monkeypatch):
    fake, cfg = _snap_with(monkeypatch, looks=10_000)
    with pytest.raises(ProxmoxError, match="did not end within 10 seconds"):
        _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "create", "name": "netlens-a", "wait_s": 10})


def test_rollback_of_a_running_vm_starts_it_again_and_delete_and_list_work(monkeypatch):
    fake, cfg = _snap_with(monkeypatch, looks=1)
    out = _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "rollback", "name": "netlens-upd-1"})
    posts = [c[1] for c in fake.calls if c[0] == "POST"]
    assert posts == ["/nodes/pve1/qemu/100/snapshot/netlens-upd-1/rollback", "/nodes/pve1/qemu/100/status/start"] and out["started"] is True
    fake, cfg = _snap_with(monkeypatch, looks=1, guest_status={"/nodes/pve1/qemu/100/status/current": "running"})
    out = _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "rollback", "name": "netlens-upd-1"})
    assert out["started"] is False and [c[1] for c in fake.calls if c[0] == "POST"] == ["/nodes/pve1/qemu/100/snapshot/netlens-upd-1/rollback"]
    fake, cfg = _snap_with(monkeypatch, looks=1)
    _px.snapshot(cfg, {"guest_id": "103", "host": "pve1", "action": "rollback", "name": "netlens-upd-1"})   # a stopped guest stays stopped
    assert [c[1] for c in fake.calls if c[0] == "POST"] == ["/nodes/pve1/lxc/103/snapshot/netlens-upd-1/rollback"]
    fake, cfg = _snap_with(monkeypatch, looks=1)
    _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "delete", "name": "netlens-upd-1"})
    assert [c for c in fake.calls if c[0] == "DELETE"][0][1] == "/nodes/pve1/qemu/100/snapshot/netlens-upd-1"
    listed = _px.snapshot(cfg, {"guest_id": "100", "host": "pve1", "action": "list"})
    assert listed["snapshots"] == [{"name": "netlens-upd-1", "description": "before", "taken": 1766000000}]
