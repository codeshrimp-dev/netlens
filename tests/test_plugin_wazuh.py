"""The Wazuh plugin against a simulated indexer and server API. The document shapes are copied from a real Wazuh 4.14.11 (single node, Debian 12 agent), with
made-up names and addresses."""

import base64
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.plugins.contract import validate_manifest, validate_output
from tests.fake_pbs import make_certificate
from tests.plugin_modules import load

plugin = load("wazuh")
ROOT = Path(__file__).resolve().parents[1] / "plugins" / "wazuh"
INDEXER_AUTH = "Basic " + base64.b64encode(b"reader:ipw").decode()
API_AUTH = "Basic " + base64.b64encode(b"ro:apw").decode()


def doc(agent, cve, sev, score, pkg="libssl3", version="3.0.11-1~deb12u1", fixed="3.0.15-1~deb12u1"):
    return {"agent": {"id": agent, "name": f"host{agent}", "type": "Wazuh", "version": "v4.14.11"},
            "host": {"os": {"full": "Debian GNU/Linux 12 (bookworm)", "name": "Debian GNU/Linux", "version": "12"}},
            "package": {"name": pkg, "version": version, "type": "deb"},
            "vulnerability": {"id": cve, "severity": sev, "score": {"base": score, "version": "3.1"}, "detected_at": "2026-12-17T21:14:06.736Z",
                              "published_at": "2026-09-11T04:18:04Z", "reference": f"https://security-tracker.debian.org/tracker/{cve}",
                              "scanner": {"condition": f"Package less than {fixed}", "source": "Debian Security Tracker"}, "under_evaluation": False}}


DOCS = [doc("001", "CVE-2026-1001", "Critical", 9.8), doc("001", "CVE-2026-1002", "High", 7.5, pkg="perl-base", version="5.36.0-7", fixed="5.36.0-7+deb12u4"),
        doc("002", "CVE-2026-1003", "Medium", 5.3), doc("003", "CVE-2026-1004", "High", 8.1), doc("001", "CVE-2026-1005", "Low", 2.0)]
AGENTS = [{"id": "000", "name": "wazuh.manager", "ip": "127.0.0.1", "registerIP": "127.0.0.1", "status": "active", "os": {"name": "Amazon Linux", "version": "2023"}},
          {"id": "001", "name": "web1", "ip": "192.168.1.21", "registerIP": "any", "status": "active", "os": {"name": "Debian GNU/Linux", "version": "12"}},
          {"id": "002", "name": "db1", "ip": "192.168.1.22", "registerIP": "any", "status": "disconnected", "os": {"name": "Ubuntu", "version": "22.04"}},
          {"id": "003", "name": "nat1", "ip": "any", "registerIP": "any", "status": "active", "os": {}}]


class Fake:
    """An indexer and a server API on two ports of 127.0.0.1."""

    def __init__(self, folder):
        self.searches, self.paths = [], []
        cert, key, self.fingerprint = make_certificate(folder)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, data):
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")

            def do_GET(self):
                outer.paths.append(("GET", self.path))
                if self.server.role == "api":
                    if self.headers.get("Authorization") != "Bearer tok":
                        return self._send(401, {"title": "Unauthorized"})
                    if self.path == "/":
                        return self._send(200, {"data": {"title": "Wazuh API REST", "api_version": "4.14.11"}, "error": 0})
                    if self.path.startswith("/agents?"):
                        from urllib.parse import parse_qs, urlsplit
                        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
                        off, lim = int(q["offset"]), int(q["limit"])
                        return self._send(200, {"data": {"affected_items": AGENTS[off:off + lim], "total_affected_items": len(AGENTS)}, "error": 0})
                if self.headers.get("Authorization") != INDEXER_AUTH:
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"version": {"number": "2.19.4"}})

            def do_POST(self):
                outer.paths.append(("POST", self.path))
                body = self._body()
                if self.server.role == "api":
                    if self.path == "/security/user/authenticate" and self.headers.get("Authorization") == API_AUTH:
                        return self._send(200, {"data": {"token": "tok"}, "error": 0})
                    return self._send(401, {"title": "Unauthorized"})
                if self.headers.get("Authorization") != INDEXER_AUTH:
                    return self._send(401, {"error": "unauthorized"})
                if self.path != "/wazuh-states-vulnerabilities-*/_search":
                    return self._send(404, {"error": "no index"})
                outer.searches.append(body)
                if "aggs" in body:
                    return self._send(200, {"hits": {"total": {"value": len(DOCS)}, "hits": [{"_source": DOCS[0]}]},
                                            "aggregations": {"sev": {"buckets": [{"key": "High", "doc_count": 2}]}, "agents": {"value": 3}}})
                wanted = set(body["query"]["bool"]["filter"][0]["terms"]["vulnerability.severity"])
                rows = sorted((d for d in DOCS if d["vulnerability"]["severity"] in wanted), key=lambda d: -d["vulnerability"]["score"]["base"])
                start = 0
                if "search_after" in body:
                    start = next(i for i, d in enumerate(rows) if [d["vulnerability"]["score"]["base"], d["agent"]["id"], d["vulnerability"]["id"], d["package"]["name"]] == body["search_after"]) + 1
                page = rows[start:start + body["size"]]
                return self._send(200, {"hits": {"total": {"value": len(rows)}, "hits": [
                    {"_source": d, "sort": [d["vulnerability"]["score"]["base"], d["agent"]["id"], d["vulnerability"]["id"], d["package"]["name"]]} for d in page]}})

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.servers = []
        for role in ("indexer", "api"):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            srv.role = role
            srv.socket = context.wrap_socket(srv.socket, server_side=True)
            self.servers.append(srv)
        self.indexer = f"https://127.0.0.1:{self.servers[0].server_address[1]}"
        self.api = f"https://127.0.0.1:{self.servers[1].server_address[1]}"

    def __enter__(self):
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        for s in self.servers:
            s.shutdown()
            s.server_close()


@pytest.fixture
def wz(tmp_path):
    with Fake(tmp_path) as f:
        yield f


def config(f, **over):
    return {"indexer_url": f.indexer, "indexer_username": "reader", "indexer_password": "ipw", "indexer_fingerprint": f.fingerprint,
            "api_url": f.api, "api_username": "ro", "api_password": "apw", "api_fingerprint": f.fingerprint, "min_severity": "medium", "timeout": 5, **over}


def test_manifest_is_valid():
    validate_manifest(json.loads((ROOT / "plugin.json").read_text()))


def test_fetch_matches_findings_to_agent_addresses(wz):
    out = plugin.fetch(config(wz))
    validate_output("vulnerability", out)
    f = out["findings"]
    assert [x["cve"] for x in f] == [["CVE-2026-1001"], ["CVE-2026-1002"], ["CVE-2026-1003"]]          # most serious first; low left out; the NAT agent has no address
    first = f[0]
    assert first["host_ip"] == "192.168.1.21" and first["host_name"] == "web1" and first["severity"] == "critical" and first["score"] == 9.8
    assert first["title"] == "CVE-2026-1001 in libssl3 3.0.11-1~deb12u1"
    assert first["solution"] == "Update libssl3 from 3.0.11-1~deb12u1 to 3.0.15-1~deb12u1 or newer."
    assert first["url"].startswith("https://security-tracker.debian.org/") and first["first_seen"] == "2026-12-17T21:14:06Z"
    server = out["servers"][0]
    assert server["version"] == "4.14.11" and "nat1" in server["warnings"][0]
    assert all(m == "GET" or p in ("/security/user/authenticate", "/wazuh-states-vulnerabilities-*/_search") for m, p in wz.paths)    # read-only


def test_severity_choice_and_ids_are_stable(wz):
    low = plugin.fetch(config(wz, min_severity="low"))["findings"]
    crit = plugin.fetch(config(wz, min_severity="critical"))["findings"]
    assert len(low) == 4 and [x["severity"] for x in crit] == ["critical"]
    assert crit[0]["id"] == low[0]["id"] and len({x["id"] for x in low}) == 4


def test_pages_through_the_index(wz, monkeypatch):
    monkeypatch.setattr(plugin, "PAGE", 1)
    f = plugin.fetch(config(wz, min_severity="low"))["findings"]
    assert len(f) == 4 and len(wz.searches) >= 4 and "search_after" in wz.searches[-1]


def test_without_the_api_it_warns_that_nothing_can_be_matched(wz):
    out = plugin.fetch(config(wz, api_url=""))
    assert out["findings"] == [] and "server API" in out["servers"][0]["warnings"][0]


@pytest.mark.parametrize("over,needle", [({"indexer_password": "bad"}, "indexer refused"), ({"api_password": "bad"}, "server API refused")])
def test_a_refused_login_pauses_the_plugin(wz, over, needle):
    with pytest.raises(plugin.AuthRefused, match=needle) as exc:
        plugin.fetch(config(wz, **over))
    assert exc.value.auth_failed


def test_certificate_rules(wz):
    with pytest.raises(plugin.WazuhError, match="does not match the fingerprint"):
        plugin.fetch(config(wz, indexer_fingerprint="ab" * 32))
    with pytest.raises(plugin.WazuhError, match="not trusted"):
        plugin.fetch(config(wz, indexer_fingerprint="", api_fingerprint=""))
    with pytest.raises(plugin.WazuhError, match="64 hexadecimal"):
        plugin.fetch(config(wz, api_fingerprint="abc"))


def test_plain_http_is_refused_unless_allowed():
    with pytest.raises(plugin.WazuhError, match="unencrypted"):
        plugin.Wazuh({"indexer_url": "http://10.0.0.5:9200"})
    assert plugin.Wazuh({"indexer_url": "http://10.0.0.5:9200", "allow_http": True}).indexer.base == "http://10.0.0.5:9200"


def test_test_and_diagnose_leak_no_names_or_secrets(wz):
    assert "3 finding(s) on 2 host(s)" in plugin.test(config(wz))["message"]
    report = json.dumps(plugin.diagnose(config(wz)))
    assert '"agents": 3' in report and "vulnerability.id" in report
    for secret in ("ipw", "apw", "tok", "web1", "192.168.1.21"):
        assert secret not in report
