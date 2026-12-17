"""Wazuh plugin (kind "vulnerability"): the vulnerabilities Wazuh found in the installed software of its agents (Linux, Windows, macOS), per host.

Wazuh 4.8 and newer keep what their vulnerability detection found in the Wazuh indexer (OpenSearch), index pattern wazuh-states-vulnerabilities-*; one
document per agent, package and CVE. The agent's address comes from the Wazuh server API. Read-only:

    indexer  POST /wazuh-states-vulnerabilities-*/_search      the findings (a search only reads), the most serious first
    API      POST /security/user/authenticate                  a token for the API user (this is how the Wazuh API logs in; it changes nothing)
    API      GET  /agents?select=...                           id, name, address, status and operating system of every agent
    API      GET  /                                            the version

Severity: Critical, High, Medium and Low as Wazuh grades them. "Known to be exploited" is left to Netlens (it checks the CVE numbers against the CISA list).
Standard library and netlens_http only.
"""

import binascii
import hashlib
import ipaddress
import re
import urllib.parse

import netlens_http

INDEX = "wazuh-states-vulnerabilities-*"
PAGE = 1000
MAX_FINDINGS = 20000
LEVELS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
ORDER = ["critical", "high", "medium", "low"]
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class WazuhError(Exception):
    pass


class AuthRefused(WazuhError):
    auth_failed = True


def _base(url, default_port, what, allow_http=False):
    url = str(url or "").strip().rstrip("/")
    if not url:
        raise WazuhError(f"the address of the {what} is missing")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise WazuhError(f"{url!r} is not an address like https://192.168.0.70:{default_port}")
    if parts.scheme == "http" and not allow_http:
        raise WazuhError(f"the {what} address starts with http://: the login would cross the network unencrypted (switch on 'Allow plain http' only for a lab)")
    return netlens_http.origin(parts.scheme, parts.hostname, parts.port or default_port) + parts.path.rstrip("/")


class Endpoint:
    def __init__(self, base, fingerprint, verify_tls, timeout, what):
        self.base, self.what = base, what
        fp = re.sub(r"[^0-9a-f]", "", str(fingerprint or "").lower())
        if fingerprint and len(fp) != 64:
            raise WazuhError(f"the {what} certificate fingerprint must be 64 hexadecimal digits (SHA-256)")
        self.http = netlens_http.Session(verify_tls=verify_tls, timeout=float(timeout), fingerprint=fp, max_bytes=200_000_000)

    def call(self, method, path, headers, body=None):
        try:
            r = self.http.request(method, self.base + path, headers={"Accept": "application/json", **headers}, json=body)
        except netlens_http.CertificateError as exc:
            if exc.detail == "fingerprint":
                raise WazuhError(f"the {self.what}'s certificate does not match the fingerprint that was filled in") from None
            raise WazuhError(f"the {self.what}'s certificate is not trusted (Wazuh makes its own: fill in its SHA-256 fingerprint, or turn off 'Verify TLS certificate')") from None
        except netlens_http.NetError as exc:
            raise WazuhError(f"the {self.what} cannot be reached: {exc}") from None
        if r.status in (401, 403):
            raise AuthRefused(f"the {self.what} refused the login (HTTP {r.status}): check the user and password, and that the user may read "
                              + ("the wazuh-states-vulnerabilities-* indices" if self.what == "indexer" else "the agents"))
        if not r.ok:
            raise WazuhError(f"the {self.what} answered HTTP {r.status}: {r.text()[:200]}")
        try:
            return r.json()
        except ValueError:
            raise WazuhError(f"the {self.what} did not answer with JSON (is this the right address and port?)") from None


def _basic(user, password):
    return {"Authorization": "Basic " + binascii.b2a_base64(f"{str(user or '').strip()}:{password or ''}".encode(), newline=False).decode()}


class Wazuh:
    def __init__(self, config):
        verify = bool(config.get("verify_tls", True))
        allow_http = bool(config.get("allow_http", False))
        timeout = float(config.get("timeout") or 30)
        self.indexer = Endpoint(_base(config.get("indexer_url"), 9200, "indexer", allow_http), config.get("indexer_fingerprint"), verify, timeout, "indexer")
        self.indexer_auth = _basic(config.get("indexer_username"), config.get("indexer_password"))
        self.api = None
        if str(config.get("api_url") or "").strip():
            self.api = Endpoint(_base(config.get("api_url"), 55000, "Wazuh server API", allow_http), config.get("api_fingerprint"), verify, timeout, "Wazuh server API")
            self.api_login = _basic(config.get("api_username"), config.get("api_password"))
        self.token = None
        self.id = self.indexer.base.split("://", 1)[1]

    # ---- the server API
    def _token(self):
        if self.token is None:
            answer = self.api.call("POST", "/security/user/authenticate", self.api_login)
            token = ((answer or {}).get("data") or {}).get("token") if isinstance(answer, dict) else None
            if not token:
                raise WazuhError("the Wazuh server API gave no token")
            self.token = token
        return {"Authorization": f"Bearer {self.token}"}

    def version(self):
        if self.api is None:
            info = self.indexer.call("GET", "/", self.indexer_auth)
            return "indexer " + str(((info or {}).get("version") or {}).get("number") or "")
        data = (self.api.call("GET", "/", self._token()) or {}).get("data") or {}
        return str(data.get("api_version") or "")

    def agents(self):
        """agent id -> {name, ip, status, os}"""
        out, offset = {}, 0
        if self.api is None:
            return out
        while True:
            q = urllib.parse.urlencode({"select": "id,name,ip,registerIP,status,os.name,os.version,lastKeepAlive", "limit": 500, "offset": offset})
            data = (self.api.call("GET", f"/agents?{q}", self._token()) or {}).get("data") or {}
            items = data.get("affected_items") or []
            for a in items:
                if isinstance(a, dict) and a.get("id") is not None:
                    os_ = a.get("os") if isinstance(a.get("os"), dict) else {}
                    out[str(a["id"])] = {"name": str(a.get("name") or ""), "ip": _ipv4(a.get("ip")) or _ipv4(a.get("registerIP")), "status": str(a.get("status") or ""),
                                         "os": " ".join(x for x in (str(os_.get("name") or ""), str(os_.get("version") or "")) if x)}
            offset += len(items)
            if not items or offset >= int(data.get("total_affected_items") or 0) or offset >= 20000:
                return out

    # ---- the indexer
    def findings(self, min_severity, limit):
        """The vulnerability documents, the most serious first, at most `limit`."""
        levels = ORDER[: ORDER.index(min_severity) + 1] if min_severity in ORDER else ORDER[:3]
        wanted = [x.capitalize() for x in levels]
        out, after = [], None
        while len(out) < limit:
            body = {"size": min(PAGE, limit - len(out)), "query": {"bool": {"filter": [{"terms": {"vulnerability.severity": wanted}}]}},
                    "sort": [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}}, {"agent.id": "asc"}, {"vulnerability.id": "asc"}, {"package.name": "asc"}],
                    "_source": ["agent.id", "agent.name", "host.os.full", "host.os.name", "host.os.version", "package.name", "package.version", "package.type",
                                "vulnerability.id", "vulnerability.severity", "vulnerability.score.base", "vulnerability.detected_at", "vulnerability.published_at",
                                "vulnerability.reference", "vulnerability.scanner.condition", "vulnerability.description", "vulnerability.under_evaluation"]}
            if after is not None:
                body["search_after"] = after
            answer = self.indexer.call("POST", f"/{INDEX}/_search", self.indexer_auth, body)
            hits = ((answer or {}).get("hits") or {}).get("hits") or []
            for hit in hits:
                if isinstance(hit, dict) and isinstance(hit.get("_source"), dict):
                    out.append(hit["_source"])
            if len(hits) < body["size"]:
                break
            after = hits[-1].get("sort")
            if not after:
                break
        return out


def _ipv4(value):
    try:
        addr = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(addr) if addr.version == 4 and not (addr.is_loopback or addr.is_unspecified or addr.is_link_local) else None


def _get(doc, path):
    for part in path.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def _stamp(value):
    text = str(value or "").strip()
    return text[:19] + "Z" if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", text) else None


def _solution(doc):
    name, version = str(_get(doc, "package.name") or ""), str(_get(doc, "package.version") or "")
    cond = " ".join(str(_get(doc, "vulnerability.scanner.condition") or "").split())
    m = re.match(r"^Package less than (\S+)$", cond)
    if m:
        return f"Update {name} from {version} to {m.group(1)} or newer."[:500]
    if cond:
        return f"Update {name} ({version}): {cond}."[:500]
    return f"Update {name} ({version}) when a fixed version is available."[:500] if name else ""


def to_finding(doc, agents, server_id):
    """One indexer document as a Netlens finding, or None when its host has no usable address."""
    agent_id = str(_get(doc, "agent.id") or "")
    agent = agents.get(agent_id) or {}
    ip = agent.get("ip")
    if not ip:
        return None
    cve = str(_get(doc, "vulnerability.id") or "").upper()
    severity = LEVELS.get(str(_get(doc, "vulnerability.severity") or "").lower(), "info")
    score = _get(doc, "vulnerability.score.base")
    try:
        score = max(0.0, min(10.0, float(score))) if score is not None else None
    except (TypeError, ValueError):
        score = None
    pkg = f"{_get(doc, 'package.name') or ''} {_get(doc, 'package.version') or ''}".strip()
    refs = str(_get(doc, "vulnerability.reference") or "")
    url = next((u for u in re.split(r"[,\s]+", refs) if u.startswith("https://")), "")
    key = "|".join((agent_id, cve, str(_get(doc, "package.name") or ""), str(_get(doc, "package.version") or "")))
    return {
        "id": hashlib.sha256(key.encode()).hexdigest()[:40], "server_id": server_id, "host_ip": ip, "host_name": (agent.get("name") or str(_get(doc, "agent.name") or ""))[:100],
        "title": (f"{cve} in {pkg}" if pkg else cve)[:200], "cve": [cve] if CVE_RE.match(cve) else [], "severity": severity, "score": score,
        "first_seen": _stamp(_get(doc, "vulnerability.detected_at")), "solution": _solution(doc), "url": url[:300], "proto": "tcp",
    }


def _limit(config):
    try:
        n = int(config.get("max_findings") or 5000)
    except (TypeError, ValueError):
        n = 5000
    return max(100, min(n, MAX_FINDINGS))


def read(config):
    w = Wazuh(config)
    version = w.version()
    agents = w.agents()
    docs = w.findings(str(config.get("min_severity") or "medium").lower(), _limit(config))
    server = {"id": w.id, "name": str(config.get("name") or "Wazuh")[:60], "version": version[:40], "online": True, "warnings": []}
    findings, seen, no_address = [], set(), set()
    for doc in docs:
        f = to_finding(doc, agents, w.id)
        if f is None:
            agent_id = str(_get(doc, "agent.id") or "")
            no_address.add((agents.get(agent_id) or {}).get("name") or str(_get(doc, "agent.name") or agent_id or "?"))
            continue
        if f["id"] not in seen:
            seen.add(f["id"])
            findings.append(f)
    if w.api is None:
        server["warnings"].append("Without the Wazuh server API Netlens does not know the agents' addresses, so no finding can be matched to a device: fill in the API address and a user.")
    elif no_address:
        names = sorted(no_address)
        server["warnings"].append(f"{len(names)} agent(s) have no IPv4 address Netlens can use (registered as 'any' or behind NAT): {', '.join(names[:5])}{' ...' if len(names) > 5 else ''}")
    if len(docs) >= _limit(config):
        server["warnings"].append(f"Only the {_limit(config)} most serious findings were read (Maximum findings).")
    return server, findings, agents


def test(config):
    server, findings, agents = read(config)
    hosts = len({f["host_ip"] for f in findings})
    return {"message": f"Connected to Wazuh {server['version']}: {len(agents)} agent(s), {len(findings)} finding(s) on {hosts} host(s)."
            + (" " + server["warnings"][0] if server["warnings"] else "")}


def fetch(config):
    server, findings, _agents = read(config)
    return {"servers": [server], "findings": findings}


def diagnose(config):
    """What the Wazuh server and indexer answer, by shape and counts only (no names or addresses), for the plugin's author."""
    report = {"steps": {}}
    try:
        w = Wazuh(config)
    except WazuhError as exc:
        return {"error": str(exc)}
    for name, call in (("version", w.version), ("agents", w.agents)):
        try:
            value = call()
            report["steps"][name] = {"ok": True, **({"text": value} if name == "version" else {"count": len(value), "with_ip": sum(1 for a in value.values() if a["ip"]),
                                                                                           "statuses": sorted({a["status"] for a in value.values()})})}
        except Exception as exc:  # noqa: BLE001
            report["steps"][name] = {"ok": False, "error": str(exc)[:300]}
    try:
        answer = w.indexer.call("POST", f"/{INDEX}/_search", w.indexer_auth,
                                {"size": 1, "aggs": {"sev": {"terms": {"field": "vulnerability.severity"}}, "agents": {"cardinality": {"field": "agent.id"}}}})
        hit = (((answer or {}).get("hits") or {}).get("hits") or [{}])
        fields = sorted(_flatten(hit[0].get("_source") or {})) if hit else []
        report["steps"]["index"] = {"ok": True, "total": ((answer.get("hits") or {}).get("total") or {}).get("value"),
                                    "severity": {b["key"]: b["doc_count"] for b in (((answer.get("aggregations") or {}).get("sev") or {}).get("buckets") or [])},
                                    "agents": ((answer.get("aggregations") or {}).get("agents") or {}).get("value"), "fields": fields}
    except Exception as exc:  # noqa: BLE001
        report["steps"]["index"] = {"ok": False, "error": str(exc)[:300]}
    return report


def _flatten(doc, prefix=""):
    out = []
    for k, v in doc.items():
        if isinstance(v, dict):
            out += _flatten(v, f"{prefix}{k}.")
        else:
            out.append(f"{prefix}{k}")
    return out
