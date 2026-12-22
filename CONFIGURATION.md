# Configuring Netlens

## Configuration

| Variable | Default | Description |
|---|---|---|
| `NETLENS_TOKEN` | *(empty)* | Optional shared access token that signs in as administrator (older installs use it; new ones create an account in the first-start wizard). Not needed for Home Assistant or Prometheus: use an API token from Settings → Users & tokens |
| `NETLENS_SETUP_CODE` | `off` | `on`: the first-start screen asks for a code that is only in Netlens' log, so that nobody else on the network can create the first administrator before you do |
| `NETLENS_RANGES` | auto-detect | Private ranges only, prefix >= /20. Starting list for Settings → Networks (see below); the list in the web UI is the master |
| `NETLENS_QUICK_INTERVAL` | `900` | Quick scan interval in seconds |
| `NETLENS_DEEP_INTERVAL` | `86400` | Deep scan interval in seconds |
| `NETLENS_TERMINAL` | `on` | Enable/disable web terminal |
| `NETLENS_GUACD` | `127.0.0.1:4822` | Address of the optional guacd helper container for RDP and VNC (`off` disables it) |
| `NETLENS_TERMINAL_REMOTE` | `off` | Where the terminal may be used from: `off` = direct local connections only (not through a reverse proxy / HTTPS address), `lan` = also through a proxy named in `NETLENS_TRUSTED_PROXIES` for local clients, `any` = anywhere |
| `NETLENS_TRUSTED_PROXIES` | *(empty)* | Reverse proxies whose `X-Forwarded-For` header is believed, as addresses or networks (`192.168.0.184` or `192.168.0.0/24`, comma separated). **Set this when you reach Netlens through a reverse proxy**: without it every visitor looks like the proxy, so the login throttle (5 wrong attempts a minute) is shared by everybody and a stranger can lock you out, and limits by network (access token on the local network only, administration from certain networks) cannot tell inside from outside. Settings → Sign-in security warns when it sees an unlisted proxy |
| `NETLENS_API_DOCS` | `off` | `on` serves the API documentation pages `/docs`, `/redoc` and `/openapi.json`; they are off so a stranger cannot read a map of the API |
| `NETLENS_SLOW_QUERY_MS` | `0` (off) | Write every database statement that takes longer than this many milliseconds to the system log (with its duration, where in the code it ran, and the statement) |
| `NETLENS_BIND` | `0.0.0.0:8080` | Bind address and port |
| `NETLENS_DATA_DIR` | `/data` | Data directory |
| `NETLENS_LOG_FILES` | `/logs` | The only folder Settings → Device logs may read log files from (written by another syslog server such as rsyslog or syslog-ng). Mount that server's log folder there, read-only: `- /var/log/remote:/logs:ro` |

### Networks and hosts behind a router

Every range Netlens can scan is a **network** (*Settings → Networks*): a VLAN, a routed network, a network behind a VPN. Tick the ones to scan, add others, and give each one a name; the page shows its state, the devices in it, how many hosts the last scan found against the usual number, and how many devices have no MAC address. A scan covers all ranges in one run, so a range that becomes unreachable (a firewall rule, a VPN that went down, a routing change) does not fail the scan, its devices just go offline one by one. Netlens therefore counts the hosts that answer in each range: when a range that had hosts has none, or less than a quarter of the usual number (from eight hosts up), for two scans in a row it raises **Network went quiet** (a dashboard problem; choose `network_quiet` and `network_back` under Settings → Alert channels), and **Network answers again** when at least 60 percent are back. Ranges of one or two addresses are not networks (a host that stops answering is a device that went offline). The Devices page can be filtered by network and the assistant (and MCP, `get_networks`) answers questions about them.

Hosts on a routed network have **no MAC address** in a scan (ARP only works on the scanner's own segment), so Netlens would identify them by address alone. A **health monitor over SNMP on the router or layer-3 switch** fixes that: it reads the device's ARP table (the classic `ipNetToMedia` and the newer `ipNetToPhysical` table, every five minutes, automatically for devices typed router or switch; the monitor's *MAC addresses from its ARP table* can force it *Always* or *Never*). A scan then gives a MAC-less host the MAC that the router reports for its address, and a device that was stored by address keeps its history. The scan's own MAC is never replaced, an entry older than an hour is not used, and a MAC that answers for more than eight addresses (a proxy-ARP router, NAT) is ignored, so it can never merge hosts into one device. Netlens scans directly first: the router's table only fills the gap. The client list of a router, controller or DHCP plugin (the leases and connected clients of Kea, Pi-hole, OPNsense, MikroTik, UniFi, Omada and the other topology plugins) fills the same gap, and *Settings → Networks* also lists the clients such a source reports that no scan found, in case a device hides from probes. They are only listed, never added.

**Why does a network not answer?** The **Test** button on a network (*Settings → Networks*, the assistant's `test_network`) looks at the route to it, whether its gateway answers, and whether the devices that used to be there answer ping and TCP probes, then says which of the usual causes fits: no route, a gateway or tunnel that is down, a firewall that blocks the probes, a VLAN that is not carried to this host, or devices that are off. It only asks, it changes nothing.

### Choosing what to scan

**Settings → Networks** is the list of networks Netlens scans, and the place to choose them. Each network has a **Scan** switch:

- The networks Netlens finds on the Docker host's own network cards appear by themselves and are scanned (a VLAN interface you add later shows up on its own).
- **Add a network** for everything else: a VLAN or a routed network that Netlens can reach, a network behind a VPN. Scanning a routed network needs a route to it and no firewall rule in the way. Give it a name if you like.
- Untick **Scan** to leave a network out; its devices and history stay. A network you added can be removed; a detected one only switched off.
- `NETLENS_RANGES` (in `.env`, same format) puts its ranges in the list when Netlens starts; they are a starting point, the list in Settings is the master.
- It takes effect from the next scan, with no restart, and is stored in the data directory, so it survives updates and rebuilds. Only private IPv4 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and link-local) of /20 or smaller are accepted, and a single address such as `192.168.1.10` works too. The web terminal can only connect to devices inside the networks that are scanned.

An installation that had its own list of ranges before the list of networks existed keeps scanning exactly those: they became networks when it was updated, and the networks found on its network cards are listed but not ticked. (The older `PUT /api/config/ranges` still works: exactly those networks are scanned. New code uses `/api/networks`.)
