<p align="center"><img src="app/static/img/logo.png" alt="Netlens" width="360"></p>

# Netlens

Self-hosted network scanner, map and monitor. One Docker container, no cloud: everything stays on your network.

<p align="center"><a href="https://buymeacoffee.com/codeshrimp"><img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=%E2%98%95&slug=codeshrimp&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy me a coffee" height="44"></a></p>

> [!WARNING]
> **Netlens is in active development.** Features, configuration and the data format may still change, and it has had limited testing on real networks. It includes a web terminal that can reach your devices, so run it on a trusted private network and do not expose it to the internet without protection.

**Documentation:** the full manual is at **[codeshrimp.com/docs/netlens](https://codeshrimp.com/docs/netlens/)**. This page only covers what Netlens is and how to start it.

## What it does

Netlens scans your private networks with nmap, finds every device, works out what it is (router, switch, NAS, printer, virtual machine, phone ...) and draws the result as an interactive map. Then it keeps watch:

- **Discovery and identification**: ARP, ping, port and service scans, reverse DNS, mDNS and SSDP names, manufacturer lookup, and a device type from rules you can correct.
- **Map and hierarchy**: which device hangs behind which switch, gateway or hypervisor, with several layouts and a list view.
- **Uptime and quick checks**: always-on devices are checked every minute between scans, so an outage shows within minutes, with availability history up to a year.
- **Health monitoring**: processor, memory, disks, traffic, temperature, supplies and battery of switches, NAS boxes, servers, printers and UPS units over SNMP, SSH or WinRM, with limits that raise warnings.
- **Alerts that explain**: one alert names the one cause behind many ("the garden switch is offline, 4 devices behind it cannot be reached"), by e-mail, ntfy, Telegram, Discord, Pushover or webhook, with quiet hours and maintenance windows.
- **Plugins**: Proxmox, VMware, Hyper-V, Docker, Kubernetes, UniFi, Omada, MikroTik, OPNsense, Synology, TrueNAS, Pi-hole, Home Assistant and many more, installed from the built-in plugin store.
- **Insights and Ask**: ask your network questions in plain language and get answers built from your own data, with an optional language model and an MCP server for AI assistants.
- **Remote sites**: Netlens installations at other locations report to a central one over an outgoing connection.
- **In the browser**: SSH and Telnet terminal, remote desktop (RDP and VNC), Wake-on-LAN, ping, traceroute and speed tests.
- **Security**: named users and roles, second factor and passkeys, single sign-on, a tamper-evident audit log and read-only share links.

The backend is FastAPI with SQLite and the interface is plain JavaScript. No cloud service or account is needed.

## Quick start

You need a Linux machine with Docker on the network you want to scan. Save this as `docker-compose.yml`:

```yaml
services:
  netlens:
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host          # required to see the devices on your network (ARP, mDNS, SSDP)
    cap_drop: [ALL]
    cap_add: [NET_RAW, NET_ADMIN]   # needed by nmap; do not add no-new-privileges
    read_only: true
    tmpfs: [/tmp]
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels      # your time zone

volumes:
  netlens-data:
```

Then:

```bash
docker compose up -d
```

Open `http://<this-machine>:8080`. The first visit asks you to **create the administrator account** and confirm **which networks to scan**, then starts the first scan. Do this right after starting the container: until the account exists, anyone who can open the page can create it.

**Update:** `docker compose pull && docker compose up -d`. Your data stays in the `netlens-data` volume.

Portainer, Synology, plain `docker run`, HTTPS, rolling back and the reasons for every line above are in **[INSTALL.md](INSTALL.md)**.

## More

| | |
|---|---|
| [INSTALL.md](INSTALL.md) | Every way to install, HTTPS, updating and rolling back, security notes |
| [CONFIGURATION.md](CONFIGURATION.md) | Environment variables and choosing what to scan |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | No devices found, scans fail, the container restarts, and more |
| [The manual](https://codeshrimp.com/docs/netlens/) | Every feature, every plugin, the API reference |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
| [plugins/](plugins/README.md) | The plugins and how to write one |
| [HOST-AGENTS.md](HOST-AGENTS.md), [WINDOWS-MONITORING.md](WINDOWS-MONITORING.md), [PAM.md](PAM.md) | Host agents, Windows monitoring, privileged-access systems |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | Helping out, and reporting a vulnerability privately |

**Forgot the password?** On the machine that runs Netlens: `docker exec -it netlens python -m app.cli reset-password <user>`.

## License

Netlens is free for **noncommercial use** under the [PolyForm Noncommercial License 1.0.0](LICENSE): at home, for a hobby, for study or research, in a school or charity. It is source-available, not "open source" in the OSI sense. **Commercial use needs a commercial license**: send a private message through **Security → Report a vulnerability** at <https://github.com/codeshrimp-dev/netlens/security/advisories/new> with "Commercial license" in the first line, saying who you are and what you want to use Netlens for.

Versions **0.3.142 and earlier** were published under the MIT License and stay available under it ([text](licenses/LICENSE-MIT-until-0.3.142.txt), git tag `mit-final`). Plugins in the plugin index have their own licenses, and third-party components keep theirs: see [THIRD-PARTY.md](THIRD-PARTY.md).

## Support

Netlens is made in spare time. If it saved you some work, you can [buy me a coffee](https://buymeacoffee.com/codeshrimp).
