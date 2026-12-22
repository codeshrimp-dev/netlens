# Troubleshooting Netlens

## Troubleshooting

- **The Scan log (Scans & events → Scans) says "A container setting is missing: nmap could not run because the container lacks the NET_RAW and NET_ADMIN capabilities" (older versions: "nmap could not run: it lacks the capabil…")**, or a scan finds nothing, or *Settings → Scan performance → Passive listening* says "Not running": the Netlens container was started without the host network or without the two capabilities. These are settings of the **container**, not of Netlens, and a running container never picks up new ones, so it has to be re-created. The container log then shows `scan N failed: SETTING MISSING on the netlens container ...` (`docker logs netlens`). Fix it where you run the container:

  | Where you run it | What to change |
  |---|---|
  | Compose file / stack | in the `netlens:` service add `network_mode: host` and `cap_add:` with `NET_RAW` and `NET_ADMIN` (same indentation as `image:`), then `docker compose up -d` |
  | Portainer stack | the same lines in the stack's editor, then **Update the stack** |
  | Portainer container form | **Network** tab = *host*; **Capabilities** tab: switch *NET_RAW* and *NET_ADMIN* on; **Duplicate/Edit** and deploy again (the volume at `/data` keeps your data) |
  | Synology | use **Container Manager → Project** with the compose file; the container wizard has no capability setting. Edit the project and **Build** again |
  | `docker run` | add `--network host --cap-add NET_RAW --cap-add NET_ADMIN` |

  **The capabilities are in the file, but scans still fail** (the container log says `dnet: Failed to open device eth0` or similar): the Scans page then shows *What Netlens found inside the container* and the most likely cause. Netlens checks, in this order: the capabilities in the container, `no-new-privileges`, the host network, and whether **nmap still has its file capability**. nmap runs as a normal user and depends on a capability that the image puts on the nmap file; some storage drivers and file systems drop it, so the container has the rights but nmap does not. Check it yourself: `sudo docker exec netlens getcap /usr/bin/nmap` should print `cap_net_admin,cap_net_raw=eip`; empty output means the capability was lost. If it is present and scans still fail, the cause is elsewhere: send the *What Netlens found inside the container* line from the Scans page and the output of `docker exec netlens ip -br link` and `docker exec netlens ip route` with your question.

  **On a Synology this is almost always the ext4 volume (storage driver aufs): see [Synology: scans fail on an ext4 volume (aufs)](INSTALL.md#synology-scans-fail-on-an-ext4-volume-aufs) for the check and both fixes.**

  **Workaround (only if the capability is really lost).** Run the container as root and give it one more capability, so that root can still write its own data folder: in the `netlens:` service (same indentation as `image:`) add `user: "0:0"` and add `DAC_OVERRIDE` to the `cap_add:` list (`NET_RAW`, `NET_ADMIN`, `DAC_OVERRIDE`), then **re-create** the container (Synology: Project → Action → Stop, edit, **Build**). Without `DAC_OVERRIDE` Netlens cannot write `/data` and stops at start-up (a root without that capability obeys file permissions like anyone else). We tested this combination on a virtual Synology with an ext4 volume (aufs): scans work and the data folder is writable. Without `DAC_OVERRIDE` the container stops at start-up. The alternative that keeps everything as it is: run Container Manager on a btrfs volume.

  **What does that cost?** "Root" inside the container is not root on your NAS: the container is still not privileged, still has `cap_drop: ALL` apart from the three capabilities, a read-only file system, and sees only its own data volume, so it cannot touch the rest of the NAS's files. But three things get weaker: (1) with the host network, `NET_ADMIN` lets a process change the host's network settings (routes, firewall rules), and now the **whole Netlens process**, including the web server, plugins and the web terminal, holds it instead of only nmap; (2) `DAC_OVERRIDE` lets that process ignore file permissions inside the container (only `/data` and `/tmp` are writable, so little is reachable); (3) a flaw in Netlens would run as root in the container rather than as an unprivileged user. Use it only on a network you trust, only if the check above shows the capability is missing, keep the interface (port 8080) off the internet, and turn the web terminal off (`NETLENS_TERMINAL=off`) if you do not use it. It is a workaround; we are looking for a way that keeps the unprivileged user.

  Also make sure `no-new-privileges` is not set and the container is not started with `--cap-drop ALL` alone. Check with `docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'`: it should print `host [NET_RAW NET_ADMIN]`. The full explanation with an annotated example is under [Where do `NET_RAW` and `NET_ADMIN` go?](INSTALL.md#where-do-net_raw-and-net_admin-go).
- **Container keeps restarting (running, then restarting):** the app is exiting at startup and `restart: unless-stopped` starts it again. The reason is in the container log:

  ```bash
  docker compose logs --tail 50 netlens      # or: docker logs --tail 50 netlens
  docker inspect netlens --format '{{.State.ExitCode}} {{.State.Error}}'
  ```

  Common causes and what the log shows:

  | Log message | Fix |
  |---|---|
  | `PermissionError: [Errno 13] Permission denied: '/data...'` | The data directory is not writable by the container user. Only happens with your own data folder: run `sudo chown 10001:10001 <that folder>` |
  | `Is a directory` / the page asks for a token you never set | Old files: the token is optional now. Use `docker-compose.simple.yml`, or leave `NETLENS_TOKEN` empty to get the first-start wizard |
  | `NETLENS_RANGES contains non-scannable range` | Use private ranges only, no larger than /20 |
  | `NETLENS_BIND must be in format host:port` | Fix the value, e.g. `0.0.0.0:8080` |
  | `address already in use` | Another service on the host already uses port 8080 (the container uses host networking). Change `NETLENS_BIND` |

  If `docker compose up` itself refuses to start, the message names the missing variable (none of the shipped compose files require one). Run `docker compose config` to see the final configuration with all variables filled in.
- **Proxmox sync fails:** the message on the plugin's settings page says why. `the TLS certificate could not be verified`: untick *Verify TLS certificate* (Proxmox's default certificate is self-signed). `authentication failed`: check the token ID (`user@realm!tokenname`), the secret, or the password. `permission denied (... PVEAuditor)`: give the token or user the PVEAuditor role on `/`. `cannot connect`: wrong URL/port or a firewall.
- **No notification mails:** use **Send test** on the e-mail channel first. Check that the channel is switched on and has the events you expect, that the device has not opted out, and the status line next to the channel for the last problem. Gmail and most providers need an app password, not your normal password.
- **A guest does not show under its Proxmox host:** the connector matches by MAC address, so Netlens must have scanned that guest at least once on the same network. Run a scan and press *Sync now*.
- **Health monitoring says "cannot be read":** the message on the device's Health monitoring card says why. SNMP: the device does not answer, so check that SNMP is switched on, the community string (many devices use `public`), that the device's access list allows this host, and the port (161). SSH: `the login was refused` means a wrong user name, password or key; `cannot connect` means the port is closed or a firewall is in the way. *Test* in the form shows what the device answers before you save. Windows needs the SNMP feature installed and a community set on it.
- **A remote site shows "Not heard from":** the remote Netlens has stopped reporting. Open its Settings → Report to a central Netlens: the status line says what went wrong (`cannot reach the central Netlens` is a network or address problem, `refused the token` means the token was replaced or the site removed). The remote Netlens only needs to be able to open an outgoing connection to the central one.
- **No devices found:** Check ranges, host networking, and that nmap has capabilities (the first Troubleshooting entry above). Scan errors appear under **Scans & events → Scans**, and the application's own log under **Scans & events → System log**.
- **OS detection empty:** Needs deep scan and root-capable nmap.
- **Terminal button missing:** Port 22/23 not seen open yet, `NETLENS_TERMINAL=off`, or you opened Netlens through a reverse proxy (see *Web terminal*).

## Restoring Netlens on a new host

For when the machine Netlens ran on is gone. You need one of:

- an **off-site copy** (a file ending in `.nlb`, from the place you chose under **Settings → Off-site copy**) and its passphrase. It holds everything, including the key of the stored passwords;
- or a **backup file** (`.db`). The stored passwords in it can only be read with the encryption key of the old installation, or with its recovery passphrase when you had set one.

Then:

1. If the old Netlens still runs somewhere, stop it. Two copies would send every alert twice, and the second one would keep the outside heartbeat alive for the first.
2. Install Netlens on the new host as described in [INSTALL.md](INSTALL.md), the same version or a newer one, and create any administrator account in the first-run screen. It is replaced by the accounts from the backup.
3. **Settings → Backup → Backup file**: choose the file, enter the passphrase when it is asked for, and choose **Restore from file**. Sign in again with your old account.
4. Restart the container once, so that everything starts with the restored settings.
5. With a plain `.db` file: **Settings → Backup → Encryption key** says when the stored passwords cannot be read, and asks for the key or the recovery passphrase.
6. Look at **Settings → Networks** (the new host may see other networks), **Needs attention** on the dashboard, and send a test message from one alert channel.

What is not in a backup: what you set in the compose file or in environment variables (including `NETLENS_SECRET_KEY` and the settings of a key service), the certificate of Settings → HTTPS, session recordings, and the stored device logs.

Netlens can test this for you: with **Test a restore every week** (Settings → Backup) it restores its newest backup in a folder of its own and says whether everything came back.
