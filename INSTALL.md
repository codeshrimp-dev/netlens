# Installing and updating Netlens

## Install

Netlens runs as one container. It needs to see your network, so it uses the host's network: install it **on a device that is connected to the
network you want to scan** (a NAS, a mini PC, a Raspberry Pi, a server), not on Docker Desktop for Mac or Windows. It needs **no `.env` file, no
folders to create and no token**. The image is published for 64-bit Intel/AMD (amd64) and 64-bit ARM (arm64, for example a Raspberry Pi 3/4/5
running a 64-bit OS) at `ghcr.io/codeshrimp-dev/netlens`; no account is needed to pull it.

### Add it to your existing docker-compose.yml (easiest if you already run other containers)

If you already keep your containers in one `docker-compose.yml`, paste this service under `services:` and add `netlens-data:` under the `volumes:` list at the bottom
of the same file (create a `volumes:` list if there is none). Nothing else is needed: no extra variables, no folders.

```yaml
  netlens:
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host          # required to see the devices on your network (ARP, mDNS, SSDP)
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW
      - NET_ADMIN
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels      # your time zone
```

```yaml
volumes:
  netlens-data:
```

Then run `docker compose up -d netlens` and open `http://<this-device>:8080`. To update later: `docker compose pull netlens && docker compose up -d netlens`.
Your own data folder instead of a Docker volume: replace `netlens-data:/data` with `/path/to/netlens:/data` and run `sudo chown 10001:10001 /path/to/netlens` once.

### Where do `NET_RAW` and `NET_ADMIN` go?

Netlens needs three settings that most container tools do not set for you. They belong to the **Netlens container** (not to the host, not to Docker itself, not to Netlens' own settings):

| Setting | What it does | In a compose file or stack | In a container form (Portainer, Synology wizard) |
|---|---|---|---|
| **Host network** | lets it see the devices on your LAN | `network_mode: host` | Network = **host** |
| **`NET_RAW`** | raw packets: ARP, ping and nmap scans, listening for DHCP | `cap_add:` list | Capabilities → **NET_RAW** on |
| **`NET_ADMIN`** | network configuration used by the scanner | `cap_add:` list | Capabilities → **NET_ADMIN** on |

In a compose file `cap_add:` is a line **of the `netlens:` service itself**: the same indentation as `image:` and `network_mode:`, and its two entries are a list below it. This is the part that goes wrong most often, so here is the whole service with the right places marked:

```yaml
services:                       # the top of the file
  netlens:                      # the name of this container (2 spaces in)
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host          # <- same level as "image:"
    cap_drop:                   # <- same level as "image:"
      - ALL
    cap_add:                    # <- same level as "image:": NOT under "environment:", NOT under "volumes:"
      - NET_RAW                 #    4 spaces for "cap_add", 6 spaces for each "- NAME"
      - NET_ADMIN
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels

volumes:                        # the top level again (no indentation)
  netlens-data:
```

Common mistakes:

- `cap_add:` **at the top level** (no indentation) or **under `environment:`**: the container starts, but without the capabilities. Compose may also refuse the file ("additional properties not allowed").
- `NET_RAW` and `NET_ADMIN` **written in the environment** (`- NET_RAW=true`): they are not variables.
- Tabs instead of spaces: YAML only accepts spaces.
- `privileged: true` instead: it also works for scanning, but gives the container the whole host. Use the two capabilities.
- `security_opt: no-new-privileges:true`: it stops the scanner from using the capabilities. Leave it out.

**How do I know it worked?** Press *Scan* in Netlens: it finds your devices. If it finds nothing, or *Settings → Scan performance → Passive listening* says "Not running" and mentions `NET_RAW`, the container is missing the host network or one of the two capabilities. To check from a terminal: `docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'` should print `host [NET_RAW NET_ADMIN]` (the order may differ).

**Both are in the file, but scans still fail with `dnet: Failed to open device ...` (or nmap says "Couldn't open a raw socket")?** Then the container has the capabilities, but nmap, which runs as a normal user, does not get them. **Cause, reproduced on a virtual Synology DSM 7.2.2:** on a Synology, Container Manager stores its containers with the *btrfs* driver when the volume is formatted as btrfs (the capability survives and the standard file works) and with the **aufs** driver when the volume is formatted as **ext4**, and aufs drops the file capability the image puts on nmap. Check which one you have: `sudo docker info | grep 'Storage Driver'`. First confirm it: `sudo docker exec netlens getcap /usr/bin/nmap` should print `cap_net_admin,cap_net_raw=eip`; empty output means it was lost (the Scans page also says so under *What Netlens found inside the container*). Only then use the workaround under Troubleshooting, and read what it costs: it is a **weaker** set-up than the default.

### Portainer (for example on DietPi or any other device)

There are two ways: a **stack** (recommended, because the settings are written down in the file) and a single **container form**. If you change the settings of a container that is already running, Portainer has to re-create it; your data survives because it lives in the volume.

**Option 1: a stack (recommended)**

1. In Portainer choose your environment (usually *local*), then **Stacks → Add stack**.
2. **Name**: `netlens`. **Build method**: **Web editor**.
3. Paste the whole compose file from the box above (or the contents of [`docker-compose.simple.yml`](docker-compose.simple.yml)) into the editor. `network_mode: host` and the `cap_add:` list are already in it; there is nothing else to tick.
4. Optional: under **Environment variables** add `TZ` with your time zone (for example `Europe/Brussels`). Leave everything else as it is.
5. Press **Deploy the stack**, wait for it to turn green, and open `http://<this-device>:8080`.

Already have a stack for your other containers? Open that stack, press **Editor**, paste only the `netlens:` service under `services:` (keep the indentation: `netlens:` lines up with your other services), add `netlens-data:` under `volumes:` at the bottom, and press **Update the stack**.

To update Netlens later: open the stack, press **Editor** and then **Update the stack** with **Re-pull image and redeploy** switched on.

**Option 2: one container by hand (Containers → Add container)**

Portainer spreads the settings over several tabs under **Advanced container settings** (below the Image field). The capabilities have their **own tab**, called *Capabilities*; it is not part of *Runtime & Resources*.

| Where in Portainer | What to set |
|---|---|
| **Name** | `netlens` |
| **Image** | `ghcr.io/codeshrimp-dev/netlens:latest` (no registry login needed; leave *Always pull the image* on) |
| **Network ports configuration** | leave empty: with the host network the page is on port 8080 of the device itself |
| **Advanced container settings → Network** tab → *Network* | **host** |
| **Advanced container settings → Capabilities** tab | a list of switches: turn **NET_RAW** and **NET_ADMIN** to **On**; leave all the others as they are |
| **Advanced container settings → Volumes** tab → *map additional volume* | *container* `/data`, *volume* a new volume (for example `netlens-data`), *Writable* |
| **Advanced container settings → Restart policy** tab | **Unless stopped** |
| **Advanced container settings → Env** tab (optional) | *add environment variable*: `TZ` = your time zone, for example `Europe/Brussels` |
| **Advanced container settings → Runtime & Resources** tab | leave **Privileged mode** off |

Then press **Deploy the container** and open `http://<this-device>:8080`. Do not add `no-new-privileges` under *Security*.

**Already running without the capabilities?** Capabilities cannot be changed on a running container. Open the container in Portainer, press **Duplicate/Edit**, set the *Network* and *Capabilities* tabs as in the table (keep the same volume at `/data`: all your data stays), and press **Deploy the container**; Portainer asks to replace the old one. With a stack, add the lines to the stack in the editor and press **Update the stack**.

### Docker Compose with a separate file (any Linux device with Docker)

```bash
mkdir netlens && cd netlens
curl -O https://raw.githubusercontent.com/codeshrimp-dev/netlens/main/docker-compose.simple.yml
docker compose -f docker-compose.simple.yml up -d
```

Open `http://<this-device>:8080` and follow [First start](#first-start). Your data lives in the Docker volume `netlens-data`, which survives updates and
re-creating the container. Set `TZ` (for example `TZ=Europe/Brussels` in the environment or a `.env` file) to have times in your own time zone.

### Docker without Compose

```bash
docker run -d --name netlens --restart unless-stopped --network host \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN --read-only --tmpfs /tmp \
  -e TZ=Europe/Brussels -v netlens-data:/data ghcr.io/codeshrimp-dev/netlens:latest
```

### Synology NAS (DSM 7.2 or newer, Container Manager)

On a Synology use a **Project** (that is Container Manager's name for a compose file). The graphical "Create container" wizard of Container Manager does not let you choose individual capabilities (it only has an all-or-nothing *high privilege* switch, which gives the container far more rights than Netlens needs). In a Project the two capabilities are simply lines in the file.

1. Open **Container Manager → Project → Create**.
2. **Project name**: `netlens`. **Path**: press *Set path* and pick or create a shared folder for it (for example `docker/netlens`); this only holds the compose file.
3. **Source**: choose **Create docker-compose.yml**. An editor opens.
4. Paste the complete file from [Where do `NET_RAW` and `NET_ADMIN` go?](#where-do-net_raw-and-net_admin-go) (or the contents of [`docker-compose.simple.yml`](docker-compose.simple.yml)). `network_mode: host` and the `cap_add:` list are already in it. Set `TZ` to your time zone if you like.
5. Press **Next**. The *Web portal settings* page can be skipped: Netlens does not need DSM's reverse proxy. Press **Next**, then **Done**. Container Manager downloads the image and starts the container.
6. Open `http://<nas-address>:8080`.

Good to know on a Synology:

- **Port 8080 busy?** DSM itself uses 5000 and 5001. If another package already uses 8080, add `NETLENS_BIND=0.0.0.0:8081` to the `environment:` list and open that port instead. With the host network there is no port mapping to set.
- **The data** lives in a Docker volume (`netlens-data`), so there are no folder permissions to set up. If you prefer a shared folder, replace `netlens-data:/data` with `/volume1/docker/netlens-data:/data` and give the user `10001` read and write permission on that folder (File Station → folder → Properties → Permission), otherwise Netlens cannot save its data.
- **Firewall:** if the DSM firewall is on, allow TCP 8080 from your LAN.
- **To check the settings:** Container Manager → **Container** → `netlens` → **Details** shows the network (*host*); the capabilities are in the project file. Or from SSH: `sudo docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'`.
- **To update later:** **Project → netlens → Action → Build** (it pulls the newest image), then start it again.
- **To change the file:** **Project → netlens → Action → Stop**, then **Edit** the compose file (the capabilities are the `cap_add:` lines), save and **Build** again. A container that already runs never picks up new capabilities until it is re-created like this.
- **Scans fail with `dnet: Failed to open device`?** That is the ext4 volume case: see [Synology: scans fail on an ext4 volume (aufs)](#synology-scans-fail-on-an-ext4-volume-aufs).
- **Older DSM with the *Docker* package:** if it has *Project*, use the same file. Without it, the container wizard's *Enable high privilege* switch is the only way to get raw network access; it works, but prefer upgrading to Container Manager.

### Synology: scans fail on an ext4 volume (aufs)

**Symptom:** the Scans page says *A container setting is missing* (or the container log says `dnet: Failed to open device eth1`, `eth0` ... or nmap says *Couldn't open a raw socket*), although `network_mode: host` and `cap_add: [NET_RAW, NET_ADMIN]` are in the project file and the container was re-created.

**Cause:** this is a limit of the Synology Docker set-up, not a mistake in your file. Netlens runs nmap as an ordinary user and gives it its two network capabilities as *file capabilities* on the nmap program. Container Manager stores containers with the **btrfs** driver on a volume formatted as btrfs, and the capability survives. On a volume formatted as **ext4** it uses the **aufs** driver (DSM's own kernel has no overlay driver), and aufs silently drops file capabilities, so nmap has no rights even though the container has them. We reproduced it on a virtual DSM 7.2.2: btrfs works with the standard file, ext4 with aufs fails exactly like this.

**Check it (SSH to the NAS):**

```bash
sudo docker info | grep 'Storage Driver'          # aufs = this problem, btrfs = something else
sudo docker exec netlens getcap /usr/bin/nmap      # prints nothing = the capability is gone
```

The Scans page says the same under *What Netlens found inside the container* (`container file system: aufs`, `nmap file capability: MISSING`).

**Fix 1 (recommended): use a btrfs volume.** Nothing in Netlens changes. DSM cannot convert an ext4 volume to btrfs in place: create a new storage pool and volume formatted as **btrfs** (Storage Manager → Storage Pool → Create, then Volume), then install **Container Manager on that volume** (Package Center asks which volume to use; if it is already installed on the ext4 volume, back up your projects and the data of your containers, uninstall it, and install it again on the btrfs volume). The standard compose file then works as it is.

**Fix 2: run the container as root with one more capability.** Use this only if you cannot use a btrfs volume. It is a weaker set-up than the default, so read the cost below. Edit the project (Container Manager → Project → `netlens` → Action → Stop → Edit) and make the service look like this:

```yaml
services:
  netlens:
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host
    user: "0:0"                 # run as root inside the container (this is the workaround)
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW
      - NET_ADMIN
      - DAC_OVERRIDE            # needed: without it root cannot write the data folder and Netlens stops at start-up
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels
volumes:
  netlens-data:
```

Then **Build** the project again (a running container never picks up new capabilities or a new user). Verified on a virtual DSM with an ext4 volume: scans work and the data folder is writable.

**What Fix 2 costs.** "Root" inside the container is not root on your NAS: the container is not privileged, keeps `cap_drop: ALL` apart from the three capabilities, has a read-only file system and sees only its own data volume, so it cannot touch the rest of the NAS's files. But: (1) with the host network, `NET_ADMIN` lets a process change the NAS's network settings (routes, firewall rules), and now the whole Netlens process (web server, plugins, web terminal) holds it, not only nmap; (2) `DAC_OVERRIDE` lets that process ignore file permissions inside the container (only `/data` and `/tmp` are writable); (3) a flaw in Netlens would run as root in the container. Keep port 8080 off the internet, only use it on a network you trust, and switch the web terminal off (`NETLENS_TERMINAL=off`) if you do not use it. The standard image is not changed for this: it stays an unprivileged user with exactly two capabilities.

### First start

The first time you open Netlens it asks you to **create the administrator account** and to confirm **which networks to scan** (it suggests the ones the device is
connected to), then starts the first scan. After that, everyone signs in with a user name and password; add more users, read-only viewers and API tokens under
**Settings → Users & tokens**.

Until you have created the account, anyone who can open the page can create it, so do this step right after starting the container.

On a network with people you do not trust, set `NETLENS_SETUP_CODE=on` in the compose file before the first start. The first screen then also asks for a setup code that is only in the
log of Netlens, so that only somebody who manages the machine can create the account:

```bash
docker logs netlens 2>&1 | grep "setup code"
```

In Portainer, Synology Container Manager and Unraid it is under **Logs** of the container.

**Forgot the password?** Create a new administrator (or reset a password) from the device that runs Netlens:

```bash
docker exec -it netlens python -m app.cli list-users
docker exec -it netlens python -m app.cli reset-password <user>
docker exec -it netlens python -m app.cli create-admin <user>
```

### HTTPS

Netlens itself speaks plain HTTP on port 8080. Passwords, sessions and (if you use the web terminal) SSH passwords then travel unencrypted, so on a network
where others could listen in, or if you open Netlens from outside, put it behind a **reverse proxy that does HTTPS**. Use a proxy that can keep WebSocket
connections open (the web terminal needs them) and that passes the original `Host` header. When a request arrives over HTTPS (the proxy sends
`X-Forwarded-Proto: https`), Netlens marks its session cookie `Secure` by itself. Do **not** forward Netlens straight to the internet without HTTPS and strong passwords.

If the proxy runs on the same device as Netlens (a Synology's built-in one, Caddy, nginx), add `NETLENS_BIND=127.0.0.1:8080` to the environment so that only the proxy can reach
Netlens. If the proxy runs in its own container (Nginx Proxy Manager, Traefik), leave the default and point the proxy at `http://<device-ip>:8080`.

**Synology (built-in reverse proxy):**
1. *Control Panel → Security → Certificate*: get or import a certificate for the name you will use (for example `netlens.example.com`, or a Let's Encrypt one via your DDNS name).
2. *Control Panel → Login Portal → Advanced → Reverse Proxy → Create*: source `HTTPS`, that host name, port `443`; destination `HTTP`, `localhost`, port `8080`.
3. Edit the rule → *Custom Header → Create → WebSocket* (adds the headers the terminal needs). Then assign the certificate to the rule under *Security → Certificate → Settings*.

**Caddy** (gets and renews the certificate itself): a `Caddyfile` of
```
netlens.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**nginx:**
```
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;   # long web terminal sessions
}
```

**Nginx Proxy Manager:** *Proxy Hosts → Add*: scheme `http`, forward host the device's IP, port `8080`, switch **Websockets Support** on, and request a certificate on the *SSL* tab (tick *Force SSL*).

**Traefik:** route the host name to `http://<device-ip>:8080` with TLS on the router; WebSockets work without extra settings.

**For the installable app (see *Installing Netlens as an app*):**
- The certificate must be **trusted by the device** (Let's Encrypt or your own CA installed on it). With a self-signed certificate the browser refuses the service worker, so there is no install option.
- Do **not** switch on the proxy's own caching of static files (Nginx Proxy Manager: *Cache Assets*; Cloudflare: cache rules for the site). Netlens sends `Cache-Control: no-cache` so that an update shows at once, and an extra cache would keep serving the old `sw.js` and interface files.
- If something in front of Netlens asks for a login (Authelia, Authentik, Cloudflare Access, basic auth), it must also let `/manifest.webmanifest`, `/sw.js` and `/img/*` through, or at least accept the same session for them; otherwise the browser cannot read the manifest and silently offers no install. Netlens has its own login, so the simplest setup is no second login in front of it.
- Keep the path as it is: Netlens works under a sub-path (`https://example.com/netlens/`) as long as the proxy strips the prefix.

Things to know: behind a proxy every request comes from the proxy's address, so the login rate limit then counts per user name instead of per address; Home Assistant and Prometheus use
the same HTTPS address (Home Assistant: *Reconfigure*; tick *Verify the TLS certificate* when the certificate is a normal one).

### Advanced: a host folder, a pinned version, building from source

None of this is needed for a normal install. The repository's own [`docker-compose.yml`](docker-compose.yml) (clone the repository and run `docker compose up -d`)
uses the same published image and the same Docker volume as the simple file. Optional settings go in a `.env` file next to it; [`.env.example`](.env.example) lists them.

- **Data in a folder you choose** (for backups with your own tools): set `NETLENS_DATA=/srv/netlens` in `.env`, create the folder and run `sudo chown 10001:10001 /srv/netlens`.
- **A specific version** instead of the newest: set `NETLENS_IMAGE_TAG=0.3.128` in `.env`, or change the image line to `ghcr.io/codeshrimp-dev/netlens:0.3.128`.
- **New versions before everybody else**: `NETLENS_IMAGE_TAG=beta`. Every change is published there first; it becomes `latest` after it has run for a while. Take a backup before you update, and tell us what does not work.
- **Build from source** (developers): `export NETLENS_VERSION="$(sh contrib/version.sh)"`, then
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`. Without `NETLENS_VERSION` the app works but reports the version as `dev`.

#### Existing installations

Nothing changes when you update: a `NETLENS_TOKEN` you already set keeps working as an administrator login, your data is migrated automatically and no
first-start wizard appears. When you want to leave the shared token behind, create an administrator under **Settings → Users & tokens**, sign in with it, and
then remove `NETLENS_TOKEN` from your compose file.

### Operating it

```bash
docker compose ps                  # status and health
docker compose logs -f netlens     # logs (the same lines are in the browser: Scans & events → System log)
docker compose pull && docker compose up -d   # update to the newest published image
docker compose down                # stop and remove the container (the data volume is kept)
```

Do not use `--no-new-privileges` or remove the `NET_RAW`/`NET_ADMIN` capabilities: nmap runs as a non-root user and relies on file capabilities for raw sockets.

## Updating to a new version

Pull the newest image and recreate the container; the data volume is untouched. Take a backup first if you like (**Settings → Backup & restore → Download backup**).

- **Added to your own docker-compose.yml:** `docker compose pull netlens && docker compose up -d netlens`
- **Separate file:** `docker compose -f docker-compose.simple.yml pull && docker compose -f docker-compose.simple.yml up -d`
- **Clone of this repository (`docker-compose.yml`):** `docker compose pull && docker compose up -d`
- **Portainer:** open the stack, press **Update the stack** with **Re-pull image** on. A single container: **Duplicate/Edit**, switch **Always pull the image** on, and **Deploy**. Portainer copies the environment variables of the old container into the new form, including ones the old image set itself; since 0.4.137 Netlens ignores a copied `NETLENS_VERSION` (the System log says so), and you can delete that line.
- **Synology:** **Project → netlens → Action → Build** (it pulls the newest image), then start it again.

Netlens shows an **Update available** badge when a newer image exists. It only tells you; **it cannot update itself from the inside**: the container runs with a read-only file system and without extra rights (that is part of its security), and the application is part of the image. So an update always means pulling the newest image and recreating the container; your data, settings and plugins live in the data volume and stay as they are, and the database upgrades itself on start. The exception is plugins, which you update under **Settings → Plugin store** without a new image. A tool such as Watchtower can pull and restart the container on a schedule, but I would not use it here: the database is upgraded when a new version starts, so a faulty release would be applied to your data without you looking. The same steps are shown under **Settings → About → Updates**. To check: `docker compose ps` should show *healthy*, and `curl http://<docker-host>:8080/api/health` answers `{"status":"ok"}`.
Old images can be removed afterwards with `docker image prune -f`.

**If you build from source** (the build override): pull the new code with `git pull` (a specific release: `git fetch --tags && git checkout <tag>`), set
`NETLENS_VERSION` as shown under *Advanced* and run `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.

**If you moved from the old `DOCKERDIR` files:** the compose files no longer use `DOCKERDIR`. To keep using your existing data folder, add
`NETLENS_DATA=<your DOCKERDIR>/appdata/netlens` to your `.env` (or use that path as the volume in your own compose file) before the next `docker compose up`;
otherwise Netlens starts empty in a new Docker volume (your old folder is not touched).

### Rolling back

If the new version misbehaves, run the previous version by its tag (for example `NETLENS_IMAGE_TAG=0.3.120`, or `ghcr.io/codeshrimp-dev/netlens:0.3.120` in your
compose file) and, if the data was changed, restore the backup you downloaded under **Settings → Backup & restore**:

```bash
docker compose stop netlens
# set the older image tag, then:
docker compose up -d netlens
```

Restoring the backup matters because a newer version may have changed the database in a way an older version cannot read. If the update made no data changes you can skip the restore, but you should not count on that.


## Security notes

- Access token required (cookie HttpOnly, SameSite=Strict, Secure behind HTTPS)
- Login rate limit: 5 wrong attempts a minute per client address and 20 per quarter hour per user name. A sign-in with the access token lasts 30 days and ends everywhere when you sign out of it. Behind a reverse proxy set `NETLENS_TRUSTED_PROXIES`, otherwise all visitors share the proxy's address
- The API documentation pages and the version number are hidden from visitors who are not logged in; HSTS is sent over HTTPS
- No TLS built in — put behind a reverse proxy with HTTPS
  - `X-Forwarded-Proto` must be set
  - WebSocket upgrade must be forwarded
- Runs as non-root with file capabilities on nmap
- Only `NET_RAW` and `NET_ADMIN` capabilities
- Host networking
- Read-only root filesystem
- Security headers and CSP
- If you do open it to the internet: HTTPS through the proxy, a long random access token and passwords, `NETLENS_TRUSTED_PROXIES` set, the terminal left on its default (direct local connections only), and ideally an extra layer in front (an access list or VPN in the proxy, or an authenticating proxy)
- **A review against the OWASP lists** (Top 10:2021, API Security Top 10:2023 and the Top 10 for LLM applications) was made for 0.4.307 and its findings fixed: values that a device puts into a webhook address are escaped (a device could choose a name that changed the address), outbound addresses typed by an administrator (webhooks, the language model, the identity provider, the secrets server, the central Netlens) refuse the cloud metadata service, link-local addresses and `file:` addresses and are checked again on every redirect, request bodies are capped before they are read (4 MiB by default), XML from the network refuses DOCTYPE and entities, the most used passwords are refused, the `Server` header is gone, the prompts of the AI features say that names and messages from the network are data and never instructions, and CI runs a dependency audit and a static scan before an image is published. The remaining items (pinned requirements, signed images, built-in TLS, a tamper-evident audit log) are listed in `docs/SECURITY-ROADMAP.md`.
- Scanning only private ranges
- Treat the token like a root password because the terminal can reach devices
