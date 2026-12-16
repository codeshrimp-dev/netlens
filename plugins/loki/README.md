# Grafana Loki (device logs)

A `logs` plugin: reads the device log lines that a Grafana Loki already holds (sent there by Promtail, Grafana Alloy, Vector or a syslog receiver), so
they are searched in Netlens next to the syslog it receives, on the device pages and by Ask.

- **Read-only:** GET requests to `/loki/api/v1/labels` and `/loki/api/v1/query_range` only.
- **What it reads:** the lines that match the query (a LogQL stream selector, optionally with line filters). Every minute it reads the lines since the last call; a new source starts with the last hour.
- **Devices:** a line is matched by the IP address or name in its host label (`host`, `hostname`, `source`, `instance` ... can be changed), or by the host in the line itself when Loki stores syslog lines as they came (`<priority>` first).
- **Login:** a bearer token, or a user name and password (Grafana Cloud: the instance's user number and an access policy token). `Tenant` sets `X-Scope-OrgID` for a Loki with several tenants.
- **Security:** HTTPS, certificate checked (or pinned by its SHA-256 fingerprint); plain http only with *Allow plain http*.

**Status:** tested against a local server that answers like Loki's API; not yet run against a real Loki.
