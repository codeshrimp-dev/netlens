# Graylog (device logs)

A `logs` plugin: reads the device log lines that a Graylog (4.0 or newer) already holds, so they are searched in Netlens next to the syslog it receives,
on the device pages and by Ask.

- **Read-only:** `GET /api/system` for the version, and Graylog's message export `POST /api/views/search/messages` (CSV, oldest first), which only reads. An empty query means every message.
- **What it reads:** the messages that match the query (Graylog's search syntax), in the streams you name or every stream the user may read. Every minute it reads the messages since the last call; a new source starts with the last hour.
- **Devices:** a line is matched by the address it came from (`gl2_remote_ip`), then the `source` name.
- **Login:** an access token (sent as Graylog expects: the token as user name, `token` as password) or a user name and password. A user that may only read the streams is enough.
- **Security:** HTTPS, certificate checked (or pinned by its SHA-256 fingerprint); plain http only with *Allow plain http*.

Alternative: read Graylog's OpenSearch indices directly with the Elasticsearch / OpenSearch plugin (time field `timestamp`).

**Status:** tested against Graylog 7.2 with Data Node, with an access token and with a user name and password of a user that may only view the stream. Not yet run against Graylog 4, 5 or 6.
