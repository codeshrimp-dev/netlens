# Elasticsearch / OpenSearch (device logs)

A `logs` plugin: reads the device log lines that an Elasticsearch or OpenSearch already holds (Elastic Agent or Filebeat syslog, Logstash, Fluent Bit,
Vector, or Graylog's own indices), so they are searched in Netlens next to the syslog it receives, on the device pages and by Ask.

- **Read-only:** `GET /` for the version (a user without the right to see it is fine), `POST <index>/_search` and `_count`, which only read.
- **What it reads:** the documents of the index pattern (and the optional query, in query string syntax), oldest first, from where the last call stopped; a new source starts with the last hour.
- **Fields:** the time (`@timestamp`), message, host name, IP address, program and severity are looked up under the usual names, Elastic Common Schema first (`log.syslog.hostname`, `host.name`, `host.ip`, `log.syslog.appname`, `log.syslog.severity.code` ...). Each list can be replaced in the settings. For Graylog's indices set the time field to `timestamp`.
- **Login:** user name and password, an Elasticsearch API key (the encoded value), or a bearer token. Give the account read access to the indices only.
- **Security:** HTTPS, certificate checked (or pinned by its SHA-256 fingerprint); plain http only with *Allow plain http*.

**Status:** tested against OpenSearch 2.19 with its security plugin, as admin and as a user that may only read the log indices; not yet run against Elasticsearch.
