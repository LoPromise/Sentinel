# Agents & Endpoint Collection

## Enrollment

1. Server mints a key: `sentinel-server new-key --uses N` (single/multi-use,
   consumed atomically in one SQLite tx).
2. `sentinel-agent enroll --server <host>:9443 --ca-cert ca-cert.pem
   --enroll-key <KEY>` — the agent POSTs `{enrollment_key, hostname}` to
   `POST /api/v1/enroll` over the API port (hand-rolled HTTP over TLS),
   receives its identity, and writes `identity/` (CA + client cert/key,
   CN = agent_id) plus `sentinel-agent.toml`.
3. `sentinel-agent run --config sentinel-agent.toml` — opens the mTLS
   session on the agent port and ships `Hello`; the server binds the
   connection to the agent_id (cert CN must match).

The agent can also be downloaded from a running server:
`GET /api/v1/agent/bin` and `GET /api/v1/agent/ca`.

## What the agent collects

**Log tailing** — the files in `log_files` are tailed raw (poll interval
`log_poll_ms`); decoding happens server-side. On journald-only hosts set
`journald_enabled = true` (+ optional `journald_units` filter): the
journal is followed via `journalctl` export, entries rebuilt syslog-style
(`identifier[pid]: message`) so the same decoders match, and a cursor file
(`journald_cursor`) makes resume gap-free across restarts.

**FIM** — `fim_dirs` are watched with inotify (create/modify/delete/move)
and, when `fim_scan_secs > 0`, additionally re-hashed (blake3) on that
interval to catch changes the watch missed.

**Rootcheck-lite** — every `rootcheck_interval_secs`:
- SUID/SGID scan of `rootcheck_suid_dirs` (default `/usr /bin /sbin /etc
  /opt`), baseline persisted; drift alerts.
- World-writable files in cron/systemd locations
  (`rootcheck_writable_paths`).
- LISTEN sockets from `/proc/net/tcp{,6}`: sockets whose inode belongs to
  no process, or held by a deleted binary or by binaries under `/tmp`,
  `/dev/shm`, `/var/tmp`, `/home` (locations that should never own a
  port). The orphan check only runs with full /proc visibility (root);
  non-root runs skip it instead of false-positiveing.

**Inventory** — every `inventory_interval_secs`: installed packages
(dpkg status, including `source`/`source_version` when present), OS
identity, listening ports, processes. This is also the input for CVE
matching — see [Vulnerability Feeds](./vulns.md).

**Active response** — accepts pushed commands when
`allow_active_response = true`: script allowlist check, `ar_max_per_hour`
rate cap, execution, result + local audit file. See
[Active Response](./active-response.md).

**Patching** — accepts scheduled patch runs when `auto_patch = true`.
See [Auto-Patching](./patch.md).

## Server-side agent handling

Each connected agent gets a session with its own state: the CVE hit cache
(keyed by inventory timestamp, invalidated when a new inventory event
arrives), pending AR commands, patch reports. Heartbeats carry optional
agent RSS for fleet observability. Agents that never send an inventory are
reported as `agents_no_inventory` in the fleet CVE endpoint.