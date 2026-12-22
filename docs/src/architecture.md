# Architecture

Three crates, two binaries, one database.

## Crates

- **`crates/common`** — the wire protocol and shared types: `AgentMsg` /
  `ServerMsg` enums (NDJSON over TLS), `Event`, enrollment types, SCA
  policy/check/result types, active-response command + audit types, patch
  report. Also `secret.rs` (constant-time-ish secret handling).
- **`crates/server`** — everything server-side: SQLite storage, FTS5,
  PKI/CA generation, the mTLS agent port, decoder/rule engine, alert
  dedup, anomaly engine, feed ingestion (debsecan/NVD/KEV), the HTTPS
  REST API + WebSocket feed + embedded dashboard, auth, notifications,
  retention.
- **`crates/agent`** — the endpoint collector: enrollment, mTLS telemetry
  session, log tailing, journald follower, inotify FIM, rootcheck,
  inventory, active-response executor, patch executor.

## Two ports, two jobs

The server listens on two TLS ports:

- **Agent port** (`agent_listen`, default `0.0.0.0:8443`) — NDJSON frames
  from agents. Requires client certificates verified against the server
  CA, and binds the TLS cert CN (= agent_id) to the `agent_id` in the
  Hello frame, so a valid cert alone is not enough.
- **API port** (`api_listen`, default `0.0.0.0:9443`) — HTTPS REST API,
  WebSocket feed, embedded SPA, OpenAPI/Swagger. Server cert SANs come
  from `server_names` + localhost + 127.0.0.1.

## Wire protocol

Agent → server (`AgentMsg`, tagged NDJSON):

| Message | Purpose |
|---------|---------|
| `Hello` | identity (agent_id, hostname, protocol version, build version); binds the connection |
| `Heartbeat` | periodic liveness + optional agent RSS |
| `Event` | one telemetry event (`kind`: `log`, `fim`, `inventory`, …) with JSON payload |
| `Batch` | many events in one frame (backlog flush, bulk inventory) |
| `ScanRequest` / `ScanChunk` / `ScanComplete` | stream a file (base64 chunks) for server-side malware scanning |

Server → agent (`ServerMsg`):

| Message | Purpose |
|---------|---------|
| `HelloAck` / `Error` | connection accepted (bound to agent_id) / rejected |
| `Config` | push new/updated config to apply |
| `Command` | request an action (e.g. SCA policy push) |
| `ScanVerdict` | result of an uploaded-file scan (`clean` / `hit` / `error`) |

Active response rides the same session: the server pushes an
`ArCommand`-style command; the agent checks its allowlist and rate cap,
runs the script via `sh -c`, and reports back; both ends audit.

## Storage

One SQLite file (`<data-dir>/sentinel.db`), WAL mode, a single batched
writer task (events queue up and flush in batches — this is what keeps RSS
flat under load). FTS5 virtual table over events for full-text search.
No schema-version table: migrations are `CREATE TABLE IF NOT EXISTS` plus
guarded `ALTER TABLE` probes at startup.

Functional tables:

| Table | Content |
|-------|---------|
| `agents` | fleet registry (hostname, OS, last seen, …) |
| `events` (+ `events_fts*`) | the event log + FTS5 index |
| `alerts` | deduplicated alerts (count, first/last seen, ack/suppress state) |
| `anomaly_state` | EWMA baselines + burst windows |
| `debsecan_vulns` / `nvd_cve` / `kev_cve` | advisory stores |
| `vuln_stats` | daily per-agent snapshot (total + active-only series) |
| `sca_results` / `policies` | SCA check results + policy definitions |
| `agent_patch` / `patch_runs` | auto-patch config + run history |
| `active_response_log` | AR request audit (both ends) |
| `malware_scans` | scan verdicts |
| `enrollment_keys` / `sessions` / `users` / `settings` / `feed_meta` / `revoked_certs` | auth, keys, revocation, UI prefs, feed bookkeeping |

## PKI & TLS

On first run the server generates its own CA (rcgen) under
`<data-dir>/pki/`. Enrollment hands an agent the CA cert; the agent port
issues per-agent client certs (CN = agent_id). rustls everywhere with the
aws-lc-rs provider pinned, giving hybrid X25519MLKEM768 key exchange —
quantum-safe TLS (M10). No OpenSSL anywhere in the normal build.

Agent certs carry an explicit **365-day lease** (rcgen's own default
validity window is 1975–4096 — effectively never expiring). The agent
tracks its cert's age and, once it passes 30 days (`renew_after_days`),
requests a fresh cert over the already-authenticated mTLS session: no
enrollment key is consumed and the agent needs no inbound access. The
server issues a new ML-DSA-87 keypair + cert, the agent writes both
atomically and reconnects with the new identity. An agent offline past
the lease is refused at the TLS handshake and must re-enroll.

Revocation lives in the `revoked_certs` table, checked on **every** Hello
(and again at cert renewal): `DELETE /api/v1/agents/{id}` and
`sentinel-server revoke-agent` write an entry, so a deleted or compromised
cert is refused on the agent's next connect even though it stays
cryptographically valid until its lease ends. A fresh enrollment of the
same agent id lifts the revocation.

## Concurrency model

- Agent sessions: tokio `JoinSet`, one task per connection; per-session
  state (CVE hit cache, AR pending commands, patch reports).
- Writer: one batched DB writer task; API reads go through a short-lived
  connection pool (`Mutex<Connection>` + per-request open in practice).
- Timers: feed refresh (12 h), retention sweep (hourly), WAL checkpoint
  (5 min), patch scheduler, daily vuln_stats snapshot.
- `feed_refreshing` AtomicBool shared between the timer and the manual
  refresh endpoint — no double download, 409 on collision.