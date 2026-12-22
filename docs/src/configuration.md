# Configuration

Both configs are TOML with `#[serde(default)]` everywhere — every section
and (most) every key is optional. Server config: `ServerConfig::load`
falls back to defaults when no file is given, which is why the CLI
commands (`backfill-vuln-stats`, `cves`, …) work without one.

## server.toml

```toml
data_dir = "/opt/sentinel/data"      # sentinel.db + pki/ live here
agent_listen = "0.0.0.0:8443"        # mTLS listener for agents
api_listen = "0.0.0.0:9443"          # HTTPS listener for API + web UI
server_names = ["sentinel.example.lan", "192.0.2.10"]
```

| Key | Meaning |
|-----|---------|
| `data_dir` | where `sentinel.db`, `pki/` and `rules/` live |
| `agent_listen` | agent mTLS port |
| `api_listen` | HTTPS API/UI port |
| `server_names` | DNS names/IPs the server cert is valid for (agents verify this) |

### [auth]

```toml
[auth]
admin_password_hash = "$argon2id$…"
viewer_password_hash = "$argon2id$…"
session_hours = 12
throttle_base_secs = 3
throttle_max_secs = 300
```

Argon2id PHC strings — produce them with
`sentinel-server hash-password` (TTY prompt or stdin). Roles: **admin**
(full API + AR + patch config + users), **viewer** (read + alert actions).
With **no** hashes configured the API stays open (first-run / localhost
mode); everything except health/auth/enroll/static then needs a session.

`throttle_base_secs` / `throttle_max_secs` drive the failed-login throttle:
each failed login makes the request sleep `base × 2^(n−1)` seconds (3, 6,
12, 24, … capped at max), tracked per username and per IP — a successful
login resets both. `/enroll` is capped at 10 attempts per IP per 10 minutes
(429). Counters live in memory; a server restart clears them.

### [retention]

```toml
[retention]
enabled = true
days = 30
sweep_interval_secs = 3600
checkpoint_interval_secs = 300
vacuum_pages = 65536
```

Age-based sweeps (per-table overrides possible via `tables`), periodic WAL
checkpoints and incremental vacuum. Defaults shown = production values.

### [feeds]

```toml
[feeds]
refresh_hours = 12    # 0 = timer off, CLI-only refresh
```

The timer runs the same debsecan + NVD + KEV refresh as the
`refresh-feeds` CLI. First tick after a restart skips if the stored feeds
are fresher than the interval. See [Vulnerability Feeds](./vulns.md).

### [anomaly]

EWMA/z-score knobs for the anomaly engine (all in
`AnomalyConfig`): `enabled` (master switch), `bucket_ms` (rate bucket
width), `alpha` (EWMA smoothing 0..1), `z_threshold` (alert threshold),
`min_count` (noise floor), `warmup_buckets` (buckets before the mean is
trusted), `auth_burst_window_ms` / `auth_burst_threshold` (failed-login
bursts), `fim_window_ms` / `fim_burst_threshold` (FIM bursts).

### [malware]

```toml
[malware]
scan_engine = "auto"    # auto | yara-x | libyara
```

See [Malware Scans](./malware.md).

### [notifications]

```toml
[notifications]
min_level = 7           # alert level floor for fanout
channels = [ … ]
```

Channels are tagged enums: `Webhook { url, headers }` (POST JSON),
`Ntfy { url, topic, token? }`, `Mqtt { … }`. Alerts at or above
`min_level` fan out to every channel.

### [watch]

```toml
[watch]
enabled = true
heartbeat_secs = 30        # match the agents' [agent] heartbeat_secs
offline_after_factor = 4   # offline after 4 × heartbeat_secs (120 s default)
sweep_interval_secs = 30   # sweep cadence (restart to change)
```

The server sweeps every `sweep_interval_secs`: an agent whose last sign of
life — heartbeat, or enrollment time when it never connected — is older
than `offline_after_factor × heartbeat_secs` fires an `agent_offline`
alert (level 10, group `agent`); when the heartbeat resumes, `agent_online`
(level 3) fires. An agent enrolled but never connected is flagged as a
ghost. The watch state lives in the database (`agent_watch` table), so
dedup and recovery survive restarts, and both alerts flow through the
same notification fanout as detection alerts.

### GUI-editable config

`[notifications]` and `[watch]` are editable from the web UI (Settings
page) via `GET/PUT /api/v1/settings/notify` and
`GET/PUT /api/v1/settings/watch` (admin). The settings table is
authoritative: after the first GUI save, the settings rows win over the
TOML values on every start. The notifier reloads within ~5 s; the sweep
re-reads every tick (`sweep_interval_secs` itself needs a restart).
Everything else — listen addresses, data dir, server names, anomaly,
auth, retention, malware, feeds — stays file-only.

## sentinel-agent.toml

Written by `sentinel-agent enroll`. Defaults:

| Key | Default | Meaning |
|-----|---------|---------|
| `server` | `127.0.0.1:8443` | agent mTLS address |
| `server_name` | host part of `server` | TLS ServerName for cert verification |
| `agent_id` | — | set at enrollment |
| `ca_cert_path` / `client_cert_path` / `client_key_path` | `identity/…` | identity files |
| `heartbeat_secs` | 30 | liveness + RSS report interval |
| `log_files` | [] | files to tail (raw lines shipped; decoding is server-side) |
| `log_poll_ms` | 1000 | tail poll interval |
| `fim_dirs` | [] | directories for FIM |
| `fim_scan_secs` | 0 | 0 = inotify only; >0 also re-hashes periodically |
| `rootcheck_interval_secs` | 3600 | rootcheck-lite cadence |
| `rootcheck_suid_dirs` | /usr /bin /sbin /etc /opt | SUID/SGID scan roots |
| `rootcheck_writable_paths` | cron/systemd locations | world-writable checks |
| `inventory_interval_secs` | 3600 | inventory cadence |
| `collect_packages` / `collect_ports` / `collect_processes` | true | inventory components |
| `allow_active_response` | false | accept AR commands at all |
| `ar_max_per_hour` | 10 | AR rate cap |
| `ar_allowlist_path` | none | script allowlist file |
| `ar_audit_path` | none | local AR audit file |
| `auto_patch` | true | accept scheduled patch runs |
| `renew_after_days` | 30 | request a fresh cert from the server once the client cert ages past this (0 = every connect) |
| `journald_enabled` | false | follow the journal instead of log files |
| `journald_units` | [] | unit filter (e.g. `["ssh", "sudo"]`) |
| `journald_cursor` | auto | cursor file for gap-free resume |

On journald-only hosts (no rsyslog → no `/var/log/auth.log`) set
`journald_enabled = true`: entries are rebuilt syslog-style
(`identifier[pid]: message`) so the same decoders match, and the cursor
file makes resume across restarts gap-free.