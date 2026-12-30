# SENTINEL

A lightweight host intrusion detection system for Debian-based fleets, in
pure Rust.

Contributes are welcome. Its outside of my main field of experiences currently AI generated but working for 3 weeks on my hosts.

**Small scope, on purpose.** Sentinel is aimed at small self-hosters who
want security monitoring and peace of mind without the operational
weight: one server binary, one agent binary, one SQLite file, and a
config you can read in a sitting. It started as a rewrite of Wazuh's
manager/agent model, targeting Wazuh's fairly high RAM usage; the result
kept the decoders/rules pipeline, the agent/server split, and debsecan
matching, at a small fraction of the footprint.

Full design doc: [`../PLAN.md`](../PLAN.md). Generated docs site:
[`docs/`](docs/) (mdBook — see [Documentation](#documentation)).

## Design goals

Three goals, in order of how much they drove the design:

**1. Low RAM — the focus from the start.** A monitoring stack that costs
gigabytes is its own denial-of-service. Sentinel runs as static musl
binaries with SQLite (WAL) as the only store. The server idles around 28 MB RSS and carries roughly 2 MB per connected agent; a 68.6-hour soak at 20 events/s (4.2M events,
101k alerts) held RSS flat at 38–54 MB with the WAL under 5 MiB. One
batched writer thread, bounded queues, `MALLOC_ARENA_MAX=4`. The RAM
gates (`scripts/m0-load.sh`, `scripts/rss-profile.sh`) exist to keep
that promise; every later feature had to stay inside the budget.

**2. Strong encryption ** An agent runs with root-equivalent rights, ships every log line, and can execute pushed commands, so the crypto is load-bearing rather than bolted on:
mutual TLS on both ports (per-agent client certs, CN = agent_id, server
CA pinned at enrollment), rustls with aws-lc-rs throughout, ML-DSA-87
certificates and a hybrid X25519MLKEM768 key exchange — quantum-safe
TLS, so a passive tap can't harvest anything readable later — and
argon2id password hashing with cookie sessions. The command surface is
gated too: active response is off by default, allowlisted, rate-limited,
and dual-audited (server request log + agent audit file).

**3. Explainable.** Everything a responder needs should be readable by
one person: TOML configs with named keys, TOML rules and decoders, YAML
SCA policies, and a data flow you can trace end to end (decoder → rule →
alert; inventory → debsecan match → CVE row). CVE matching is a faithful
port of debsecan, auditable against the original. Rule conditions are
regex/exact/exists, and there is no hot reload: a rule set is validated
at startup or rejected, so a bad rule set can't wedge a running server.

## What it does

**Detection pipeline** — the agent tails log files (or follows journald)
and ships NDJSON events over an mTLS connection; the server decodes raw
lines into named fields (`decoders.toml`), fires detection rules with
conditions, severity levels, MITRE ATT&CK technique ids and dedup windows
(`rules.toml`), and stores deduplicated alerts. FTS5 full-text search over
all events.

**Endpoint collection** — per-agent inventory (packages, OS, listening
ports, processes), FIM (inotify watch + periodic blake3 hash scans of
configured dirs), rootcheck-lite (SUID/SGID baseline drift, world-writable
cron/systemd paths, LISTEN sockets owned by deleted or suspicious binaries),
novelty detection for unseen process binaries, and anomaly detection
(EWMA/z-score rate baselines plus failed-login and FIM burst detectors).

**Vulnerabilities** — installed packages are matched against the Debian
Security Tracker (a faithful port of debsecan's `rate_system` +
`Vulnerability::is_vulnerable` matching), enriched with NVD CVSS scores and
severities, and flagged against the CISA KEV catalog. Fleet-wide CVE views
(per-CVE package lists with per-host hit details), a daily `vuln_stats`
snapshot with an "active only" series (hits with no fix yet), and CLI
matching for offline testing. Feeds refresh automatically every 12 hours
(timer) or on demand (button / CLI).

**SCA / policies** — security configuration checks per agent and policy
(bundled `cis-lite.yaml`), scored and charted in the UI.

**Auto-patching** — scheduled `apt` upgrades per host, with run history,
per-host enable/disable, and on-demand runs from the UI.

**Active response** — the server pushes commands to live agent sessions;
the agent's allowlist decides what runs, every request is audited on both
ends, and the UI keeps a request log.

**Malware scanning** — YARA scans (yara-x pure-Rust engine, optional
bundled libyara fallback for rules yara-x rejects) plus IOC hash and string
detections; verdicts stored and queryable.

**Ops** — argon2id auth (admin/viewer roles, sessions, user management),
server-issued CA with per-agent client certs and hybrid post-quantum TLS
(X25519MLKEM768), retention sweeper + WAL checkpointing + vacuum, one-zip
DR backup (DB snapshot + PKI + config) with `restore`, agent-watch
silent-agent alerts (`agent_offline`/`agent_online`), webhook/ntfy/MQTT
alert notifications (GUI-editable, hot-reloaded), OpenAPI
3.0 spec with Swagger UI, and a dependency-free embedded web dashboard.

## Layout

| Path                | What                                                              |
|---------------------|-------------------------------------------------------------------|
| `crates/common`     | Wire protocol (NDJSON over TLS): Hello/Heartbeat/Event/Batch, scan upload frames, enrollment + SCA/AR/patch types |
| `crates/server`     | `sentinel-server`: SQLite storage (WAL, single batched writer), FTS5, PKI + CA (rcgen), mTLS agent port, decoder/rule engine, alert dedup, HTTPS REST API + WS feed + embedded dashboard |
| `crates/agent`      | `sentinel-agent`: enrollment, mTLS telemetry session, log tailing, journald follower, inotify FIM, rootcheck, inventory, AR executor, patch executor |
| `rules/`            | Default `decoders.toml` (8 decoders) + `rules.toml` (25 rules), embedded in the server binary and copied to `<data-dir>/rules/` on first run (never overwritten) |
| `policies/`         | Bundled SCA policy (`cis-lite.yaml`)                              |
| `vendor/yara-sys`   | Vendored libyara 4.5.5 with the OpenSSL-4 authenticode patch (see its PATCHES.md) |
| `fuzz/`             | cargo-fuzz targets: rules TOML, rule evaluation, dpkgver          |
| `packaging/`        | systemd units, example configs, maintainer scripts (.deb/.rpm)    |
| `scripts/`          | Milestone e2e tests, RAM gates, hardening/pentest/soak scripts    |
| `docs/`             | mdBook documentation site (this README's long form)               |

## Build

    cargo build                          # debug
    cargo build --release                # release
    cargo build --features sentinel-server/libyara
                                         # + libyara fallback scan engine

Static musl release binaries (what deploys to the fleet; `hardened-memory`
enables the hardened allocator paths):

    PATH=$HOME/.local/opt/zig:$PATH cargo zigbuild --release --workspace \
      --target x86_64-unknown-linux-musl \
      --features sentinel-server/hardened-memory,sentinel-agent/hardened-memory

## Packaging

    # from crates/server and crates/agent respectively:
    cargo deb --profile release          # .deb (systemd unit + example config + postinst)
    cargo generate-rpm                   # .rpm equivalents

Package sanity gate: `scripts/package-test.sh`. Details in
[`docs/src/install.md`](docs/src/install.md).

## Run

    # 1. start server (generates PKI on first run under <data-dir>/pki)
    ./target/release/sentinel-server run --data-dir ./data

    # 2. mint an enrollment key (prints the key; --uses limits redemptions)
    ./target/release/sentinel-server new-key --data-dir ./data --uses 5

    # 3. enroll an agent (writes identity + agent.toml)
    ./target/release/sentinel-agent enroll \
        --server <api-host>:9443 \
        --ca-cert ./data/pki/ca-cert.pem \
        --enroll-key <KEY>

    # 4. run the agent
    ./target/release/sentinel-agent run --config sentinel-agent.toml

    # validate a rule set without starting the server
    ./target/release/sentinel-server check-rules --rules-dir ./rules

    # one-zip DR bundle: DB snapshot + PKI + config (safe while running)
    ./target/release/sentinel-server backup /var/backups/sentinel-$(date +%F).zip --data-dir ./data

Dashboard/API: `https://<host>:9443/` (self-signed; `-k` for curl).

## Server CLI

| Command                | Purpose                                                              |
|------------------------|----------------------------------------------------------------------|
| `run`                  | Run the server (agent port + API); `--scan-engine` overrides `[malware]` |
| `new-key`              | Mint an enrollment key (`--uses N`)                                  |
| `revoke-agent`         | Revoke an agent cert (`--agent-id`, `--reason`); refused at next connect, lifted by a fresh enrollment |
| `check-rules`          | Validate decoders/rules TOML offline (CI / pre-deploy)               |
| `refresh-feeds`        | Download + ingest debsecan, NVD (modified feed), and KEV; `--no-nvd`, `--no-kev`, offline `--*-file` variants |
| `backfill-nvd`         | One-off per-year NVD backfill (2002..now) so historical CVEs gain CVSS scores; already-done years skipped, `--force` refetches |
| `cves`                 | Match installed packages against the stored feed; `--agent-id` (latest inventory) or `--dpkg-status` (offline) |
| `backfill-vuln-stats`  | Recompute the active-only vuln_stats series for stored day buckets (`--force` over filled rows) |
| `hash-password`        | Argon2id-hash a password for the `[auth]` config (TTY prompt or stdin) |
| `backup`               | One-zip DR bundle: DB snapshot (`VACUUM INTO`) + `pki/` + config, safe against a running server |
| `restore`              | Restore a bundle into a data dir (DB + PKI + config); `--force` overwrites — agents reconnect without re-enrolling |

Agent CLI: `enroll` (writes identity + config) and `run`.

## Configuration

`server.toml` (all sections optional, `#[serde(default)]`):

```toml
data_dir = "/opt/sentinel/data"      # sentinel.db + pki/ live here
agent_listen = "0.0.0.0:8443"        # mTLS listener for agents
api_listen = "0.0.0.0:9443"          # HTTPS listener for API + web UI
server_names = ["sentinel.example.lan", "192.0.2.10"]  # server cert SANs

[auth]
admin_password_hash = "$argon2id$..."   # hash-password output; none = open API (first-run)
viewer_password_hash = "$argon2id$..."
session_hours = 12

[retention]
enabled = true
days = 30
sweep_interval_secs = 3600
checkpoint_interval_secs = 300
vacuum_pages = 65536

[feeds]
refresh_hours = 12                    # 0 = timer off, CLI-only refresh

[anomaly]                             # EWMA/z-score knobs + burst thresholds
[malware]
scan_engine = "auto"                  # auto | yara-x | libyara
[notifications]
min_level = 7
channels = [{ ... }]                  # webhook / ntfy / mqtt fanout
[watch]                               # silent-agent sweep (GUI-editable)
enabled = true
offline_after_factor = 4              # offline after 4 × heartbeat_secs
```

`sentinel-agent.toml` (defaults in parentheses): `server`, `server_name`
(host part of `server`), `agent_id`, cert paths (`identity/…`),
`heartbeat_secs` (30), `log_files` ([]), `log_poll_ms` (1000), `fim_dirs`
([]), `fim_scan_secs` (0 = inotify only), `rootcheck_interval_secs` (3600),
`rootcheck_suid_dirs` / `rootcheck_writable_paths` (sane defaults),
`inventory_interval_secs` (3600), `collect_packages/ports/processes` (all
true), `allow_active_response` (false), `ar_max_per_hour` (10),
`ar_allowlist_path` / `ar_audit_path`, `auto_patch` (true),
`journald_enabled` (false), `journald_units`, `journald_cursor`.

On journald-only hosts (no rsyslog → no `/var/log/auth.log`) set
`journald_enabled = true`; entries are rebuilt syslog-style so the same
decoders match, and a cursor file makes resume gap-free.

## Endpoints

| Route | |
|-------|--|
| `GET /api/v1/health` | liveness (public) |
| `POST /api/v1/enroll` | agent enrollment (public) |
| `GET /api/v1/agent/bin`, `GET /api/v1/agent/ca` | agent binary + CA download |
| `GET /api/v1/agents` | fleet list (hostname, OS, status, scores) |
| `GET /api/v1/agents/{id}/events?limit=N` | per-agent events |
| `GET /api/v1/agents/{id}/inventory` | latest inventory snapshot |
| `GET /api/v1/agents/{id}/cves` | per-agent CVE list |
| `DELETE /api/v1/agents/{id}` | delete agent (+ its data; also revokes its cert) |
| `GET /api/v1/cves/fleet` | per-CVE fleet rollup (`?active=1` = hits with no fix yet) |
| `GET /api/v1/cves/fleet_hits` | per-CVE per-host hit details (hostname, package, version, status) |
| `POST /api/v1/cves/refresh` | on-demand feed refresh (admin; 409 while one runs) |
| `GET /api/v1/alerts?limit=N` | deduplicated alerts (filter: agent, rule, level, ack, suppressed, free text over description/agent/host) |
| `POST /api/v1/alerts/{id}/ack` / `suppress` / `clear-state` | alert actions |
| `GET /api/v1/events?limit=N` | fleet-wide event feed |
| `GET /api/v1/search?q=…&agent=&limit=N` | FTS5 full-text search |
| `GET /api/v1/rules` | loaded decoders + rules |
| `GET /api/v1/sca` / `GET /api/v1/sca/{id}` | SCA fleet scores / per-agent check results |
| `POST /api/v1/active_response` / `GET /api/v1/active_response/log` | push AR command / request log |
| `GET /api/v1/malware/scans` | YARA scan verdicts |
| `GET /api/v1/patch/config` / `PUT` | auto-patch schedule config |
| `GET /api/v1/patch/runs` / `POST /api/v1/patch/run` / `GET /api/v1/patch/hosts` / `PUT /api/v1/patch/hosts/{agent_id}` | patch runs / trigger / per-host toggle |
| `GET /api/v1/stats` / `GET /api/v1/stats/vulns` | dashboard stats / daily vuln series |
| `GET/POST /api/v1/enrollment_keys`, `DELETE …/{key}` | key management |
| `GET /api/v1/users`, `POST /api/v1/users`, `DELETE …/{username}`, `POST …/{username}/password` | user management (admin) |
| `POST /api/v1/auth/login` / `logout`, `GET auth/me`, `POST auth/password` | sessions (argon2id + cookies) |
| `GET /api/v1/ui/settings` / `PUT` | UI preferences (server-side) |
| `GET /api/v1/ws` | WebSocket: live agent status + alerts |
| `GET /api/v1/openapi.json` / `GET /api/v1/docs` | OpenAPI 3.0 spec + Swagger UI (public) |
| `/`, `/app.js`, `/style.css`, `/favicon.svg` | embedded SPA |

With no password hashes configured the API stays open (first-run /
localhost mode); otherwise every route except health/auth/enroll/static
requires a session.

## Rules & decoders

`rules/decoders.toml` maps raw log lines to named fields (first match
wins, named regex groups); `rules/rules.toml` holds detection rules —
conditions on decoded fields (`regex` / `exact` / `exists`), level 0–16,
group, MITRE technique ids, dedup window. Id ranges: 5xxx auth, 6xxx
kernel/system, 7xxx rootcheck, 8xxx anomaly + inventory drift. The server
validates the rule set at startup and refuses to start on errors;
`check-rules` does the same offline. **No hot reload** — edit, validate,
restart. Full authoring guide: [`docs/src/rule-authoring.md`](docs/src/rule-authoring.md).

## Vulnerability feeds

Three sources, refreshed by the 12-hour timer (or `refresh-feeds` / the
UI's "refresh feeds" button — same code path, guarded against double
runs):

- **Debian Security Tracker** (debsecan release feed + binary Packages
  index) — the matching authority; per-package hits with `open` /
  `undetermined` / `fixed` status.
- **NVD** — the *modified* feed on every refresh (recently changed CVEs)
  plus a one-off per-year `backfill-nvd` so historical CVEs gain CVSS
  scores and severities. Severity for stats comes from NVD, not debsecan
  urgency (which is sparse).
- **CISA KEV** — exploited-in-the-wild flags.

After every refresh the per-agent CVE match cache is invalidated, so fresh
scores/KEV flags reach the fleet views immediately. Daily `vuln_stats`
snapshots record total + active-only hit counts per agent;
`backfill-vuln-stats` recomputes old buckets against the current feed.

## Web UI

Dependency-free embedded SPA (hand-rolled JS, inline-SVG charts, no
framework): **Dashboard** (fleet cards, recent alerts, vuln chart),
**Alerts** (filters, ack/suppress, detail drawer), **Agents** + per-agent
detail (events, inventory, CVEs), **Vulns** (severity cards, 6-series
chart, fleet CVE table with per-host hit details, active-only toggle,
refresh-feeds button), **Rules** (loaded decoders + rules), **Policies/SCA**
(fleet scores + per-agent check results), **Active Response** (push +
request log), **Users**, **Settings** (patch config, UI preferences, feed
status).

## YARA scan engines

Malware scanning is yara-x (pure Rust) by default. `[malware] scan_engine`
selects `auto` (default), `yara-x`, or `libyara`; `run --scan-engine`
overrides. In `auto` every `malware/*.yar` file is compiled by yara-x and
any file yara-x rejects is routed to the bundled libyara fallback — the two
known gaps are the `entrypoint` keyword (yara-x E017) and the `base64`
string modifier on 1–2 byte strings (E024; 3+ bytes compile). A file that
fails in BOTH engines is a hard startup error.

The fallback ships behind the optional `libyara` build feature (default
builds stay pure Rust). yara-sys 0.32.0 vendors libyara 4.5.5, whose PE
authenticode parser predates OpenSSL 4's opaque `ASN1_STRING` — the vendored
build is patched in `vendor/yara-sys` (three files from yara 4.5.8; see its
PATCHES.md).

## Tests & gates

    cargo test                     # 170 unit tests
    cargo test --features sentinel-server/libyara
                                   # 174 (+4 fallback-engine)

Milestone e2e scripts (self-contained PKI/config/workdir per run):

    scripts/smoke.sh               # end-to-end functional check
    scripts/m1-test.sh             # M1 detection pipeline: alerts+dedup, MITRE, FTS, inventory, FIM
    scripts/m2-test.sh             # M2 CVE matching (debsecan feed)
    scripts/m3-test.sh             # M3 yara-x scan pipeline + rootcheck-lite
    scripts/m4-test.sh             # M4 anomaly pipeline
    scripts/m4-sca-test.sh         # M4 SCA round trip
    scripts/m4-ar-test.sh          # M4 active response (+ allowlist negative test)
    scripts/m5-test.sh             # M5 auth/UI/notifications
    scripts/m7-journald-test.sh    # M7 journald source round trip
    scripts/package-test.sh        # .deb/.rpm sanity gate

RAM gates:

    scripts/m0-load.sh             # 50 agents, bursty load: server <= 150 MB, agent <= 30 MB
    scripts/rss-profile.sh         # staged-lifecycle RSS (smaps_rollup)
    scripts/rss-churn.sh           # N-agent connect/disconnect churn

Hardening gates (M6):

    scripts/fuzz.sh                # cargo-fuzz: rules_toml/evaluate/dpkgver
    scripts/ar-upload-pentest.sh   # agent-port AR/upload pentest, 40 checks
    scripts/dhat-leak.sh           # 50 agents x 3 churn rounds + heap dump
    scripts/dhat-analyze.py        # dhat-heap.json analysis
    scripts/soak.sh                # retention soak orchestrator + mTLS load generator

Long tests (soak, dhat, load) run on a dedicated machine, not the dev box.

## Hardening results (M6)

- Retention sweeper + WAL checkpointing: bounded DB/WAL under load.
- Fuzzing: 3 ASan+sancov targets (`fuzz/`, cargo-fuzz 0.13.2).
- RSS: idle 28 MB, ~2 MB per agent connection; `MALLOC_ARENA_MAX=4` in the
  systemd unit caps churn creep.
- Agent-port pentest: 40 checks PASS (findings F1–F6: AR audit-row forgery,
  forwarder leak, clean-shutdown deadlock — all fixed).
- dhat leak check: no leaks — 0.1 MiB live of 590 MiB churned.
- Soak (68.6 h @ 20 ev/s): 4.2M events, 101k alerts, RSS 38–54 MB flat,
  WAL ≤ 4.7 MiB, 1 restart, 0 watchdog WARNs; caught + fixed the
  WAL-checkpoint SQLITE_LOCKED bug.

## Security model

- Server is its own CA (rcgen); per-agent client certs (CN = agent_id),
  server cert with SANs from `server_names` + localhost + 127.0.0.1.
- Agent port requires client certs verified against the CA **and** binds
  the TLS cert CN to the `agent_id` in Hello.
- rustls everywhere (aws-lc-rs provider, hybrid X25519MLKEM768 KEX —
  quantum-safe TLS, M10); no OpenSSL.
- Enrollment keys are single/multi-use, consumed atomically in one SQLite
  tx.
- Agent certs carry an explicit 365-day lease. Agents renew automaticallyo the crypto is load-bearing rather than bolted on:
mutual TLS on both ports (per-agent client c
  over their authenticated mTLS session once the cert ages past 30 days —
  no enrollment key burned, no inbound access needed. An agent offline
  past the lease is refused, and revocations (`revoked_certs`, checked on
  every Hello) block deleted or compromised certs.
- Auth: argon2id password hashes, cookie sessions, admin/viewer roles;
  AR commands additionally gated by the agent-side allowlist + rate cap.

## Documentation

The long-form docs are an [mdBook](https://rust-lang.github.io/mdBook/)
site under `docs/` — all configuration lives in `docs/book.toml`:

    mdbook build docs        # output: docs/book/
    mdbook serve docs        # live-reload at http://localhost:3000

Source pages live in `docs/src/`, navigation in `docs/src/SUMMARY.md`.
Existing pages: introduction, architecture, install, configuration,
agents & endpoint collection, rules & decoders, detection pipeline,
vulnerability feeds, SCA, auto-patching, active response, malware scans,
web UI, API reference, operations, testing, support
matrix.
