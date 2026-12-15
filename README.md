# SENTINEL

Minimal-RAM Wazuh replacement for a homelab/SMB fleet. Pure Rust, no JVM,
no Elasticsearch/OpenSearch, no LLMs. See ../PLAN.md for the full design.

## Layout

- `crates/common`  — wire protocol (NDJSON over TLS): Hello/Heartbeat/Event/Batch,
                     enrollment request/response types.
- `crates/server`  — `sentinel-server`: SQLite storage (WAL, single batched
                     writer) + FTS5 event search, PKI + CA (rcgen), mTLS agent
                     port, decoder/rule engine, alert dedup, HTTPS REST API +
                     WS feed + built-in dashboard.
- `crates/agent`   — `sentinel-agent`: enrollment (hand-rolled HTTP POST over
                     TLS), mTLS telemetry session, log tailing, inotify FIM,
                     inventory (packages/os/ports/processes).
- `rules/`         — default `decoders.toml` + `rules.toml`, embedded in the
                     server binary and copied to `<data-dir>/rules/` on first
                     run (never overwritten — edit your local copy).

## Build

    cargo build            # debug
    cargo build --release  # release (what the RAM gates measure)
    cargo build --features sentinel-server/libyara
                           # + libyara fallback scan engine (G3)

## Packaging

    # from crates/server and crates/agent respectively:
    cargo deb --profile release     # .deb (systemd unit + example config + postinst)
    cargo generate-rpm              # .rpm equivalents (release profile by default)

Packaging assets live under `packaging/` (systemd units, example configs,
maintainer scripts); see `docs/install.md`, `docs/rule-authoring.md`,
`docs/migration-from-wazuh.md` and `docs/support-matrix.md` (cross-compiled
musl targets, libyara-on-musl notes). Package sanity gate:
`scripts/package-test.sh`.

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

    # compact online snapshot of the events DB (VACUUM INTO; safe while
    # the server runs; destination must not exist yet)
    ./target/release/sentinel-server backup /var/backups/sentinel-$(date +%F).db --data-dir ./data

Dashboard/API: https://<host>:9443/ (self-signed; `-k` for curl).

## Log sources (agent)

The agent tails the files listed in `log_files` and ships raw lines;
decoding happens server-side. On journald-only hosts (no rsyslog → no
`/var/log/auth.log`) set `journald_enabled = true` (optionally
`journald_units = ["ssh", "sudo"]`) to follow the journal instead —
entries are rebuilt syslog-style (`identifier[pid]: message`), so the
same decoders match. Resume across restarts is gap-free via a cursor file
(`journald_cursor`).

## Endpoints

- `GET  /api/v1/health`
- `POST /api/v1/enroll`            {enrollment_key, hostname, agent_id?}
- `GET  /api/v1/enrollment_keys` / `POST /api/v1/enrollment_keys`
- `DELETE /api/v1/enrollment_keys/{key}`
- `GET  /api/v1/agents`
- `GET  /api/v1/agents/{id}/events?limit=N`
- `GET  /api/v1/agents/{id}/inventory`   latest inventory snapshot
- `GET  /api/v1/agents/{id}/cves`        per-agent CVE list (debsecan feed)
- `GET  /api/v1/cves/fleet` / `GET /api/v1/cves/fleet_hits`
- `GET  /api/v1/events?limit=N`          fleet-wide event feed
- `GET  /api/v1/alerts?limit=N`          deduplicated alerts (count, first/last seen)
- `POST /api/v1/alerts/{id}/ack` / `suppress` / `clear-state`
- `GET  /api/v1/search?q=...&agent=&limit=N`   FTS5 full-text search over events
- `GET  /api/v1/rules`                   loaded decoders + rules
- `GET  /api/v1/sca` / `GET /api/v1/sca/{id}`   SCA fleet + per-agent results
- `GET  /api/v1/malware/scans`           YARA scan verdicts (yara-x, optional
                                         libyara fallback engine)
- `POST /api/v1/active_response` / `GET /api/v1/active_response/log`
- `GET  /api/v1/stats`
- `GET  /api/v1/openapi.json`           OpenAPI 3.0 spec (utoipa) — public
- `GET  /api/v1/docs`                   Swagger UI for the spec — public
- `POST /api/v1/auth/login` / `auth/logout`, `GET auth/me`
                                   argon2id sessions + RBAC; with no password
                                   hashes configured the API stays open
                                   (first-run / localhost mode)
- `GET  /api/v1/ws`                      WebSocket: live agent status + alerts
- `/app.js`, `/style.css`, `/favicon.svg` — embedded SPA assets

## Rules

`rules/decoders.toml` maps raw log lines to named fields (first match wins);
`rules/rules.toml` holds detection rules (conditions on decoded fields, level,
MITRE technique ids, dedup window). The server validates the rule set at
startup and refuses to start on errors; `check-rules` does the same offline.

## YARA scan engines (G3)

Malware scanning is yara-x (pure Rust) by default. `[malware] scan_engine`
selects `auto` (default), `yara-x`, or `libyara`; `run --scan-engine`
overrides. In `auto` every `malware/*.yar` file is compiled by yara-x and
any file yara-x rejects is routed to a bundled libyara fallback — the two
known gaps are the `entrypoint` keyword (yara-x E017) and the `base64`
string modifier on 1–2 byte strings (E024; 3+ bytes compile). A file that
fails in BOTH engines is a hard startup error.

The fallback ships behind the optional `libyara` build feature (default
builds stay pure Rust; without the feature, auto-mode falls back to a hard
error naming the feature). yara-sys 0.32.0 vendors libyara 4.5.5, whose PE
authenticode parser predates OpenSSL 4's opaque `ASN1_STRING` — the vendored
build is patched in `vendor/yara-sys` (three files from yara 4.5.8; see its
PATCHES.md).

## Tests & gates

    cargo test                     # 134 unit tests
    cargo test --features sentinel-server/libyara
                                   # 138 unit tests (+4 fallback-engine)

Milestone e2e scripts (self-contained PKI/config/workdir per run):

    scripts/smoke.sh               # end-to-end functional check (debug build)
    scripts/m1-test.sh             # M1 detection pipeline: alerts+dedup, MITRE,
                                   # FTS search, inventory, FIM, stats
    scripts/m2-test.sh             # M2 CVE matching (debsecan feed)
    scripts/m3-test.sh             # M3 yara-x scan pipeline + rootcheck-lite
    scripts/m4-test.sh             # M4 anomaly pipeline
    scripts/m4-sca-test.sh         # M4 SCA round trip
    scripts/m4-ar-test.sh          # M4 active response (+ allowlist negative test)
    scripts/m5-test.sh             # M5 auth/UI/notifications
    scripts/m7-journald-test.sh    # M7 journald source round trip
                                   #   (skips if journalctl/systemd-cat absent)
    scripts/package-test.sh        # .deb/.rpm sanity gate

RAM gates:

    scripts/m0-load.sh             # 50 agents, bursty log load:
                                   #   server <= 150 MB, agent <= 30 MB
    scripts/rss-profile.sh         # staged-lifecycle RSS (smaps_rollup)
    scripts/rss-churn.sh           # N-agent connect/disconnect churn cycles

Hardening gates (M6):

    scripts/fuzz.sh                # cargo-fuzz: rules_toml/evaluate/dpkgver
    scripts/ar-upload-pentest.sh   # agent-port AR/upload pentest, 40 checks
                                   #   (needs `cargo build` debug first)
    scripts/dhat-leak.sh           # 50 agents x 3 churn rounds + heap dump
    scripts/dhat-analyze.py        # dhat-heap.json analysis

Long tests move to the back — they run on the efficient machine (BlackNas),
not the dev box:

    scripts/soak.sh                # retention soak (#8): orchestrator + mTLS
                                   # load generator (soak-load.py); hourly
                                   # stats.csv, watchdog, resume support;
                                   # kill -TERM <pid> = clean stop + report

## Hardening (M6) — results

- Retention sweeper + WAL checkpointing: bounded DB/WAL under load.
- Fuzzing: 3 ASan+sancov targets (`fuzz/`, cargo-fuzz 0.13.2).
- RSS: idle 28 MB, ~2 MB per agent connection; `MALLOC_ARENA_MAX=4` in the
  systemd unit caps churn creep.
- Agent-port pentest: 40 checks PASS (findings F1–F6: AR audit-row forgery,
  forwarder leak, clean-shutdown deadlock — all fixed).
- dhat leak check: no leaks — 0.1 MiB live of 590 MiB churned.
- Soak (68.6 h @ 20 ev/s): 4.2M events, 101k alerts, RSS 38–54 MB flat,
  WAL ≤ 4.7 MiB, 1 restart, 0 watchdog WARNs; caught + fixed the
  WAL-checkpoint SQLITE_LOCKED bug. Open sliver: the day-7 retention
  plateau — deferred to the BlackNas run.

## Security model

- Server is its own CA; per-agent client certs (CN = agent_id), server cert
  with SANs from `server_names` + localhost + 127.0.0.1.
- Agent port requires client certs verified against the CA **and** binds the
  TLS cert CN to the `agent_id` in Hello.
- Enrollment keys are single/multi-use, consumed atomically in one SQLite tx.
- rustls everywhere; no OpenSSL.
