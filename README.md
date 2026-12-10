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

## Packaging

    # from crates/server and crates/agent respectively:
    cargo deb --profile release     # .deb (systemd unit + example config + postinst)
    cargo generate-rpm              # .rpm equivalents (release profile by default)

Packaging assets live under `packaging/` (systemd units, example configs,
maintainer scripts); see `docs/install.md`, `docs/rule-authoring.md` and
`docs/migration-from-wazuh.md`. Package sanity gate: `scripts/package-test.sh`.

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

Dashboard/API: https://<host>:9443/ (self-signed; `-k` for curl).

## Endpoints

- `GET  /api/v1/health`
- `POST /api/v1/enroll`            {enrollment_key, hostname, agent_id?}
- `GET  /api/v1/agents`
- `GET  /api/v1/agents/{id}/events?limit=N`
- `GET  /api/v1/agents/{id}/inventory`   latest inventory snapshot
- `GET  /api/v1/stats`
- `GET  /api/v1/alerts?limit=N`          deduplicated alerts (count, first/last seen)
- `GET  /api/v1/search?q=...&agent=&limit=N`   FTS5 full-text search over events
- `GET  /api/v1/rules`                   loaded decoders + rules
- `GET  /api/v1/ws`                      WebSocket: live agent status + alerts

## Rules

`rules/decoders.toml` maps raw log lines to named fields (first match wins);
`rules/rules.toml` holds detection rules (conditions on decoded fields, level,
MITRE technique ids, dedup window). The server validates the rule set at
startup and refuses to start on errors; `check-rules` does the same offline.

## Tests

    cargo test

## Load / RAM gates

    cargo build --release
    scripts/smoke.sh               # end-to-end functional check (debug build)
    scripts/m1-test.sh             # M1 detection pipeline: alerts+dedup, MITRE,
                                   # FTS search, inventory, FIM, stats
    scripts/m0-load.sh             # 50 agents, bursty log load, RSS gates:
                                   #   server <= 150 MB, agent <= 30 MB

## Security model (M0)

- Server is its own CA; per-agent client certs (CN = agent_id), server cert
  with SANs from `server_names` + localhost + 127.0.0.1.
- Agent port requires client certs verified against the CA **and** binds the
  TLS cert CN to the `agent_id` in Hello.
- Enrollment keys are single/multi-use, consumed atomically in one SQLite tx.
- rustls everywhere; no OpenSSL.
