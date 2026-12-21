# Testing & Gates

## Unit tests

    cargo test                                # 170 tests
    cargo test --features sentinel-server/libyara
                                              # 174 (+4 fallback-engine)

Coverage spans the dpkgver comparison engine, debsecan matching port,
rule/decoder parsing + evaluation, alert dedup, auth, advisory helpers,
and the API handlers (in-process axum tests).

## Milestone e2e scripts

Self-contained PKI/config/workdir per run (no cleanup surprises):

| Script | Covers |
|--------|--------|
| `scripts/smoke.sh` | end-to-end functional check (debug build) |
| `scripts/m1-test.sh` | M1 detection pipeline: alerts+dedup, MITRE, FTS search, inventory, FIM, stats |
| `scripts/m2-test.sh` | M2 CVE matching (debsecan feed) |
| `scripts/m3-test.sh` | M3 yara-x scan pipeline + rootcheck-lite |
| `scripts/m4-test.sh` | M4 anomaly pipeline |
| `scripts/m4-sca-test.sh` | M4 SCA round trip |
| `scripts/m4-ar-test.sh` | M4 active response (+ allowlist negative test) |
| `scripts/m5-test.sh` | M5 auth/UI/notifications |
| `scripts/m7-journald-test.sh` | M7 journald source round trip (skips if journalctl absent) |
| `scripts/package-test.sh` | .deb/.rpm sanity gate |

## RAM gates

| Script | Gate |
|--------|------|
| `scripts/m0-load.sh` | 50 agents, bursty log load: server ≤ 150 MB, agent ≤ 30 MB |
| `scripts/rss-profile.sh` | staged-lifecycle RSS via smaps_rollup |
| `scripts/rss-churn.sh` | N-agent connect/disconnect churn cycles |

## Hardening gates (M6)

| Script | Gate |
|--------|------|
| `scripts/fuzz.sh` | cargo-fuzz: rules_toml / evaluate / dpkgver (ASan+sancov) |
| `scripts/ar-upload-pentest.sh` | agent-port AR/upload pentest, 40 checks |
| `scripts/dhat-leak.sh` | 50 agents × 3 churn rounds + heap dump |
| `scripts/dhat-analyze.py` | dhat-heap.json analysis |
| `scripts/soak.sh` | retention soak orchestrator + mTLS load generator (`soak-load.py`); hourly stats.csv, watchdog, resume; `kill -TERM` = clean stop + report |

Long tests (soak, dhat, load) run on a dedicated machine, not the dev box.

## Results snapshot

- Agent-port pentest: 40/40 PASS (findings F1–F6 fixed: AR audit-row
  forgery, forwarder leak, clean-shutdown deadlock).
- dhat: 0.1 MiB live of 590 MiB churned — no leaks.
- Soak 68.6 h: 4.2M events, 101k alerts, RSS 38–54 MB flat, WAL ≤ 4.7
  MiB; caught + fixed the WAL-checkpoint SQLITE_LOCKED bug.