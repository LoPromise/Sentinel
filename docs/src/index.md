# Introduction

Sentinel is a lightweight host intrusion detection system for small
self-hosters and Debian-based fleets, written in pure Rust. Two static
binaries — a server and an agent — plus one SQLite file. No JVM, no
Elasticsearch/OpenSearch, no indexer cluster, no LLMs.

## Where it came from

Sentinel started as a rewrite of Wazuh's manager/agent model, targeting
Wazuh's fairly high RAM usage. It is now aimed primarily at small
self-hosters who want security monitoring and peace of mind: the same
core job — agents ship logs and telemetry, the server decodes them,
fires rules, raises alerts, matches CVEs — plus SCA, auto-patching,
active response, and a web UI, at a fraction of the operational weight.

| Wazuh                                   | Sentinel                          |
|-----------------------------------------|-----------------------------------|
| manager + indexer cluster + dashboards  | one server binary                 |
| JVM + Elasticsearch/OpenSearch          | SQLite (WAL)                      |
| Python analysis daemons + decoder XML   | Rust decoders/rules in TOML       |
| agentd + rootcheck + syscollector + …   | one small agent binary            |
| RBAC, multi-user, multi-domain          | admin/viewer roles, one fleet     |

The heavy parts — the Elasticsearch stack, clustering, agentless
scanning, the integration ecosystem — stay home.

## Feature tour

**Detection pipeline** — the agent tails log files (or follows journald)
and ships NDJSON events over an mTLS connection; the server decodes raw
lines into named fields (`decoders.toml`), fires detection rules with
conditions, severity levels, MITRE ATT&CK technique ids and dedup windows
(`rules.toml`), and stores deduplicated alerts. FTS5 full-text search over
all events. See [Detection Pipeline](./detection.md).

**Endpoint collection** — per-agent inventory (packages, OS, listening
ports, processes), FIM (inotify watch + periodic blake3 hash scans),
rootcheck-lite (SUID/SGID baseline drift, world-writable cron/systemd
paths, LISTEN sockets owned by deleted or suspicious binaries), novelty
detection for unseen process binaries, and anomaly detection (EWMA/z-score
rate baselines plus failed-login and FIM burst detectors).
See [Agents & Endpoint Collection](./endpoints.md).

**Vulnerabilities** — installed packages matched against the Debian
Security Tracker (a faithful port of debsecan's matching), enriched with
NVD CVSS scores and severities, flagged against CISA KEV. Fleet-wide CVE
views, a daily snapshot series with an "active only" view (hits with no
fix yet), automatic 12-hourly feed refresh. See
[Vulnerability Feeds](./vulns.md).

**SCA / policies** — security configuration checks per agent and policy
(bundled CIS-Lite starter), scored in the UI. See [SCA & Policies](./sca.md).

**Auto-patching** — scheduled `apt` upgrades per host with run history,
per-host toggles, on-demand runs. See [Auto-Patching](./patch.md).

**Active response** — server-pushed commands to live agent sessions,
agent-side allowlist + rate cap, audit on both ends, UI request log.
See [Active Response](./active-response.md).

**Malware scanning** — YARA (yara-x, optional libyara fallback) plus IOC
hash/string detections. See [Malware Scans](./malware.md).

**Ops & security** — argon2id auth with sessions and user management,
server-issued CA with per-agent client certs, hybrid post-quantum TLS
(X25519MLKEM768), retention sweeper + WAL checkpointing, online DB
backup, webhook/ntfy/MQTT notifications, OpenAPI 3.0 + Swagger UI, and a
dependency-free embedded web dashboard.

## Where things live

| Path             | What                                                    |
|------------------|---------------------------------------------------------|
| `crates/common`  | wire protocol + shared types                            |
| `crates/server`  | `sentinel-server`                                       |
| `crates/agent`   | `sentinel-agent`                                        |
| `rules/`         | default decoders + rules (embedded, copied on first run) |
| `policies/`      | bundled SCA policy (`cis-lite.yaml`)                    |
| `vendor/yara-sys`| vendored libyara with the OpenSSL-4 patch               |
| `fuzz/`          | cargo-fuzz targets                                      |
| `packaging/`     | systemd units, example configs, maintainer scripts      |
| `scripts/`       | e2e tests, RAM gates, hardening/soak scripts            |
| `docs/`          | this mdBook site                                        |

The full design doc (milestones M0–M10, success criteria, RAM budgets) is
`PLAN.md` one level above the repo root.