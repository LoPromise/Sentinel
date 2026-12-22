# Detection Pipeline

The path a log line takes from agent to alert:

```
agent tail/journald ──NDJSON/mTLS──▶ event (kind=log)
    ──▶ decoders.toml   raw line → named fields (first match wins)
    ──▶ rules.toml      conditions on fields → rule fires?
    ──▶ alerts          dedup by (rule, agent, group) within dedup_secs
    ──▶ anomaly engine  rate baselines + burst detectors (optional)
    ──▶ notifications   webhook / ntfy / mqtt fanout (level >= min_level)
```

## Decoders

`decoders.toml` maps raw log lines to named capture fields with named
regex groups (`(?P<name>...)`). **First matching decoder wins** — put
specific patterns first. The default set (8 decoders) covers: `sshd`
(including Debian 13+'s `sshd-session` split), `sudo`, `su`, `pam`,
classic `syslog`, `kernel` ring buffer, rootcheck-lite findings, and a
catch-all.

## Rules

A rule fires when **all** its conditions match the fields extracted by
the named decoder (`decoder = "*"` = any decoded line). Condition kinds:

| Kind | Meaning |
|------|---------|
| `regex` | field value matches a regex (case-insensitive flags live in the pattern) |
| `exact` | field value equals `value` |
| `exists` | field is present |

Rule fields: `id` (unique numeric), `level` (0–16), `group` (dedup/stats
grouping), `description`, `decoder`, `dedup_secs` (collapse window),
`mitre` (ATT&CK technique ids, `T1110` or sub-techniques like
`T1078.001`).

Id ranges: **5xxx** auth, **6xxx** kernel/system, **7xxx** rootcheck,
**8xxx** anomaly + inventory drift. The default pack ships 25 rules.

## Alert dedup

Identical alerts (same rule + agent + group) collapse into one row within
the rule's `dedup_secs` window: the row keeps `count`, `first_seen_ms`,
`last_seen_ms`. Alerts can be acked, suppressed (with reason), or have
their state cleared via the API/UI.

## Anomaly engine

Per-stream EWMA baselines (mean + variance over fixed-width buckets):
when a bucket closes with a z-score above `z_threshold` and at least
`min_count` events (after `warmup_buckets`), an 8xxx alert fires. On top
of that, two sliding-window burst detectors: failed logins
(`auth_burst_window_ms` / `auth_burst_threshold`) and FIM changes
(`fim_window_ms` / `fim_burst_threshold`). State persists in
`anomaly_state` across restarts; `enabled = false` makes the engine
ingest and persist nothing.

## Novelty

Unseen process binaries and inventory drift raise 8xxx alerts
(`inventory_drift` group) — the "Unseen process binary (novelty)" alerts
in a busy fleet come from here.

## Notifications

`[notifications] min_level` + channel fanout: `Webhook` (POST JSON,
custom headers), `Ntfy` (ntfy.sh or self-hosted, optional token), `Mqtt`.
Every alert at or above the level floor goes to every channel.

## Agent watch

In a HIDS, "the agent went silent" is itself an incident — the host is
down, or someone killed the agent to go dark. A server-side sweep compares
each agent's last sign of life against `offline_after_factor ×
heartbeat_secs` (`[watch]`): silence fires `agent_offline` (level 10),
recovery fires `agent_online` (level 3). An agent enrolled but never
connected is flagged as a ghost — the "who is actually enrolled" question
answers itself. Both alerts carry rule 0 / group `agent` and flow through
the notification fanout like any other alert; the watch state lives in the
database, so it survives restarts.

## Validation

The server validates the whole rule set at startup and **refuses to start
on errors**. Offline: `sentinel-server check-rules --rules-dir ./rules`.
There is no hot reload — edit, validate, restart.