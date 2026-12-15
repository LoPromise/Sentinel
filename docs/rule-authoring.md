# Writing rules and decoders

Detection content lives in `<data_dir>/rules/` (default
`/var/lib/sentinel/rules/`) as two TOML files:

- `decoders.toml` — parse raw log lines into named fields
- `rules.toml` — fire alerts when decoded fields match conditions

Both are installed with safe defaults on first server start; edit them in
place. **There is no hot reload** — validate with `sentinel-server
check-rules`, then restart the server.

## Decoders

A decoder is a named regex with capture groups; named groups
(`(?P<name>...)`) become fields rules can reference. **First matching
decoder wins**, so put specific patterns first.

```toml
[[decoder]]
name = "sshd"
regex = 'sshd\[(?P<pid>\d+)\]:\s*(?P<msg>.*)$'
```

The agent tails the files listed in its `log_files` config and ships raw
lines; decoding happens server-side, so one decoder set serves all agents.

On journald-only hosts (no rsyslog, hence no `/var/log/auth.log`) the agent
can follow the journal instead — `journald_enabled = true`, optionally
`journald_units = ["ssh", "sudo"]`. Each entry is rebuilt syslog-style
(`identifier[pid]: message` from `SYSLOG_IDENTIFIER`/`_PID`/`MESSAGE`), so
the decoders above match journald entries unchanged.

## Rules

A rule fires when **all** of its conditions match the fields extracted by
the named decoder (`decoder = "*"` matches any decoded line):

```toml
[[rule]]
id = 5701
level = 10
group = "authentication_failed"
description = "SSH authentication failure"
decoder = "sshd"
mitre = ["T1110", "T1078"]
dedup_secs = 300
[[rule.conditions]]
field = "msg"
kind = "regex"
value = "(?i)failed password|authentication failure|invalid user"
```

Fields:

| field         | meaning                                            |
|---------------|----------------------------------------------------|
| `id`          | unique numeric id (see ranges below)               |
| `level`       | 0–16 alert severity                               |
| `group`       | grouping for dedup/stats/notification filtering    |
| `description` | shown in the alert + web UI                        |
| `decoder`     | decoder name this rule applies to, or `"*"`        |
| `dedup_secs`  | collapse window for identical alerts               |
| `mitre`       | ATT&CK technique ids (`T1110`, `T1078.001`)        |

Condition kinds:

| kind    | meaning                                  |
|---------|------------------------------------------|
| `regex` | field value matches `value` (case-insensitive flags live in the pattern) |
| `exact` | field value equals `value`               |
| `exists`| field is present (value ignored)         |

## ID ranges (keep them separated)

| range  | used for                              |
|--------|---------------------------------------|
| 5xxx   | authentication / privilege escalation  |
| 6xxx   | kernel / system                        |
| 7xxx   | rootcheck-lite heuristics              |
| 8xxx   | anomaly detection + inventory drift    |

Pick unused ids inside your range; `check-rules` rejects duplicate ids and
invalid condition shapes.

## Alert flow

1. agent tails logs → ships raw lines over mTLS
2. server decodes → evaluates rules → dedups per `dedup_secs`
3. alerts land in SQLite (web UI + `/api/v1/alerts`)
4. fresh alerts are fanned out to configured notification channels
   (`[notifications]` in server config: webhook / ntfy / mqtt, filtered by
   `min_level`)

## Validating

```sh
sentinel-server check-rules            # <data_dir>/rules or embedded defaults
sentinel-server check-rules --rules-dir ./my-rules
```

Fix any reported problems, then restart the server. The web UI's MITRE
view and alert grouping read straight from these files, so new
`mitre` tags show up automatically.