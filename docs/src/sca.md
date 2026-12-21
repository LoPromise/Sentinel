# SCA & Policies

Security Configuration Assessment: named policies made of checks; each
agent runs the checks and reports pass/fail per check; the UI scores the
rollup per (agent, policy).

## Policies

Policies are YAML (`policies/cis-lite.yaml` ships as the bundled starter):

```yaml
id: cis-lite
name: CIS Lite Linux hardening (starter)
interval_secs: 86400        # 0 = run once per push
checks:
  - id: "1.1.1"
    title: /tmp mounted with nodev, nosuid, noexec
    description: …
    command: "mount | grep /tmp"
    expected: "nodev,nosuid,noexec"   # regex vs stdout+stderr
    compliance: ["CIS-1.1.1"]
```

Each check runs via `sh -c` with a 30 s timeout; `expected` is a regex
matched against combined stdout+stderr (empty `expected` ⇒ pass on exit
code 0). A failing check is a valid assessment result, not an error.
Every bundled check is read-only — review and tune per host before
trusting scores.

Policies are pushed to agents as JSON over the agent port
(`ServerMsg::Command { name: "sca", args }`); results come back as
`ScaReport` frames and land in `sca_results` (policy_id, check_id,
passed, exit_code, output, error, ts_ms).

## Endpoints

| Route | |
|-------|--|
| `GET /api/v1/sca` | fleet rollup per (agent, policy): checks, passed, score, last run — with hostname (JOIN agents) |
| `GET /api/v1/sca/{agent_id}` | one agent's latest check results |

## UI

**Policies/SCA** page: one row per (host, policy) with a pass-rate score
bar; clicking through goes to the per-agent check list (policy, check,
pass/fail, output, last run).