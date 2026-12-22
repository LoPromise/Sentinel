# API Reference

HTTPS REST API on `api_listen` (default `:9443`). Auth: argon2id session
cookies; with no password hashes configured the API stays open
(first-run/localhost mode). Public paths: health, enroll, openapi/docs,
static assets.

The machine-readable spec is generated with utoipa:
`GET /api/v1/openapi.json` (OpenAPI 3.0) and `GET /api/v1/docs`
(Swagger UI).

## Health & enrollment

| Route | |
|-------|--|
| `GET /api/v1/health` | `{"ok":true,"service":"sentinel-server","version":"<build>"}` |
| `POST /api/v1/enroll` | `{enrollment_key, hostname, agent_id?}` → identity (429 past 10 attempts/IP/10 min) |
| `GET /api/v1/agent/bin` / `GET /api/v1/agent/ca` | agent binary / CA download |
| `GET /api/v1/enrollment_keys` / `POST` | list / mint keys |
| `DELETE /api/v1/enrollment_keys/{key}` | revoke |

## Agents

| Route | |
|-------|--|
| `GET /api/v1/agents` | fleet list (hostname, OS, status, last seen, reported build version) |
| `GET /api/v1/agents/{id}/events?limit=N` | per-agent events |
| `GET /api/v1/agents/{id}/inventory` | latest inventory snapshot |
| `GET /api/v1/agents/{id}/cves` | per-agent CVE list |
| `DELETE /api/v1/agents/{id}` | delete agent (+ data; also revokes its cert) |

## Events, search, rules

| Route | |
|-------|--|
| `GET /api/v1/events?limit=N` | fleet-wide event feed |
| `GET /api/v1/search?q=…&agent=&limit=N` | FTS5 full-text search |
| `GET /api/v1/rules` | loaded decoders + rules |

## Alerts

| Route | |
|-------|--|
| `GET /api/v1/alerts` | filters: `limit` (1..1000), `agent`, `rule_id`, `level_min/max`, `since_ms`, `acked`, `suppressed`, `q` (description/agent/host free text) |
| `POST /api/v1/alerts/{id}/ack` | acknowledge |
| `POST /api/v1/alerts/{id}/suppress` | suppress (`{reason}`) |
| `POST /api/v1/alerts/{id}/clear-state` | clear ack/suppress |

## Vulnerabilities

| Route | |
|-------|--|
| `GET /api/v1/cves/fleet` | per-CVE rollup; `?active=1` = hits with no fix yet |
| `GET /api/v1/cves/fleet_hits` | per-CVE per-host hit details |
| `POST /api/v1/cves/refresh` | on-demand feed refresh (admin; 409 while running) |
| `GET /api/v1/stats` | dashboard stats |
| `GET /api/v1/stats/vulns` | daily vuln series (total + active) |

## SCA, patching, active response, malware

| Route | |
|-------|--|
| `GET /api/v1/sca` / `GET /api/v1/sca/{id}` | fleet scores / per-agent results |
| `GET/PUT /api/v1/patch/config` | auto-patch schedule |
| `GET /api/v1/patch/runs` / `POST /api/v1/patch/run` | history / trigger |
| `GET /api/v1/patch/hosts` / `PUT /api/v1/patch/hosts/{agent_id}` | per-host toggle |
| `POST /api/v1/active_response` / `GET /api/v1/active_response/log` | push / request log |
| `GET /api/v1/malware/scans` | scan verdicts |

## Auth & users

| Route | |
|-------|--|
| `POST /api/v1/auth/login` / `POST /api/v1/auth/logout` | sessions |
| `GET /api/v1/auth/me` | current user + role |
| `POST /api/v1/auth/password` | own password change (all roles) |
| `GET /api/v1/users` / `POST /api/v1/users` | list / create (admin) |
| `DELETE /api/v1/users/{username}` | delete (admin) |
| `POST /api/v1/users/{username}/password` | set password (admin) |

Failed logins are throttled per username *and* per client IP: the failed
request sleeps 3 s, 6 s, 12 s, … (`throttle_base_secs` × 2^(n−1), capped at
`throttle_max_secs`). A successful login clears both counters; so does a
15-minute gap between failures. Counters are in-memory (a restart clears
them). `/enroll` gets a flat cap: 10 attempts per IP per 10 minutes.

## Misc

| Route | |
|-------|--|
| `GET /api/v1/ui/settings` / `PUT` | UI preferences (server-side) |
| `GET /api/v1/settings/notify` / `PUT` | notification channels + min_level (admin, hot-reloaded) |
| `GET /api/v1/settings/watch` / `PUT` | agent-watch thresholds (admin) |
| `GET /api/v1/ws` | WebSocket: live agent status + alerts |
| `GET /api/v1/openapi.json` / `GET /api/v1/docs` | spec + Swagger UI |