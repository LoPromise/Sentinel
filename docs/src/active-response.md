# Active Response

Server-pushed commands to live agent sessions — the "block this IP /
kill this process" button, with the agent keeping the final say.

## Flow

1. **Trigger** — UI (Active Response page, or from an alert) or
   `POST /api/v1/active_response` `{agent_id, script, args, alert_id?}`.
   The server **audits the request first**, even if delivery later fails.
2. **Delivery** — the command rides the agent's live mTLS session as an
   `ArCommand`. No live session ⇒ the request is logged as failed/undelivered.
3. **Agent gate** — the agent checks:
   - `allow_active_response = true` (off by default),
   - the script against `ar_allowlist_path` (exact allowlist),
   - the `ar_max_per_hour` rate cap (default 10).
4. **Execution** — the script runs via `sh -c`; exit code + output are
   reported back and written to the local `ar_audit_path`.
5. **Audit** — the server records the request/response in
   `active_response_log` (`ActiveResponseAudit` on both ends).

## Endpoints

| Route | |
|-------|--|
| `POST /api/v1/active_response` | push a command (admin) |
| `GET /api/v1/active_response/log` | request log (time, agent, script, args, status, exit, reason) |

## UI

The **Active Response** page has the push form (agent, script, args) and
the request log table. The server audits every request; the agent's
allowlist decides what actually runs — a denied command still shows up in
the log with its reason.