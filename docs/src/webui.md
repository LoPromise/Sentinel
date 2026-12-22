# Web UI

A dependency-free embedded SPA: hand-rolled JS (~1200 lines, no
framework, no bundler), inline-SVG charts, served by the server itself
(`/`, `/app.js`, `/style.css`, `/favicon.svg` — public paths, data calls
behind the session cookie).

## Pages

| Route | Page |
|-------|------|
| `#/` | **Dashboard** — fleet cards (agents online, alerts, vuln glance incl. active hits), recent alerts, vuln trend chart |
| `#/alerts` | **Alerts** — filterable table (free text over description/agent/host, rule, level range, ack/suppressed), host column with agent_id tooltip, detail drawer with ack/suppress/clear-state |
| `#/agents` | **Agents** — fleet list with version column (drift badge) and per-row delete |
| `#/agent/{id}` | **Agent detail** — events, inventory, per-agent CVEs |
| `#/vulns` | **Vulns** — severity cards, 6-series trend chart (total/critical/high/medium/low/active), fleet CVE table with per-host hit details, active-only toggle, refresh-feeds button (admin) |
| `#/rules` | **Rules** — loaded decoders + rules |
| `#/sca` | **Policies/SCA** — per (host, policy) score rows |
| `#/sca/{id}` | **SCA detail** — one agent's check results (host heading) |
| `#/ar` | **Active Response** — push form + request log |
| `#/users` | **Users** — user management (admin) |
| `#/settings` | **Settings** — patch config, agent watch + notification channels (admin, hot-reloaded), UI preferences (server-side via `/api/v1/ui/settings`), feed status |

## Conventions

- Tables are sortable (`sortableTable`/`mountTable`); severity badges via
  a shared `sevNum()` map.
- Host cells show `hostname` with the raw agent_id as `title` tooltip
  (fleet_hits/SCA detail drawers also show the short id).
- Agent tables carry a **version** column: the build version each agent
  reported on its last Hello. It differs from the server's version → ⚠
  drift badge (the "who's still on the old binary" signal after an
  upgrade); `—` = an agent that never reported one (pre-version-reporting
  builds). Drift also fires an `agent` alert through the normal fanout.
- Live updates via `GET /api/v1/ws` (agent status + alerts).
- Page sections are non-fatal: `Promise.all` + per-section `.catch` so one
  failing endpoint doesn't blank the page.
- Charts are inline SVG — no chart library anywhere.
- The 503 no-feeds case (fresh install, feeds not yet ingested) is caught
  on the Vulns page.