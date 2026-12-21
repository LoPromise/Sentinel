# Auto-Patching

Scheduled `apt` upgrades per host, managed from the UI.

## Model

- **Config** (`GET/PUT /api/v1/patch/config`) — schedule + options,
  stored server-side (settings table, not server.toml).
- **Per-host toggle** (`GET /api/v1/patch/hosts`,
  `PUT /api/v1/patch/hosts/{agent_id}`) — which agents participate; the
  agent-side gate is `auto_patch = true` in `sentinel-agent.toml`.
- **Runs** (`GET /api/v1/patch/runs`, `POST /api/v1/patch/run`) — history
  and on-demand triggers; each run reports back as a `PatchReport` frame
  (`patch_runs` table).

## Flow

The server's patch scheduler picks due hosts, pushes the command over the
agent port, the agent runs the upgrade (`sh -c`/apt), and reports
stdout/exit status. Runs are visible in the UI per host and fleet-wide.

The patch view in the UI shows per-host status plus the run history;
config changes are admin-only.