# Vulnerability Feeds

Three sources feed the CVE story. All ingestion is idempotent and
restart-safe; bookkeeping lives in `feed_meta`.

## Sources

**Debian Security Tracker (debsecan)** — the matching authority. The
`refresh-feeds` ingestion pulls the curated debsecan release feed
(`tracker/debsecan/release/1/<suite>`, zlib or plain) plus the binary
Packages index, stored in `debsecan_vulns` (85k+ rows on a trixie fleet).
Suites come from `stored_suites(&conn)`; CLI default is `trixie`.

Matching is a **faithful port of debsecan 0.4.20.1** (`rate_system` +
`Vulnerability::is_vulnerable`), using the in-house `dpkgver` comparison
engine. Per hit you get a status:

| Status | Meaning |
|--------|---------|
| `open` | installed version below the fixed version, no fix known yet |
| `undetermined` | feed carries no usable fixed version |
| `fixed` | a fix exists (and the installed version is below it) |

Determinism rule: a malformed/empty installed version is **skipped and
counted, never guessed**.

**NVD** — CVSS scores + severities. Two ingestion paths:
- the *modified* feed (`nvdcve-2.0-modified.json.gz`) on every refresh —
  recently changed CVEs only;
- `backfill-nvd` — one-off per-year fetch (2002..now) so historical CVEs
  gain scores; already-done years are recorded in `feed_meta`
  (`nvd_backfill_<year>`) and skipped unless `--force`.

Severity used for stats comes from `nvd_cve.severity`, **not** debsecan
urgency — urgency is sparse (~92% of hits carry none).

**CISA KEV** — the exploited-in-the-wild catalog (`kev_cve`, ~1.9k
entries), flagging hits that are known-exploited.

## Refresh automation

`[feeds] refresh_hours = 12` runs the same code path as the CLI every
12 hours (timer; first tick after a restart skips if stored feeds are
fresher than the interval). The UI's **refresh feeds** button (admin) and
`POST /api/v1/cves/refresh` trigger it on demand — the button is a manual
override, useful after a feed error (last-good rows are kept until the
next tick) or right after changing the NVD API key. A shared
`feed_refreshing` flag makes timer + button mutually exclusive (409 on
collision). After every refresh the per-agent CVE match cache is cleared,
so fresh scores/KEV flags reach the fleet views immediately.

Offline variants: `--debsecan-file`, `--nvd-file`, `--kev-file`,
`--no-nvd`, `--no-kev`, `--suite` (repeatable), URL overrides.

## Fleet views & the active-only series

- `GET /api/v1/cves/fleet` — per-CVE rollup (agents affected, packages,
  severity, KEV flag). `?active=1` filters to hits with no fix yet.
- `GET /api/v1/cves/fleet_hits` — per-CVE **per-host** hit details
  (`hits`: agent_id, hostname, package, installed version, status), so a
  CVE affecting two hosts on two packages shows four real pairs, not a
  cross product.
- `GET /api/v1/stats/vulns` — daily per-agent snapshot series
  (`vuln_stats`: total + `active_*` columns), the dashboard chart.
- `GET /api/v1/agents/{id}/cves` — one agent's CVE list.

**Active-only** = status `open` or `undetermined` (anything not `fixed`):
hits where no fix exists yet, i.e. genuinely exposed right now. The
`active_*` columns were added after the snapshot timer shipped, so older
buckets carry NULLs — `backfill-vuln-stats` recomputes stored day buckets
against the *current* feed (re-runnable; skips filled rows unless
`--force`).

## CLI

    # offline matching without an agent
    sentinel-server cves --dpkg-status /var/lib/dpkg/status

    # per-agent (uses its latest inventory event)
    sentinel-server cves --agent-id <uuid>

    # backfill old snapshot buckets
    sentinel-server backfill-vuln-stats [--force]

Note: the CLI and the API agree because both build installed-package
lists through the same `inventory_packages()` helper (which honors the
`source`/`source_version` fields the API path carries).