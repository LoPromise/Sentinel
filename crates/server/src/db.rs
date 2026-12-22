//! SQLite storage: schema, batched writer task, query helpers.
//!
//! Single-writer design: one task owns all writes (batched in transactions,
//! flushed every ~200ms or 512 rows). Readers (API) share the same connection
//! behind a mutex; WAL mode keeps reads non-blocking against writes.
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS agents (
    agent_id         TEXT PRIMARY KEY,
    hostname         TEXT NOT NULL,
    enrolled_ms      INTEGER NOT NULL,
    last_seen_ms     INTEGER,
    last_rss_kb      INTEGER,
    protocol_version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS revoked_certs (
    agent_id       TEXT PRIMARY KEY,
    revoked_at_ms  INTEGER NOT NULL,
    reason         TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY,
    agent_id TEXT NOT NULL,
    kind     TEXT NOT NULL,
    ts_ms    INTEGER NOT NULL,
    payload  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent_id, ts_ms DESC);
CREATE TABLE IF NOT EXISTS enrollment_keys (
    key            TEXT PRIMARY KEY,
    uses_remaining INTEGER NOT NULL,
    created_ms     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    rule_id     INTEGER NOT NULL,
    level       INTEGER NOT NULL,
    grp         TEXT NOT NULL,
    description TEXT NOT NULL,
    mitre       TEXT NOT NULL DEFAULT '[]',
    dedup_key   TEXT NOT NULL,
    payload     TEXT NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL,
    acked_ms      INTEGER,
    acked_by      TEXT NOT NULL DEFAULT '',
    suppressed_ms INTEGER,
    suppress_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen_ms DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key);
CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id, last_seen_ms DESC);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    payload, content='events', content_rowid='id', tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, payload) VALUES (new.id, new.payload);
END;
CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, payload) VALUES ('delete', old.id, old.payload);
END;
CREATE TABLE IF NOT EXISTS feed_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nvd_cve (
    cve_id       TEXT PRIMARY KEY,
    score        REAL,
    severity     TEXT NOT NULL DEFAULT '',
    vector       TEXT NOT NULL DEFAULT '',
    published_ms INTEGER NOT NULL DEFAULT 0,
    modified_ms  INTEGER NOT NULL DEFAULT 0,
    description  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS kev_cve (
    cve_id      TEXT PRIMARY KEY,
    vendor      TEXT NOT NULL DEFAULT '',
    product     TEXT NOT NULL DEFAULT '',
    name        TEXT NOT NULL DEFAULT '',
    added_ms    INTEGER NOT NULL DEFAULT 0,
    ransomware  INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS patch_runs (
    request_id      TEXT PRIMARY KEY,
    agent_id        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'requested',
    requested_ms    INTEGER NOT NULL DEFAULT 0,
    finished_ms     INTEGER NOT NULL DEFAULT 0,
    exit_code       INTEGER,
    upgraded        INTEGER,
    newly_installed INTEGER,
    removed         INTEGER,
    not_upgraded    INTEGER,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    output_tail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_patch_runs_agent ON patch_runs(agent_id, requested_ms DESC);
-- Per-host auto-patch schedule (auto-patch generalization): NULL columns
-- inherit the global schedule; a row only carries the overrides.
CREATE TABLE IF NOT EXISTS agent_patch (
    agent_id       TEXT PRIMARY KEY,
    enabled        INTEGER,
    interval_hours INTEGER
);
CREATE TABLE IF NOT EXISTS vuln_stats (
    day_ms   INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    hits     INTEGER NOT NULL DEFAULT 0,
    critical INTEGER NOT NULL DEFAULT 0,
    high     INTEGER NOT NULL DEFAULT 0,
    medium   INTEGER NOT NULL DEFAULT 0,
    low      INTEGER NOT NULL DEFAULT 0,
    kev      INTEGER NOT NULL DEFAULT 0,
    -- Active-only series (post-M10): hits the debsecan feed carries no fix
    -- version for yet (status open/undetermined). NULL on rows written
    -- before these columns existed — `backfill-vuln-stats` fills them in.
    active_hits     INTEGER,
    active_critical INTEGER,
    active_high     INTEGER,
    active_medium   INTEGER,
    active_low      INTEGER,
    PRIMARY KEY (day_ms, agent_id)
);
CREATE TABLE IF NOT EXISTS debsecan_vulns (
    suite            TEXT NOT NULL,
    pkg              TEXT NOT NULL,
    cve              TEXT NOT NULL,
    is_binary        INTEGER NOT NULL DEFAULT 0,
    urgency          TEXT NOT NULL DEFAULT '',
    remote           TEXT NOT NULL DEFAULT '',
    fix_available    INTEGER NOT NULL DEFAULT 0,
    unstable_version TEXT NOT NULL DEFAULT '',
    other_versions   TEXT NOT NULL DEFAULT '',
    description      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (suite, pkg, cve)
);
CREATE INDEX IF NOT EXISTS idx_debsecan_pkg ON debsecan_vulns(pkg, suite);
CREATE TABLE IF NOT EXISTS malware_scans (
    id          INTEGER PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    scan_id     TEXT NOT NULL,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL DEFAULT 0,
    sha256      TEXT NOT NULL DEFAULT '',
    verdict     TEXT NOT NULL,
    hits        TEXT NOT NULL DEFAULT '[]',
    ts_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_malware_ts ON malware_scans(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_malware_verdict ON malware_scans(verdict);
CREATE TABLE IF NOT EXISTS anomaly_state (
    agent_id   TEXT NOT NULL,
    stream     TEXT NOT NULL,
    key        TEXT NOT NULL DEFAULT '',
    data       TEXT NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (agent_id, stream, key)
);
CREATE TABLE IF NOT EXISTS sca_results (
    agent_id  TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    check_id  TEXT NOT NULL,
    passed    INTEGER NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    output    TEXT NOT NULL DEFAULT '',
    error     TEXT,
    ts_ms     INTEGER NOT NULL,
    PRIMARY KEY (agent_id, policy_id, check_id)
);
CREATE INDEX IF NOT EXISTS idx_sca_agent ON sca_results(agent_id, policy_id);
-- M4 active response (§4.8): audit trail. One row per REQUEST (inserted
-- by the API when the command is sent); the agent's execution report
-- completes it (status/exit_code/output/reason).
CREATE TABLE IF NOT EXISTS active_response_log (
    request_id   TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    script       TEXT NOT NULL,
    args         TEXT NOT NULL DEFAULT '[]',
    alert_id     INTEGER,
    status       TEXT NOT NULL DEFAULT 'requested',
    argv         TEXT NOT NULL DEFAULT '',
    exit_code    INTEGER,
    output       TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    ts_ms        INTEGER NOT NULL,
    completed_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ar_agent ON active_response_log(agent_id, ts_ms DESC);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_ms);
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer',
    created_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_watch (
    agent_id   TEXT PRIMARY KEY,
    offline_ms INTEGER NOT NULL
);
";

/// One queued event row (payload already serialized to JSON text).
#[derive(Debug, Clone)]
pub struct StoredRow {
    pub kind: String,
    pub ts_ms: i64,
    pub payload: String,
}

/// One alert candidate on its way to the writer (dedup happens in the flush).
#[derive(Debug, Clone)]
pub struct AlertIn {
    pub agent_id: String,
    pub rule_id: u32,
    pub level: u8,
    pub group: String,
    pub description: String,
    /// JSON array of MITRE technique ids.
    pub mitre: String,
    pub dedup_key: String,
    pub payload: String,
    pub ts_ms: i64,
    pub window_ms: i64,
}

/// One FRESH (non-deduped) alert handed to the M5-3 notifier. The writer
/// builds it at INSERT time; delivery is best-effort — the notifier queue is
/// bounded and drops on overflow, so notifications are never load-bearing
/// and the writer can never block on them.
#[derive(Debug, Clone, Serialize)]
pub struct AlertNotice {
    pub agent_id: String,
    pub rule_id: u32,
    pub level: u8,
    pub group: String,
    pub description: String,
    /// JSON array of MITRE technique ids.
    pub mitre: String,
    /// Occurrence count at first notification (always 1 for fresh alerts).
    pub count: u32,
    pub ts_ms: i64,
}

/// Messages from the agent port / API into the writer task.
pub enum DbWrite {
    Events {
        agent_id: String,
        rows: Vec<StoredRow>,
    },
    Heartbeat {
        agent_id: String,
        ts_ms: u64,
        rss_kb: Option<u64>,
    },
    /// M15: the agent reported its build version on Hello — store it for
    /// fleet version awareness (drift flagging).
    AgentVersion {
        agent_id: String,
        version: String,
    },
    Alerts {
        alerts: Vec<AlertIn>,
    },
    /// Record of one completed server-side malware scan (M3).
    MalwareScan(MalwareScanIn),
    /// Persisted anomaly-detection state (M4): rate-stream baselines,
    /// per-agent documents, package snapshots. Upserted by (agent,stream,key).
    AnomalyPersist {
        rows: Vec<AnomalyRow>,
    },
    /// SCA check results (M4): latest result per (agent, policy, check).
    ScaUpsert {
        rows: Vec<ScaResultRow>,
    },
    /// Auto-patch (post-M10): the agent's apt report arrived — complete the
    /// `patch_runs` row. (The request row is inserted by the API/timer.)
    PatchComplete {
        request_id: String,
        status: String,
        exit_code: Option<i64>,
        upgraded: Option<i64>,
        newly_installed: Option<i64>,
        removed: Option<i64>,
        not_upgraded: Option<i64>,
        reboot_required: bool,
        output_tail: String,
        finished_ms: i64,
    },
    /// M4 (§4.8): the agent's execution report arrived — complete the row.
    /// (The request row itself is inserted directly by the API handler.)
    ArComplete {
        request_id: String,
        status: String,
        exit_code: Option<i64>,
        output: String,
        reason: String,
        completed_ms: i64,
        /// JSON array of the argv the agent actually ran (empty on rejection).
        argv: String,
    },
    /// M6 (§4.6): delete time-series rows older than the per-table cutoffs,
    /// then hand `vacuum_pages` free pages back to the OS.
    RetentionSweep {
        cutoffs: RetentionCutoffs,
        vacuum_pages: u64,
    },
    /// M6 (§4.6): `PRAGMA wal_checkpoint(TRUNCATE)` to bound the WAL.
    WalCheckpoint,
}

/// Per-table age cutoffs for [`retention_sweep`] (epoch millis; rows with a
/// timestamp strictly below are deleted).
#[derive(Debug, Clone, Copy)]
pub struct RetentionCutoffs {
    pub events_ms: i64,
    pub alerts_ms: i64,
    pub malware_scans_ms: i64,
    pub active_response_log_ms: i64,
    pub patch_runs_ms: i64,
    pub vuln_stats_ms: i64,
}

/// Rows deleted by one retention sweep.
#[derive(Debug, Clone, Copy, Default)]
pub struct RetentionStats {
    pub events: u64,
    pub alerts: u64,
    pub malware_scans: u64,
    pub active_response_log: u64,
    pub patch_runs: u64,
    pub vuln_stats: u64,
}

impl RetentionStats {
    pub fn total(&self) -> u64 {
        self.events
            + self.alerts
            + self.malware_scans
            + self.active_response_log
            + self.patch_runs
            + self.vuln_stats
    }
}

/// Delete time-series rows older than the per-table cutoffs. The FTS5 shadow
/// table stays in sync via the `events_ad` trigger. Space reclamation: each
/// `PRAGMA incremental_vacuum` call frees ~one page on current SQLite builds
/// regardless of its argument, so we loop until the freelist is drained or
/// `max_pages` is reached — the remainder is picked up by the next sweep.
/// `auto_vacuum=INCREMENTAL` is guaranteed by [`open`].
pub fn retention_sweep(
    conn: &Connection,
    cutoffs: &RetentionCutoffs,
    max_pages: u64,
) -> Result<RetentionStats> {
    let s = RetentionStats {
        events: conn.execute(
            "DELETE FROM events WHERE ts_ms < ?1",
            params![cutoffs.events_ms],
        )? as u64,
        alerts: conn.execute(
            "DELETE FROM alerts WHERE last_seen_ms < ?1",
            params![cutoffs.alerts_ms],
        )? as u64,
        malware_scans: conn.execute(
            "DELETE FROM malware_scans WHERE ts_ms < ?1",
            params![cutoffs.malware_scans_ms],
        )? as u64,
        active_response_log: conn.execute(
            "DELETE FROM active_response_log WHERE ts_ms < ?1",
            params![cutoffs.active_response_log_ms],
        )? as u64,
        patch_runs: conn.execute(
            "DELETE FROM patch_runs WHERE requested_ms < ?1",
            params![cutoffs.patch_runs_ms],
        )? as u64,
        vuln_stats: conn.execute(
            "DELETE FROM vuln_stats WHERE day_ms < ?1",
            params![cutoffs.vuln_stats_ms],
        )? as u64,
    };
    let mut reclaimed = 0u64;
    while reclaimed < max_pages {
        let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        if free <= 0 {
            break;
        }
        conn.execute_batch("PRAGMA incremental_vacuum")?;
        reclaimed += 1;
    }
    Ok(s)
}

/// Keep the WAL bounded under bursty writes (PLAN §4.6).
pub fn wal_checkpoint(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

/// One SCA check result on its way to the writer (M4).
#[derive(Debug, Clone)]
pub struct ScaResultRow {
    pub agent_id: String,
    pub policy_id: String,
    pub check_id: String,
    pub passed: bool,
    pub exit_code: i32,
    pub output: String,
    pub error: Option<String>,
    pub ts_ms: i64,
}

/// One row of the `anomaly_state` table (M4).
#[derive(Debug, Clone)]
pub struct AnomalyRow {
    pub agent_id: String,
    /// "rate" | "doc" | "inventory"
    pub stream: String,
    /// Stream key (rate: source path/kind; doc: ""; inventory: "packages").
    pub key: String,
    /// Serialized JSON payload.
    pub data: String,
    pub updated_ms: i64,
}

/// One finished malware scan on its way to the writer.
#[derive(Debug, Clone)]
pub struct MalwareScanIn {
    pub agent_id: String,
    pub scan_id: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// "clean" | "hit" | "error"
    pub verdict: String,
    /// JSON array of [`crate::scanner::ScanHit`].
    pub hits: String,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentRow {
    pub agent_id: String,
    pub hostname: String,
    pub enrolled_ms: i64,
    pub last_seen_ms: Option<i64>,
    pub last_rss_kb: Option<i64>,
    pub os_id: String,
    pub os_like: String,
    pub os_version: String,
    pub os_name: String,
    /// M15: build version reported on the last Hello (NULL = never reported).
    pub agent_version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventRow {
    pub kind: String,
    pub ts_ms: i64,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub agents: i64,
    pub events: i64,
    pub alerts: i64,
    pub enrollment_keys: i64,
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        fs_create_dir_all(parent)?;
    }
    let conn =
        Connection::open(path).with_context(|| format!("opening sqlite db {}", path.display()))?;
    // auto_vacuum MUST be set before journal_mode: on a fresh database the
    // WAL pragma makes the file "non-empty" and a later auto_vacuum pragma
    // silently no-ops (verified on SQLite 3.53). Legacy databases (created
    // before this ordering, or by older releases) keep auto_vacuum=0; convert
    // them once via pragma + VACUUM so incremental_vacuum can reclaim space.
    conn.execute_batch(
        "PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;",
    )?;
    let av: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if av != 2 {
        tracing::info!("db has auto_vacuum={av}; converting to INCREMENTAL (one-time VACUUM)");
        if let Err(e) = conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; VACUUM;") {
            tracing::warn!("auto_vacuum conversion failed (retention reclamation degraded): {e}");
        }
    }
    conn.execute_batch(SCHEMA)?;
    // M5-2 migration: ack/suppress columns on alerts landed after the first
    // releases shipped. CREATE TABLE IF NOT EXISTS never touches existing
    // tables, so converge old databases with a guarded ALTER.
    let has_ack: bool = conn
        .prepare("SELECT acked_ms FROM alerts LIMIT 0")
        .map(|_| true)
        .unwrap_or(false);
    if !has_ack {
        conn.execute_batch(
            "ALTER TABLE alerts ADD COLUMN acked_ms INTEGER;
             ALTER TABLE alerts ADD COLUMN acked_by TEXT NOT NULL DEFAULT '';
             ALTER TABLE alerts ADD COLUMN suppressed_ms INTEGER;
             ALTER TABLE alerts ADD COLUMN suppress_reason TEXT NOT NULL DEFAULT '';",
        )?;
    }
    // Auto-patch generalization: the agents row tracks the OS identifiers
    // (flattened /etc/os-release keys from the inventory payload) so the
    // host list can show the OS and pick the package manager.
    let has_os: bool = conn
        .prepare("SELECT os_id FROM agents LIMIT 0")
        .map(|_| true)
        .unwrap_or(false);
    if !has_os {
        conn.execute_batch(
            "ALTER TABLE agents ADD COLUMN os_id TEXT NOT NULL DEFAULT '';
             ALTER TABLE agents ADD COLUMN os_like TEXT NOT NULL DEFAULT '';
             ALTER TABLE agents ADD COLUMN os_version TEXT NOT NULL DEFAULT '';
             ALTER TABLE agents ADD COLUMN os_name TEXT NOT NULL DEFAULT '';",
        )?;
    }
    // M15 fleet version awareness: agents report their build version on
    // Hello. NULL = never reported (pre-M15 agents never do).
    let has_agent_version: bool = conn
        .prepare("SELECT agent_version FROM agents LIMIT 0")
        .map(|_| true)
        .unwrap_or(false);
    if !has_agent_version {
        conn.execute_batch("ALTER TABLE agents ADD COLUMN agent_version TEXT;")?;
    }
    // Active-vulnerability series (post-M10): the vulns chart switched to
    // active-only counts (hits with no fix version in the feed yet). Old
    // databases keep NULL active columns — `backfill-vuln-stats` fills them.
    let has_active: bool = conn
        .prepare("SELECT active_hits FROM vuln_stats LIMIT 0")
        .map(|_| true)
        .unwrap_or(false);
    if !has_active {
        conn.execute_batch(
            "ALTER TABLE vuln_stats ADD COLUMN active_hits INTEGER;
             ALTER TABLE vuln_stats ADD COLUMN active_critical INTEGER;
             ALTER TABLE vuln_stats ADD COLUMN active_high INTEGER;
             ALTER TABLE vuln_stats ADD COLUMN active_medium INTEGER;
             ALTER TABLE vuln_stats ADD COLUMN active_low INTEGER;",
        )?;
    }
    Ok(conn)
}

fn fs_create_dir_all(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p).with_context(|| format!("creating {}", p.display()))?;
    Ok(())
}

/// Spawn the batched writer task. It flushes on interval or when the batch
/// reaches `BATCH_ROWS`, and does a final flush when the channel closes.
/// `notify` (M5-3) receives every freshly-inserted alert; None disables it.
pub fn spawn_writer(
    conn: Arc<Mutex<Connection>>,
    mut rx: mpsc::Receiver<DbWrite>,
    notify: Option<std::sync::mpsc::SyncSender<AlertNotice>>,
) -> tokio::task::JoinHandle<()> {
    const BATCH_ROWS: usize = 512;
    tokio::spawn(async move {
        let mut buf: Vec<DbWrite> = Vec::new();
        let mut rows_pending = 0usize;
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Some(m) => {
                            // M6 (§4.6): the checkpoint must run OUTSIDE the
                            // flush transaction — PRAGMA wal_checkpoint(TRUNCATE)
                            // inside an open write transaction fails with
                            // SQLITE_LOCKED ("database table is locked"), so it
                            // bypasses the buffer entirely (soak finding, day 1:
                            // the WARN fired every 300 s; the WAL only stayed
                            // bounded via SQLite's own auto-checkpoint).
                            if matches!(m, DbWrite::WalCheckpoint) {
                                match conn.lock() {
                                    Ok(g) => {
                                        if let Err(e) = wal_checkpoint(&g) {
                                            warn!("wal checkpoint failed: {e}");
                                        }
                                    }
                                    Err(e) => warn!("db lock poisoned (checkpoint): {e}"),
                                }
                                continue;
                            }
                            rows_pending += match &m {
                                DbWrite::Events { rows, .. } => rows.len(),
                                DbWrite::Heartbeat { .. } => 1,
                                DbWrite::AgentVersion { .. } => 1,
                                DbWrite::Alerts { alerts } => alerts.len(),
                                DbWrite::MalwareScan(_) => 1,
                                DbWrite::AnomalyPersist { rows } => rows.len(),
                                DbWrite::ScaUpsert { rows } => rows.len(),
                                DbWrite::ArComplete { .. } => 1,
                                DbWrite::PatchComplete { .. } => 1,
                                DbWrite::RetentionSweep { .. } | DbWrite::WalCheckpoint => 0,
                            };
                            buf.push(m);
                            if rows_pending >= BATCH_ROWS {
                                flush(&conn, &mut buf, &mut rows_pending, &notify);
                            }
                        }
                        None => break,
                    }
                }
                _ = tick.tick() => {
                    flush(&conn, &mut buf, &mut rows_pending, &notify);
                }
            }
        }
        flush(&conn, &mut buf, &mut rows_pending, &notify);
        debug!("db writer exited");
    })
}

fn flush(
    conn: &Arc<Mutex<Connection>>,
    buf: &mut Vec<DbWrite>,
    rows_pending: &mut usize,
    notify: &Option<std::sync::mpsc::SyncSender<AlertNotice>>,
) {
    if buf.is_empty() {
        return;
    }
    let mut guard = match conn.lock() {
        Ok(g) => g,
        Err(e) => {
            // Poison only means "some task panicked while holding the lock" —
            // the Connection itself is fine. Clear + recover and keep writing
            // instead of dropping every buffered alert.
            warn!("db lock poisoned: {e}; recovering (into_inner)");
            conn.clear_poison();
            e.into_inner()
        }
    };
    let tx = match guard.transaction() {
        Ok(t) => t,
        Err(e) => {
            warn!("db transaction begin failed: {e}");
            buf.clear();
            *rows_pending = 0;
            return;
        }
    };
    for msg in buf.drain(..) {
        match msg {
            DbWrite::Events { agent_id, rows } => {
                for r in rows {
                    if let Err(e) = tx.execute(
                        "INSERT INTO events(agent_id, kind, ts_ms, payload) VALUES (?1,?2,?3,?4)",
                        params![agent_id, r.kind, r.ts_ms, r.payload],
                    ) {
                        warn!("insert event failed: {e}");
                    }
                }
            }
            DbWrite::Heartbeat { agent_id, ts_ms, rss_kb } => {
                if let Err(e) = tx.execute(
                    "UPDATE agents SET last_seen_ms=?2, last_rss_kb=?3 WHERE agent_id=?1",
                    params![agent_id, ts_ms as i64, rss_kb.map(|v| v as i64)],
                ) {
                    warn!("heartbeat update failed: {e}");
                }
            }
            DbWrite::AgentVersion { agent_id, version } => {
                if let Err(e) = tx.execute(
                    "UPDATE agents SET agent_version=?2 WHERE agent_id=?1",
                    params![agent_id, version],
                ) {
                    warn!("agent_version update failed: {e}");
                }
            }
            DbWrite::Alerts { alerts } => {
                for a in alerts {
                    // Upsert by dedup_key inside the collapse window: either
                    // bump the existing alert or insert a fresh one.
                    let res = tx.execute(
                        "UPDATE alerts SET count = count + 1, last_seen_ms = ?2
                         WHERE dedup_key = ?1 AND last_seen_ms >= ?3",
                        params![a.dedup_key, a.ts_ms, a.ts_ms - a.window_ms],
                    );
                    match res {
                        Ok(0) => {
                            if let Err(e) = tx.execute(
                                "INSERT INTO alerts(agent_id, rule_id, level, grp, description,
                                 mitre, dedup_key, payload, count, first_seen_ms, last_seen_ms)
                                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,1,?9,?9)",
                                params![
                                    a.agent_id,
                                    a.rule_id as i64,
                                    a.level as i64,
                                    a.group,
                                    a.description,
                                    a.mitre,
                                    a.dedup_key,
                                    a.payload,
                                    a.ts_ms,
                                ],
                            ) {
                                warn!("insert alert failed: {e}");
                            } else if let Some(ntx) = notify {
                                // M5-3: fresh alert — hand it to the notifier.
                                // Bounded try_send: drops on overflow/full, never
                                // blocks the writer.
                                let _ = ntx.try_send(AlertNotice {
                                    agent_id: a.agent_id.clone(),
                                    rule_id: a.rule_id,
                                    level: a.level,
                                    group: a.group.clone(),
                                    description: a.description.clone(),
                                    mitre: a.mitre.clone(),
                                    count: 1,
                                    ts_ms: a.ts_ms,
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(e) => warn!("alert upsert failed: {e}"),
                    }
                }
            }
            DbWrite::MalwareScan(s) => {
                if let Err(e) = tx.execute(
                    "INSERT INTO malware_scans(agent_id, scan_id, path, size, sha256, verdict, hits, ts_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        s.agent_id,
                        s.scan_id,
                        s.path,
                        s.size as i64,
                        s.sha256,
                        s.verdict,
                        s.hits,
                        s.ts_ms,
                    ],
                ) {
                    warn!("insert malware scan failed: {e}");
                }
            }
            DbWrite::AnomalyPersist { rows } => {
                for r in rows {
                    if let Err(e) = tx.execute(
                        "INSERT INTO anomaly_state(agent_id, stream, key, data, updated_ms)
                         VALUES (?1,?2,?3,?4,?5)
                         ON CONFLICT(agent_id, stream, key)
                         DO UPDATE SET data=excluded.data, updated_ms=excluded.updated_ms",
                        params![r.agent_id, r.stream, r.key, r.data, r.updated_ms],
                    ) {
                        warn!("anomaly_state upsert failed: {e}");
                    }
                }
            }
            DbWrite::ScaUpsert { rows } => {
                for r in rows {
                    if let Err(e) = tx.execute(
                        "INSERT INTO sca_results(agent_id, policy_id, check_id, passed,
                                                 exit_code, output, error, ts_ms)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                         ON CONFLICT(agent_id, policy_id, check_id)
                         DO UPDATE SET passed=excluded.passed, exit_code=excluded.exit_code,
                                       output=excluded.output, error=excluded.error,
                                       ts_ms=excluded.ts_ms",
                        params![
                            r.agent_id,
                            r.policy_id,
                            r.check_id,
                            r.passed as i64,
                            r.exit_code,
                            r.output,
                            r.error,
                            r.ts_ms,
                        ],
                    ) {
                        warn!("sca_results upsert failed: {e}");
                    }
                }
            }
            DbWrite::PatchComplete { request_id, status, exit_code, upgraded, newly_installed, removed, not_upgraded, reboot_required, output_tail, finished_ms } => {
                if let Err(e) = tx.execute(
                    "UPDATE patch_runs
                     SET status=?2, exit_code=?3, upgraded=?4, newly_installed=?5,
                         removed=?6, not_upgraded=?7, reboot_required=?8, output_tail=?9,
                         finished_ms=?10
                     WHERE request_id=?1",
                    params![request_id, status, exit_code, upgraded, newly_installed,
                             removed, not_upgraded, reboot_required as i64, output_tail, finished_ms],
                ) {
                    warn!("patch_runs complete failed: {e}");
                }
            }
            DbWrite::ArComplete { request_id, status, exit_code, output, reason, completed_ms, argv } => {
                if let Err(e) = tx.execute(
                    "UPDATE active_response_log
                     SET status=?2, exit_code=?3, output=?4, reason=?5, completed_ms=?6, argv=?7
                     WHERE request_id=?1",
                    params![request_id, status, exit_code, output, reason, completed_ms, argv],
                ) {
                    warn!("active_response_log complete failed: {e}");
                }
            }
            DbWrite::RetentionSweep { cutoffs, vacuum_pages } => {
                match retention_sweep(&tx, &cutoffs, vacuum_pages) {
                    Ok(s) if s.total() > 0 => info!(
                        "retention sweep: deleted {} rows (events={} alerts={} scans={} ar={} patches={} vulnstats={})",
                        s.total(), s.events, s.alerts, s.malware_scans, s.active_response_log,
                        s.patch_runs, s.vuln_stats
                    ),
                    Ok(_) => {}
                    Err(e) => warn!("retention sweep failed: {e}"),
                }
            }
            DbWrite::WalCheckpoint => {
                if let Err(e) = wal_checkpoint(&tx) {
                    warn!("wal checkpoint failed: {e}");
                }
            }
        }
    }
    *rows_pending = 0;
    if let Err(e) = tx.commit() {
        warn!("db commit failed: {e}");
    }
}

// ---------- synchronous helpers used by the API / CLI ----------

pub fn insert_enrollment_key(conn: &Connection, key: &str, uses: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO enrollment_keys(key, uses_remaining, created_ms) VALUES (?1,?2,?3)",
        params![key, uses, now_ms() as i64],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrollmentKeyRow {
    pub key: String,
    pub uses_remaining: i64,
    pub created_ms: i64,
}

/// All enrollment keys, newest first (M5-2 UI + CLI `list-keys`).
pub fn list_enrollment_keys(conn: &Connection) -> Result<Vec<EnrollmentKeyRow>> {
    let mut stmt = conn.prepare(
        "SELECT key, uses_remaining, created_ms FROM enrollment_keys ORDER BY created_ms DESC, key",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(EnrollmentKeyRow {
                key: r.get(0)?,
                uses_remaining: r.get(1)?,
                created_ms: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Revoke (delete) an enrollment key. Returns false if it did not exist.
pub fn revoke_enrollment_key(conn: &Connection, key: &str) -> Result<bool> {
    let changed = conn.execute("DELETE FROM enrollment_keys WHERE key = ?1", params![key])?;
    Ok(changed > 0)
}

/// Atomically consume one use of `key` and register the agent. Returns Ok(false)
/// if the key is unknown/exhausted; Err on db failure (transaction rolled back).
pub fn consume_key_and_insert_agent(
    conn: &mut Connection,
    key: &str,
    agent_id: &str,
    hostname: &str,
) -> Result<bool> {
    let tx = conn.transaction()?;
    let changed = tx.execute(
        "UPDATE enrollment_keys SET uses_remaining = uses_remaining - 1
         WHERE key = ?1 AND uses_remaining > 0",
        params![key],
    )?;
    if changed == 0 {
        tx.rollback()?;
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO agents(agent_id, hostname, enrolled_ms, protocol_version)
         VALUES (?1,?2,?3,?4)",
        params![
            agent_id,
            hostname,
            now_ms() as i64,
            sentinel_common::PROTOCOL_VERSION as i64
        ],
    )?;
    // M11: a fresh enrollment un-revokes the id — enrolling is the deliberate
    // "I trust this agent again" decision (the old cert/key pair is replaced
    // anyway; the revocation entry would otherwise block the new identity).
    tx.execute(
        "DELETE FROM revoked_certs WHERE agent_id = ?1",
        params![agent_id],
    )?;
    tx.commit()?;
    Ok(true)
}

pub fn agent_exists(conn: &Connection, agent_id: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM agents WHERE agent_id=?1",
        params![agent_id],
        |_| Ok(true),
    )
    .unwrap_or(false)
}

pub fn list_agents(conn: &Connection) -> Result<Vec<AgentRow>> {
    let mut stmt = conn.prepare(
        "SELECT agent_id, hostname, enrolled_ms, last_seen_ms, last_rss_kb,
                os_id, os_like, os_version, os_name, agent_version
         FROM agents ORDER BY last_seen_ms DESC NULLS LAST, agent_id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AgentRow {
                agent_id: r.get(0)?,
                hostname: r.get(1)?,
                enrolled_ms: r.get(2)?,
                last_seen_ms: r.get(3)?,
                last_rss_kb: r.get(4)?,
                os_id: r.get(5)?,
                os_like: r.get(6)?,
                os_version: r.get(7)?,
                os_name: r.get(8)?,
                agent_version: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Store the OS identifiers parsed from an inventory payload (the agent
/// flattens /etc/os-release into the payload root). Called from the
/// agent-port ingest path and from the startup backfill.
pub fn set_agent_os(
    conn: &Connection,
    agent_id: &str,
    os_id: &str,
    os_like: &str,
    os_version: &str,
    os_name: &str,
) -> Result<()> {
    conn.execute(
        "UPDATE agents SET os_id = ?2, os_like = ?3, os_version = ?4, os_name = ?5
         WHERE agent_id = ?1",
        params![agent_id, os_id, os_like, os_version, os_name],
    )?;
    Ok(())
}

/// One-shot startup backfill: agents whose os_id is still empty get the
/// identifiers from their newest inventory event, so the auto-patch host
/// list is complete before the next inventory arrives. Returns the count
/// of agents updated.
pub fn backfill_agent_os(conn: &Connection) -> usize {
    let agents = match list_agents(conn) {
        Ok(a) => a,
        Err(_) => return 0,
    };
    let mut n = 0;
    for a in agents {
        if !a.os_id.is_empty() {
            continue;
        }
        let inv = match latest_inventory(conn, &a.agent_id) {
            Ok(Some(v)) => v,
            _ => continue,
        };
        if let serde_json::Value::Object(map) = &inv {
            let s = |k: &str| {
                map.get(k)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let id = s("id");
            if id.is_empty() {
                continue;
            }
            let name = {
                let pretty = s("pretty_name");
                if pretty.is_empty() {
                    s("name")
                } else {
                    pretty
                }
            };
            if set_agent_os(
                conn,
                &a.agent_id,
                &id,
                &s("id_like"),
                &s("version_id"),
                &name,
            )
            .is_ok()
            {
                n += 1;
            }
        }
    }
    n
}

/// Host-list row for the auto-patch page: agent + OS + per-host schedule
/// override + latest patch run.
#[derive(Debug, Clone, Serialize)]
pub struct PatchHostRow {
    pub agent_id: String,
    pub hostname: String,
    pub last_seen_ms: Option<i64>,
    pub os_id: String,
    pub os_like: String,
    pub os_version: String,
    pub os_name: String,
    /// Per-host override; None = inherit the global schedule.
    pub sched_enabled: Option<bool>,
    pub sched_interval_hours: Option<u32>,
    pub last_requested_ms: Option<i64>,
    pub last_status: Option<String>,
    pub last_finished_ms: Option<i64>,
}

pub fn list_patch_hosts(conn: &Connection) -> Result<Vec<PatchHostRow>> {
    let mut stmt = conn.prepare(
        "SELECT a.agent_id, a.hostname, a.last_seen_ms,
                a.os_id, a.os_like, a.os_version, a.os_name,
                p.enabled, p.interval_hours,
                (SELECT requested_ms FROM patch_runs r
                  WHERE r.agent_id = a.agent_id
                  ORDER BY requested_ms DESC, rowid DESC LIMIT 1),
                (SELECT status FROM patch_runs r
                  WHERE r.agent_id = a.agent_id
                  ORDER BY requested_ms DESC, rowid DESC LIMIT 1),
                (SELECT finished_ms FROM patch_runs r
                  WHERE r.agent_id = a.agent_id
                  ORDER BY requested_ms DESC, rowid DESC LIMIT 1)
         FROM agents a
         LEFT JOIN agent_patch p ON p.agent_id = a.agent_id
         ORDER BY a.hostname, a.agent_id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(PatchHostRow {
                agent_id: r.get(0)?,
                hostname: r.get(1)?,
                last_seen_ms: r.get(2)?,
                os_id: r.get(3)?,
                os_like: r.get(4)?,
                os_version: r.get(5)?,
                os_name: r.get(6)?,
                sched_enabled: r.get::<_, Option<i32>>(7)?.map(|v| v != 0),
                sched_interval_hours: r.get::<_, Option<i32>>(8)?.map(|v| v as u32),
                last_requested_ms: r.get(9)?,
                last_status: r.get(10)?,
                last_finished_ms: r.get(11)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Upsert a per-host schedule override (NULL = inherit the global value).
pub fn set_agent_patch_schedule(
    conn: &Connection,
    agent_id: &str,
    enabled: Option<bool>,
    interval_hours: Option<u32>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO agent_patch(agent_id, enabled, interval_hours)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(agent_id) DO UPDATE
           SET enabled = excluded.enabled, interval_hours = excluded.interval_hours",
        params![
            agent_id,
            enabled.map(|b| b as i32),
            interval_hours.map(|h| h as i32)
        ],
    )?;
    Ok(())
}

pub fn recent_events(conn: &Connection, agent_id: &str, limit: i64) -> Result<Vec<EventRow>> {
    let mut stmt = conn.prepare(
        "SELECT kind, ts_ms, payload FROM events
         WHERE agent_id=?1 ORDER BY ts_ms DESC, id DESC LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![agent_id, limit], |r| {
            let payload: String = r.get(2)?;
            Ok(EventRow {
                kind: r.get(0)?,
                ts_ms: r.get(1)?,
                payload: serde_json::from_str(&payload)
                    .unwrap_or(serde_json::Value::String(payload)),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetEventRow {
    pub agent_id: String,
    pub kind: String,
    pub ts_ms: i64,
    pub payload: serde_json::Value,
}

/// Newest events across the whole fleet (M5-2 dashboard ticker).
pub fn recent_events_fleet(conn: &Connection, limit: i64) -> Result<Vec<FleetEventRow>> {
    let mut stmt = conn.prepare(
        "SELECT agent_id, kind, ts_ms, payload FROM events
         ORDER BY ts_ms DESC, id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            let payload: String = r.get(3)?;
            Ok(FleetEventRow {
                agent_id: r.get(0)?,
                kind: r.get(1)?,
                ts_ms: r.get(2)?,
                payload: serde_json::from_str(&payload)
                    .unwrap_or(serde_json::Value::String(payload)),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn stats(conn: &Connection) -> Result<Stats> {
    let agents: i64 = conn.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
    let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    let alerts: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
    let keys: i64 = conn.query_row(
        "SELECT COUNT(*) FROM enrollment_keys WHERE uses_remaining > 0",
        [],
        |r| r.get(0),
    )?;
    Ok(Stats {
        agents,
        events,
        alerts,
        enrollment_keys: keys,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRow {
    pub id: i64,
    pub agent_id: String,
    pub rule_id: i64,
    pub level: i64,
    pub group: String,
    pub description: String,
    pub mitre: Vec<String>,
    pub payload: serde_json::Value,
    pub count: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub acked_ms: Option<i64>,
    pub acked_by: String,
    pub suppressed_ms: Option<i64>,
    pub suppress_reason: String,
    /// Hostname of the alerting agent (JOIN agents; falls back to agent_id
    /// when the agent row is gone).
    pub hostname: String,
}

/// Server-side filters for the alerts list (M5-2 web UI). All optional;
/// None means "no constraint".
#[derive(Debug, Default)]
pub struct AlertFilter {
    pub agent: Option<String>,
    pub rule_id: Option<i64>,
    pub level_min: Option<i64>,
    pub level_max: Option<i64>,
    pub since_ms: Option<i64>,
    /// Some(true): acknowledged only; Some(false): unacknowledged only.
    pub acked: Option<bool>,
    /// Some(true): suppressed only; Some(false): not suppressed.
    pub suppressed: Option<bool>,
    /// Substring match (LIKE) on description or agent_id.
    pub q: Option<String>,
}

pub fn list_alerts_filtered(
    conn: &Connection,
    f: &AlertFilter,
    limit: i64,
) -> Result<Vec<AlertRow>> {
    let q_pattern =
        f.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{s}%"));
    let mut stmt = conn.prepare(
        "SELECT al.id, al.agent_id, al.rule_id, al.level, al.grp, al.description, al.mitre, al.payload,
                al.count, al.first_seen_ms, al.last_seen_ms, al.acked_ms, al.acked_by, al.suppressed_ms, al.suppress_reason,
                COALESCE(ag.hostname, al.agent_id) AS hostname
         FROM alerts al LEFT JOIN agents ag ON ag.agent_id = al.agent_id
         WHERE (?1 IS NULL OR al.agent_id = ?1)
           AND (?2 IS NULL OR al.rule_id = ?2)
           AND (?3 IS NULL OR al.level >= ?3)
           AND (?4 IS NULL OR al.level <= ?4)
           AND (?5 IS NULL OR al.last_seen_ms >= ?5)
           AND (?6 IS NULL OR (al.acked_ms IS NOT NULL) = ?6)
           AND (?7 IS NULL OR (al.suppressed_ms IS NOT NULL) = ?7)
           AND (?8 IS NULL OR al.description LIKE ?8 OR al.agent_id LIKE ?8 OR ag.hostname LIKE ?8)
         ORDER BY al.last_seen_ms DESC, al.id DESC LIMIT ?9",
    )?;
    let rows = stmt
        .query_map(
            params![
                f.agent.as_deref(),
                f.rule_id,
                f.level_min,
                f.level_max,
                f.since_ms,
                f.acked,
                f.suppressed,
                q_pattern,
                limit,
            ],
            |r| {
                let mitre: String = r.get(6)?;
                let payload: String = r.get(7)?;
                Ok(AlertRow {
                    id: r.get(0)?,
                    agent_id: r.get(1)?,
                    rule_id: r.get(2)?,
                    level: r.get(3)?,
                    group: r.get(4)?,
                    description: r.get(5)?,
                    mitre: serde_json::from_str(&mitre).unwrap_or_default(),
                    payload: serde_json::from_str(&payload)
                        .unwrap_or(serde_json::Value::String(payload)),
                    count: r.get(8)?,
                    first_seen_ms: r.get(9)?,
                    last_seen_ms: r.get(10)?,
                    acked_ms: r.get(11)?,
                    acked_by: r.get(12)?,
                    suppressed_ms: r.get(13)?,
                    suppress_reason: r.get(14)?,
                    hostname: r.get(15)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Mark an alert acknowledged by `username`. Returns false if no such alert.
pub fn ack_alert(conn: &Connection, id: i64, username: &str, ts_ms: i64) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE alerts SET acked_ms = ?2, acked_by = ?3 WHERE id = ?1",
        params![id, ts_ms, username],
    )?;
    Ok(changed > 0)
}

/// Suppress an alert (muted in the UI) with a reason. Returns false if none.
pub fn suppress_alert(conn: &Connection, id: i64, reason: &str, ts_ms: i64) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE alerts SET suppressed_ms = ?2, suppress_reason = ?3 WHERE id = ?1",
        params![id, ts_ms, reason],
    )?;
    Ok(changed > 0)
}

/// Clear ack/suppress state on an alert. Returns false if none.
pub fn clear_alert_state(conn: &Connection, id: i64) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE alerts SET acked_ms = NULL, acked_by = '', suppressed_ms = NULL, \
         suppress_reason = '' WHERE id = ?1",
        params![id],
    )?;
    Ok(changed > 0)
}

#[derive(Debug, Clone, Serialize)]
pub struct MalwareScanRow {
    pub id: i64,
    pub agent_id: String,
    pub scan_id: String,
    pub path: String,
    pub size: i64,
    pub sha256: String,
    pub verdict: String,
    pub hits: serde_json::Value,
    pub ts_ms: i64,
}

/// Recent malware scans (newest first), for the API / UI.
pub fn list_malware_scans(conn: &Connection, limit: i64) -> Result<Vec<MalwareScanRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, agent_id, scan_id, path, size, sha256, verdict, hits, ts_ms
         FROM malware_scans ORDER BY ts_ms DESC, id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            let hits: String = r.get(7)?;
            Ok(MalwareScanRow {
                id: r.get(0)?,
                agent_id: r.get(1)?,
                scan_id: r.get(2)?,
                path: r.get(3)?,
                size: r.get(4)?,
                sha256: r.get(5)?,
                verdict: r.get(6)?,
                hits: serde_json::from_str(&hits).unwrap_or(serde_json::Value::Array(vec![])),
                ts_ms: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub id: i64,
    pub agent_id: String,
    pub kind: String,
    pub ts_ms: i64,
    pub payload: serde_json::Value,
}

/// Full-text search over event payloads (FTS5, unicode61 tokenizer).
/// The query is tokenized and each token quoted, so only plain words work —
/// no FTS syntax is passed through from user input.
pub fn search_events(
    conn: &Connection,
    query: &str,
    agent_id: Option<&str>,
    limit: i64,
) -> Result<Vec<SearchHit>> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| format!("\"{}\"", t.replace('"', "")))
        .collect();
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let match_expr = tokens.join(" AND ");
    let sql = if agent_id.is_some() {
        "SELECT e.id, e.agent_id, e.kind, e.ts_ms, e.payload
         FROM events_fts f JOIN events e ON e.id = f.rowid
         WHERE events_fts MATCH ?1 AND e.agent_id = ?2
         ORDER BY e.ts_ms DESC LIMIT ?3"
    } else {
        "SELECT e.id, e.agent_id, e.kind, e.ts_ms, e.payload
         FROM events_fts f JOIN events e ON e.id = f.rowid
         WHERE events_fts MATCH ?1
         ORDER BY e.ts_ms DESC LIMIT ?2"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = if let Some(aid) = agent_id {
        stmt.query_map(params![match_expr, aid, limit], map_hit)?
    } else {
        stmt.query_map(params![match_expr, limit], map_hit)?
    };
    let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn map_hit(r: &rusqlite::Row<'_>) -> rusqlite::Result<SearchHit> {
    let payload: String = r.get(4)?;
    Ok(SearchHit {
        id: r.get(0)?,
        agent_id: r.get(1)?,
        kind: r.get(2)?,
        ts_ms: r.get(3)?,
        payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::String(payload)),
    })
}

/// Latest inventory snapshot for an agent (packages/ports/processes live in
/// the payload; we return the newest one only).
pub fn latest_inventory(conn: &Connection, agent_id: &str) -> Result<Option<serde_json::Value>> {
    let res = conn.query_row(
        "SELECT payload FROM events WHERE agent_id = ?1 AND kind = 'inventory'
         ORDER BY ts_ms DESC, id DESC LIMIT 1",
        params![agent_id],
        |r| {
            let s: String = r.get(0)?;
            Ok(s)
        },
    );
    match res {
        Ok(s) => Ok(Some(
            serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s)),
        )),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Like [`latest_inventory`], but also returns the event's ts_ms so callers
/// can cache match results and invalidate when the inventory changes.
pub fn latest_inventory_with_ts(
    conn: &Connection,
    agent_id: &str,
) -> Result<Option<(i64, serde_json::Value)>> {
    let res = conn.query_row(
        "SELECT ts_ms, payload FROM events WHERE agent_id = ?1 AND kind = 'inventory'
         ORDER BY ts_ms DESC, id DESC LIMIT 1",
        params![agent_id],
        |r| {
            let s: String = r.get(1)?;
            Ok((
                r.get::<_, i64>(0)?,
                serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s)),
            ))
        },
    );
    match res {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Latest inventory for an agent whose event is at or before `ts_ms` — the
/// state the agent was in when a vuln_stats day bucket was recorded
/// (backfill-vuln-stats). Newest event wins.
pub fn latest_inventory_before(
    conn: &Connection,
    agent_id: &str,
    ts_ms: i64,
) -> Result<Option<serde_json::Value>> {
    let res = conn.query_row(
        "SELECT payload FROM events WHERE agent_id = ?1 AND kind = 'inventory' AND ts_ms <= ?2
         ORDER BY ts_ms DESC, id DESC LIMIT 1",
        params![agent_id, ts_ms],
        |r| {
            let s: String = r.get(0)?;
            Ok(s)
        },
    );
    match res {
        Ok(s) => Ok(Some(
            serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s)),
        )),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// M5 auth: sessions (PLAN.md §4.9). Tokens are opaque random strings; only
// their sha256 hex is stored, so a DB leak does not hand out sessions.
// ---------------------------------------------------------------------------

/// Create a session row. `token_hash` must be the sha256-hex of the token.
pub fn create_session(
    conn: &Connection,
    token_hash: &str,
    username: &str,
    now: u64,
    ttl_secs: u64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO sessions (token_hash, username, created_ms, expires_ms)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            token_hash,
            username,
            now as i64,
            (now + ttl_secs.saturating_mul(1000)) as i64
        ],
    )?;
    Ok(())
}

/// Look up a session; `Ok(Some((username, created_ms)))` when valid.
/// Expired rows are pruned as a side effect (cheap: indexed).
pub fn session_lookup(
    conn: &Connection,
    token_hash: &str,
    now: u64,
) -> Result<Option<(String, i64)>> {
    conn.execute(
        "DELETE FROM sessions WHERE expires_ms <= ?1",
        rusqlite::params![now as i64],
    )?;
    let row = conn
        .query_row(
            "SELECT username, created_ms FROM sessions
             WHERE token_hash = ?1 AND expires_ms > ?2",
            rusqlite::params![token_hash, now as i64],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .ok();
    Ok(row)
}

/// Delete one session (logout).
pub fn revoke_session(conn: &Connection, token_hash: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        rusqlite::params![token_hash],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// M8: users. Bootstrap lives in the [auth] config (admin/viewer hashes);
// the first server start seeds them into this table, after which the DB is
// canonical — user creation, password changes and deletes all go through
// here. Login falls back to the config hashes for usernames the DB doesn't
// know (e.g. after a DB wipe), so a wiped DB never locks anyone out.
// ---------------------------------------------------------------------------

/// One row of the `users` table.
#[derive(Debug, Clone)]
pub struct UserRow {
    pub username: String,
    pub role: String,
    pub created_ms: i64,
}

/// Seed the users table from the [auth] config — only when the table is
/// empty (first start). Returns the number of users inserted.
pub fn seed_users_from_config(
    conn: &Connection,
    admin_hash: Option<&str>,
    viewer_hash: Option<&str>,
    now: u64,
) -> Result<usize> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if count > 0 {
        return Ok(0);
    }
    let mut n = 0usize;
    if let Some(h) = admin_hash {
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_ms)
             VALUES ('admin', ?1, 'admin', ?2)",
            rusqlite::params![h, now as i64],
        )?;
        n += 1;
    }
    if let Some(h) = viewer_hash {
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_ms)
             VALUES ('viewer', ?1, 'viewer', ?2)",
            rusqlite::params![h, now as i64],
        )?;
        n += 1;
    }
    Ok(n)
}

/// `(password_hash, role)` for one user.
pub fn user_lookup(conn: &Connection, username: &str) -> Result<Option<(String, String)>> {
    let row = conn
        .query_row(
            "SELECT password_hash, role FROM users WHERE username = ?1",
            rusqlite::params![username],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .ok();
    Ok(row)
}

/// Role for one user; `None` when unknown (callers fall back to the config).
pub fn user_role(conn: &Connection, username: &str) -> Result<Option<String>> {
    Ok(user_lookup(conn, username)?.map(|(_, role)| role))
}

/// All users, ordered by username.
pub fn list_users(conn: &Connection) -> Result<Vec<UserRow>> {
    let mut stmt =
        conn.prepare("SELECT username, role, created_ms FROM users ORDER BY username")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(UserRow {
                username: r.get(0)?,
                role: r.get(1)?,
                created_ms: r.get(2)?,
            })
        })?
        .filter_map(Result::ok)
        .collect();
    Ok(rows)
}

/// Insert a user (duplicate username is a SQL error — callers check first
/// for a clean 409).
pub fn insert_user(
    conn: &Connection,
    username: &str,
    password_hash: &str,
    role: &str,
    now: u64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_ms)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![username, password_hash, role, now as i64],
    )?;
    Ok(())
}

/// Set one user's password hash; `Ok(true)` when the user exists.
pub fn set_user_password(conn: &Connection, username: &str, password_hash: &str) -> Result<bool> {
    let n = conn.execute(
        "UPDATE users SET password_hash = ?2 WHERE username = ?1",
        rusqlite::params![username, password_hash],
    )?;
    Ok(n == 1)
}

/// Delete one user; `Ok(true)` when the row existed.
pub fn delete_user(conn: &Connection, username: &str) -> Result<bool> {
    let n = conn.execute(
        "DELETE FROM users WHERE username = ?1",
        rusqlite::params![username],
    )?;
    Ok(n == 1)
}

/// How many users hold the admin role (last-admin guard).
pub fn admin_count(conn: &Connection) -> Result<i64> {
    Ok(
        conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'admin'", [], |r| {
            r.get(0)
        })?,
    )
}

/// Per-table row counts removed by [`delete_agent`].
#[derive(Debug, Clone, Copy, Serialize, Default)]
pub struct AgentDeleteCounts {
    pub events: usize,
    pub alerts: usize,
    pub sca_results: usize,
    pub malware_scans: usize,
    pub anomaly_state: usize,
    pub active_response_log: usize,
    pub patch_runs: usize,
    pub vuln_stats: usize,
    pub agent_watch: usize,
    pub agent_row: bool,
}

impl AgentDeleteCounts {
    /// Rows removed from the data tables (the `agents` row itself excluded).
    pub fn total(&self) -> usize {
        self.events
            + self.alerts
            + self.sca_results
            + self.malware_scans
            + self.anomaly_state
            + self.active_response_log
            + self.patch_runs
            + self.vuln_stats
            + self.agent_watch
    }
}

/// Delete an agent and every row stored for it: events (the FTS5 shadow rows
/// follow automatically via the AFTER DELETE trigger on `events`), alerts,
/// SCA results, malware scans, anomaly state, the AR log, patch runs and
/// vuln stats. Orphan data — an `agents` row already gone but events left
/// behind by an out-of-band delete — is swept too, so ghosts visible in the
/// UI can be cleaned through the API. Returns per-table counts; the caller
/// maps "no row and nothing deleted" to 404.
pub fn delete_agent(conn: &Connection, agent_id: &str) -> Result<AgentDeleteCounts> {
    let del = |sql: &str| -> Result<usize> { Ok(conn.execute(sql, params![agent_id])?) };
    let counts = AgentDeleteCounts {
        events: del("DELETE FROM events WHERE agent_id = ?1")?,
        alerts: del("DELETE FROM alerts WHERE agent_id = ?1")?,
        sca_results: del("DELETE FROM sca_results WHERE agent_id = ?1")?,
        malware_scans: del("DELETE FROM malware_scans WHERE agent_id = ?1")?,
        anomaly_state: del("DELETE FROM anomaly_state WHERE agent_id = ?1")?,
        active_response_log: del("DELETE FROM active_response_log WHERE agent_id = ?1")?,
        patch_runs: del("DELETE FROM patch_runs WHERE agent_id = ?1")?,
        vuln_stats: del("DELETE FROM vuln_stats WHERE agent_id = ?1")?,
        agent_watch: del("DELETE FROM agent_watch WHERE agent_id = ?1")?,
        agent_row: conn.execute("DELETE FROM agents WHERE agent_id = ?1", params![agent_id])? == 1,
    };
    // M11: delete also revokes — the cert stays cryptographically valid until
    // its lease ends, so record the revocation (checked at Hello and at cert
    // renewal). Idempotent; a later re-enrollment of the same id lifts it.
    conn.execute(
        "INSERT INTO revoked_certs(agent_id, revoked_at_ms, reason) VALUES (?1, ?2, 'deleted')
         ON CONFLICT(agent_id) DO UPDATE SET revoked_at_ms = excluded.revoked_at_ms",
        params![agent_id, now_ms() as i64],
    )?;
    Ok(counts)
}

/// M11: revoke an agent's client cert (compromise response that keeps the
/// data). Checked at Hello and at cert renewal; takes effect on the agent's
/// next connect. A fresh enrollment of the same agent_id lifts it.
pub fn revoke_agent(conn: &Connection, agent_id: &str, reason: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO revoked_certs(agent_id, revoked_at_ms, reason) VALUES (?1, ?2, ?3)
         ON CONFLICT(agent_id) DO UPDATE SET revoked_at_ms = excluded.revoked_at_ms,
                                               reason = excluded.reason",
        params![agent_id, now_ms() as i64, reason],
    )?;
    Ok(())
}

/// M11: is the agent's cert revoked? (Hello + cert renewal gate.)
pub fn is_revoked(conn: &Connection, agent_id: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM revoked_certs WHERE agent_id = ?1",
        params![agent_id],
        |_| Ok(true),
    )
    .unwrap_or(false)
}

/// Read one `anomaly_state` row's JSON payload (M4).
pub fn get_anomaly_row(
    conn: &Connection,
    agent_id: &str,
    stream: &str,
    key: &str,
) -> Result<Option<String>> {
    let res = conn.query_row(
        "SELECT data FROM anomaly_state WHERE agent_id = ?1 AND stream = ?2 AND key = ?3",
        params![agent_id, stream, key],
        |r| r.get::<_, String>(0),
    );
    match res {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Load all persisted anomaly state (M4 warm restart).
pub fn load_anomaly_rows(conn: &Connection) -> Result<Vec<AnomalyRow>> {
    let mut stmt =
        conn.prepare("SELECT agent_id, stream, key, data, updated_ms FROM anomaly_state")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AnomalyRow {
                agent_id: r.get(0)?,
                stream: r.get(1)?,
                key: r.get(2)?,
                data: r.get(3)?,
                updated_ms: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaSummary {
    pub agent_id: String,
    pub policy_id: String,
    pub checks: i64,
    pub passed: i64,
    pub last_ts_ms: i64,
    /// Hostname of the agent (JOIN agents; falls back to agent_id when the
    /// agent row is gone).
    pub hostname: String,
}

/// Per (agent, policy) rollup of the latest SCA results (M4).
pub fn sca_summary(conn: &Connection) -> Result<Vec<ScaSummary>> {
    let mut stmt = conn.prepare(
        "SELECT s.agent_id, s.policy_id, COUNT(*), COALESCE(SUM(s.passed), 0), MAX(s.ts_ms),
                COALESCE(MAX(ag.hostname), s.agent_id)
         FROM sca_results s LEFT JOIN agents ag ON ag.agent_id = s.agent_id
         GROUP BY s.agent_id, s.policy_id
         ORDER BY s.agent_id, s.policy_id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ScaSummary {
                agent_id: r.get(0)?,
                policy_id: r.get(1)?,
                checks: r.get(2)?,
                passed: r.get(3)?,
                last_ts_ms: r.get(4)?,
                hostname: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaDetailRow {
    pub policy_id: String,
    pub check_id: String,
    pub passed: bool,
    pub exit_code: i64,
    pub output: String,
    pub error: Option<String>,
    pub ts_ms: i64,
}

/// Latest per-check SCA results for one agent (M4).
pub fn sca_details(conn: &Connection, agent_id: &str) -> Result<Vec<ScaDetailRow>> {
    let mut stmt = conn.prepare(
        "SELECT policy_id, check_id, passed, exit_code, output, error, ts_ms
         FROM sca_results WHERE agent_id = ?1
         ORDER BY policy_id, check_id",
    )?;
    let rows = stmt
        .query_map(params![agent_id], |r| {
            Ok(ScaDetailRow {
                policy_id: r.get(0)?,
                check_id: r.get(1)?,
                passed: r.get::<_, i64>(2)? != 0,
                exit_code: r.get(3)?,
                output: r.get(4)?,
                error: r.get(5)?,
                ts_ms: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveResponseLogRow {
    pub request_id: String,
    pub agent_id: String,
    pub script: String,
    pub args: String,
    pub alert_id: Option<i64>,
    /// requested | executed | rejected | timeout | error | no_agent
    pub status: String,
    pub argv: String,
    pub exit_code: Option<i64>,
    pub output: String,
    pub reason: String,
    pub ts_ms: i64,
    pub completed_ms: Option<i64>,
}

/// Active-response audit trail (§4.8), newest first. Optionally filtered
/// to one agent.
pub fn ar_log(
    conn: &Connection,
    agent_id: Option<&str>,
    limit: i64,
) -> Result<Vec<ActiveResponseLogRow>> {
    let mut stmt = conn.prepare(
        "SELECT request_id, agent_id, script, args, alert_id, status, argv,
                exit_code, output, reason, ts_ms, completed_ms
         FROM active_response_log
         WHERE (?1 IS NULL OR agent_id = ?1)
         ORDER BY ts_ms DESC LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![agent_id, limit], |r| {
            Ok(ActiveResponseLogRow {
                request_id: r.get(0)?,
                agent_id: r.get(1)?,
                script: r.get(2)?,
                args: r.get(3)?,
                alert_id: r.get(4)?,
                status: r.get(5)?,
                argv: r.get(6)?,
                exit_code: r.get(7)?,
                output: r.get(8)?,
                reason: r.get(9)?,
                ts_ms: r.get(10)?,
                completed_ms: r.get(11)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// M7 ops: snapshot a database file to `dest` as a compacted single file
/// (SQLite `VACUUM INTO`). Safe while the server runs: the source is
/// opened as a second connection (WAL readers don't block writers), and
/// the snapshot is transactionally consistent — WAL contents included,
/// no sidecar files. `dest` must not exist yet.
pub fn backup(src_db: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        bail!("backup destination already exists: {}", dest.display());
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let dest_str = dest
        .to_str()
        .context("backup destination is not valid UTF-8")?;
    let conn = open(src_db)?;
    conn.execute("VACUUM INTO ?1", params![dest_str])
        .with_context(|| format!("VACUUM INTO {}", dest.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Control-plane settings (auto-patch schedule + sweep/snapshot bookkeeping).
// ---------------------------------------------------------------------------

/// Read one settings value (None when unset).
pub fn get_setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .ok()
}

/// Write one settings value (insert or replace).
pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO settings(key, value) VALUES (?1, ?2)\
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// M13 agent watch: silent-agent sweep state + synthetic alert constructors.
// ---------------------------------------------------------------------------

/// One agent row the M13 sweep considers silent: a stale heartbeat, or
/// enrolled but never connected (`last_seen_ms` NULL). `watched` = an
/// `agent_watch` row exists, i.e. the offline alert already fired.
#[derive(Debug, Clone)]
pub struct SilentAgent {
    pub agent_id: String,
    pub last_seen_ms: Option<i64>,
    pub enrolled_ms: i64,
    pub watched: bool,
}

/// Agents whose last sign of life (heartbeat, else enrollment) is older than
/// `threshold_ms`, joined with their watch state.
pub fn agents_silent(conn: &Connection, threshold_ms: i64) -> Result<Vec<SilentAgent>> {
    let mut stmt = conn.prepare(
        "SELECT a.agent_id, a.last_seen_ms, a.enrolled_ms, (w.agent_id IS NOT NULL)
         FROM agents a LEFT JOIN agent_watch w ON w.agent_id = a.agent_id
         WHERE COALESCE(a.last_seen_ms, a.enrolled_ms) < ?1",
    )?;
    let rows = stmt.query_map(params![threshold_ms], |r| {
        Ok(SilentAgent {
            agent_id: r.get(0)?,
            last_seen_ms: r.get(1)?,
            enrolled_ms: r.get(2)?,
            watched: r.get(3)?,
        })
    })?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

/// Watched agents that are no longer silent (the heartbeat resumed between
/// sweeps, or the connect hook missed the recovery) — the sweep's safety net.
pub fn agents_recovered(conn: &Connection, threshold_ms: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT w.agent_id FROM agent_watch w
         JOIN agents a ON a.agent_id = w.agent_id
         WHERE COALESCE(a.last_seen_ms, a.enrolled_ms) >= ?1",
    )?;
    let rows = stmt.query_map(params![threshold_ms], |r| r.get::<_, String>(0))?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

/// Mark an agent offline-alerted. Returns true when the row is NEW (the
/// caller fires `agent_offline`); false when it was already watched.
pub fn watch_mark_offline(conn: &Connection, agent_id: &str, now_ms: i64) -> Result<bool> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO agent_watch(agent_id, offline_ms) VALUES (?1, ?2)",
        params![agent_id, now_ms],
    )?;
    Ok(n == 1)
}

/// Clear the watch state. Returns the removed row's `offline_ms` when a row
/// existed (the caller fires `agent_online` with the silence duration).
pub fn watch_clear(conn: &Connection, agent_id: &str) -> Result<Option<i64>> {
    let removed: Option<i64> = conn
        .query_row(
            "DELETE FROM agent_watch WHERE agent_id = ?1 RETURNING offline_ms",
            params![agent_id],
            |r| r.get(0),
        )
        .ok();
    Ok(removed)
}

/// Synthetic alert for one watched agent going silent (level 10, group
/// "agent", rule 0 — no rule fired; the sweep is the detector). `kind` is
/// "offline" (stale heartbeat) or "ghost" (enrolled, never connected).
pub fn watch_offline_alert(a: &SilentAgent, silent_secs: u64, ts_ms: i64) -> AlertIn {
    let ghost = a.last_seen_ms.is_none();
    let description = if ghost {
        "agent enrolled but never connected".to_string()
    } else {
        format!("agent offline — no heartbeat for {silent_secs}s")
    };
    AlertIn {
        agent_id: a.agent_id.clone(),
        rule_id: 0,
        level: 10,
        group: "agent".into(),
        description,
        mitre: "[]".into(),
        dedup_key: format!("agent_offline:{}", a.agent_id),
        payload: serde_json::json!({
            "kind": if ghost { "ghost" } else { "offline" },
            "last_seen_ms": a.last_seen_ms,
            "silent_secs": silent_secs,
        })
        .to_string(),
        ts_ms,
        window_ms: 86_400_000,
    }
}

/// Synthetic alert for recovery (level 3): the watch row's age is the silence
/// duration.
pub fn watch_online_alert(agent_id: &str, silent_secs: u64, ts_ms: i64) -> AlertIn {
    AlertIn {
        agent_id: agent_id.to_string(),
        rule_id: 0,
        level: 3,
        group: "agent".into(),
        description: format!("agent online — heartbeat resumed after {silent_secs}s offline"),
        mitre: "[]".into(),
        dedup_key: format!("agent_online:{agent_id}"),
        payload: serde_json::json!({ "silent_secs": silent_secs }).to_string(),
        ts_ms,
        window_ms: 86_400_000,
    }
}

/// M15: the agent reported a build version that differs from the server's
/// on Hello — the "which hosts are still on the old binary" signal after
/// an upgrade. Deduped per agent, 24 h window, through the same fanout as
/// the agent_offline/agent_online alerts.
pub fn version_drift_alert(agent_id: &str, reported: &str, server: &str, ts_ms: i64) -> AlertIn {
    AlertIn {
        agent_id: agent_id.to_string(),
        rule_id: 0,
        level: 5,
        group: "agent".into(),
        description: format!("agent version drift — reports {reported}, server is {server}"),
        mitre: "[]".into(),
        dedup_key: format!("agent_version_drift:{agent_id}"),
        payload: serde_json::json!({ "reported": reported, "server": server }).to_string(),
        ts_ms,
        window_ms: 86_400_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_version_stored_and_drift_alert_shape() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-dbtest-agentversion-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();
        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms) VALUES ('a1','h1',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE agents SET agent_version='0.1.0' WHERE agent_id='a1'",
            [],
        )
        .unwrap();
        let rows = list_agents(&conn).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].agent_version.as_deref(), Some("0.1.0"));
        let a = version_drift_alert("a1", "9.9.9", "0.1.0", 123);
        assert_eq!(a.dedup_key, "agent_version_drift:a1");
        assert_eq!(a.level, 5);
        assert_eq!(a.group, "agent");
        assert!(a.description.contains("9.9.9"));
        assert!(a.description.contains("0.1.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn users_seed_lookup_crud() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-dbtest-users-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();

        // seed from config: both users land with their roles
        assert_eq!(
            seed_users_from_config(&conn, Some("$argon2id$a"), Some("$argon2id$v"), 1000).unwrap(),
            2
        );
        assert_eq!(
            seed_users_from_config(&conn, Some("$argon2id$a"), Some("$argon2id$v"), 1000).unwrap(),
            0,
            "second seed is a no-op"
        );
        let (hash, role) = user_lookup(&conn, "admin").unwrap().unwrap();
        assert_eq!((hash.as_str(), role.as_str()), ("$argon2id$a", "admin"));
        assert_eq!(user_role(&conn, "viewer").unwrap().unwrap(), "viewer");
        assert!(user_role(&conn, "nobody").unwrap().is_none());

        // list + insert + password + delete
        let names: Vec<String> = list_users(&conn)
            .unwrap()
            .into_iter()
            .map(|u| u.username)
            .collect();
        assert_eq!(names, vec!["admin".to_string(), "viewer".to_string()]);
        insert_user(&conn, "heinrich", "$argon2id$h", "viewer", 2000).unwrap();
        assert_eq!(list_users(&conn).unwrap().len(), 3);
        assert!(set_user_password(&conn, "heinrich", "$argon2id$h2").unwrap());
        assert_eq!(
            user_lookup(&conn, "heinrich").unwrap().unwrap().0,
            "$argon2id$h2"
        );
        assert!(!set_user_password(&conn, "ghost", "$argon2id$x").unwrap());
        assert_eq!(admin_count(&conn).unwrap(), 1);
        assert!(delete_user(&conn, "heinrich").unwrap());
        assert!(!delete_user(&conn, "heinrich").unwrap());

        // seed with only an admin hash (viewer-less config)
        let dir2 = dir.join("two");
        std::fs::create_dir_all(&dir2).unwrap();
        let conn2 = open(&dir2.join("test.db")).unwrap();
        assert_eq!(
            seed_users_from_config(&conn2, Some("$argon2id$a"), None, 1000).unwrap(),
            1
        );
        assert!(user_lookup(&conn2, "viewer").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_vacuum_into_snapshot() {
        let dir = std::env::temp_dir().join(format!("sentinel-dbtest-bak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("sentinel.db");
        {
            let mut conn = open(&db_path).unwrap();
            for i in 0..201 {
                insert_enrollment_key(&mut conn, &format!("k{i}"), 1).unwrap();
            }
        }
        let dest = dir.join("backup.db");
        backup(&db_path, &dest).unwrap();
        let conn = open(&dest).unwrap();
        assert_eq!(list_enrollment_keys(&conn).unwrap().len(), 201);
        // second backup onto the same destination is refused
        assert!(backup(&db_path, &dest).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_and_key_flow() {
        let dir = std::env::temp_dir().join(format!("sentinel-dbtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&dir.join("test.db")).unwrap();
        insert_enrollment_key(&mut conn, "k1", 1).unwrap();
        assert!(consume_key_and_insert_agent(&mut conn, "k1", "agent-1", "host1").unwrap());
        // second use of a single-use key must fail
        assert!(!consume_key_and_insert_agent(&mut conn, "k1", "agent-2", "host2").unwrap());
        // unknown key fails
        assert!(!consume_key_and_insert_agent(&mut conn, "nope", "agent-3", "host3").unwrap());
        assert!(agent_exists(&conn, "agent-1"));
        assert!(!agent_exists(&conn, "agent-2"));
        let s = stats(&conn).unwrap();
        assert_eq!(s.agents, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_and_heartbeat_flow() {
        let dir = std::env::temp_dir().join(format!("sentinel-dbtest-ev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();
        // register an agent directly
        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms, protocol_version) VALUES ('a1','h1',1,1)",
            [],
        )
        .unwrap();
        {
            let rows = vec![
                StoredRow {
                    kind: "log".into(),
                    ts_ms: 100,
                    payload: r#"{"line":"x"}"#.into(),
                },
                StoredRow {
                    kind: "inventory".into(),
                    ts_ms: 101,
                    payload: "{}".into(),
                },
            ];
            // exercise the same INSERT path the writer uses
            for r in &rows {
                conn.execute(
                    "INSERT INTO events(agent_id, kind, ts_ms, payload) VALUES ('a1',?1,?2,?3)",
                    params![r.kind, r.ts_ms, r.payload],
                )
                .unwrap();
            }
        }
        let evs = recent_events(&conn, "a1", 10).unwrap();
        assert_eq!(evs.len(), 2);
        // newest first
        assert_eq!(evs[0].kind, "inventory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- M6: retention (§4.6) ----------

    #[test]
    fn retention_sweep_deletes_only_old_rows() {
        let dir = std::env::temp_dir().join(format!("sentinel-retention-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        {
            let conn = open(&db_path).unwrap();
            // Old rows (below cutoff) + new rows (above) in every swept table.
            conn.execute(
                "INSERT INTO events(agent_id, kind, payload, ts_ms) VALUES ('a1','auth','old line',1000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO events(agent_id, kind, payload, ts_ms) VALUES ('a1','auth','new line',5000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO alerts(agent_id, rule_id, level, grp, description, dedup_key, payload, first_seen_ms, last_seen_ms)
                 VALUES ('a1','6000',5,'test','old alert','k1','{}',1000,1000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO alerts(agent_id, rule_id, level, grp, description, dedup_key, payload, first_seen_ms, last_seen_ms)
                 VALUES ('a1','6000',5,'test','new alert','k2','{}',5000,5000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO malware_scans(agent_id, scan_id, path, size, sha256, verdict, hits, ts_ms)
                 VALUES ('a1','s1','/tmp/old',1,'h1','clean','',1000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO malware_scans(agent_id, scan_id, path, size, sha256, verdict, hits, ts_ms)
                 VALUES ('a1','s2','/tmp/new',1,'h2','clean','',5000)", [],
            ).unwrap();
            conn.execute(
                "INSERT INTO active_response_log(request_id, agent_id, script, args, status, ts_ms)
                 VALUES ('r1','a1','/bin/true','','pending',1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO active_response_log(request_id, agent_id, script, args, status, ts_ms)
                 VALUES ('r2','a1','/bin/true','','pending',5000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO patch_runs(request_id, agent_id, status, requested_ms)
                 VALUES ('p1','a1','ok',1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO patch_runs(request_id, agent_id, status, requested_ms)
                 VALUES ('p2','a1','ok',5000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vuln_stats(day_ms, agent_id, hits) VALUES (1000,'a1',5)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vuln_stats(day_ms, agent_id, hits) VALUES (5000,'a1',3)",
                [],
            )
            .unwrap();
            // State tables must never be swept.
            conn.execute(
                "INSERT INTO agents(agent_id, hostname, enrolled_ms, last_seen_ms) VALUES ('a1','host',1000,5000)", [],
            ).unwrap();

            let cutoffs = RetentionCutoffs {
                events_ms: 3000,
                alerts_ms: 3000,
                malware_scans_ms: 3000,
                active_response_log_ms: 3000,
                patch_runs_ms: 3000,
                vuln_stats_ms: 3000,
            };
            let stats = retention_sweep(&conn, &cutoffs, 0).unwrap();
            assert_eq!(stats.events, 1);
            assert_eq!(stats.alerts, 1);
            assert_eq!(stats.malware_scans, 1);
            assert_eq!(stats.active_response_log, 1);
            assert_eq!(stats.patch_runs, 1);
            assert_eq!(stats.vuln_stats, 1);
            assert_eq!(stats.total(), 6);

            // FTS shadow table stays in sync via the delete trigger.
            let fts_old: i64 = conn
                .query_row(
                    "SELECT count(*) FROM events_fts WHERE events_fts MATCH 'old'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let fts_new: i64 = conn
                .query_row(
                    "SELECT count(*) FROM events_fts WHERE events_fts MATCH 'new'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(fts_old, 0);
            assert_eq!(fts_new, 1);

            // Agents survive the sweep.
            let agents: i64 = conn
                .query_row("SELECT count(*) FROM agents", [], |r| r.get(0))
                .unwrap();
            assert_eq!(agents, 1);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_checkpoint_inside_transaction_is_locked() {
        // Why the writer task runs checkpoints OUTSIDE flush()'s transaction
        // (soak finding, 2026-12-11): PRAGMA wal_checkpoint(TRUNCATE) issued
        // while the same connection holds an open write transaction fails with
        // SQLITE_LOCKED ("database table is locked"). This is the guard — if a
        // future SQLite ever relaxes it, the writer-level bypass stays correct.
        let dir = std::env::temp_dir().join(format!("sentinel-ckpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();
        conn.execute(
            "INSERT INTO events(agent_id, kind, payload, ts_ms) VALUES ('a1','fuzz','x',1000)",
            [],
        )
        .unwrap();
        // Raw BEGIN (not conn.transaction()) so the checkpoint can run while
        // the write tx is open without a second borrow of `conn`.
        conn.execute_batch("BEGIN;").unwrap();
        conn.execute(
            "INSERT INTO events(agent_id, kind, payload, ts_ms) VALUES ('a1','fuzz','y',1001)",
            [],
        )
        .unwrap();
        let inside = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        conn.execute_batch("ROLLBACK;").unwrap();
        assert!(
            inside.is_err(),
            "TRUNCATE checkpoint inside an open write tx must fail (SQLITE_LOCKED): {inside:?}"
        );
        // ...and succeeds once the transaction is gone.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_sweep_reclaims_file_space() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-retention-space-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let before;
        {
            let conn = open(&db_path).unwrap();
            // auto_vacuum=INCREMENTAL must be live on this connection.
            let av: i64 = conn
                .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
                .unwrap();
            assert_eq!(av, 2, "open() must enable incremental auto_vacuum");
            conn.execute_batch("BEGIN").unwrap();
            for i in 0..20_000 {
                conn.execute(
                    "INSERT INTO events(agent_id, kind, payload, ts_ms) VALUES ('a1','fuzz',?1,1000)",
                    params![format!(
                        "retention-space line {} with some padding payload to make pages grow {:?}",
                        i, i
                    )],
                ).unwrap();
            }
            conn.execute_batch("COMMIT").unwrap();
            wal_checkpoint(&conn).unwrap(); // fold WAL into the main db file
            before = std::fs::metadata(&db_path).unwrap().len();

            let cutoffs = RetentionCutoffs {
                events_ms: i64::MAX,
                alerts_ms: i64::MAX,
                malware_scans_ms: i64::MAX,
                active_response_log_ms: i64::MAX,
                patch_runs_ms: i64::MAX,
                vuln_stats_ms: i64::MAX,
            };
            let stats = retention_sweep(&conn, &cutoffs, 1_000_000).unwrap();
            assert_eq!(stats.events, 20_000);
            // Freelist fully drained and the file actually shrank.
            let free: i64 = conn
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))
                .unwrap();
            assert_eq!(free, 0);
            wal_checkpoint(&conn).unwrap();
        }
        let after = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            after < before,
            "expected the db file to shrink after sweep+vacuum: {before} -> {after}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_agent_cascades_and_sweeps_orphans() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-dbtest-delagent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();

        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms, protocol_version) VALUES ('a1','host',1,1)",
            [],
        )
        .unwrap();
        for (i, kind) in ["auth", "auth"].iter().enumerate() {
            conn.execute(
                "INSERT INTO events(agent_id, kind, ts_ms, payload) VALUES (?1,?2,?3,?4)",
                params!["a1", kind, 1000 + i as i64, "{\"n\":1}"],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO sca_results(agent_id, policy_id, check_id, passed, ts_ms) VALUES ('a1','cis-lite','c1',1,1000)",
            [],
        )
        .unwrap();

        let counts = delete_agent(&conn, "a1").unwrap();
        assert!(counts.agent_row);
        assert_eq!(counts.events, 2);
        assert_eq!(counts.sca_results, 1);
        // FTS shadow rows followed the events delete.
        let fts: i64 = conn
            .query_row("SELECT COUNT(*) FROM events_fts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fts, 0, "fts shadow rows left behind");

        // Orphan sweep: data without an agents row still deletes.
        conn.execute(
            "INSERT INTO sca_results(agent_id, policy_id, check_id, passed, ts_ms) VALUES ('ghost','cis-lite','c1',0,1000)",
            [],
        )
        .unwrap();
        let ghost = delete_agent(&conn, "ghost").unwrap();
        assert!(!ghost.agent_row);
        assert_eq!(ghost.sca_results, 1);

        // Unknown agent: nothing matched.
        let none = delete_agent(&conn, "nobody").unwrap();
        assert!(!none.agent_row);
        assert_eq!(none.total(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M11: revocation lifecycle — revoke blocks at Hello/renewal, delete
    /// also revokes, and a fresh enrollment of the same id lifts it.
    #[test]
    fn revoke_lifecycle() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-dbtest-revoke-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&dir.join("test.db")).unwrap();

        // Enroll through the real path (key consumption + agent insert).
        insert_enrollment_key(&conn, "k1", 2).unwrap();
        assert!(consume_key_and_insert_agent(&mut conn, "k1", "a1", "host").unwrap());
        assert!(!is_revoked(&conn, "a1"));

        // Manual revoke → refused at Hello and at cert renewal.
        revoke_agent(&conn, "a1", "compromised").unwrap();
        assert!(is_revoked(&conn, "a1"));
        let reason: String = conn
            .query_row(
                "SELECT reason FROM revoked_certs WHERE agent_id='a1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reason, "compromised");

        // Revoke is idempotent (upsert, no duplicate rows).
        revoke_agent(&conn, "a1", "again").unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM revoked_certs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);

        // Delete also revokes (row gone, cert entry stays).
        let counts = delete_agent(&conn, "a1").unwrap();
        assert!(counts.agent_row);
        assert!(is_revoked(&conn, "a1"));

        // A fresh enrollment of the same id un-revokes.
        assert!(consume_key_and_insert_agent(&mut conn, "k1", "a1", "host2").unwrap());
        assert!(!is_revoked(&conn, "a1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn patch_hosts_os_and_schedule() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-dbtest-patch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();

        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms) VALUES ('a1','nas1',1),('a2','nas2',2)",
            [],
        )
        .unwrap();

        // OS backfill from stored inventory events (os-release flattened
        // into the payload root).
        let payload = r#"{"id":"debian","id_like":"ubuntu","version_id":"13","pretty_name":"Debian GNU/Linux 13"}"#;
        conn.execute(
            "INSERT INTO events(agent_id, kind, ts_ms, payload) VALUES ('a1','inventory',10,?1),('a2','inventory',10,?1)",
            params![payload],
        )
        .unwrap();
        assert_eq!(backfill_agent_os(&conn), 2);
        let hosts = list_patch_hosts(&conn).unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].os_id, "debian");
        assert_eq!(hosts[0].os_like, "ubuntu");
        assert_eq!(hosts[0].os_name, "Debian GNU/Linux 13");
        assert_eq!(hosts[0].sched_enabled, None); // inherit
                                                  // Second backfill is a no-op (os_id already set).
        assert_eq!(backfill_agent_os(&conn), 0);

        // Per-host override + latest run surface.
        set_agent_patch_schedule(&conn, "a1", Some(false), Some(48)).unwrap();
        conn.execute(
            "INSERT INTO patch_runs(request_id, agent_id, status, requested_ms, finished_ms)
             VALUES ('r1','a1','ok',100,150)",
            [],
        )
        .unwrap();
        let hosts = list_patch_hosts(&conn).unwrap();
        let a1 = hosts.iter().find(|h| h.agent_id == "a1").unwrap();
        assert_eq!(a1.sched_enabled, Some(false));
        assert_eq!(a1.sched_interval_hours, Some(48));
        assert_eq!(a1.last_status.as_deref(), Some("ok"));
        // a2 untouched: inherits, never dispatched.
        let a2 = hosts.iter().find(|h| h.agent_id == "a2").unwrap();
        assert_eq!(a2.sched_enabled, None);
        assert_eq!(a2.last_requested_ms, None);

        // Upsert replaces the override; clearing both = inherit again.
        set_agent_patch_schedule(&conn, "a1", Some(true), None).unwrap();
        set_agent_patch_schedule(&conn, "a1", None, None).unwrap();
        let hosts = list_patch_hosts(&conn).unwrap();
        let a1 = hosts.iter().find(|h| h.agent_id == "a1").unwrap();
        assert_eq!(a1.sched_enabled, None);
        assert_eq!(a1.sched_interval_hours, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pre-active-columns database converges via the guarded ALTER: the
    /// existing row survives, active columns stay NULL, reopen is a no-op.
    #[test]
    fn vuln_stats_active_columns_migration() {
        let dir = std::env::temp_dir()
            .join(format!("sentinel-dbtest-vulnactive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // pre-M10 schema, one row
        {
            let conn = rusqlite::Connection::open(dir.join("test.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE vuln_stats (
                    day_ms INTEGER NOT NULL, agent_id TEXT NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 0, critical INTEGER NOT NULL DEFAULT 0,
                    high INTEGER NOT NULL DEFAULT 0, medium INTEGER NOT NULL DEFAULT 0,
                    low INTEGER NOT NULL DEFAULT 0, kev INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day_ms, agent_id));
                 INSERT INTO vuln_stats VALUES (1000, 'a', 5, 1, 2, 2, 0, 0);",
            )
            .unwrap();
        }
        let conn = open(&dir.join("test.db")).unwrap();
        let (hits, ah, ac): (i64, Option<i64>, Option<i64>) = conn
            .query_row(
                "SELECT hits, active_hits, active_critical FROM vuln_stats",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((hits, ah, ac), (5, None, None));
        // reopen is idempotent (migration is a no-op, data intact)
        drop(conn);
        let conn = open(&dir.join("test.db")).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM vuln_stats", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_watch_sweep_lifecycle() {
        let dir = std::env::temp_dir()
            .join(format!("sentinel-dbtest-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open(&dir.join("test.db")).unwrap();

        // one live agent (heartbeat 5 s ago), one silent (200 s ago),
        // one ghost (enrolled 300 s ago, never connected)
        let now = sentinel_common::now_ms().max(0) as i64;
        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["a-live", "live", now - 10_000, now - 5_000],
        ).unwrap();
        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["a-silent", "silent", now - 600_000, now - 200_000],
        ).unwrap();
        conn.execute(
            "INSERT INTO agents(agent_id, hostname, enrolled_ms, last_seen_ms) VALUES (?1, ?2, ?3, NULL)",
            rusqlite::params!["a-ghost", "ghost", now - 300_000],
        ).unwrap();

        let threshold = now - 120_000; // 4 × 30 s heartbeat

        // sweep 1: the live agent is fine; silent + ghost are flagged
        let silent = agents_silent(&conn, threshold).unwrap();
        let ids: Vec<&str> = silent.iter().map(|s| s.agent_id.as_str()).collect();
        assert_eq!(ids, vec!["a-silent", "a-ghost"]);
        assert!(!silent.iter().any(|s| s.watched));
        assert_eq!(
            silent.iter().find(|s| s.agent_id == "a-ghost").unwrap().last_seen_ms,
            None,
            "ghost has no heartbeat — enrollment time is its last sign of life"
        );

        // mark offline: the first mark fires, the second is a no-op (dedup)
        for s in &silent {
            assert!(watch_mark_offline(&conn, &s.agent_id, now).unwrap());
            assert!(!watch_mark_offline(&conn, &s.agent_id, now).unwrap());
        }
        assert!(agents_silent(&conn, threshold).unwrap().iter().all(|s| s.watched));

        // the offline alert: level 10, rule 0, group "agent", 24 h dedup
        let off = watch_offline_alert(&silent[0], 200, now);
        assert_eq!(off.rule_id, 0);
        assert_eq!(off.level, 10);
        assert_eq!(off.group, "agent");
        assert_eq!(off.dedup_key, "agent_offline:a-silent");
        assert_eq!(off.window_ms, 86_400_000);
        assert!(off.description.contains("200s"));
        let ghost_alert = watch_offline_alert(
            silent.iter().find(|s| s.agent_id == "a-ghost").unwrap(),
            300,
            now,
        );
        assert!(ghost_alert.description.contains("never connected"));

        // a live agent that was never watched clears to nothing
        assert!(watch_clear(&conn, "a-live").unwrap().is_none());

        // recovery: heartbeat resumes past the threshold → watched + cleared
        conn.execute(
            "UPDATE agents SET last_seen_ms = ?2 WHERE agent_id = ?1",
            rusqlite::params!["a-silent", now],
        ).unwrap();
        let recovered = agents_recovered(&conn, threshold).unwrap();
        assert_eq!(recovered, vec!["a-silent".to_string()]);
        let offline_ms = watch_clear(&conn, "a-silent").unwrap().unwrap();
        assert!(offline_ms <= now);
        assert!(watch_clear(&conn, "a-silent").unwrap().is_none());
        let on = watch_online_alert("a-silent", 195, now);
        assert_eq!(on.level, 3);
        assert_eq!(on.dedup_key, "agent_online:a-silent");

        // delete_agent cleans up the watch state
        watch_mark_offline(&conn, "a-ghost", now).unwrap();
        let counts = delete_agent(&conn, "a-ghost").unwrap();
        assert!(counts.agent_watch >= 1);

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
