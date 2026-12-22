//! Server configuration (TOML, with sensible homelab defaults).
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::anomaly::AnomalyConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Where sentinel.db + pki/ live.
    pub data_dir: PathBuf,
    /// mTLS listener for agents.
    pub agent_listen: String,
    /// HTTPS listener for the API + web UI.
    pub api_listen: String,
    /// DNS names the server cert should be valid for (agents verify this).
    pub server_names: Vec<String>,
    /// M4 anomaly-detection knobs (EWMA/z-score baselines, burst detectors).
    pub anomaly: AnomalyConfig,
    /// M5 auth (§4.9): argon2id hashes + session cookies.
    #[serde(default)]
    pub auth: AuthConfig,
    /// M5-3 alert notifications: webhook / ntfy / MQTT fanout.
    #[serde(default)]
    pub notifications: NotificationsConfig,
    /// M13 agent watch: silent-agent sweep → agent_offline / agent_online
    /// alerts through the notification fanout.
    #[serde(default)]
    pub watch: WatchConfig,
    /// M6 retention (§4.6): age-based sweeps + WAL checkpointing.
    #[serde(default)]
    pub retention: RetentionConfig,
    /// M3/G3 malware scanner knobs (engine selection etc.).
    #[serde(default)]
    pub malware: MalwareConfig,
    /// Periodic CVE feed refresh (debsecan + NVD) — the same code path as
    /// the `refresh-feeds` CLI subcommand, plus the on-demand
    /// POST /api/v1/cves/refresh endpoint.
    #[serde(default)]
    pub feeds: FeedsConfig,
}

/// Periodic feed refresh settings ([feeds]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedsConfig {
    /// Refresh interval in hours (0 = off; CLI `refresh-feeds` only). The
    /// timer's first tick fires at startup but skips the download when the
    /// stored feeds are fresher than the interval.
    pub refresh_hours: u64,
}

impl Default for FeedsConfig {
    fn default() -> Self {
        Self { refresh_hours: 12 }
    }
}

/// M3/G3 malware scanner settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MalwareConfig {
    /// YARA engine: `auto` (yara-x, files it rejects fall back to libyara),
    /// `yara-x` (hard error on incompatible rules), or `libyara` (everything
    /// through libyara). Overridden by `run --scan-engine`. Requires the
    /// `libyara` build feature for anything but `auto`/`yara-x`.
    pub scan_engine: String,
}

impl Default for MalwareConfig {
    fn default() -> Self {
        Self {
            scan_engine: "auto".to_string(),
        }
    }
}

/// M5 auth (PLAN.md §4.9): single admin + optional read-only viewer.
/// Passwords are argon2id PHC strings produced by
/// `sentinel-server hash-password` (reads stdin, prints the hash).
/// No hashes configured => auth disabled (the UI shows a warning banner;
/// acceptable for first run / single-user localhost, not for a real host).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub admin_password_hash: Option<String>,
    pub viewer_password_hash: Option<String>,
    /// Session lifetime in hours.
    pub session_hours: u64,
    /// M14: first failed-login throttle delay in seconds; doubles per
    /// consecutive failure (3 → 6 → 12 → …).
    pub throttle_base_secs: u64,
    /// M14: cap on the failed-login throttle delay.
    pub throttle_max_secs: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            admin_password_hash: None,
            viewer_password_hash: None,
            session_hours: 12,
            throttle_base_secs: 3,
            throttle_max_secs: 300,
        }
    }
}

impl AuthConfig {
    /// True when at least one user is configured; false => the API is open.
    pub fn enabled(&self) -> bool {
        self.admin_password_hash.is_some() || self.viewer_password_hash.is_some()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            agent_listen: "0.0.0.0:8443".to_string(),
            api_listen: "0.0.0.0:9443".to_string(),
            server_names: vec!["localhost".to_string()],
            anomaly: AnomalyConfig::default(),
            auth: AuthConfig::default(),
            notifications: NotificationsConfig::default(),
            watch: WatchConfig::default(),
            retention: RetentionConfig::default(),
            malware: MalwareConfig::default(),
            feeds: FeedsConfig::default(),
        }
    }
}

/// Age-based retention + WAL hygiene (M6, PLAN §4.6). Time-series tables
/// (`events`, `alerts`, `malware_scans`, `active_response_log`) get rows older
/// than `days` deleted on a timer; freed pages return to the OS via
/// `incremental_vacuum`, and the WAL is truncated on its own timer so bursty
/// writes cannot grow it without bound. State tables (agents, SCA results,
/// feeds, anomaly state) are never swept.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RetentionConfig {
    pub enabled: bool,
    /// Default age limit in days.
    pub days: u64,
    /// How often the sweeper runs.
    pub sweep_interval_secs: u64,
    /// How often `PRAGMA wal_checkpoint(TRUNCATE)` runs.
    pub checkpoint_interval_secs: u64,
    /// Max pages reclaimed per sweep (each `incremental_vacuum` call frees
    /// ~one page; the remainder is picked up by the next sweep).
    pub vacuum_pages: u64,
    /// Per-table overrides: table name -> days. Known keys: "events",
    /// "alerts", "malware_scans", "active_response_log".
    pub tables: HashMap<String, u64>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            days: 30,
            sweep_interval_secs: 3600,
            checkpoint_interval_secs: 300,
            vacuum_pages: 65_536,
            tables: HashMap::new(),
        }
    }
}

/// M13 agent watch: an agent that stops heartbeating is itself an incident
/// (host down, or someone killed it to go dark). The sweep compares each
/// agent's `last_seen_ms` against `offline_after_factor × heartbeat_secs`;
/// crossing the threshold fires an `agent_offline` alert (or `agent_online`
/// on recovery) through the regular notification fanout. Agents that enrolled
/// but never connected are watched by `enrolled_ms` instead — same alert,
/// "never connected" flavour — so the enrolled-vs-ghost question answers
/// itself. State lives in `agent_watch`: a row means "offline alert fired",
/// which dedupes repeats and survives server restarts.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct WatchConfig {
    pub enabled: bool,
    /// Expected agent heartbeat cadence. Keep it in step with the agents'
    /// `[agent] heartbeat_secs` (default 30).
    pub heartbeat_secs: u64,
    /// Offline after `factor × heartbeat_secs` of silence (4 × 30 = 120 s).
    pub offline_after_factor: u64,
    /// How often the sweep runs.
    pub sweep_interval_secs: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            heartbeat_secs: 30,
            offline_after_factor: 4,
            sweep_interval_secs: 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_config_defaults_and_overrides() {
        let cfg: RetentionConfig = toml::from_str("").unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.days, 30);
        assert!(cfg.tables.is_empty());

        let cfg: RetentionConfig = toml::from_str(
            "enabled = false\ndays = 7\nsweep_interval_secs = 600\ntables = { events = 14, active_response_log = 90 }",
        )
        .unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.days, 7);
        assert_eq!(cfg.sweep_interval_secs, 600);
        assert_eq!(cfg.tables.get("events"), Some(&14));
        assert_eq!(cfg.tables.get("active_response_log"), Some(&90));
    }
}

/// Alert notification fanout (M5-3). Channels are best-effort: a dead
/// endpoint logs a warning and never blocks or crashes the alert writer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct NotificationsConfig {
    /// Only alerts with level >= min_level are notified (0 = everything).
    pub min_level: u8,
    /// Delivery targets; empty list disables notifications.
    pub channels: Vec<NotifyChannel>,
}

impl NotificationsConfig {
    pub fn enabled(&self) -> bool {
        !self.channels.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NotifyChannel {
    /// POST the alert as JSON to an arbitrary HTTP(S) endpoint.
    Webhook {
        url: String,
        #[serde(default)]
        headers: HashMap<String, String>,
    },
    /// ntfy.sh (or self-hosted ntfy): POST to {url}/{topic}.
    Ntfy {
        url: String,
        topic: String,
        #[serde(default)]
        token: Option<String>,
        /// Override the priority mapped from the alert level.
        #[serde(default)]
        priority: Option<u8>,
    },
    /// MQTT broker (plain TCP, mqtt://host:port); publishes JSON to topic.
    Mqtt {
        url: String,
        topic: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        client_id: Option<String>,
    },
}

impl ServerConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) => {
                let raw = fs::read_to_string(p)
                    .with_context(|| format!("reading config {}", p.display()))?;
                let mut cfg: ServerConfig = toml::from_str(&raw)
                    .with_context(|| format!("parsing config {}", p.display()))?;
                if cfg.server_names.is_empty() {
                    cfg.server_names = vec!["localhost".to_string()];
                }
                Ok(cfg)
            }
            None => Ok(ServerConfig::default()),
        }
    }
}
