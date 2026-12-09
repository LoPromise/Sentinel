//! Server configuration (TOML, with sensible homelab defaults).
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
    pub auth: AuthConfig,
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
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            admin_password_hash: None,
            viewer_password_hash: None,
            session_hours: 12,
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
        }
    }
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
