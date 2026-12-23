//! Agent configuration (TOML). Written by `sentinel-agent enroll`.
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// server address "host:port" of the sentinel agent (mTLS) port
    pub server: String,
    /// TLS name to verify the server cert against; defaults to the host part
    /// of `server`. Must match a SAN on the server cert.
    pub server_name: Option<String>,
    /// Filled in by enrollment.
    pub agent_id: String,
    pub ca_cert_path: String,
    pub client_cert_path: String,
    pub client_key_path: String,
    /// Seconds between heartbeats.
    pub heartbeat_secs: u64,
    /// Log files to tail (start from EOF, rotation-tolerant).
    pub log_files: Vec<String>,
    /// Tail poll interval (ms).
    pub log_poll_ms: u64,
    /// Directories watched for file-integrity events (recursive, inotify).
    pub fim_dirs: Vec<String>,
    /// Full FIM rescan interval in seconds (0 = off). When on, blake3 hashes
    /// are diffed against a local snapshot to report added/changed/removed.
    pub fim_scan_secs: u64,
    /// M17: path prefixes FIM ignores (directory-prefix semantics), e.g.
    /// "/etc/pve" on PVE nodes — the cluster filesystem churns constantly.
    #[serde(default)]
    pub fim_excludes: Vec<String>,
    /// rootcheck-lite (M3): interval between local heuristics passes
    /// (hidden procs, suspicious listeners, SUID drift, world-writable
    /// cron/systemd). First pass runs one interval after start; 0 = off.
    pub rootcheck_interval_secs: u64,
    /// Directories scanned for SUID/SGID drift (empty = built-in defaults:
    /// /usr /bin /sbin /etc /opt).
    #[serde(default)]
    pub rootcheck_suid_dirs: Vec<String>,
    /// cron/systemd paths checked for world-writable bits (empty = built-in
    /// defaults: /etc/cron.*, /etc/crontab, systemd unit dirs).
    #[serde(default)]
    pub rootcheck_writable_paths: Vec<String>,
    /// Re-send the inventory every N seconds (0 = only once at start).
    pub inventory_interval_secs: u64,
    /// Include installed packages in the inventory.
    pub collect_packages: bool,
    /// Include listening/established TCP sockets in the inventory.
    pub collect_ports: bool,
    /// Include the process list in the inventory.
    pub collect_processes: bool,
    /// M4 active response (§4.8): OFF by default. Enabling is a deliberate
    /// admin act; even when on, only allowlisted entries can ever run.
    pub allow_active_response: bool,
    /// Global cap of active-response executions per agent per hour.
    /// 0 = fail-closed (reject everything), matching the security posture.
    pub ar_max_per_hour: u32,
    /// Optional allowlist file (TOML with [[entry]] tables). Absent/unreadable
    /// = built-in block-ip/unblock-ip templates. The file replaces the
    /// built-ins entirely when it loads — it is authoritative.
    #[serde(default)]
    pub ar_allowlist_path: Option<String>,
    /// Local NDJSON audit log for active-response requests/executions.
    /// Default: "active_response.log" in the working directory.
    #[serde(default)]
    pub ar_audit_path: Option<String>,
    /// Auto-patch (post-M10): accept the server-pushed first-party
    /// `apt_upgrade` command (apt-get update + apt-get -y upgrade).
    /// Default ON — the command is fixed argv over the mTLS channel and
    /// the schedule lives server-side; this is the local kill switch.
    pub auto_patch: bool,
    /// M11 cert renewal: once the client cert's age exceeds this many days,
    /// the agent requests a fresh cert from the server over its live mTLS
    /// session (no enrollment key burned). Certs are issued on a 365-day
    /// lease; an agent offline past the lease is refused at the TLS
    /// handshake and must re-enroll. 0 = renew on every connect (testing).
    /// Default: 30.
    pub renew_after_days: u64,
    /// M7: journald log source — follow the systemd journal via
    /// `journalctl -f -o json` and ship entries through the same "log"
    /// event path as file tailing. Each entry is rebuilt syslog-style
    /// ("identifier[pid]: message") so the existing decoders match
    /// unchanged. Off by default: journald-only hosts (no rsyslog, no
    /// /var/log/auth.log) enable this; rsyslog hosts keep using log_files.
    #[serde(default)]
    pub journald_enabled: bool,
    /// Units to follow (`journalctl -u` per entry). Empty = follow
    /// everything the journal carries.
    #[serde(default)]
    pub journald_units: Vec<String>,
    /// Cursor file for gap-free resume across agent restarts
    /// (`journalctl --cursor-file`). Default: "journal.cursor" in the
    /// working directory (/var/lib/sentinel under systemd).
    #[serde(default = "default_journald_cursor")]
    pub journald_cursor: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server: "127.0.0.1:8443".to_string(),
            server_name: None,
            agent_id: String::new(),
            ca_cert_path: "identity/ca-cert.pem".to_string(),
            client_cert_path: "identity/client-cert.pem".to_string(),
            client_key_path: "identity/client-key.pem".to_string(),
            heartbeat_secs: 30,
            log_files: Vec::new(),
            log_poll_ms: 1000,
            fim_dirs: Vec::new(),
            fim_scan_secs: 0,
            fim_excludes: Vec::new(),
            rootcheck_interval_secs: 3600,
            rootcheck_suid_dirs: Vec::new(),
            rootcheck_writable_paths: Vec::new(),
            inventory_interval_secs: 3600,
            collect_packages: true,
            collect_ports: true,
            collect_processes: true,
            allow_active_response: false,
            ar_max_per_hour: 10,
            ar_allowlist_path: None,
            ar_audit_path: None,
            auto_patch: true,
            renew_after_days: 30,
            journald_enabled: false,
            journald_units: Vec::new(),
            journald_cursor: default_journald_cursor(),
        }
    }
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading agent config {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let raw = toml::to_string_pretty(self)?;
        fs::write(path, raw).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    /// TLS ServerName for verifying the server certificate.
    pub fn tls_server_name(&self) -> Result<rustls::pki_types::ServerName<'static>> {
        let name = self
            .server_name
            .clone()
            .unwrap_or_else(|| host_part(&self.server));
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
        }
        let shown = name.clone();
        rustls::pki_types::ServerName::try_from(name)
            .map_err(|e| anyhow::anyhow!("invalid server name '{shown}': {e}"))
    }
}

fn default_journald_cursor() -> String {
    "journal.cursor".to_string()
}

/// Extract the host part of "host:port" / "[v6]:port".
pub fn host_part(server: &str) -> String {
    if let Some(rest) = server.strip_prefix('[') {
        rest.split(']').next().unwrap_or("localhost").to_string()
    } else {
        server.split(':').next().unwrap_or("localhost").to_string()
    }
}

/// Canonicalize a path (must exist), falling back to absolute().
pub fn abs_existing(p: &Path) -> PathBuf {
    p.canonicalize()
        .unwrap_or_else(|_| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()))
}
