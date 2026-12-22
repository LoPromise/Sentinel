//! Shared protocol + types for sentinel (server <-> agent).
//!
//! Wire format: newline-delimited JSON (NDJSON) over a single mTLS connection
//! per agent. Each message is one JSON object terminated by `\n`.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod secret;
pub use secret::SecretString;

/// Protocol version. Bump on breaking wire changes; server rejects mismatched agents.
pub const PROTOCOL_VERSION: u32 = 1;

/// Cert renewal age: once the agent's client certificate is older than this,
/// the agent asks the server for a fresh one over its live mTLS session
/// (default 30 days; the agent `renew_after_days` config overrides it).
/// Agent certs are issued on a 365-day lease (server `certs.rs`), so an
/// agent offline past the lease is refused at the TLS handshake and has to
/// re-enroll.
pub const AGENT_CERT_RENEW_AGE_SECS: i64 = 30 * 24 * 3600;

/// Agent -> Server messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMsg {
    /// First message on a fresh connection. Carries identity + protocol version.
    Hello {
        agent_id: String,
        hostname: String,
        version: u32,
        /// M15: the agent's build version (its CARGO_PKG_VERSION), for
        /// fleet version awareness. Pre-M15 agents don't send it —
        /// serde(default) keeps their Hello parsing, and the server simply
        /// stores nothing (NULL = "never reported").
        #[serde(default)]
        agent_version: Option<String>,
    },
    /// Periodic liveness + resource report.
    Heartbeat {
        agent_id: String,
        ts_ms: u64,
        /// Optional RSS of the agent itself (KB), for fleet observability.
        rss_kb: Option<u64>,
    },
    /// A single telemetry event (log line, FIM change, inventory delta, ...).
    Event(Event),
    /// Many events in one frame (used for backlog flush / bulk inventory).
    Batch { events: Vec<Event> },
    /// Begin streaming a file to the server for malware scanning (M3).
    /// The agent announces the file, then sends base64 chunks, then Complete.
    ScanRequest {
        scan_id: String,
        path: String,
        /// Declared size in bytes (server verifies the reassembled length).
        size: u64,
    },
    /// One base64(std) chunk of the announced file, in order.
    ScanChunk {
        scan_id: String,
        seq: u32,
        data: String,
    },
    /// All chunks sent; the server reassembles, hashes, scans, and replies
    /// with a `ScanVerdict`.
    ScanComplete { scan_id: String },
    /// Cert renewal: the agent's client certificate is due for rotation
    /// (default: 30 days after issue, on a 365-day lease). Sent over the
    /// already-authenticated mTLS session, so no enrollment key is burned.
    /// The server answers with `CertRenewed` (or `Error` when the agent is
    /// revoked/unknown).
    CertRenew { agent_id: String },
}

/// A telemetry event. `kind` selects the decoder/handler on the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub agent_id: String,
    /// "log" | "fim" | "inventory" | custom
    pub kind: String,
    pub ts_ms: u64,
    /// Decoder-specific payload (parsed fields, file path, package list, ...).
    pub payload: Value,
}

/// Server -> Agent messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// Acknowledges a successful Hello; binds the connection to agent_id.
    HelloAck { agent_id: String },
    /// Rejects the connection (bad version, unknown agent, CN mismatch, ...).
    Error { message: String },
    /// Push new/updated config for the agent to apply.
    Config { config: Value },
    /// Request an action (e.g. on-demand scan). Reserved for later milestones.
    Command { name: String, args: Value },
    /// Result of a server-side malware scan for an uploaded file (M3).
    /// `verdict` is "clean" | "hit" | "error"; `detail` is human-readable.
    ScanVerdict {
        scan_id: String,
        verdict: String,
        detail: String,
    },
    /// Fresh client cert + key for the requesting agent (cert renewal).
    /// The agent writes both atomically and reconnects with the new
    /// identity; the old cert/key pair stops being useful immediately.
    CertRenewed { cert_pem: String, key_pem: String },
}

/// Enrollment request: agent proves it holds a valid one-time enrollment key.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnrollRequest {
    pub enrollment_key: String,
    pub hostname: String,
    pub agent_id: Option<String>,
}

// ---------------------------------------------------------------------------
// SCA (M4): security configuration assessment. Policies are authored as YAML
// on the server, parsed there, and pushed to agents as JSON via
// ServerMsg::Command { name: "sca", args: <ScaPolicy as JSON> }. The agent
// executes each check and reports back an Event with kind "sca" carrying an
// ScaReport.
// ---------------------------------------------------------------------------

/// One SCA policy (a named set of hardening checks).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaPolicy {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Re-run interval in seconds; 0 = run once per push.
    #[serde(default)]
    pub interval_secs: u64,
    pub checks: Vec<ScaCheck>,
}

/// One check inside a policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaCheck {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// Command executed via `sh -c`. Policies are trusted server content
    /// distributed over mTLS (same trust model as Wazuh SCA policies).
    pub command: String,
    /// Regex the combined stdout+stderr must match for the check to pass.
    /// Empty means: pass when the exit code is 0.
    #[serde(default)]
    pub expected: String,
    /// Compliance references (e.g. CIS benchmark ids).
    #[serde(default)]
    pub compliance: Vec<String>,
}

/// Per-check result, reported by the agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaResult {
    pub check_id: String,
    pub passed: bool,
    pub exit_code: i32,
    /// Truncated command output excerpt (the server stores this verbatim).
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Agent -> server SCA report (Event.payload of kind "sca").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaReport {
    pub policy_id: String,
    pub ts_ms: u64,
    pub results: Vec<ScaResult>,
}

/// M4 active response (PLAN §4.8) — server -> agent command payload for
/// `ServerMsg::Command { name: "ar" }`. `script` is the NAME of an
/// agent-local allowlist entry — never a path, never a shell string.
/// `args` is a fixed argv array validated against the entry's shape and
/// exec'd without any shell interpretation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArCommand {
    pub request_id: String,
    pub script: String,
    pub args: Vec<String>,
    /// Alert that triggered this request, if any.
    #[serde(default)]
    pub alert_id: Option<i64>,
}

/// Result payload of the first-party `apt_upgrade` command (auto-patch,
/// post-M10): the agent runs `apt-get update` + `apt-get -y upgrade`
/// (fixed argv, no shell — same trust model as active response, but the
/// program is one Sentinel ships with, not an admin-authored script) and
/// reports back as an Event with kind "patch". The server correlates by
/// `request_id` against its `patch_runs` row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchReport {
    pub request_id: String,
    /// "ok" | "update_failed" | "upgrade_failed"
    pub status: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// From apt's summary line ("N upgraded, M newly installed, ...").
    #[serde(default)]
    pub upgraded: Option<u32>,
    #[serde(default)]
    pub newly_installed: Option<u32>,
    #[serde(default)]
    pub removed: Option<u32>,
    #[serde(default)]
    pub not_upgraded: Option<u32>,
    /// /var/run/reboot-required existed after the run.
    #[serde(default)]
    pub reboot_required: bool,
    /// Last ~4 KiB of apt output (audit trail, not full logs).
    #[serde(default)]
    pub output_tail: String,
    #[serde(default)]
    pub duration_ms: u64,
}

/// Package manager for an OS, derived from /etc/os-release identifiers
/// (`id` + `id_like`, lowercased). The auto-patch agent picks its upgrade
/// command with this (fixed argv, no shell); the server uses it to label
/// the host list. Unknown identifiers -> None ("unsupported_os").
pub fn package_manager(ids: &[String]) -> Option<&'static str> {
    for id in ids {
        let id = id.trim().to_ascii_lowercase();
        if id == "debian" || id == "ubuntu" {
            return Some("apt");
        }
        if matches!(
            id.as_str(),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol"
        ) {
            return Some("dnf");
        }
        if id == "alpine" {
            return Some("apk");
        }
        if id == "arch" || id == "archlinux" {
            return Some("pacman");
        }
    }
    None
}

/// Agent -> server audit record (Event.payload of kind "active_response").
/// Also appended verbatim as NDJSON to the agent-local audit log (§4.8
/// requires the audit trail on BOTH sides).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveResponseAudit {
    pub request_id: String,
    pub script: String,
    /// Full argv that was (or would have been) exec'd: program + fixed
    /// prefix args + validated args + fixed suffix args.
    pub argv: Vec<String>,
    /// executed | rejected | timeout | error
    pub status: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub output: String,
    /// Rejection reason (disabled / not-allowlisted / bad-args / cooldown / cap).
    #[serde(default)]
    pub reason: Option<String>,
    pub ts_ms: u64,
}

/// Enrollment response: issued identity material (client cert + key) for mTLS.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnrollResponse {
    pub ok: bool,
    pub agent_id: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    /// "host:port" of the agent telemetry (mTLS) port, as dialed from the
    /// agent's point of view (server-side 0.0.0.0 binds get rewritten to the
    /// request's Host).
    pub agent_addr: Option<String>,
    pub error: Option<String>,
}

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrips() {
        let m = AgentMsg::Hello {
            agent_id: "a1".into(),
            hostname: "host".into(),
            version: PROTOCOL_VERSION,
            agent_version: Some("0.1.0".into()),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.contains("\"type\":\"hello\""));
        let back: AgentMsg = serde_json::from_str(&s).unwrap();
        match back {
            AgentMsg::Hello { agent_id, agent_version, .. } => {
                assert_eq!(agent_id, "a1");
                assert_eq!(agent_version.as_deref(), Some("0.1.0"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn hello_old_agent_without_version_parses() {
        // Pre-M15 agents send Hello without agent_version; the field must
        // default to None rather than break the parse.
        let back: AgentMsg = serde_json::from_str(
            r#"{"type":"hello","agent_id":"a1","hostname":"host","version":1}"#,
        )
        .unwrap();
        match back {
            AgentMsg::Hello { agent_version, .. } => assert_eq!(agent_version, None),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn event_roundtrips() {
        let e = Event {
            agent_id: "a1".into(),
            kind: "log".into(),
            ts_ms: 123,
            payload: serde_json::json!({"msg": "hi"}),
        };
        let s = serde_json::to_string(&AgentMsg::Event(e)).unwrap();
        let back: AgentMsg = serde_json::from_str(&s).unwrap();
        match back {
            AgentMsg::Event(ev) => assert_eq!(ev.kind, "log"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn scan_messages_roundtrip() {
        let req = AgentMsg::ScanRequest {
            scan_id: "s1".into(),
            path: "/tmp/x".into(),
            size: 42,
        };
        let s = serde_json::to_string(&req).unwrap();
        assert!(s.contains("\"type\":\"scan_request\""));
        match serde_json::from_str::<AgentMsg>(&s).unwrap() {
            AgentMsg::ScanRequest { scan_id, size, .. } => {
                assert_eq!(scan_id, "s1");
                assert_eq!(size, 42);
            }
            _ => panic!("wrong variant"),
        }
        let chunk = AgentMsg::ScanChunk {
            scan_id: "s1".into(),
            seq: 0,
            data: "aGk=".into(),
        };
        let s = serde_json::to_string(&chunk).unwrap();
        assert!(s.contains("\"type\":\"scan_chunk\""));
        let done = AgentMsg::ScanComplete {
            scan_id: "s1".into(),
        };
        let s = serde_json::to_string(&done).unwrap();
        assert!(s.contains("\"type\":\"scan_complete\""));
        let verdict = ServerMsg::ScanVerdict {
            scan_id: "s1".into(),
            verdict: "hit".into(),
            detail: "EICAR".into(),
        };
        let s = serde_json::to_string(&verdict).unwrap();
        assert!(s.contains("\"type\":\"scan_verdict\""));
        match serde_json::from_str::<ServerMsg>(&s).unwrap() {
            ServerMsg::ScanVerdict { verdict, .. } => assert_eq!(verdict, "hit"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn package_manager_mapping() {
        let s = |v: &str| vec![v.to_string()];
        assert_eq!(package_manager(&s("debian")), Some("apt"));
        assert_eq!(package_manager(&s("ubuntu")), Some("apt"));
        // id_like fallback (e.g. Mint reports linuxmint + ubuntu)
        assert_eq!(
            package_manager(&[s("linuxmint"), s("ubuntu")].concat()),
            Some("apt")
        );
        assert_eq!(package_manager(&s("fedora")), Some("dnf"));
        assert_eq!(package_manager(&s("rocky")), Some("dnf"));
        assert_eq!(package_manager(&s("alpine")), Some("apk"));
        assert_eq!(package_manager(&s("arch")), Some("pacman"));
        assert_eq!(package_manager(&s("archlinux")), Some("pacman"));
        assert_eq!(package_manager(&s("freebsd")), None);
        assert_eq!(package_manager(&[]), None);
        // case/whitespace insensitive
        assert_eq!(package_manager(&s(" DEBIAN ")), Some("apt"));
    }
}
