//! Shared protocol + types for sentinel (server <-> agent).
//!
//! Wire format: newline-delimited JSON (NDJSON) over a single mTLS connection
//! per agent. Each message is one JSON object terminated by `\n`.
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol version. Bump on breaking wire changes; server rejects mismatched agents.
pub const PROTOCOL_VERSION: u32 = 1;

/// Agent -> Server messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMsg {
    /// First message on a fresh connection. Carries identity + protocol version.
    Hello {
        agent_id: String,
        hostname: String,
        version: u32,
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
}

/// Enrollment request: agent proves it holds a valid one-time enrollment key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_key: String,
    pub hostname: String,
    pub agent_id: Option<String>,
}

/// Enrollment response: issued identity material (client cert + key) for mTLS.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrips() {
        let m = AgentMsg::Hello {
            agent_id: "a1".into(),
            hostname: "host".into(),
            version: PROTOCOL_VERSION,
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.contains("\"type\":\"hello\""));
        let back: AgentMsg = serde_json::from_str(&s).unwrap();
        match back {
            AgentMsg::Hello { agent_id, .. } => assert_eq!(agent_id, "a1"),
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
}
