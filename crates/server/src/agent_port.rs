//! mTLS listener for agents.
//!
//! Each agent connection: TLS handshake (client cert required, verified
//! against the sentinel CA) → Hello (identity + protocol version) →
//! CN/agent_id binding check → NDJSON event/heartbeat stream.
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use sentinel_common::{AgentMsg, Event, PROTOCOL_VERSION, ServerMsg};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::{TlsAcceptor, TlsStream};
use tracing::{debug, info, warn};
use x509_parser::parse_x509_certificate;

use crate::db::{self, AlertIn, DbWrite, StoredRow};
use crate::rules::{self, AlertCandidate};

const MAX_LINE_BYTES: usize = 1 << 20; // 1 MiB per NDJSON message

#[derive(Clone)]
pub struct AgentPort {
    pub tls: Arc<rustls::ServerConfig>,
    pub db: Arc<Mutex<Connection>>,
    pub db_tx: mpsc::Sender<DbWrite>,
    pub rules: Arc<rules::RuleSet>,
    /// Live alert/agent broadcasts for the dashboard WebSocket.
    pub ws_tx: tokio::sync::broadcast::Sender<String>,
}

impl AgentPort {
    pub async fn run(self, listener: TcpListener) {
        let acceptor = TlsAcceptor::from(self.tls.clone());
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("agent port accept failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let this = self.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(stream).await {
                    Ok(t) => t,
                    Err(e) => {
                        debug!("agent handshake failed from {peer}: {e}");
                        return;
                    }
                };
                match this.handle(tls).await {
                    Ok(()) => debug!("agent connection {peer} closed"),
                    Err(e) => warn!("agent connection {peer}: {e:#}"),
                }
            });
        }
    }

    async fn handle(&self, stream: TlsStream<TcpStream>) -> Result<()> {
        // 1. Identity from the client certificate (CN must equal agent_id).
        let (_, conn_state) = stream.get_ref();
        let certs = conn_state
            .peer_certificates()
            .context("client presented no certificate")?;
        let cn = cert_cn(&certs[0])?;

        // 2. Split so reader/writer can be used independently.
        let (rd, wr) = tokio::io::split(stream);
        let mut reader = BufReader::new(rd);
        let mut writer = wr;

        // 3. First message must be a valid Hello.
        let line = read_line(&mut reader).await?.context("agent closed before Hello")?;
        let msg: AgentMsg = serde_json::from_str(&line).context("malformed Hello JSON")?;
        let (agent_id, _hostname) = match msg {
            AgentMsg::Hello { agent_id, hostname, version } => {
                if version != PROTOCOL_VERSION {
                    let _ = send_msg(&mut writer, &ServerMsg::Error {
                        message: format!("protocol mismatch: agent {version}, server {PROTOCOL_VERSION}"),
                    }).await;
                    bail!("protocol version mismatch (agent {version})");
                }
                (agent_id, hostname)
            }
            other => {
                let _ = send_msg(&mut writer, &ServerMsg::Error { message: "expected hello".into() }).await;
                bail!("expected hello, got {other:?}");
            }
        };
        if agent_id != cn {
            bail!("identity mismatch: hello agent_id '{agent_id}' != cert CN '{cn}'");
        }
        let known = {
            let conn = self
                .db
                .lock()
                .map_err(|e| anyhow::anyhow!("db lock poisoned: {e}"))?;
            db::agent_exists(&conn, &agent_id)
        };
        if !known {
            let _ = send_msg(&mut writer, &ServerMsg::Error { message: "unknown agent".into() }).await;
            bail!("unknown agent {agent_id}");
        }
        send_msg(&mut writer, &ServerMsg::HelloAck { agent_id: agent_id.clone() }).await?;
        info!(agent = %agent_id, %cn, "agent connected");
        self.broadcast_agent(&agent_id, "connected");

        // 4. Stream loop.
        loop {
            let line = match read_line(&mut reader).await {
                Ok(Some(l)) => l,
                Ok(None) => break, // clean EOF
                Err(e) => return Err(e).context("read failed"),
            };
            match serde_json::from_str::<AgentMsg>(&line) {
                Ok(AgentMsg::Event(ev)) => {
                    if ev.agent_id == agent_id {
                        self.push_events(agent_id.clone(), vec![ev]);
                    } else {
                        warn!(agent = %agent_id, "event with foreign agent_id dropped");
                    }
                }
                Ok(AgentMsg::Batch { events }) => {
                    let mine: Vec<Event> = events
                        .into_iter()
                        .filter(|e| e.agent_id == agent_id)
                        .collect();
                    if !mine.is_empty() {
                        self.push_events(agent_id.clone(), mine);
                    }
                }
                Ok(AgentMsg::Heartbeat { ts_ms, rss_kb, .. }) => {
                    let _ = self.db_tx.send(DbWrite::Heartbeat {
                        agent_id: agent_id.clone(),
                        ts_ms,
                        rss_kb,
                    }).await;
                }
                Ok(other) => debug!(agent = %agent_id, "unexpected message: {other:?}"),
                Err(e) => warn!(agent = %agent_id, "malformed message: {e}"),
            }
        }
        info!(agent = %agent_id, "agent disconnected");
        self.broadcast_agent(&agent_id, "disconnected");
        Ok(())
    }

    fn broadcast_agent(&self, agent_id: &str, status: &str) {
        let msg = serde_json::json!({ "type": "agent", "agent_id": agent_id, "status": status });
        // Ignore send errors: no subscribers is the normal case.
        let _ = self.ws_tx.send(msg.to_string());
    }

    fn push_events(&self, agent_id: String, events: Vec<Event>) {
        // --- detection pass on log events (M1: decoders + rules) ---
        let mut alerts: Vec<AlertIn> = Vec::new();
        for ev in &events {
            if ev.kind != "log" {
                continue;
            }
            let line = ev
                .payload
                .get("line")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if line.is_empty() {
                continue;
            }
            for cand in self.rules.evaluate(&agent_id, line) {
                alerts.push(candidate_to_alert(&agent_id, cand, ev.ts_ms));
            }
        }

        let rows = events
            .into_iter()
            .map(|e| StoredRow {
                kind: e.kind,
                ts_ms: e.ts_ms as i64,
                payload: serde_json::to_string(&e.payload).unwrap_or_else(|_| "null".into()),
            })
            .collect();
        // Blocks only if the writer channel is genuinely backed up (db slow);
        // that backpressure is intentional rather than silently dropping.
        if let Err(e) = self.db_tx.try_send(DbWrite::Events { agent_id: agent_id.clone(), rows }) {
            warn!("db channel saturated or closed: {e}");
        }
        if !alerts.is_empty() {
            self.broadcast_alerts(&alerts);
            if let Err(e) = self.db_tx.try_send(DbWrite::Alerts { alerts }) {
                warn!("alert channel saturated or closed: {e}");
            }
        }
    }

    fn broadcast_alerts(&self, alerts: &[AlertIn]) {
        for a in alerts {
            let msg = serde_json::json!({
                "type": "alert",
                "agent_id": a.agent_id,
                "rule_id": a.rule_id,
                "level": a.level,
                "group": a.group,
                "description": a.description,
                "mitre": a.mitre,
                "payload": serde_json::from_str::<Value>(&a.payload).unwrap_or(Value::Null),
                "ts_ms": a.ts_ms,
            });
            let _ = self.ws_tx.send(msg.to_string());
        }
    }
}

fn candidate_to_alert(agent_id: &str, c: AlertCandidate, ts_ms: u64) -> AlertIn {
    let payload = serde_json::json!({
        "decoder_fields": c.fields,
    });
    AlertIn {
        agent_id: agent_id.to_string(),
        rule_id: c.rule_id,
        level: c.level,
        group: c.group,
        description: c.description,
        mitre: serde_json::to_string(&c.mitre).unwrap_or_else(|_| "[]".into()),
        dedup_key: c.dedup_key,
        payload: payload.to_string(),
        ts_ms: ts_ms as i64,
        window_ms: (c.dedup_secs.saturating_mul(1000)) as i64,
    }
}

/// Read one `\n`-terminated line; Ok(None) on clean EOF.
async fn read_line<R>(reader: &mut BufReader<R>) -> Result<Option<String>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = String::new();
    let n = reader.read_line(&mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_LINE_BYTES {
        bail!("message exceeds {MAX_LINE_BYTES} bytes");
    }
    Ok(Some(buf))
}

async fn send_msg<W>(w: &mut W, msg: &ServerMsg) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let mut s = serde_json::to_string(msg)?;
    s.push('\n');
    w.write_all(s.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

fn cert_cn(der: &rustls::pki_types::CertificateDer<'_>) -> Result<String> {
    let (_, cert) = parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow::anyhow!("x509 parse error: {e}"))?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|r| r.as_str().ok())
        .map(str::to_string);
    cn.context("certificate has no common name")
}
