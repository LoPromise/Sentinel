//! mTLS listener for agents.
//!
//! Each agent connection: TLS handshake (client cert required, verified
//! against the sentinel CA) → Hello (identity + protocol version) →
//! CN/agent_id binding check → NDJSON event/heartbeat stream.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rusqlite::Connection;
use sentinel_common::{
    ActiveResponseAudit, AgentMsg, Event, PatchReport, ScaPolicy, ScaReport, ServerMsg,
    PROTOCOL_VERSION,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::{TlsAcceptor, TlsStream};
use tracing::{debug, info, warn};
use x509_parser::parse_x509_certificate;

use crate::anomaly;
use crate::db::{self, AlertIn, DbWrite, MalwareScanIn, StoredRow};
use crate::rules::{self, AlertCandidate};
use crate::scanner;

const MAX_LINE_BYTES: usize = 1 << 20; // 1 MiB per NDJSON message

/// M15: the server's build version — the reference each agent's reported
/// version is compared against for drift flagging (also served via
/// /api/v1/health so the UI can flag drift client-side).
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct AgentPort {
    pub tls: Arc<rustls::ServerConfig>,
    /// M11: the PKI, for on-session cert renewal (CertRenew →
    /// `issue_agent_cert`). Shared with the enroll API.
    pub pki: Arc<crate::certs::Pki>,
    pub db: Arc<Mutex<Connection>>,
    pub db_tx: mpsc::Sender<DbWrite>,
    pub rules: Arc<rules::RuleSet>,
    /// M16: correlation memory (success-after-failure, pkg-then-modified),
    /// keyed by agent id — survives reconnects. Locked only for the brief
    /// detection pass in push_events.
    pub correlator: Arc<Mutex<rules::Correlator>>,
    /// M3 malware scanner (YARA + IOCs), shared across connections.
    pub scanner: Arc<scanner::YaraScanner>,
    /// M4 anomaly engine (EWMA/z-score + burst/novelty detectors).
    pub anomaly: Arc<Mutex<anomaly::AnomalyEngine>>,
    /// M4 SCA policies pushed to every agent right after the handshake.
    pub sca_policies: Arc<Vec<ScaPolicy>>,
    /// Live alert/agent broadcasts for the dashboard WebSocket.
    pub ws_tx: tokio::sync::broadcast::Sender<String>,
    /// M4 (§4.8): live agent sessions, for pushing active-response commands.
    /// Inserted after HelloAck, removed on disconnect. The API and the port
    /// share the same Arc, so a command can reach any connected agent.
    pub ar_senders: Arc<Mutex<HashMap<String, mpsc::Sender<ServerMsg>>>>,
    /// Clean-shutdown signal (main.rs sends `true` on ctrl_c). The accept
    /// loop and the per-connection stream loop both select on it: each of
    /// those tasks owns an AgentPort clone holding a `db_tx`, so without
    /// this their senders keep the writer channel open forever and the
    /// final `writer.await` in main never returns (hang after SIGINT).
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

/// Per-connection state for an in-flight file upload awaiting ScanComplete.
struct Upload {
    path: String,
    /// Size the agent declared in ScanRequest; verified on completion.
    declared: u64,
    buf: Vec<u8>,
}

/// Resolves when the shutdown watch fires (true) or its sender drops.
/// Not `Receiver::wait_for`: that returns a `Ref` which ends up in the
/// `select!` Out type and is not Send.
pub(crate) async fn shutdown_now(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return; // sender dropped — treat as shutdown
        }
    }
}

impl AgentPort {
    pub async fn run(self, listener: TcpListener) {
        let acceptor = TlsAcceptor::from(self.tls.clone());
        let mut shutdown = self.shutdown.clone();
        loop {
            tokio::select! {
                _ = shutdown_now(&mut shutdown) => {
                    debug!("agent port: shutdown");
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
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
        let line = read_line(&mut reader)
            .await?
            .context("agent closed before Hello")?;
        let msg: AgentMsg = serde_json::from_str(&line).context("malformed Hello JSON")?;
        let (agent_id, _hostname, agent_version) = match msg {
            AgentMsg::Hello {
                agent_id,
                hostname,
                version,
                agent_version,
            } => {
                if version != PROTOCOL_VERSION {
                    let _ = send_msg(
                        &mut writer,
                        &ServerMsg::Error {
                            message: format!(
                                "protocol mismatch: agent {version}, server {PROTOCOL_VERSION}"
                            ),
                        },
                    )
                    .await;
                    bail!("protocol version mismatch (agent {version})");
                }
                (agent_id, hostname, agent_version)
            }
            other => {
                let _ = send_msg(
                    &mut writer,
                    &ServerMsg::Error {
                        message: "expected hello".into(),
                    },
                )
                .await;
                bail!("expected hello, got {other:?}");
            }
        };
        if agent_id != cn {
            bail!("identity mismatch: hello agent_id '{agent_id}' != cert CN '{cn}'");
        }
        let (known, revoked) = {
            let conn = self
                .db
                .lock()
                .map_err(|e| anyhow::anyhow!("db lock poisoned: {e}"))?;
            (
                db::agent_exists(&conn, &agent_id),
                db::is_revoked(&conn, &agent_id),
            )
        };
        if !known {
            let _ = send_msg(
                &mut writer,
                &ServerMsg::Error {
                    message: "unknown agent".into(),
                },
            )
            .await;
            bail!("unknown agent {agent_id}");
        }
        // M11: revocation gate — a deleted/revoked agent's cert stays
        // cryptographically valid until its lease ends, so the DB is the
        // authority. Checked on EVERY connect (and again at CertRenew).
        if revoked {
            let _ = send_msg(
                &mut writer,
                &ServerMsg::Error {
                    message: "agent revoked".into(),
                },
            )
            .await;
            bail!("agent {agent_id} revoked");
        }
        send_msg(
            &mut writer,
            &ServerMsg::HelloAck {
                agent_id: agent_id.clone(),
            },
        )
        .await?;
        info!(agent = %agent_id, %cn, "agent connected");
        self.broadcast_agent(&agent_id, "connected");

        // M13: a connect is a sign of life — stamp it, so a just-restarted
        // agent (first heartbeat still 30 s out, last_seen_ms possibly
        // NULL) is not swept as a ghost between Hello and its first
        // heartbeat.
        let _ = self.db_tx.try_send(DbWrite::Heartbeat {
            agent_id: agent_id.clone(),
            ts_ms: sentinel_common::now_ms().max(0) as u64,
            rss_kb: None,
        });

        // M15: fleet version awareness — store the reported build version
        // (pre-M15 agents send none; keep the last known value) and flag
        // drift against the server's own version.
        if let Some(v) = &agent_version {
            let _ = self.db_tx.try_send(DbWrite::AgentVersion {
                agent_id: agent_id.clone(),
                version: v.clone(),
            });
            if v != SERVER_VERSION {
                warn!(
                    agent = %agent_id,
                    reported = %v,
                    server = SERVER_VERSION,
                    "agent version drift"
                );
                let _ = self.db_tx.try_send(DbWrite::Alerts {
                    alerts: vec![db::version_drift_alert(
                        &agent_id,
                        v,
                        SERVER_VERSION,
                        sentinel_common::now_ms().max(0),
                    )],
                });
            }
        }

        // M13: recovery hook — the agent may have been watched offline. Clear
        // the watch state and fire agent_online (the sweep's recovered-agents
        // pass is the safety net for any hook this misses).
        let recovered_offline_ms = {
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db::watch_clear(&conn, &agent_id).unwrap_or(None)
        };
        if let Some(offline_ms) = recovered_offline_ms {
            let now = sentinel_common::now_ms().max(0) as i64;
            let silent = ((now - offline_ms.max(0)) / 1000).max(0) as u64;
            let _ = self.db_tx.try_send(DbWrite::Alerts {
                alerts: vec![db::watch_online_alert(&agent_id, silent, now)],
            });
        }

        // M4 (§4.8): registry entry + command forwarder. The writer moves
        // into this task; everything server->agent from here on (SCA
        // policies, scan verdicts, active-response commands) goes through
        // cmd_tx, so the API can push to a live session at any time.
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerMsg>(16);
        let mut fw_writer = writer;
        let fw_agent = agent_id.clone();
        let fw = tokio::spawn(async move {
            while let Some(msg) = cmd_rx.recv().await {
                if send_msg(&mut fw_writer, &msg).await.is_err() {
                    debug!(agent = %fw_agent, "command forwarder: agent gone");
                    break;
                }
            }
        });
        self.ar_senders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(agent_id.clone(), cmd_tx.clone());

        // M4: push every SCA policy to the agent (runs on connect; the agent
        // re-runs per interval_secs). Policy content is trusted server-side.
        for pol in &*self.sca_policies {
            let args = serde_json::to_value(pol).unwrap_or(Value::Null);
            if let Err(e) = cmd_tx.try_send(ServerMsg::Command {
                name: "sca".into(),
                args,
            }) {
                warn!(agent = %agent_id, policy = %pol.id, "sca policy push failed: {e}");
            }
        }

        // In-flight malware uploads for this connection (M3).
        let mut uploads: HashMap<String, Upload> = HashMap::new();

        // 4. Stream loop.
        let mut read_err: Option<anyhow::Error> = None;
        let mut shutdown = self.shutdown.clone();
        loop {
            let line = tokio::select! {
                r = read_line(&mut reader) => match r {
                    Ok(Some(l)) => l,
                    Ok(None) => break, // clean EOF
                    Err(e) => {
                        // Fall through to the shared cleanup below: the forwarder
                        // owns the writer half and the ar_senders clone keeps
                        // cmd_rx open, so skipping cleanup would leak the task +
                        // the write half (a server-initiated close never sends
                        // FIN, the agent never learns it was disconnected).
                        read_err = Some(e);
                        break;
                    }
                },
                // Server shutdown: end the connection like a clean EOF — the
                // task owns an AgentPort clone (a db_tx sender), so it must
                // end for the writer channel to close.
                _ = shutdown_now(&mut shutdown) => break,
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
                    let _ = self
                        .db_tx
                        .send(DbWrite::Heartbeat {
                            agent_id: agent_id.clone(),
                            ts_ms,
                            rss_kb,
                        })
                        .await;
                }
                Ok(AgentMsg::ScanRequest {
                    scan_id,
                    path,
                    size,
                }) => {
                    uploads.insert(
                        scan_id,
                        Upload {
                            path,
                            declared: size,
                            buf: Vec::new(),
                        },
                    );
                    debug!(agent = %agent_id, "scan upload started");
                }
                Ok(AgentMsg::ScanChunk { scan_id, data, .. }) => {
                    // TCP preserves order, so chunks append as they arrive.
                    if let Some(up) = uploads.get_mut(&scan_id) {
                        const MAX_UPLOAD: u64 = 64 * 1024 * 1024;
                        match B64.decode(data.as_bytes()) {
                            Ok(bytes) => {
                                if up.buf.len() as u64 + bytes.len() as u64 > MAX_UPLOAD {
                                    warn!(agent = %agent_id, "upload exceeds 64 MiB cap, dropping");
                                    uploads.remove(&scan_id);
                                } else {
                                    up.buf.extend_from_slice(&bytes);
                                }
                            }
                            Err(e) => warn!(agent = %agent_id, "bad base64 in scan chunk: {e}"),
                        }
                    }
                }
                Ok(AgentMsg::ScanComplete { scan_id }) => {
                    if let Some(up) = uploads.remove(&scan_id) {
                        self.finish_scan(&agent_id, &cmd_tx, scan_id, up).await;
                    }
                }
                // M11: cert renewal over the already-authenticated session —
                // no enrollment key burned. Same gate as Hello (known + not
                // revoked); the reply flows through the cmd forwarder like
                // every other server→agent frame. The agent writes the new
                // identity and reconnects with it.
                Ok(AgentMsg::CertRenew { agent_id: req_id }) => {
                    if req_id != agent_id {
                        warn!(agent = %agent_id, %req_id, "cert renew id mismatch");
                        let _ = cmd_tx
                            .send(ServerMsg::Error {
                                message: "cert renew: agent_id mismatch".into(),
                            })
                            .await;
                    } else {
                        let ok = {
                            let conn = self
                                .db
                                .lock()
                                .map_err(|e| anyhow::anyhow!("db lock poisoned: {e}"))?;
                            db::agent_exists(&conn, &agent_id) && !db::is_revoked(&conn, &agent_id)
                        };
                        if !ok {
                            warn!(agent = %agent_id, "cert renewal rejected: unknown or revoked");
                            let _ = cmd_tx
                                .send(ServerMsg::Error {
                                    message: "cert renewal rejected: unknown or revoked agent".into(),
                                })
                                .await;
                        } else {
                            match self.pki.issue_agent_cert(&agent_id) {
                                Ok((cert_pem, key_pem)) => {
                                    info!(agent = %agent_id, "agent cert renewed");
                                    let _ = cmd_tx
                                        .send(ServerMsg::CertRenewed {
                                            cert_pem,
                                            key_pem: key_pem.as_str().to_string(),
                                        })
                                        .await;
                                }
                                Err(e) => {
                                    warn!(agent = %agent_id, "cert issuance failed: {e:#}");
                                    let _ = cmd_tx
                                        .send(ServerMsg::Error {
                                            message: "cert issuance failed".into(),
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                }
                Ok(other) => debug!(agent = %agent_id, "unexpected message: {other:?}"),
                Err(e) => warn!(agent = %agent_id, "malformed message: {e}"),
            }
        }
        info!(agent = %agent_id, "agent disconnected");
        self.broadcast_agent(&agent_id, "disconnected");
        // M4 (§4.8): deregister and stop the command forwarder (it owns the
        // writer half; dropping it closes the stream cleanly).
        self.ar_senders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&agent_id);
        fw.abort();
        match read_err {
            Some(e) => Err(e).context("read failed"),
            None => Ok(()),
        }
    }

    /// M4 (§4.8): push a command (active response) to a live agent session.
    /// Returns false when the agent is not connected or its queue is full —
    /// callers record that as status 'no_agent' (requests are never queued).
    pub fn send_command(&self, agent_id: &str, msg: ServerMsg) -> bool {
        let senders = self.ar_senders.lock().unwrap_or_else(|e| e.into_inner());
        match senders.get(agent_id) {
            Some(tx) => tx.try_send(msg).is_ok(),
            None => false,
        }
    }

    fn broadcast_agent(&self, agent_id: &str, status: &str) {
        let msg = serde_json::json!({ "type": "agent", "agent_id": agent_id, "status": status });
        // Ignore send errors: no subscribers is the normal case.
        let _ = self.ws_tx.send(msg.to_string());
    }

    /// Store one SCA report: latest result per (agent, policy, check).
    fn ingest_sca(&self, agent_id: &str, ev: &Event) {
        let Ok(report) = serde_json::from_value::<ScaReport>(ev.payload.clone()) else {
            warn!(agent = %agent_id, "malformed sca report dropped");
            return;
        };
        let sentinel_common::ScaReport {
            policy_id,
            ts_ms,
            results,
        } = report;
        if results.is_empty() {
            return;
        }
        let rows: Vec<db::ScaResultRow> = results
            .into_iter()
            .map(|r| db::ScaResultRow {
                agent_id: agent_id.to_string(),
                policy_id: policy_id.clone(),
                check_id: r.check_id,
                passed: r.passed,
                exit_code: r.exit_code,
                output: r.output,
                error: r.error,
                ts_ms: ts_ms as i64,
            })
            .collect();
        info!(agent = %agent_id, policy = %policy_id, checks = rows.len(), "sca report stored");
        if let Err(e) = self.db_tx.try_send(DbWrite::ScaUpsert { rows }) {
            warn!("sca channel saturated or closed: {e}");
        }
    }

    /// M4 (§4.8): store an active-response audit report and complete the
    /// request row. Rejections additionally raise an alert — §4.8 requires
    /// excess requests to be "rejected and alerted, not queued".
    fn ingest_ar(&self, agent_id: &str, ev: &Event) {
        let Ok(audit) = serde_json::from_value::<ActiveResponseAudit>(ev.payload.clone()) else {
            warn!(agent = %agent_id, "malformed active_response audit dropped");
            return;
        };
        let ts_ms = audit.ts_ms as i64;
        if let Err(e) = self.db_tx.try_send(DbWrite::ArComplete {
            request_id: audit.request_id.clone(),
            status: audit.status.clone(),
            exit_code: audit.exit_code.map(i64::from),
            output: audit.output.clone(),
            reason: audit.reason.clone().unwrap_or_default(),
            completed_ms: ts_ms,
            argv: serde_json::to_string(&audit.argv).unwrap_or_else(|_| "[]".into()),
        }) {
            warn!("active_response audit channel saturated: {e}");
        }
        if audit.status == "rejected" {
            let alert = AlertIn {
                agent_id: agent_id.to_string(),
                rule_id: 9001, // reserved: 9001 = active-response rejection (§4.8)
                level: 7,
                group: "active_response".into(),
                description: format!(
                    "active response '{}' rejected by agent: {}",
                    audit.script,
                    audit.reason.as_deref().unwrap_or("?")
                ),
                mitre: "[]".into(),
                dedup_key: format!("ar_rejected:{}", audit.request_id),
                payload: serde_json::to_string(&audit).unwrap_or_else(|_| "{}".into()),
                ts_ms,
                window_ms: 3_600_000,
            };
            self.broadcast_alerts(&[alert.clone()]);
            if let Err(e) = self.db_tx.try_send(DbWrite::Alerts {
                alerts: vec![alert],
            }) {
                warn!("alert channel saturated or closed: {e}");
            }
        }
    }

    /// Auto-patch (post-M10): complete the `patch_runs` row, alert on a
    /// failed run, and re-snapshot the agent's vulnerability counts so the
    /// dashboard chart drops immediately after the upgrade.
    fn ingest_patch(&self, agent_id: &str, ev: &Event) {
        let Ok(rep) = serde_json::from_value::<PatchReport>(ev.payload.clone()) else {
            warn!(agent = %agent_id, "malformed patch report dropped");
            return;
        };
        info!(
            agent = %agent_id, request_id = %rep.request_id, status = %rep.status,
            upgraded = rep.upgraded.unwrap_or(0), "auto-patch report"
        );
        if let Err(e) = self.db_tx.try_send(DbWrite::PatchComplete {
            request_id: rep.request_id.clone(),
            status: rep.status.clone(),
            exit_code: rep.exit_code.map(i64::from),
            upgraded: rep.upgraded.map(i64::from),
            newly_installed: rep.newly_installed.map(i64::from),
            removed: rep.removed.map(i64::from),
            not_upgraded: rep.not_upgraded.map(i64::from),
            reboot_required: rep.reboot_required,
            output_tail: rep.output_tail.clone(),
            finished_ms: sentinel_common::now_ms().max(0) as i64,
        }) {
            warn!("patch report channel saturated: {e}");
        }
        // Surface the latest report state on the schedule config (the UI
        // reads it back via GET /patch/config).
        if let Ok(g) = self.db.lock() {
            let mut cfg = crate::api::read_patch_config(&g);
            cfg.last_status = rep.status.clone();
            cfg.last_done_ms = sentinel_common::now_ms().max(0) as i64;
            if let Err(e) = crate::api::write_patch_config(&g, &cfg) {
                warn!("patch config stamp failed: {e}");
            }
        }
        if rep.status != "ok" {
            // Reserved rule id 9002: auto-patch run failure (no rules.toml
            // entry — synthesized like the 9001 rejection above).
            let alert = AlertIn {
                agent_id: agent_id.to_string(),
                rule_id: 9002,
                level: 6,
                group: "active_response".into(),
                description: format!(
                    "auto-patch run {} failed ({}): exit {}",
                    rep.request_id,
                    rep.status,
                    rep.exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "?".into())
                ),
                mitre: "[]".into(),
                dedup_key: format!("patch_failed:{}", rep.request_id),
                payload: serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                ts_ms: sentinel_common::now_ms().max(0) as i64,
                window_ms: 3_600_000,
            };
            self.broadcast_alerts(&[alert.clone()]);
            if let Err(e) = self.db_tx.try_send(DbWrite::Alerts {
                alerts: vec![alert],
            }) {
                warn!("alert channel saturated or closed: {e}");
            }
        }
        // Re-snapshot so the vuln chart reflects the post-upgrade state
        // without waiting for the daily timer (inventory may lag one cycle;
        // the timer catches any drift the next day).
        self.snapshot_vulns(agent_id);
    }

    /// Per-agent vulnerability snapshot for the stats chart: latest
    /// inventory -> debsecan match -> severity/KEV counts upserted into
    /// `vuln_stats` under today's UTC day bucket. No-op when feeds or an
    /// inventory are missing (the daily timer retries).
    fn snapshot_vulns(&self, agent_id: &str) {
        let guard = match self.db.lock() {
            Ok(g) => g,
            Err(e) => {
                warn!("db lock poisoned (vuln snapshot): {e}");
                return;
            }
        };
        let conn = &guard;
        // Suites come from the debsecan feed store (feed_meta 'suites' is a
        // comma-joined list, not JSON — stored_suites is the canonical reader).
        let suite_refs: Vec<String> = crate::debsecan::stored_suites(conn).unwrap_or_default();
        if suite_refs.is_empty() {
            info!("vuln snapshot {agent_id}: skipped (no suites in the feed store)");
            return; // feeds not loaded yet
        }
        let inv = match db::latest_inventory_with_ts(conn, agent_id) {
            Ok(Some(v)) => v,
            other => {
                info!("vuln snapshot {agent_id}: skipped (no inventory: {other:?})");
                return;
            }
        };
        let packages = crate::api::payload_packages(&inv.1);
        let refs: Vec<&str> = suite_refs.iter().map(String::as_str).collect();
        let report = match crate::debsecan::match_debsecan(conn, &packages, &refs) {
            Ok(r) => r,
            Err(e) => {
                warn!(agent = %agent_id, "vuln snapshot match_debsecan failed: {e}");
                return;
            }
        };
        // Severity/KEV classification comes from the NVD store (shared with
        // the backfill-vuln-stats CLI); the active series counts the hits
        // the feed carries no fix version for yet (open/undetermined).
        let all = crate::advisory::sev_kev_counts(conn, &report.hits);
        let active: Vec<crate::advisory::CveHit> = report
            .hits
            .iter()
            .filter(|h| crate::advisory::is_active_hit(h))
            .cloned()
            .collect();
        let act = crate::advisory::sev_kev_counts(conn, &active);
        let day_ms = today_ms();
        if let Err(e) = conn.execute(
            "INSERT INTO vuln_stats(day_ms, agent_id, hits, critical, high, medium, low, kev,
                                    active_hits, active_critical, active_high, active_medium, active_low)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(day_ms, agent_id) DO UPDATE SET
               hits = excluded.hits, critical = excluded.critical, high = excluded.high,
               medium = excluded.medium, low = excluded.low, kev = excluded.kev,
               active_hits = excluded.active_hits, active_critical = excluded.active_critical,
               active_high = excluded.active_high, active_medium = excluded.active_medium,
               active_low = excluded.active_low",
            rusqlite::params![
                day_ms,
                agent_id,
                report.hits.len() as i64,
                all.0 as i64,
                all.1 as i64,
                all.2 as i64,
                all.3 as i64,
                all.4 as i64,
                active.len() as i64,
                act.0 as i64,
                act.1 as i64,
                act.2 as i64,
                act.3 as i64
            ],
        ) {
            warn!(agent = %agent_id, "vuln_stats upsert failed: {e}");
        } else {
            info!(agent = %agent_id,
                "vuln snapshot stored: hits={} crit={} high={} med={} low={} kev={} | active={} a crit={} high={} med={} low={}",
                report.hits.len(), all.0, all.1, all.2, all.3, all.4,
                active.len(), act.0, act.1, act.2, act.3);
        }
    }

    /// Daily-timer entry point: snapshot every registered agent.
    pub fn snapshot_vulns_all(&self) {
        let agents = {
            let guard = match self.db.lock() {
                Ok(g) => g,
                Err(e) => {
                    warn!("db lock poisoned (vuln snapshot all): {e}");
                    return;
                }
            };
            db::list_agents(&guard).unwrap_or_default()
        };
        info!("vuln snapshot round: {} agents", agents.len());
        for a in &agents {
            self.snapshot_vulns(&a.agent_id);
        }
    }

    fn push_events(&self, agent_id: String, events: Vec<Event>) {
        let now_ms = sentinel_common::now_ms().max(0) as u64;

        // --- M4 SCA + active-response ingestion (before the rule engine:
        //     these are control-plane payloads, never alert material) ---
        for ev in &events {
            match ev.kind.as_str() {
                "sca" => self.ingest_sca(&agent_id, ev),
                "active_response" => self.ingest_ar(&agent_id, ev),
                "patch" => self.ingest_patch(&agent_id, ev),
                _ => {}
            }
        }

        // --- M4 anomaly pass: the engine ingests every event kind ---
        let mut findings: Vec<anomaly::Finding> = Vec::new();
        {
            let mut eng = self.anomaly.lock().unwrap_or_else(|e| e.into_inner());
            findings.extend(eng.tick(now_ms));
            for ev in &events {
                findings.extend(eng.ingest(&agent_id, ev, now_ms));
            }
        }
        // Package drift needs the DB (snapshots can be large, so they stay
        // out of the engine's per-agent document).
        for ev in &events {
            if ev.kind == "inventory" {
                findings.extend(self.pkg_drift(&agent_id, ev, now_ms));
                // OS tracking (auto-patch generalization): the agent
                // flattens /etc/os-release into the inventory payload root;
                // copy the identifiers onto the agents row so the host
                // list can show the OS and the package manager.
                if let serde_json::Value::Object(map) = &ev.payload {
                    let s = |k: &str| map.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    let id = s("id");
                    if !id.is_empty() {
                        let pretty = s("pretty_name");
                        let name = if pretty.is_empty() { s("name") } else { pretty };
                        if let Ok(guard) = self.db.lock() {
                            if let Err(e) = db::set_agent_os(
                                &guard,
                                &agent_id,
                                &id,
                                &s("id_like"),
                                &s("version_id"),
                                &name,
                            ) {
                                debug!("set_agent_os {agent_id}: {e}");
                            }
                        }
                    }
                }
            }
        }

        // --- detection pass on log/fim/rootcheck events (M1: decoders +
        //     rules; M16: FIM events ride along as synthetic
        //     "fim <action> <path>" lines, and the correlator gives rules
        //     with a [[rule.correlation]] gate their recent history) ---
        let mut alerts: Vec<AlertIn> = Vec::new();
        let mut corr = self.correlator.lock().unwrap_or_else(|e| e.into_inner());
        for ev in &events {
            let line = match ev.kind.as_str() {
                "log" | "rootcheck" => ev
                    .payload
                    .get("line")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                "fim" => {
                    let action = ev.payload.get("action").and_then(Value::as_str).unwrap_or("");
                    let path = ev.payload.get("path").and_then(Value::as_str).unwrap_or("");
                    if action.is_empty() || path.is_empty() {
                        continue;
                    }
                    format!("fim {action} {path}")
                }
                _ => continue,
            };
            if line.is_empty() {
                continue;
            }
            for cand in self.rules.evaluate_with(&mut corr, &agent_id, &line, ev.ts_ms as i64) {
                alerts.push(candidate_to_alert(&agent_id, cand, ev.ts_ms));
            }
        }
        // Anomaly findings ride the same rules pipeline as synthetic lines,
        // so severity, MITRE, group and dedup stay in rules.toml.
        for f in &findings {
            let line = format!("anomaly {}: {}", f.check, f.msg);
            for cand in self.rules.evaluate_with(&mut corr, &agent_id, &line, f.ts_ms as i64) {
                alerts.push(candidate_to_alert(&agent_id, cand, f.ts_ms));
            }
        }
        drop(corr);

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
        if let Err(e) = self.db_tx.try_send(DbWrite::Events {
            agent_id: agent_id.clone(),
            rows,
        }) {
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

    /// Reassemble-verify, hash, scan, and report one uploaded file (M3).
    /// Runs inline on this connection's task: homelab files are small and the
    /// YARA timeout caps worst-case work; this never blocks other agents.
    /// The verdict rides the connection's command channel (M4 forwarder).
    async fn finish_scan(
        &self,
        agent_id: &str,
        cmd_tx: &mpsc::Sender<ServerMsg>,
        scan_id: String,
        up: Upload,
    ) {
        let Upload {
            path,
            declared,
            buf,
        } = up;
        let ts_ms = sentinel_common::now_ms() as i64;

        // The agent declared a size; verify what actually arrived.
        if buf.len() as u64 != declared {
            let detail = format!("size mismatch: declared {declared}, received {}", buf.len());
            warn!(agent = %agent_id, scan_id = %scan_id, "{detail}");
            if let Err(e) = cmd_tx.try_send(ServerMsg::ScanVerdict {
                scan_id: scan_id.clone(),
                verdict: "error".into(),
                detail,
            }) {
                debug!(agent = %agent_id, scan_id = %scan_id, "verdict not delivered: {e}");
            }
            let _ = self.db_tx.try_send(DbWrite::MalwareScan(MalwareScanIn {
                agent_id: agent_id.to_string(),
                scan_id,
                path,
                size: buf.len() as u64,
                sha256: String::new(),
                verdict: "error".into(),
                hits: "[]".into(),
                ts_ms,
            }));
            return;
        }

        let sha256 = scanner::YaraScanner::sha256_hex(&buf);
        let hits: Vec<scanner::ScanHit> = self.scanner.scan(&buf, &sha256);
        let verdict = if hits.is_empty() { "clean" } else { "hit" };
        let detail = if hits.is_empty() {
            "no detections".to_string()
        } else {
            hits.iter()
                .map(|h| h.rule.clone())
                .collect::<Vec<_>>()
                .join(", ")
        };
        debug!(agent = %agent_id, scan_id = %scan_id, verdict, sha256 = %sha256, "scan complete");

        if let Err(e) = cmd_tx.try_send(ServerMsg::ScanVerdict {
            scan_id: scan_id.clone(),
            verdict: verdict.to_string(),
            detail: detail.clone(),
        }) {
            debug!(agent = %agent_id, scan_id = %scan_id, "verdict not delivered: {e}");
        }

        let hits_json = serde_json::to_string(&hits).unwrap_or_else(|_| "[]".into());
        let _ = self.db_tx.try_send(DbWrite::MalwareScan(MalwareScanIn {
            agent_id: agent_id.to_string(),
            scan_id,
            path,
            size: buf.len() as u64,
            sha256: sha256.clone(),
            verdict: verdict.to_string(),
            hits: hits_json,
            ts_ms,
        }));

        // A hit also raises a critical dashboard alert.
        if verdict == "hit" {
            let alert = AlertIn {
                agent_id: agent_id.to_string(),
                rule_id: 0, // reserved: 0 = malware alert (not a rules.toml rule)
                level: 15,
                group: "malware".into(),
                description: format!("malware scan hit: {detail}"),
                mitre: "[]".into(),
                dedup_key: format!("malware:{sha256}"),
                payload: serde_json::json!({
                    "verdict": verdict,
                    "detail": detail,
                    "hits": hits,
                })
                .to_string(),
                ts_ms,
                window_ms: 3_600_000, // dedupe repeat scans of the same file for 1 h
            };
            self.broadcast_alerts(&[alert.clone()]);
            if let Err(e) = self.db_tx.try_send(DbWrite::Alerts {
                alerts: vec![alert],
            }) {
                warn!("alert channel saturated or closed: {e}");
            }
        }
    }

    /// M4 package drift: diff the inventory's package set against the last
    /// snapshot stored in the DB. The first inventory is the baseline.
    /// Snapshots live in `anomaly_state`, not in the engine's document,
    /// because a 20k-package map would bloat the per-agent doc.
    fn pkg_drift(&self, agent_id: &str, ev: &Event, now_ms: u64) -> Vec<anomaly::Finding> {
        let mut out = Vec::new();
        let Some(arr) = ev
            .payload
            .get("packages")
            .and_then(|p| p.get("packages"))
            .and_then(Value::as_array)
        else {
            return out; // collect_packages off, or nothing reported
        };
        let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
        for p in arr {
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                continue;
            };
            let version = p
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            map.insert(name.to_string(), version);
        }
        if map.is_empty() {
            return out;
        }
        // BTreeMap serializes sorted, so the hash is order-stable.
        let canon = serde_json::to_string(&map).unwrap_or_else(|_| "{}".into());
        let hash = blake3::hash(canon.as_bytes()).to_hex().to_string();
        let stored = {
            let conn = match self.db.lock() {
                Ok(c) => c,
                Err(e) => {
                    warn!("db lock poisoned: {e}");
                    return out;
                }
            };
            db::get_anomaly_row(&conn, agent_id, "inventory", "packages").unwrap_or(None)
        };
        let Some(stored) = stored else {
            // First snapshot: baseline, no findings.
            self.persist_pkg_snapshot(agent_id, &hash, &map, now_ms);
            return out;
        };
        let v: Value = serde_json::from_str(&stored).unwrap_or(Value::Null);
        if v.get("hash").and_then(Value::as_str) == Some(hash.as_str()) {
            return out; // unchanged
        }
        let old: std::collections::BTreeMap<String, String> =
            serde_json::from_value(v.get("pkgs").cloned().unwrap_or(Value::Null))
                .unwrap_or_default();

        const BUDGET: usize = 8;
        let mut truncated = 0usize;
        for (name, ver) in &map {
            match old.get(name) {
                None => {
                    if out.len() < BUDGET {
                        out.push(anomaly::Finding::new(
                            "pkg_added",
                            now_ms,
                            format!("package installed: {name} {ver}"),
                        ));
                    } else {
                        truncated += 1;
                    }
                }
                Some(old_ver) if old_ver != ver => {
                    if out.len() < BUDGET {
                        out.push(anomaly::Finding::new(
                            "pkg_changed",
                            now_ms,
                            format!("package version changed: {name} {old_ver} -> {ver}"),
                        ));
                    } else {
                        truncated += 1;
                    }
                }
                Some(_) => {}
            }
        }
        for name in old.keys() {
            if !map.contains_key(name) {
                if out.len() < BUDGET {
                    out.push(anomaly::Finding::new(
                        "pkg_removed",
                        now_ms,
                        format!("package removed: {name}"),
                    ));
                } else {
                    truncated += 1;
                }
            }
        }
        if truncated > 0 {
            if let Some(last) = out.last_mut() {
                last.msg
                    .push_str(&format!(" (+{truncated} more drift entries)"));
            }
        }
        self.persist_pkg_snapshot(agent_id, &hash, &map, now_ms);
        out
    }

    fn persist_pkg_snapshot(
        &self,
        agent_id: &str,
        hash: &str,
        map: &std::collections::BTreeMap<String, String>,
        now_ms: u64,
    ) {
        let data = serde_json::json!({ "hash": hash, "pkgs": map }).to_string();
        let row = db::AnomalyRow {
            agent_id: agent_id.to_string(),
            stream: "inventory".into(),
            key: "packages".into(),
            data,
            updated_ms: now_ms as i64,
        };
        if let Err(e) = self
            .db_tx
            .try_send(DbWrite::AnomalyPersist { rows: vec![row] })
        {
            warn!("anomaly persist channel saturated or closed: {e}");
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

/// Today's UTC day bucket (millis at 00:00 UTC) — the `vuln_stats` day key.
fn today_ms() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    now.div_euclid(86_400_000) * 86_400_000
}
