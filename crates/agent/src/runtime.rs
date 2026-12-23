//! Agent runtime: connect, handshake, then maintain one NDJSON session.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sentinel_common::{
    AgentMsg, ArCommand, Event, ScaPolicy, SecretString, ServerMsg, PROTOCOL_VERSION,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::collect::{self, now_ms};
use crate::config::AgentConfig;
use crate::tls::client_tls_config;

pub async fn run(cfg: AgentConfig) -> Result<()> {
    if cfg.agent_id.is_empty() {
        bail!("not enrolled — run `sentinel-agent enroll` first");
    }
    // M9 tamper watch (process lifetime): session() publishes the currently
    // loaded client key here; every 5 min we re-hash it against its
    // construction fingerprint — a mismatch means in-place memory tampering.
    let key_slot: Arc<std::sync::Mutex<Option<Arc<SecretString>>>> =
        Arc::new(std::sync::Mutex::new(None));
    {
        let slot = Arc::clone(&key_slot);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(300));
            iv.tick().await; // first tick is immediate
            loop {
                iv.tick().await;
                let cur = slot.lock().map(|g| g.clone()).ok().flatten();
                if let Some(k) = cur {
                    if !k.intact() {
                        warn!(
                            "memory hardening: client key memory changed since load — tamper suspected"
                        );
                    }
                }
            }
        });
    }
    #[cfg(feature = "hardened-memory")]
    info!("memory hardening active (zeroize + mlock + 5m tamper watch)");
    let mut backoff = Duration::from_secs(1);
    loop {
        let result = tokio::select! {
            r = session(&cfg, &key_slot) => r,
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                return Ok(());
            }
        };
        match result {
            Ok(()) => {
                info!("session ended");
                backoff = Duration::from_secs(1);
            }
            Err(e) => warn!("session error: {e:#}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = tokio::signal::ctrl_c() => { info!("shutting down"); return Ok(()); }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn session(
    cfg: &AgentConfig,
    key_slot: &Arc<std::sync::Mutex<Option<Arc<SecretString>>>>,
) -> Result<()> {
    let ca_pem = std::fs::read_to_string(&cfg.ca_cert_path)
        .with_context(|| format!("reading CA cert {}", cfg.ca_cert_path))?;
    let cert_pem = std::fs::read_to_string(&cfg.client_cert_path)
        .with_context(|| format!("reading client cert {}", cfg.client_cert_path))?;
    // M9: the client private key is the agent's crown jewel — wrap it so a
    // hardened build zeroizes the PEM copy on drop and mlocks it against
    // swapping; publish it for the tamper watch (the Arc keeps it alive
    // across reconnects so the watch always tracks the current key).
    let key_pem = Arc::new(SecretString::from_string(
        std::fs::read_to_string(&cfg.client_key_path)
            .with_context(|| format!("reading client key {}", cfg.client_key_path))?,
    ));
    if let Ok(mut g) = key_slot.lock() {
        *g = Some(Arc::clone(&key_pem));
    }
    let tls = client_tls_config(&ca_pem, Some((&cert_pem, key_pem.as_str())))?;
    let name = cfg.tls_server_name()?;

    let tcp = TcpStream::connect(&cfg.server)
        .await
        .with_context(|| format!("connecting to {}", cfg.server))?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .context("TLS handshake failed")?;
    info!("TLS connected to {}", cfg.server);

    let (rd, wr) = tokio::io::split(stream);
    let (write_tx, mut write_rx) = mpsc::channel::<AgentMsg>(256);
    let (event_tx, event_rx) = mpsc::channel::<Event>(8192);
    // M3: FIM-flagged paths go here; the uploader streams them to the server.
    let (scan_tx, scan_rx) = mpsc::channel::<String>(64);
    let mut set = tokio::task::JoinSet::new();

    // M3 scan uploader: lives and dies with this session's JoinSet.
    {
        let up_tx = write_tx.clone();
        set.spawn(async move { crate::scanner::upload_loop(up_tx, scan_rx).await });
    }

    // Writer task: everything serialized goes to the socket.
    set.spawn(async move {
        let mut w = BufWriter::new(wr);
        while let Some(msg) = write_rx.recv().await {
            let mut s = match serde_json::to_string(&msg) {
                Ok(s) => s,
                Err(e) => {
                    warn!("message serialization failed: {e}");
                    continue;
                }
            };
            s.push('\n');
            let res = w.write_all(s.as_bytes()).await;
            let res = match res {
                Ok(()) => w.flush().await,
                Err(e) => Err(e),
            };
            if let Err(e) = res {
                warn!("write failed: {e}");
                break;
            }
        }
        debug!("writer task done");
    });

    // Heartbeat task.
    {
        let write_tx = write_tx.clone();
        let agent_id = cfg.agent_id.clone();
        let period = cfg.heartbeat_secs.max(1);
        set.spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(period));
            t.tick().await; // first tick is immediate
            loop {
                t.tick().await;
                let m = AgentMsg::Heartbeat {
                    agent_id: agent_id.clone(),
                    ts_ms: now_ms(),
                    rss_kb: collect::current_rss_kb(),
                };
                if write_tx.send(m).await.is_err() {
                    break;
                }
            }
        });
    }

    // Batcher: events -> Batch frames (max 64 events or 1s window).
    {
        let write_tx = write_tx.clone();
        let mut event_rx = event_rx;
        set.spawn(async move {
            let mut batch: Vec<Event> = Vec::with_capacity(64);
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.tick().await;
            loop {
                tokio::select! {
                    ev = event_rx.recv() => match ev {
                        Some(ev) => {
                            batch.push(ev);
                            if batch.len() >= 64 {
                                let events = std::mem::take(&mut batch);
                                if write_tx.send(AgentMsg::Batch { events }).await.is_err() { break; }
                            }
                        }
                        None => break,
                    },
                    _ = tick.tick() => {
                        if !batch.is_empty() {
                            let events = std::mem::take(&mut batch);
                            if write_tx.send(AgentMsg::Batch { events }).await.is_err() { break; }
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let _ = write_tx.send(AgentMsg::Batch { events: batch }).await;
            }
        });
    }

    // Inventory: once at start, then every inventory_interval_secs (0 = once).
    {
        let cfg_inv = cfg.clone();
        let tx = event_tx.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(cfg_inv.inventory_interval_secs.max(1)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // skip the immediate first tick
            loop {
                let ev = Event {
                    agent_id: cfg_inv.agent_id.clone(),
                    kind: "inventory".to_string(),
                    ts_ms: now_ms(),
                    payload: collect::inventory_snapshot(&cfg_inv),
                };
                if tx.send(ev).await.is_err() {
                    break;
                }
                if cfg_inv.inventory_interval_secs == 0 {
                    break;
                }
                interval.tick().await;
            }
        });
    }

    // rootcheck-lite (M3): periodic local heuristics (hidden procs, SUID
    // drift, world-writable cron/systemd, suspicious listeners).
    if cfg.rootcheck_interval_secs > 0 {
        let rtx = event_tx.clone();
        let rcfg = cfg.clone();
        set.spawn(async move { crate::rootcheck::run_loop(rcfg, rtx).await });
    }

    // SCA (M4): policies pushed by the server run here. Each policy runs
    // immediately on push; interval_secs > 0 re-runs it on that cadence.
    // A re-push of the same policy id replaces (aborts) the previous runner.
    let (sca_tx, mut sca_rx) = mpsc::channel::<ScaPolicy>(8);
    {
        let tx = event_tx.clone();
        let agent_id = cfg.agent_id.clone();
        set.spawn(async move {
            let mut running: std::collections::HashMap<String, tokio::task::JoinHandle<()>> =
                std::collections::HashMap::new();
            while let Some(policy) = sca_rx.recv().await {
                let id = policy.id.clone();
                if let Some(old) = running.remove(&id) {
                    old.abort(); // policy replaced
                }
                let interval = policy.interval_secs;
                let tx = tx.clone();
                let aid = agent_id.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        let report = crate::sca::run_policy(&aid, &policy).await;
                        let ev = Event {
                            agent_id: aid.clone(),
                            kind: "sca".to_string(),
                            ts_ms: now_ms(),
                            payload: serde_json::to_value(&report).unwrap_or_default(),
                        };
                        if tx.send(ev).await.is_err() {
                            break; // session gone
                        }
                        if interval == 0 {
                            break; // run-once policy
                        }
                        tokio::time::sleep(Duration::from_secs(interval)).await;
                    }
                });
                running.insert(id, handle);
            }
            for (_, h) in running {
                h.abort();
            }
        });
    }

    // M4 active response (§4.8): allowlist + rate-limit gate live for the
    // whole process (cooldowns survive reconnects); each request is audited
    // locally (NDJSON) and reported back as an "active_response" event.
    let ar_allowlist = Arc::new(crate::ar::load_allowlist(cfg.ar_allowlist_path.as_deref()));
    let ar_gate = Arc::new(tokio::sync::Mutex::new(crate::ar::ArGate::new(
        cfg.ar_max_per_hour,
    )));
    let ar_tx = event_tx.clone();
    let ar_audit_path = cfg
        .ar_audit_path
        .clone()
        .unwrap_or_else(|| "active_response.log".to_string());
    let ar_allow = cfg.allow_active_response;
    if ar_allow {
        info!("active response ENABLED (allowlist-gated, audited)");
    }

    // M7 journald source: follow the journal on journald-only hosts.
    // Entries become plain "log" events — the same path as file tailing.
    if cfg.journald_enabled {
        info!(
            units = ?cfg.journald_units,
            cursor = %cfg.journald_cursor,
            "journald source enabled"
        );
        crate::journald::spawn(
            cfg.agent_id.clone(),
            cfg.journald_units.clone(),
            cfg.journald_cursor.clone(),
            event_tx.clone(),
        );
    }

    // Log tailers.
    let fim_tx = event_tx.clone();
    collect::spawn_log_tailers(
        cfg.agent_id.clone(),
        cfg.log_files.clone(),
        cfg.log_poll_ms,
        event_tx,
    );

    // File-integrity monitoring (per-session; the watcher is recreated on
    // reconnect, events during a reconnect gap are lost — same as log tailing).
    if !cfg.fim_dirs.is_empty() {
        if let Err(e) = crate::fim::spawn_fim(
            cfg.agent_id.clone(),
            cfg.fim_dirs.clone(),
            cfg.fim_excludes.clone(),
            cfg.fim_scan_secs,
            fim_tx,
            scan_tx,
        ) {
            warn!("FIM setup failed: {e:#}");
        }
    }

    // Hello + wait for ack.
    write_tx
        .send(AgentMsg::Hello {
            agent_id: cfg.agent_id.clone(),
            hostname: crate::enroll::hostname(),
            version: PROTOCOL_VERSION,
            agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        })
        .await
        .context("writer task gone before Hello")?;
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        set.shutdown().await;
        bail!("server closed the connection before ack");
    }
    match serde_json::from_str::<ServerMsg>(line.trim()) {
        Ok(ServerMsg::HelloAck { .. }) => {}
        Ok(ServerMsg::Error { message }) => {
            set.shutdown().await;
            bail!("server rejected agent: {message}");
        }
        Ok(other) => {
            set.shutdown().await;
            bail!("unexpected ack: {other:?}");
        }
        Err(e) => {
            set.shutdown().await;
            bail!("malformed ack: {e}");
        }
    }
    info!("connected as agent {}", cfg.agent_id);

    // M11: cert renewal — once the client cert's age passes
    // `renew_after_days` (default 30, on a 365-day lease) request a fresh
    // cert over this already-authenticated session: no enrollment key
    // burned, no re-enroll. The server answers CertRenewed (or Error when
    // revoked/unknown); on success the identity files are rewritten and we
    // reconnect with the new cert.
    let renew_threshold_secs = cfg.renew_after_days.saturating_mul(86_400) as i64;
    match cert_age_secs(&cert_pem) {
        Ok(age) if age >= renew_threshold_secs => {
            info!(
                age_days = age / 86_400,
                "client cert due for renewal — requesting over this session"
            );
            if write_tx
                .send(AgentMsg::CertRenew {
                    agent_id: cfg.agent_id.clone(),
                })
                .await
                .is_err()
            {
                warn!("writer task gone before cert renewal");
            }
        }
        Ok(_) => {}
        Err(e) => warn!("client cert age unreadable, skipping renewal check: {e:#}"),
    }

    // Read loop: the server only pushes config/command/error frames today.
    let mut buf = String::new();
    loop {
        buf.clear();
        match reader.read_line(&mut buf).await {
            Ok(0) => {
                info!("server closed connection");
                break;
            }
            Ok(_) => {}
            Err(e) => {
                warn!("read error: {e}");
                break;
            }
        }
        match serde_json::from_str::<ServerMsg>(buf.trim()) {
            Ok(ServerMsg::Config { .. }) => info!("config push received (apply logic lands in M1)"),
            Ok(ServerMsg::Command { name, args }) if name == "sca" => {
                match serde_json::from_value::<ScaPolicy>(args) {
                    Ok(policy) => {
                        info!(
                            policy = %policy.id,
                            checks = policy.checks.len(),
                            "sca policy received"
                        );
                        if sca_tx.send(policy).await.is_err() {
                            warn!("sca runner gone");
                        }
                    }
                    Err(e) => warn!("bad sca policy payload: {e}"),
                }
            }
            Ok(ServerMsg::Command { name, args }) if name == "ar" => {
                // §4.8: the server can only reference allowlist entry names;
                // the full gate chain runs agent-side and is audited twice.
                match serde_json::from_value::<ArCommand>(args) {
                    Ok(cmd) => {
                        info!(
                            request_id = %cmd.request_id,
                            script = %cmd.script,
                            "active response requested"
                        );
                        let allowlist = Arc::clone(&ar_allowlist);
                        let gate = Arc::clone(&ar_gate);
                        let tx = ar_tx.clone();
                        let agent_id = cfg.agent_id.clone();
                        let audit_path = std::path::PathBuf::from(&ar_audit_path);
                        tokio::spawn(async move {
                            // tokio Mutex: guard is Send across the exec await,
                            // and concurrent requests serialize (no cooldown race).
                            let mut g = gate.lock().await;
                            let audit =
                                crate::ar::handle(&cmd, ar_allow, &mut g, &allowlist, &audit_path)
                                    .await;
                            drop(g);
                            let ev = Event {
                                agent_id,
                                kind: "active_response".to_string(),
                                ts_ms: now_ms(),
                                payload: serde_json::to_value(&audit).unwrap_or_default(),
                            };
                            if tx.send(ev).await.is_err() {
                                warn!("ar audit report lost: session gone");
                            }
                        });
                    }
                    Err(e) => warn!("bad ar command payload: {e}"),
                }
            }
            // First-party auto-patch command (post-M10): fixed argv
            // `apt-get update` + `apt-get -y upgrade`, no shell, no allowlist
            // (the program ships with Sentinel). The `[auto_patch]` config
            // flag is the local kill switch; the schedule lives server-side.
            Ok(ServerMsg::Command { name, args }) if name == "apt_upgrade" => {
                if !cfg.auto_patch {
                    info!("apt_upgrade command ignored (auto_patch disabled in agent.toml)");
                } else {
                    let request_id = args
                        .get("request_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    info!(request_id = %request_id, "auto-patch requested");
                    let tx = ar_tx.clone();
                    let agent_id = cfg.agent_id.clone();
                    tokio::spawn(async move {
                        let rep = crate::patch::run_auto_patch(request_id).await;
                        let ev = Event {
                            agent_id,
                            kind: "patch".to_string(),
                            ts_ms: now_ms(),
                            payload: serde_json::to_value(rep).unwrap_or_default(),
                        };
                        if tx.send(ev).await.is_err() {
                            warn!("patch report lost: session gone");
                        }
                    });
                }
            }
            Ok(ServerMsg::Command { name, .. }) => {
                info!("command '{name}' received (unknown; ignoring)")
            }
            Ok(ServerMsg::Error { message }) => warn!("server error: {message}"),
            Ok(ServerMsg::HelloAck { .. }) => {}
            Ok(ServerMsg::ScanVerdict {
                scan_id,
                verdict,
                detail,
            }) => match verdict.as_str() {
                "hit" => warn!(scan_id = %scan_id, "MALWARE DETECTED: {detail}"),
                "error" => warn!(scan_id = %scan_id, "scan error: {detail}"),
                _ => info!(scan_id = %scan_id, "scan clean"),
            },
            // M11: fresh cert+key for this agent. Write both atomically and
            // reconnect — the next session presents the new identity. A
            // rejected renewal shows up as a plain server error above (the
            // old cert stays in place and the renewal is retried on the
            // next connect).
            Ok(ServerMsg::CertRenewed { cert_pem, key_pem }) => {
                match write_identity(cfg, &cert_pem, &key_pem) {
                    Ok(()) => {
                        info!("cert renewed — reconnecting with the new identity");
                        break;
                    }
                    Err(e) => warn!(
                        "cert renewed but identity write failed: {e:#} (retry on next connect)"
                    ),
                }
            }
            Err(e) => warn!("malformed server message: {e}"),
        }
    }
    set.shutdown().await;
    Ok(())
}

/// M11: age of the client cert in seconds (now minus not_before). Parsing
/// only — no crypto; x509-parser is already in the tree via rcgen.
fn cert_age_secs(cert_pem: &str) -> Result<i64> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let mut cur = std::io::Cursor::new(cert_pem.as_bytes());
    let der = rustls_pemfile::certs(&mut cur)
        .next()
        .transpose()?
        .context("client cert PEM contains no certificate")?;
    let (_rest, cert) = X509Certificate::from_der(&der)?;
    let not_before = cert.validity().not_before.timestamp();
    Ok(now_ms() as i64 / 1000 - not_before)
}

/// M11: write the renewed cert + key atomically (tmp file + rename; the
/// key gets 0600 like at enrollment). A crash mid-write leaves the old
/// identity intact.
fn write_identity(cfg: &AgentConfig, cert_pem: &str, key_pem: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for (path, data, mode) in [
        (cfg.client_cert_path.as_str(), cert_pem, None),
        (cfg.client_key_path.as_str(), key_pem, Some(0o600u32)),
    ] {
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, data).with_context(|| format!("writing {tmp}"))?;
        if let Some(m) = mode {
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(m))
                .with_context(|| format!("chmod 600 {tmp}"))?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("renaming {tmp} -> {path}"))?;
    }
    Ok(())
}
