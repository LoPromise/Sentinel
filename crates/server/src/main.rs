//! sentinel-server — the Wazuh replacement server.
//!
//! Two listeners:
//!   * agent port  — mTLS (server + client certs from the sentinel CA), NDJSON telemetry
//!   * API port    — HTTPS (enrollment + REST + built-in dashboard)
mod advisory;
mod agent_port;
mod anomaly;
mod api;
mod auth;
mod backup;
mod certs;
mod config;
mod db;
mod debsecan;
mod dpkgver;
mod kev;
mod notify;
mod nvd;
mod rules;
mod sca;
mod scanner;
mod throttle;
mod tls_listener;

use std::net::SocketAddr;
use std::io::Write;
use axum::serve::ListenerExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::server::TlsAcceptor;
use tracing::{info, warn};
use uuid::Uuid;

use certs::Pki;
use config::{NotificationsConfig, ServerConfig, WatchConfig};
use sentinel_common::SecretString;

/// M6 leak check: heap-profiled allocator when built with `--features dhat`
/// (scripts/dhat-leak.sh; the server dumps dhat-heap.json on clean exit).
#[cfg(feature = "dhat")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// Default rule files shipped with the binary; installed into the data dir
/// on first run so operators can edit them.
const DEFAULT_DECODERS: &str = include_str!("../../../rules/decoders.toml");
const DEFAULT_RULES: &str = include_str!("../../../rules/rules.toml");
/// Default SCA policy shipped with the binary (CIS-lite subset), installed
/// into <data_dir>/policies/ on first run so operators can edit it.
const DEFAULT_SCA: &str = include_str!("../../../policies/cis-lite.yaml");

/// Default YARA rule shipped with the binary: the EICAR test file detector.
/// Installed into <data_dir>/malware/ on first run so the FIM->scan path is
/// testable out of the box (PLAN.md success criterion 3). Harmless: it only
/// matches the standard EICAR signature, never real malware.
const DEFAULT_EICAR_YAR: &str = r#"rule EICAR_Antivirus_Test_File
{
    meta:
        description = "Detects the EICAR antivirus test file"
        author = "sentinel"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
"#;

/// Default IOC list template (empty). Operators add [[hashes]] / [[strings]]
/// entries; see scanner.rs for the on-disk shape.
const DEFAULT_IOCS_TOML: &str = r#"# Sentinel IOC lists (M3). Matched server-side with aho-corasick.
#
# [[hashes]]  sha256 hex digests of known-bad files.
# [[strings]] literal byte sequences looked for inside uploaded files.
#
# Example:
# [[hashes]]
# sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
# label = "eicar-test-file"
hashes = []
strings = []
"#;

#[derive(Parser, Debug)]
#[command(
    name = "sentinel-server",
    version,
    about = "Sentinel security server (Wazuh replacement)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the server (agent port + API)
    Run {
        /// TOML config file (optional; defaults apply otherwise)
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        agent_listen: Option<String>,
        /// YARA scan engine: auto | yara-x | libyara (default: [malware]
        /// scan_engine from the config, else auto). Needs the `libyara`
        /// build feature for anything but yara-x.
        #[arg(long, value_name = "ENGINE")]
        scan_engine: Option<String>,
        #[arg(long)]
        api_listen: Option<String>,
    },
    /// Generate a new enrollment key and print it
    NewKey {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// How many agents may use this key
        #[arg(long, default_value_t = 1)]
        uses: i64,
    },
    /// Revoke an agent's client cert (M11): refused at Hello and at cert
    /// renewal until a fresh enrollment of the same agent id lifts it
    RevokeAgent {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Agent id to revoke
        agent_id: String,
        /// Reason recorded in the DB
        #[arg(long, default_value = "manual")]
        reason: String,
    },
    /// Validate decoders/rules TOML and exit (CI / pre-deploy check)
    CheckRules {
        /// Rules directory (default: <data_dir>/rules, or embedded defaults)
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Download + ingest distro vulnerability feeds (Debian Security Tracker
    /// and the binary Packages index) into the advisory tables, plus the NVD
    /// CVE feed for CVSS enrichment
    RefreshFeeds {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Distro suites to track (repeatable). Default: trixie
        #[arg(long = "suite")]
        suites: Vec<String>,
        /// Offline: read plain (uncompressed) NVD JSON from this file
        #[arg(long)]
        nvd_file: Option<PathBuf>,
        /// Override the NVD feed URL (default: nvdcve-2.0-modified.json.gz)
        #[arg(long)]
        nvd_url: Option<String>,
        /// Skip the NVD feed (distro feeds only)
        #[arg(long)]
        no_nvd: bool,
        /// Offline: read the curated debsecan feed (zlib or plain) from this file
        #[arg(long)]
        debsecan_file: Option<PathBuf>,
        /// Override the debsecan feed URL (default: tracker/debsecan/release/1/<suite>)
        #[arg(long)]
        debsecan_url: Option<String>,
        /// Offline: read the CISA KEV catalog (plain JSON) from this file
        #[arg(long)]
        kev_file: Option<PathBuf>,
        /// Skip the CISA KEV catalog (exploited-in-the-wild flags)
        #[arg(long)]
        no_kev: bool,
    },
    /// One-off NVD per-year backfill: fetch nvdcve-2.0-<year>.json.gz for
    /// every year (default 2002..this year) and merge into nvd_cve. The
    /// periodic refresh only pulls the *modified* feed (recently changed
    /// CVEs), so historical CVEs would otherwise never gain CVSS scores.
    /// Years already backfilled are skipped (recorded in feed_meta as
    /// nvd_backfill_<year>); --force refetches them.
    BackfillNvd {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// First year to fetch (default 2002)
        #[arg(long, default_value_t = 2002)]
        since: u32,
        /// Last year to fetch (default: this year)
        #[arg(long)]
        until: Option<u32>,
        /// Refetch years that are already backfilled
        #[arg(long)]
        force: bool,
    },
    /// Match installed packages against the stored debsecan feed; print CVE hits
    Cves {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Agent id — uses its latest inventory event from the DB
        #[arg(long)]
        agent_id: Option<String>,
        /// Raw /var/lib/dpkg/status file (offline testing without an agent)
        #[arg(long)]
        dpkg_status: Option<PathBuf>,
        /// Distro suites to match (repeatable). Default: trixie
        #[arg(long = "suite")]
        suites: Vec<String>,
    },
    /// Recompute the active-only vuln_stats series for stored day buckets:
    /// per (day, agent), re-match that day's last inventory event against
    /// the CURRENT debsecan feed and fill active_hits / active_critical /
    /// active_high / active_medium / active_low. Rows that already carry
    /// active values are skipped unless --force. (The columns were added
    /// after the snapshot timer shipped, so old buckets have NULLs.)
    BackfillVulnStats {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Also recompute days that already have active values
        #[arg(long)]
        force: bool,
    },
    /// Hash a password (argon2id) and print the PHC string for the config's
    /// [auth] section. Reads the password from a TTY prompt, or from stdin
    /// when piped (`printf '%s' "$pw" | sentinel-server hash-password`).
    HashPassword,
    /// M12 DR bundle: one zip with everything a restore needs — a
    /// VACUUM INTO snapshot of the DB, `data/pki/` (CA + server certs and
    /// keys), and the config when known. Without the PKI a restored DB
    /// orphans every agent cert and the fleet has to re-enroll by hand.
    /// Safe against a running server; the destination must not exist.
    Backup {
        /// Destination zip, e.g. /var/backups/sentinel-$(date +%F).zip
        dest: PathBuf,
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// M12: restore a backup bundle into a data dir (`sentinel.db` +
    /// `pki/` + the bundle's config when the target has none). Restoring
    /// the PKI with the DB is what keeps the fleet: agent certs chain to
    /// the same CA, so agents reconnect without re-enrolling. Refuses to
    /// overwrite an existing DB or PKI unless `--force`.
    Restore {
        /// Backup bundle, e.g. /var/backups/sentinel-2026-12-21.zip
        zip: PathBuf,
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Overwrite an existing sentinel.db / pki/ in the target
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    // M10: quantum-safe TLS — pin the aws-lc-rs provider explicitly (hybrid
    // X25519MLKEM768 KEX). Belt-and-braces: a future dependency leaking the
    // ring feature would otherwise make rustls' provider selection ambiguous.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            config,
            data_dir,
            agent_listen,
            api_listen,
            scan_engine,
        } => run(config, data_dir, agent_listen, api_listen, scan_engine).await,
        Cmd::NewKey {
            config,
            data_dir,
            uses,
        } => new_key(config, data_dir, uses),
        Cmd::RevokeAgent {
            config,
            data_dir,
            agent_id,
            reason,
        } => revoke_agent(config, data_dir, &agent_id, &reason),
        Cmd::CheckRules {
            rules_dir,
            config,
            data_dir,
        } => check_rules(rules_dir, config, data_dir),
        Cmd::RefreshFeeds {
            config,
            data_dir,
            suites,
            nvd_file,
            nvd_url,
            no_nvd,
            debsecan_file,
            debsecan_url,
            kev_file,
            no_kev,
        } => {
            let healthy = refresh_feeds(
                config,
                data_dir,
                FeedOpts {
                    suites,
                    nvd_file,
                    nvd_url,
                    no_nvd,
                    debsecan_file,
                    debsecan_url,
                    kev_file,
                    no_kev,
                },
            )?;
            if !healthy {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::BackfillNvd {
            config,
            data_dir,
            since,
            until,
            force,
        } => backfill_nvd(config, data_dir, since, until, force),
        Cmd::Cves {
            config,
            data_dir,
            agent_id,
            dpkg_status,
            suites,
        } => cves_cmd(config, data_dir, agent_id, dpkg_status, suites),
        Cmd::BackfillVulnStats {
            config,
            data_dir,
            force,
        } => {
            let (filled, skipped) = backfill_vuln_stats(config, data_dir, force)?;
            println!(
                "OK: vuln_stats active backfill — {filled} row(s) filled, {skipped} skipped"
            );
            Ok(())
        }
        Cmd::HashPassword => hash_password_cmd(),
        Cmd::Backup {
            dest,
            config,
            data_dir,
        } => backup_cmd(dest, config, data_dir),
        Cmd::Restore {
            zip,
            config,
            data_dir,
            force,
        } => restore_cmd(zip, config, data_dir, force),
    }
}

/// M5 auth (§4.9): print an argon2id PHC hash for the config's [auth]
/// section. TTY => hidden prompt; piped => read one line from stdin.
fn hash_password_cmd() -> Result<()> {
    use std::io::{IsTerminal, Read};
    // M9: the typed/piped password is secret material — wrap it so hardened
    // builds zeroize + mlock the copy argon2 works from.
    let pw = SecretString::from_string(if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Password: ")?
            .trim_end_matches('\n')
            .to_string()
    } else {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf.trim_end_matches(['\n', '\r']).to_string()
    });
    if pw.is_empty() {
        bail!("empty password — refusing to hash");
    }
    println!("{}", auth::hash_password(pw.as_str())?);
    Ok(())
}

fn load_config(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    agent_listen: Option<String>,
    api_listen: Option<String>,
) -> Result<ServerConfig> {
    let mut cfg = ServerConfig::load(config.as_deref())?;
    if let Some(d) = data_dir {
        cfg.data_dir = d;
    }
    if let Some(a) = agent_listen {
        cfg.agent_listen = a;
    }
    if let Some(i) = api_listen {
        cfg.api_listen = i;
    }
    Ok(cfg)
}

async fn run(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    agent_listen: Option<String>,
    api_listen: Option<String>,
    scan_engine: Option<String>,
) -> Result<()> {
    // M6 leak check: start heap profiling. The guard dumps dhat-heap.json
    // (every allocation still live at that moment) when run() returns —
    // i.e. on a clean ctrl_c shutdown, after the writer has flushed.
    #[cfg(feature = "dhat")]
    let _dhat_profiler = dhat::Profiler::new_heap();

    let config_path = config.clone();
    let cfg = load_config(config, data_dir, agent_listen, api_listen)?;
    std::fs::create_dir_all(&cfg.data_dir)?;

    // --- rules + decoders (installed defaults on first run) ---
    let rules_dir = cfg.data_dir.join("rules");
    install_default_rules(&rules_dir)?;
    let (rules, report) = rules::load(&rules_dir)
        .context("loading rules (fix the TOML files or run `check-rules`)")?;
    if !report.ok() {
        for e in &report.errors {
            eprintln!("rules error: {e}");
        }
        bail!(
            "rule set has {} error(s) — refusing to start",
            report.errors.len()
        );
    }
    for w in &report.warnings {
        info!("rules warning: {w}");
    }
    let rules = Arc::new(rules);
    info!(
        "rules loaded: {} decoders, {} rules",
        rules.decoders.len(),
        rules.rules.len()
    );

    // --- M3: malware dir (YARA rules + IOCs, installed defaults on first run) ---
    let malware_dir = cfg.data_dir.join("malware");
    install_default_malware(&malware_dir)?;
    // G3: scan engine — CLI flag wins over [malware] scan_engine (which
    // falls back to auto with a warning when unparseable).
    let engine = match scan_engine.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => scanner::ScanEngine::parse(s)
            .with_context(|| format!("unknown scan engine {s:?} (auto | yara-x | libyara)"))?,
        _ => match scanner::ScanEngine::parse(&cfg.malware.scan_engine) {
            Some(e) => e,
            None => {
                tracing::warn!(
                    "unknown [malware] scan_engine {:?} — using auto",
                    cfg.malware.scan_engine
                );
                scanner::ScanEngine::Auto
            }
        },
    };
    let scanner = Arc::new(
        scanner::YaraScanner::load_with_engine(&malware_dir, engine)
            .context("loading YARA rules / IOC lists (fix the files or check malware/)")?,
    );
    info!(
        "malware dir {} (scan engine {}, {} yara rules, {} ioc hashes)",
        malware_dir.display(),
        engine,
        scanner.rule_count(),
        scanner.ioc_hash_count()
    );
    if scanner.libyara_rule_count() > 0 {
        match engine {
            scanner::ScanEngine::LibYara => info!(
                "libyara engine active: {} rule(s)",
                scanner.libyara_rule_count()
            ),
            _ => info!(
                "libyara fallback engine active: {} rule(s) routed away from yara-x",
                scanner.libyara_rule_count()
            ),
        }
    }

    // --- M4: SCA policies (YAML, installed defaults on first run). Bad
    // policy files are warned about and skipped by sca::load_policies. ---
    let policies_dir = cfg.data_dir.join("policies");
    install_default_policies(&policies_dir)?;
    let policies = Arc::new(sca::load_policies(&policies_dir));
    info!(
        "sca policies loaded: {} ({} checks)",
        policies.len(),
        policies.iter().map(|p| p.checks.len()).sum::<usize>()
    );

    // --- live broadcast (dashboard websocket) ---
    let (ws_tx, _) = broadcast::channel::<String>(1024);

    // --- database + batched writer ---
    let db_path = cfg.data_dir.join("sentinel.db");
    let conn = db::open(&db_path)?;
    // One-shot OS backfill (auto-patch generalization): copy the os-release
    // identifiers from existing inventory events onto the agents rows, so
    // the host list is complete before the next inventory arrives.
    {
        let n = db::backfill_agent_os(&conn);
        if n > 0 {
            info!("agent OS backfill: {n} agents updated from inventory");
        }
    }
    // M8: bootstrap the users table from [auth] — first start only; after
    // that the DB is canonical and the config hashes are the login fallback.
    match db::seed_users_from_config(
        &conn,
        cfg.auth.admin_password_hash.as_deref(),
        cfg.auth.viewer_password_hash.as_deref(),
        db::now_ms(),
    ) {
        Ok(0) => {}
        Ok(n) => info!("users: seeded {n} user(s) from [auth] config"),
        Err(e) => tracing::warn!("user seed failed: {e:#}"),
    }
    let db = Arc::new(Mutex::new(conn));
    let (db_tx, db_rx) = mpsc::channel::<db::DbWrite>(2048);
    // M13: GUI-edited config lives in the settings table and wins over the
    // TOML file (keys "notify" / "watch"). The TOML values seed the first
    // start; after the first GUI save the settings rows are authoritative.
    let notify_cfg = {
        let conn = db.lock().expect("db lock poisoned");
        match db::get_setting(&conn, "notify") {
            Some(j) => match serde_json::from_str::<NotificationsConfig>(&j) {
                Ok(c) => {
                    info!("notifications: using settings-table config (GUI)");
                    c
                }
                Err(e) => {
                    warn!("notify settings parse failed: {e}");
                    cfg.notifications.clone()
                }
            },
            None => cfg.notifications.clone(),
        }
    };
    let watch_cfg = {
        let conn = db.lock().expect("db lock poisoned");
        match db::get_setting(&conn, "watch") {
            Some(j) => match serde_json::from_str::<WatchConfig>(&j) {
                Ok(c) => {
                    info!("agent watch: using settings-table config (GUI)");
                    c
                }
                Err(e) => {
                    warn!("watch settings parse failed: {e}");
                    cfg.watch.clone()
                }
            },
            None => cfg.watch.clone(),
        }
    };
    // M5-3: alert notifications. The drain thread starts whenever a DB
    // exists, so a GUI PUT can enable channels even when the TOML has none.
    let notifier = notify::spawn_notifier(&notify_cfg, Some(Arc::clone(&db)));
    let writer = db::spawn_writer(Arc::clone(&db), db_rx, notifier);
    info!("sqlite at {}", db_path.display());

    // --- M4: anomaly engine — restore persisted baselines (warm restart) ---
    let anomaly_engine = Arc::new(Mutex::new(anomaly::AnomalyEngine::new(cfg.anomaly.clone())));
    {
        let rows = {
            let conn = db
                .lock()
                .map_err(|e| anyhow::anyhow!("db lock poisoned: {e}"))?;
            db::load_anomaly_rows(&conn)?
        };
        let mut rates = Vec::new();
        let mut docs = Vec::new();
        for r in &rows {
            let v: serde_json::Value = serde_json::from_str(&r.data).unwrap_or_default();
            match r.stream.as_str() {
                "rate" => rates.push(anomaly::PersistedStream {
                    agent_id: r.agent_id.clone(),
                    stream_key: r.key.clone(),
                    mu: v.get("mu").and_then(|x| x.as_f64()).unwrap_or(0.0),
                    m2: v.get("m2").and_then(|x| x.as_f64()).unwrap_or(0.0),
                    samples: v.get("samples").and_then(|x| x.as_u64()).unwrap_or(0),
                    bucket: v.get("bucket").and_then(|x| x.as_u64()).unwrap_or(0),
                    updated_ms: r.updated_ms.max(0) as u64,
                }),
                "doc" => docs.push(anomaly::PersistedDoc {
                    agent_id: r.agent_id.clone(),
                    doc: v,
                }),
                // "inventory" rows are package snapshots read directly by
                // agent_port::pkg_drift, not engine state.
                _ => {}
            }
        }
        let n = rates.len() + docs.len();
        anomaly_engine
            .lock()
            .map_err(|e| anyhow::anyhow!("anomaly engine lock poisoned: {e}"))?
            .restore(rates, docs);
        info!("anomaly state restored: {n} rows");
    }

    // --- PKI ---
    let pki = Arc::new(
        Pki::load_or_create(&cfg.data_dir.join("pki"), &cfg.server_names)
            .context("PKI load/create failed")?,
    );
    info!("PKI at {} (CA CN=sentinel-ca)", pki.dir.display());

    // M9 tamper watch: every 5 min, re-hash the in-memory CA/server key
    // buffers against their construction fingerprints. Cheap (blake3 over
    // ~2 KiB) and meaningful in both build modes — a mismatch means
    // something overwrote key memory in place.
    {
        let watch_pki = Arc::clone(&pki);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(300));
            iv.tick().await; // first tick is immediate
            loop {
                iv.tick().await;
                if let Err(which) = watch_pki.check_integrity() {
                    warn!("memory hardening: {which} memory changed since load — tamper suspected");
                }
            }
        });
        info!(
            "memory hardening: PKI tamper watch armed (5m interval, CA fp {})",
            &pki.ca_fingerprint()[..12]
        );
    }

    // --- agent mTLS port ---
    let agent_tls = server_tls_config(&pki, Some(&pki.ca_cert_pem))?;
    let agent_listener = TcpListener::bind(&cfg.agent_listen)
        .await
        .with_context(|| format!("binding agent port {}", cfg.agent_listen))?;
    // M4 (§4.8): shared registry of live agent sessions — the API pushes
    // active-response commands through it (see api::ApiState.agent_port).
    let ar_senders = Arc::new(Mutex::new(std::collections::HashMap::new()));
    // Clean-shutdown signal (watch): the agent port (accept + per-connection
    // tasks), the anomaly timer, and the retention timer all select on it.
    // Their `db_tx` clones otherwise keep the writer channel open forever
    // and the final `writer.await` never returns — every clean ctrl_c
    // shutdown hung after "shutdown signal received".
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let port = agent_port::AgentPort {
        tls: Arc::new(agent_tls),
        pki: Arc::clone(&pki),
        db: Arc::clone(&db),
        db_tx: db_tx.clone(),
        rules: Arc::clone(&rules),
        correlator: Arc::new(Mutex::new(rules::Correlator::new())),
        scanner: Arc::clone(&scanner),
        anomaly: Arc::clone(&anomaly_engine),
        sca_policies: Arc::clone(&policies),
        ws_tx: ws_tx.clone(),
        ar_senders: Arc::clone(&ar_senders),
        shutdown: shutdown_rx.clone(),
    };
    let api_port = port.clone();
    tokio::spawn(port.run(agent_listener));
    info!("agent port: {}", cfg.agent_listen);

    // --- M4: persist anomaly state on a timer so restarts warm-start ---
    {
        let eng = Arc::clone(&anomaly_engine);
        let tx = db_tx.clone();
        let mut shutdown = shutdown_rx.clone();
        let period = cfg.anomaly.persist_secs.max(5);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(period));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let rows = drain_anomaly_rows(&eng, sentinel_common::now_ms().max(0) as u64);
                        if rows.is_empty() {
                            continue;
                        }
                        if tx.send(db::DbWrite::AnomalyPersist { rows }).await.is_err() {
                            break; // writer gone — server shutting down
                        }
                    }
                    _ = agent_port::shutdown_now(&mut shutdown) => break,
                }
            }
        });
    }

    // --- M6: retention sweeper + WAL checkpoint timer (PLAN §4.6) ---
    if cfg.retention.enabled {
        let tx = db_tx.clone();
        let mut shutdown = shutdown_rx.clone();
        let rc = cfg.retention.clone();
        tokio::spawn(async move {
            let mut sweep =
                tokio::time::interval(Duration::from_secs(rc.sweep_interval_secs.max(1)));
            let mut ckpt =
                tokio::time::interval(Duration::from_secs(rc.checkpoint_interval_secs.max(1)));
            loop {
                tokio::select! {
                    _ = agent_port::shutdown_now(&mut shutdown) => break,
                    _ = sweep.tick() => {
                        // Per-table overrides fall back to the global `days`.
                        let days = |t: &str| rc.tables.get(t).copied().unwrap_or(rc.days) as i64;
                        let cutoff = |d: i64| {
                            sentinel_common::now_ms().max(0) as i64 - d.saturating_mul(86_400_000)
                        };
                        let msg = db::DbWrite::RetentionSweep {
                            cutoffs: db::RetentionCutoffs {
                                events_ms: cutoff(days("events")),
                                alerts_ms: cutoff(days("alerts")),
                                malware_scans_ms: cutoff(days("malware_scans")),
                                active_response_log_ms: cutoff(days("active_response_log")),
                                patch_runs_ms: cutoff(days("patch_runs")),
                                vuln_stats_ms: cutoff(days("vuln_stats")),
                            },
                            vacuum_pages: rc.vacuum_pages,
                        };
                        if tx.send(msg).await.is_err() {
                            break; // writer gone — server shutting down
                        }
                    }
                    _ = ckpt.tick() => {
                        if tx.send(db::DbWrite::WalCheckpoint).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // --- M13: agent watch — silent-agent sweep ---
    // An agent whose last sign of life (heartbeat, else enrollment when it
    // never connected) is older than offline_after_factor × heartbeat_secs
    // fires an agent_offline alert (level 10, group "agent", rule 0 — no
    // rule fired; the sweep is the detector). The `agent_watch` row dedupes
    // repeats and survives restarts. When the heartbeat returns (connect
    // hook, or this sweep's recovered pass) agent_online (level 3) fires.
    // GUI edits land in the settings key "watch" and are re-read every tick;
    // only sweep_interval_secs itself needs a restart to take effect.
    {
        let tx = db_tx.clone();
        let dbw = Arc::clone(&db);
        let mut shutdown = shutdown_rx.clone();
        let wc0 = watch_cfg.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(wc0.sweep_interval_secs.max(1)));
            loop {
                tokio::select! {
                    _ = agent_port::shutdown_now(&mut shutdown) => break,
                    _ = tick.tick() => {
                        let wc = {
                            let conn = match dbw.lock() {
                                Ok(c) => c,
                                Err(_) => continue,
                            };
                            db::get_setting(&conn, "watch")
                                .and_then(|j| serde_json::from_str::<WatchConfig>(&j).ok())
                                .unwrap_or_else(|| wc0.clone())
                        };
                        if !wc.enabled {
                            continue;
                        }
                        let threshold_ms = sentinel_common::now_ms().max(0) as i64
                            - wc.offline_after_factor.max(1) as i64
                                * wc.heartbeat_secs.max(1) as i64
                                * 1000;
                        let mut alerts = Vec::new();
                        {
                            let conn = match dbw.lock() {
                                Ok(c) => c,
                                Err(_) => continue,
                            };
                            for s in db::agents_silent(&conn, threshold_ms).unwrap_or_default() {
                                if s.watched {
                                    continue;
                                }
                                let now = sentinel_common::now_ms().max(0) as i64;
                                if db::watch_mark_offline(&conn, &s.agent_id, now).unwrap_or(false)
                                {
                                    let last = s.last_seen_ms.unwrap_or(s.enrolled_ms).max(0);
                                    alerts.push(db::watch_offline_alert(
                                        &s,
                                        ((now - last) / 1000).max(0) as u64,
                                        now,
                                    ));
                                }
                            }
                            for id in
                                db::agents_recovered(&conn, threshold_ms).unwrap_or_default()
                            {
                                if let Some(offline_ms) =
                                    db::watch_clear(&conn, &id).unwrap_or(None)
                                {
                                    let now = sentinel_common::now_ms().max(0) as i64;
                                    alerts.push(db::watch_online_alert(
                                        &id,
                                        ((now - offline_ms.max(0)) / 1000).max(0) as u64,
                                        now,
                                    ));
                                }
                            }
                        }
                        if !alerts.is_empty()
                            && tx.send(db::DbWrite::Alerts { alerts }).await.is_err()
                        {
                            break; // writer gone — server shutting down
                        }
                    }
                }
            }
        });
    }

    // --- Periodic feed refresh (config [feeds].refresh_hours) ---
    // Shared per-agent match cache (agent_id → (inventory_ts, hits)) for
    // /cves/fleet and /cves/fleet_hits. Cleared after every feed refresh:
    // new debsecan/NVD/KEV rows change which CVEs hit and their scores.
    let cve_cache: Arc<
        Mutex<std::collections::HashMap<String, (i64, Vec<crate::advisory::CveHit>)>>,
    > = Arc::new(Mutex::new(std::collections::HashMap::new()));
    // debsecan + NVD through the same code path as the `refresh-feeds` CLI.
    // The first tick fires at startup but skips the download when the stored
    // feeds are fresher than the interval (restart-friendly). 0 disables the
    // loop (CLI refresh only).
    let feed_refreshing = Arc::new(AtomicBool::new(false));
    if cfg.feeds.refresh_hours > 0 {
        let interval_s = cfg.feeds.refresh_hours.saturating_mul(3600).max(60);
        let interval_ms = interval_s as i64 * 1000;
        let feed_cfg_path = config_path.clone();
        let feed_dir = cfg.data_dir.clone();
        let feed_db = Arc::clone(&db);
        let feed_guard = Arc::clone(&feed_refreshing);
        let feed_cache = Arc::clone(&cve_cache);
        tokio::spawn(async move {
            let fdir = feed_dir;
            let fdb = feed_db;
            let fguard = feed_guard;
            let mut tick = tokio::time::interval(Duration::from_secs(interval_s));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut first = true;
            loop {
                tick.tick().await;
                if first {
                    first = false;
                    let fresh = fdb
                        .lock()
                        .ok()
                        .and_then(|c| advisory::get_feed_meta(&c, "debsecan_refreshed_ms"))
                        .and_then(|v| v.parse::<i64>().ok())
                        .map(|ms| sentinel_common::now_ms().saturating_sub(ms) < interval_ms)
                        .unwrap_or(false);
                    if fresh {
                        info!("feed refresh: stored feeds still fresh — timer armed");
                        continue;
                    }
                }
                if fguard.swap(true, Ordering::SeqCst) {
                    info!("feed refresh: skipped (a refresh is already running)");
                    continue;
                }
                let (fcfg, fdir) = (feed_cfg_path.clone(), fdir.clone());
                let res = tokio::task::spawn_blocking(move || {
                    crate::refresh_feeds(fcfg, Some(fdir), FeedOpts::default())
                })
                .await;
                fguard.store(false, Ordering::SeqCst);
                // Feeds changed (or were attempted): recompute matches so
                // fresh scores/KEV flags reach the fleet views.
                feed_cache.lock().unwrap().clear();
                match res {
                    Ok(Ok(true)) => info!("feed refresh: ok"),
                    Ok(Ok(false)) => warn!("feed refresh: feed error(s) — last-good kept"),
                    Ok(Err(e)) => warn!("feed refresh: {e:#}"),
                    Err(e) => warn!("feed refresh: task join failed: {e}"),
                }
            }
        });
    }

    // --- Post-M10: auto-patch schedule + daily vuln snapshot timer ---
    // One 5-minute tick loop: snapshots every agent's vulnerability counts
    // once per UTC day (feeds the /stats/vulns chart), and dispatches the
    // first-party apt_upgrade command to every agent when the UI-configured
    // interval elapses (settings table, key "auto_patch").
    {
        let port = api_port.clone();
        let tdb = Arc::clone(&db);
        let mut shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut snap_day = 0i64;
            loop {
                tokio::select! {
                    _ = agent_port::shutdown_now(&mut shutdown) => break,
                    _ = tick.tick() => {
                        let now = sentinel_common::now_ms().max(0) as i64;
                        // 1) vuln snapshot: once per UTC day (first tick
                        //    at startup, so the chart has data immediately).
                        let day = now.div_euclid(86_400_000);
                        if day != snap_day {
                            snap_day = day;
                            port.snapshot_vulns_all();
                        }
                        // 2) auto-patch: per-host due. The global schedule
                        //    is the default; per-host overrides live in the
                        //    agent_patch table (NULL = inherit).
                        let hosts = {
                            let g = match tdb.lock() {
                                Ok(g) => g,
                                Err(_) => continue,
                            };
                            let cfg = crate::api::read_patch_config(&g);
                            db::list_patch_hosts(&g)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|h| (h, cfg.enabled, cfg.interval_hours))
                                .collect::<Vec<_>>()
                        };
                        let mut dispatched_n = 0usize;
                        let mut delivered_n = 0usize;
                        for (h, global_enabled, global_interval_h) in &hosts {
                            let enabled = h.sched_enabled.unwrap_or(*global_enabled);
                            let interval_h = h.sched_interval_hours.unwrap_or(*global_interval_h);
                            if !enabled || interval_h == 0 {
                                continue;
                            }
                            // Due when never dispatched, or when the last
                            // request is older than the host's interval. A
                            // no_agent dispatch never reached the agent —
                            // it did not start a patch cycle — so retry it
                            // after a short backoff instead of holding the
                            // host for a full interval.
                            const NO_AGENT_RETRY_MS: i64 = 3_600_000; // 1 h
                            let due = h
                                .last_requested_ms
                                .map_or(true, |t| {
                                    let window = if h.last_status.as_deref() == Some("no_agent") {
                                        NO_AGENT_RETRY_MS
                                    } else {
                                        i64::from(interval_h).saturating_mul(3_600_000)
                                    };
                                    now.saturating_sub(t) >= window
                                });
                            if !due {
                                continue;
                            }
                            dispatched_n += 1;
                            let request_id = uuid::Uuid::new_v4().to_string();
                            {
                                let g = match tdb.lock() {
                                    Ok(g) => g,
                                    Err(_) => continue,
                                };
                                if let Err(e) = g.execute(
                                    "INSERT INTO patch_runs(request_id, agent_id, status, requested_ms)
                                     VALUES (?1, ?2, 'requested', ?3)",
                                    rusqlite::params![request_id, h.agent_id, now],
                                ) {
                                    warn!("patch_runs insert failed: {e}");
                                    continue;
                                }
                            }
                            let delivered = port.send_command(
                                &h.agent_id,
                                sentinel_common::ServerMsg::Command {
                                    name: "apt_upgrade".into(),
                                    args: serde_json::json!({"request_id": request_id}),
                                },
                            );
                            if delivered {
                                delivered_n += 1;
                            } else if let Ok(g) = tdb.lock() {
                                let _ = g.execute(
                                    "UPDATE patch_runs SET status = 'no_agent', finished_ms = ?2
                                     WHERE request_id = ?1",
                                    rusqlite::params![request_id, now],
                                );
                                warn!(agent = %h.agent_id, "auto-patch not delivered (agent offline?)");
                            }
                        }
                        // Stamp the global schedule when the round dispatched
                        // anything. Per-host due is driven by patch_runs, so
                        // a dead host retries hourly (no_agent backoff) rather
                        // than every 5 minutes.
                        if dispatched_n > 0 {
                            if let Ok(g) = tdb.lock() {
                                let mut cfg = crate::api::read_patch_config(&g);
                                cfg.last_run_ms = now;
                                if let Err(e) = crate::api::write_patch_config(&g, &cfg) {
                                    warn!("auto-patch config stamp failed: {e}");
                                }
                            }
                            info!(
                                hosts = dispatched_n, delivered = delivered_n,
                                "auto-patch round dispatched"
                            );
                        }
                    }
                }
            }
        });
    }

    // --- HTTPS API + dashboard ---
    let api_tls = server_tls_config(&pki, None)?;
    let api_listener = TcpListener::bind(&cfg.api_listen)
        .await
        .with_context(|| format!("binding api port {}", cfg.api_listen))?;
    let api_addr: SocketAddr = api_listener.local_addr()?;
    let tls_listener =
        tls_listener::TlsListener::new(api_listener, TlsAcceptor::from(Arc::new(api_tls)));
    let app = api::router(api::ApiState {
        db: Arc::clone(&db),
        pki: Arc::clone(&pki),
        agent_listen: cfg.agent_listen.clone(),
        rules: Arc::clone(&rules),
        ws_tx: ws_tx.clone(),
        cve_cache,
        agent_port: api_port,
        auth: cfg.auth.clone(),
        config_path,
        data_dir: cfg.data_dir.clone(),
        refreshing: Arc::clone(&feed_refreshing),
        notify_cfg,
        watch_cfg,
        throttle: Arc::new(crate::throttle::Throttle::new(
            cfg.auth.throttle_base_secs,
            cfg.auth.throttle_max_secs,
        )),
    });
    info!("API + dashboard: https://{api_addr}");

    // M14: TapIo is a no-op tap, but it's what gives the custom TLS
    // listener axum's `Connected` impl — `ConnectInfo<SocketAddr>` in the
    // handlers (login/enroll throttling) needs it.
    let tls_listener = tls_listener.tap_io(|_io| {});
    axum::serve(tls_listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutdown signal received");
            // Stop the accept loop, connection tasks, and the timer tasks —
            // their db_tx clones are what keeps the writer channel (and thus
            // `writer.await` below) open.
            let _ = shutdown_tx.send(true);
        })
        .await
        .context("api server error")?;

    // Let the writer flush and exit.
    // Final anomaly-state flush so the next start warm-starts from the last bucket.
    {
        let rows = drain_anomaly_rows(&anomaly_engine, sentinel_common::now_ms().max(0) as u64);
        if !rows.is_empty() {
            let _ = db_tx.send(db::DbWrite::AnomalyPersist { rows }).await;
        }
    }
    drop(db_tx);
    let _ = writer.await;
    info!("bye");
    Ok(())
}

/// M12 ops: DR bundle — VACUUM INTO snapshot + `data/pki/` + the config
/// when known, in one zip. Works while the server runs: the snapshot is a
/// second connection and transactionally consistent.
fn backup_cmd(dest: PathBuf, config: Option<PathBuf>, data_dir: Option<PathBuf>) -> Result<()> {
    let cfg = load_config(config.clone(), data_dir, None, None)?;
    let config_src = config.filter(|p| p.is_file());
    let summary = backup::make_backup(
        &cfg.data_dir.join("sentinel.db"),
        &cfg.data_dir.join("pki"),
        config_src.as_deref(),
        &dest,
    )?;
    println!("{}", dest.display());
    println!(
        "# {} bytes — {} entries: db {} B ({} agents) + {} pki files + {}config + manifest",
        summary.zip_bytes,
        summary.entries,
        summary.db_bytes,
        summary.agents,
        4,
        if summary.entries > 6 { "with " } else { "no " },
    );
    Ok(())
}

/// M12: restore a DR bundle into a data dir. The PKI rides along, so a
/// restored DB + PKI keeps the fleet: agent certs chain to the same CA and
/// the DB still knows every agent id.
fn restore_cmd(
    zip: PathBuf,
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    force: bool,
) -> Result<()> {
    let cfg = load_config(config, data_dir, None, None)?;
    let report = backup::restore_backup(&zip, &cfg.data_dir, force)?;
    println!("restored {} -> {}", zip.display(), cfg.data_dir.display());
    println!("  sentinel.db   {} bytes", report.db_bytes);
    if report.pki_in_bundle {
        println!(
            "  pki/            {} files (keys 0600) — agents reconnect as-is",
            report.pki_written
        );
    } else {
        println!("  pki/            NOT IN BUNDLE — agents would need re-enrolling");
    }
    match report.config {
        backup::ConfigAction::Written => println!("  server.toml     written into the data dir"),
        backup::ConfigAction::KeptExisting => println!("  server.toml     kept the target's existing config"),
        backup::ConfigAction::NotInZip => println!("  server.toml     not in the bundle"),
    }
    if let Some(m) = &report.manifest {
        let when = time::OffsetDateTime::from_unix_timestamp((m.created_ms / 1000) as i64)
            .map(|t| format!("{} {}", t.date(), t.time()))
            .unwrap_or_else(|_| format!("{} ms", m.created_ms));
        println!(
            "# backup taken {} with sentinel v{} ({} agents)",
            when, m.version, m.agents
        );
    }
    println!("# start the server: sentinel-server run --config <config>");
    Ok(())
}

fn new_key(config: Option<PathBuf>, data_dir: Option<PathBuf>, uses: i64) -> Result<()> {
    let cfg = load_config(config, data_dir, None, None)?;
    std::fs::create_dir_all(&cfg.data_dir)?;
    let conn = db::open(&cfg.data_dir.join("sentinel.db"))?;
    let key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db::insert_enrollment_key(&conn, &key, uses)?;
    // The key line is machine-consumed (gate scripts pipe it through
    // `head -1`); if head exits between the two writes, the hint write
    // hits EPIPE. Tolerate a closed pipe — a panic here breaks every
    // pipefail gate script.
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{key}");
    let _ = writeln!(
        out,
        "# valid for {} use(s); stored in {}",
        uses,
        cfg.data_dir.join("sentinel.db").display()
    );
    Ok(())
}

/// M11: revoke an agent's client cert. The cert stays cryptographically
/// valid until its lease ends, so the DB is the authority: checked at
/// Hello and at cert renewal, taking effect on the agent's next connect.
/// A fresh enrollment of the same agent id lifts the revocation.
fn revoke_agent(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    agent_id: &str,
    reason: &str,
) -> Result<()> {
    let cfg = load_config(config, data_dir, None, None)?;
    let conn = db::open(&cfg.data_dir.join("sentinel.db"))?;
    if !db::agent_exists(&conn, agent_id) {
        bail!("unknown agent {agent_id}");
    }
    db::revoke_agent(&conn, agent_id, reason)?;
    println!("revoked {agent_id} ({reason}) — refused at next connect");
    println!("# a fresh enrollment of the same agent id lifts the revocation");
    Ok(())
}

/// Copy the shipped default decoder/rule files into the rules dir if they
/// are not there yet (first run). Existing files are never touched.
fn install_default_rules(rules_dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(rules_dir)?;
    let dec = rules_dir.join("decoders.toml");
    let rul = rules_dir.join("rules.toml");
    if !dec.exists() {
        std::fs::write(&dec, DEFAULT_DECODERS)
            .with_context(|| format!("writing {}", dec.display()))?;
    }
    if !rul.exists() {
        std::fs::write(&rul, DEFAULT_RULES)
            .with_context(|| format!("writing {}", rul.display()))?;
    }
    Ok(())
}

/// Copy the shipped default malware-detection files into the malware dir if
/// they are not there yet (first run). Existing files are never touched.
fn install_default_malware(malware_dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(malware_dir)?;
    let yar = malware_dir.join("eicar.yar");
    if !yar.exists() {
        std::fs::write(&yar, DEFAULT_EICAR_YAR)
            .with_context(|| format!("writing {}", yar.display()))?;
    }
    let iocs = malware_dir.join("iocs.toml");
    if !iocs.exists() {
        std::fs::write(&iocs, DEFAULT_IOCS_TOML)
            .with_context(|| format!("writing {}", iocs.display()))?;
    }
    Ok(())
}

/// Copy the shipped default SCA policy into the policies dir if it is not
/// there yet (first run). Existing files are never touched.
fn install_default_policies(policies_dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(policies_dir)?;
    let pol = policies_dir.join("cis-lite.yaml");
    if !pol.exists() {
        std::fs::write(&pol, DEFAULT_SCA).with_context(|| format!("writing {}", pol.display()))?;
    }
    Ok(())
}

fn check_rules(
    rules_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let dir = match rules_dir {
        Some(d) => d,
        None => {
            let cfg = load_config(config, data_dir, None, None)?;
            cfg.data_dir.join("rules")
        }
    };
    // No dir given and none exists: validate the embedded defaults instead.
    let mut tmp: Option<PathBuf> = None;
    let dir = if !dir.exists() {
        let t = std::env::temp_dir().join(format!("sentinel-checkrules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(&t)?;
        std::fs::write(t.join("decoders.toml"), DEFAULT_DECODERS)?;
        std::fs::write(t.join("rules.toml"), DEFAULT_RULES)?;
        tmp = Some(t.clone());
        t
    } else {
        dir
    };

    let (set, report) = rules::load(&dir)?;
    println!("rules dir : {}", dir.display());
    println!("decoders  : {}", set.decoders.len());
    for d in &set.decoders {
        println!("  - {}", d.name);
    }
    println!("rules     : {}", set.rules.len());
    for r in &set.rules {
        println!(
            "  - {:>5}  lvl {:>2}  {:<24} decoder={}",
            r.id, r.level, r.group, r.decoder
        );
    }
    for w in &report.warnings {
        println!("warning : {w}");
    }
    for e in &report.errors {
        eprintln!("ERROR   : {e}");
    }
    if let Some(t) = tmp {
        let _ = std::fs::remove_dir_all(t);
    }
    if report.ok() {
        println!("OK: rule set is valid");
        Ok(())
    } else {
        bail!("{} error(s) found", report.errors.len())
    }
}

/// Build a rustls ServerConfig. If `ca_pem` is given, client certs are
/// required and verified against that CA (mTLS); otherwise server-only TLS.
fn server_tls_config(pki: &Pki, ca_pem: Option<&str>) -> Result<rustls::ServerConfig> {
    let certs = parse_cert_pems(&pki.server_cert_pem)?;
    let key = parse_private_key_pem(&pki.server_key_pem)?;
    let builder = match ca_pem {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_pemfile::certs(&mut ca.as_bytes()) {
                roots.add(c?)?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .context("client cert verifier")?;
            rustls::ServerConfig::builder().with_client_cert_verifier(verifier)
        }
        None => rustls::ServerConfig::builder().with_no_client_auth(),
    };
    Ok(builder.with_single_cert(certs, key)?)
}

fn parse_cert_pems(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let mut out = Vec::new();
    for c in rustls_pemfile::certs(&mut cursor) {
        out.push(c?);
    }
    if out.is_empty() {
        anyhow::bail!("no certificates found in PEM");
    }
    Ok(out)
}

fn parse_private_key_pem(pem: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut cursor)?.context("no private key found in PEM")
}

// ---------------------------------------------------------------------------
// M2: vulnerability feeds (Debian Security Tracker + Packages index)
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn default_suites(suites: Vec<String>) -> Vec<String> {
    if suites.is_empty() {
        vec!["trixie".to_string()]
    } else {
        suites
    }
}

/// ureq caps convenience body readers at 10 MB by default; the NVD feed can
/// exceed that, so raise the limit explicitly.
fn http_get_vec(url: &str, limit_mb: u64) -> Result<Vec<u8>> {
    let mut resp = ureq::get(url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(limit_mb * 1024 * 1024)
        .read_to_vec()
        .context("reading response body")?;
    Ok(bytes)
}

/// Source overrides for one refresh run: CLI flags, timer/API defaults
/// (all-None = live URLs, every feed on), or test fixtures (local files).
#[derive(Debug, Default, Clone)]
pub struct FeedOpts {
    pub suites: Vec<String>,
    pub nvd_file: Option<PathBuf>,
    pub nvd_url: Option<String>,
    pub no_nvd: bool,
    pub kev_file: Option<PathBuf>,
    pub no_kev: bool,
    pub debsecan_file: Option<PathBuf>,
    pub debsecan_url: Option<String>,
}

fn refresh_feeds(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    opts: FeedOpts,
) -> Result<bool> {
    let cfg = load_config(config, data_dir, None, None)?;
    std::fs::create_dir_all(&cfg.data_dir)?;
    let mut conn = db::open(&cfg.data_dir.join("sentinel.db"))?;

    let suites = default_suites(opts.suites);

    // --- Debian curated debsecan feed (the M2 matching source) ---
    // A fetch/parse failure never wipes the stored rows — they ARE the
    // last-good. It is recorded in feed_meta (surfaced by the CVE API),
    // printed to stderr (cron mail = the admin alert) and the CLI exits 1
    // (§7: "fetch failure = keep last-good + alert").
    advisory::set_feed_meta(&conn, "suites", &suites.join(","))?;
    let mut errors: Vec<String> = Vec::new();
    let mut debsecan_total = 0usize;
    for suite in &suites {
        let fetched = fetch_debsecan(suite, &opts.debsecan_file, &opts.debsecan_url);
        match fetched {
            // Parsed, but a 0-row feed is never legitimate: a truncated
            // download or an error page. Keep the stored rows.
            Ok(feed) if feed.vulns.is_empty() => record_feed_error(
                &mut conn,
                &format!("debsecan[{suite}]"),
                "parsed feed carries 0 vulnerabilities",
                &mut errors,
            ),
            Ok(feed) => {
                let prev = debsecan::stored_count(&mut conn, suite).unwrap_or(0);
                if prev > 0 && feed.vulns.len() * 2 < prev {
                    eprintln!(
                        "warning: debsecan[{suite}] shrank {prev} -> {} rows (>50% drop) — storing, verify the feed",
                        feed.vulns.len()
                    );
                }
                match debsecan::store_debsecan(&mut conn, suite, &feed) {
                    Ok(n) => {
                        debsecan_total += n;
                        eprintln!("debsecan: {n} vulnerabilities stored for {suite}");
                        advisory::set_feed_meta(
                            &conn,
                            "debsecan_refreshed_ms",
                            &now_ms().to_string(),
                        )?;
                        advisory::set_feed_meta(&conn, "debsecan_rows", &n.to_string())?;
                    }
                    Err(e) => record_feed_error(
                        &mut conn,
                        &format!("debsecan[{suite}]"),
                        &format!("{e:#}"),
                        &mut errors,
                    ),
                }
            }
            Err(e) => record_feed_error(
                &mut conn,
                &format!("debsecan[{suite}]"),
                &format!("{e:#}"),
                &mut errors,
            ),
        }
    }

    // --- NVD CVE metadata (CVSS enrichment; secondary source) ---
    let mut nvd_stored = 0usize;
    if opts.no_nvd {
        eprintln!("nvd: skipped (--no-nvd)");
    } else {
        let parsed = fetch_nvd(&opts.nvd_file, &opts.nvd_url);
        match parsed {
            Ok(parsed) => match nvd::store_nvd(&mut conn, &parsed.rows) {
                Ok(n) => {
                    nvd_stored = n;
                    advisory::set_feed_meta(&conn, "nvd_refreshed_ms", &now_ms().to_string())?;
                    advisory::set_feed_meta(&conn, "nvd_rows", &n.to_string())?;
                    eprintln!(
                        "nvd: {n} CVEs stored ({} rejected skipped)",
                        parsed.rejected
                    );
                }
                Err(e) => record_feed_error(&mut conn, "nvd", &format!("{e:#}"), &mut errors),
            },
            Err(e) => record_feed_error(&mut conn, "nvd", &format!("{e:#}"), &mut errors),
        }
    }

    // --- CISA KEV catalog (exploited-in-the-wild flags; small JSON) ---
    // Same last-good contract as the others: a fetch/parse failure or a
    // 0-entry catalog keeps the stored rows and is recorded in feed_meta.
    let mut kev_stored = 0usize;
    if opts.no_kev {
        eprintln!("kev: skipped (--no-kev)");
    } else {
        match fetch_kev(&opts.kev_file) {
            Ok(parsed) if parsed.entries.is_empty() => record_feed_error(
                &mut conn,
                "kev",
                "parsed catalog carries 0 entries",
                &mut errors,
            ),
            Ok(parsed) => match kev::store_kev(&mut conn, &parsed.entries) {
                Ok(n) => {
                    kev_stored = n;
                    advisory::set_feed_meta(&conn, "kev_refreshed_ms", &now_ms().to_string())?;
                    advisory::set_feed_meta(&conn, "kev_rows", &n.to_string())?;
                    eprintln!(
                        "kev: {n} known-exploited entries stored ({} rejected skipped)",
                        parsed.rejected
                    );
                }
                Err(e) => record_feed_error(&mut conn, "kev", &format!("{e:#}"), &mut errors),
            },
            Err(e) => record_feed_error(&mut conn, "kev", &format!("{e:#}"), &mut errors),
        }
    }

    println!(
        "OK: feeds refreshed - {} debsecan vulnerabilities, {} nvd CVEs, {} kev entries, suites: {}",
        debsecan_total,
        nvd_stored,
        kev_stored,
        suites.join(", ")
    );
    if errors.is_empty() {
        let _ = advisory::delete_feed_meta(&mut conn, "feed_error");
        let _ = advisory::delete_feed_meta(&mut conn, "feed_error_ms");
        return Ok(true);
    }
    eprintln!("---");
    for e in &errors {
        eprintln!("feed error: {e}");
    }
    eprintln!(
        "{} feed error(s) - last-good data kept; re-run when the feed is reachable",
        errors.len()
    );
    Ok(false)
}

/// Record one feed failure: stderr (cron mail = the admin alert), feed_meta
/// (audit trail, surfaced by the CVE API) and the caller's error list. The
/// stored rows are untouched — they are the last-good.
fn record_feed_error(
    conn: &mut rusqlite::Connection,
    label: &str,
    msg: &str,
    errors: &mut Vec<String>,
) {
    eprintln!("{label}: FAILED — keeping last-good: {msg}");
    let _ = advisory::set_feed_meta(conn, "feed_error", &format!("{label}: {msg}"));
    let _ = advisory::set_feed_meta(conn, "feed_error_ms", &now_ms().to_string());
    errors.push(format!("{label}: {msg}"));
}

/// Fetch + parse one suite's debsecan feed (file or URL). Errors are
/// returned, not propagated by the caller — they get recorded as last-good
/// failures (a `?` inside a match arm would escape the function).
fn fetch_debsecan(
    suite: &str,
    file: &Option<PathBuf>,
    url: &Option<String>,
) -> Result<debsecan::DebsecanFeed> {
    match file {
        Some(p) => {
            let bytes = std::fs::read(p)
                .with_context(|| format!("reading debsecan file {}", p.display()))?;
            debsecan::parse_debsecan_feed(&bytes)
        }
        None => {
            let url = url
                .clone()
                .unwrap_or_else(|| {
                    "https://security-tracker.debian.org/tracker/debsecan/release/1/{suite}"
                        .to_string()
                })
                .replace("{suite}", suite);
            eprintln!("downloading {url} ...");
            let bytes = http_get_vec(&url, 32)?;
            debsecan::parse_debsecan_feed(&bytes)
        }
    }
}

/// Fetch + parse the NVD feed (file or gzipped URL); same record-don't-
/// propagate contract as fetch_debsecan.
fn fetch_nvd(file: &Option<PathBuf>, url: &Option<String>) -> Result<nvd::NvdParseResult> {
    match file {
        Some(p) => {
            let f = std::fs::File::open(p)
                .with_context(|| format!("reading NVD file {}", p.display()))?;
            nvd::parse_nvd_feed(std::io::BufReader::new(f))
        }
        None => {
            let url = url.clone().unwrap_or_else(|| {
                "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz".to_string()
            });
            eprintln!("downloading {url} ...");
            let bytes = http_get_vec(&url, 256)?;
            let mut gz =
                flate2::read::GzDecoder::new(std::io::BufReader::new(std::io::Cursor::new(bytes)));
            let mut s = String::new();
            std::io::Read::read_to_string(&mut gz, &mut s).context("decompressing NVD feed")?;
            nvd::parse_nvd_feed(std::io::Cursor::new(s))
        }
    }
}

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Fetch + parse the CISA KEV catalog (file or URL); same record-don't-
/// propagate contract as fetch_debsecan/fetch_nvd.
fn fetch_kev(file: &Option<PathBuf>) -> Result<kev::KevParseResult> {
    match file {
        Some(p) => {
            let bytes =
                std::fs::read(p).with_context(|| format!("reading KEV file {}", p.display()))?;
            kev::parse_kev_feed(bytes.as_slice())
        }
        None => {
            eprintln!("downloading {KEV_URL} ...");
            let bytes = http_get_vec(KEV_URL, 64)?;
            kev::parse_kev_feed(std::io::Cursor::new(bytes))
        }
    }
}

/// Current UTC year without pulling in a date crate (365.25-day years are
/// close enough for "which NVD year feed is the newest").
fn current_year() -> u32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    1970 + (secs / 31_556_952) as u32
}

/// One-off NVD per-year backfill (see Cmd::BackfillNvd). Per-year failures
/// are recorded and skipped — one dead year never aborts the run. Years
/// already backfilled (feed_meta nvd_backfill_<year>) are skipped unless
/// force; --force refetches them.
fn backfill_nvd(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    since: u32,
    until: Option<u32>,
    force: bool,
) -> Result<()> {
    let cfg = load_config(config, data_dir, None, None)?;
    std::fs::create_dir_all(&cfg.data_dir)?;
    let mut conn = db::open(&cfg.data_dir.join("sentinel.db"))?;
    let until = until.unwrap_or_else(current_year);
    if until < since {
        bail!("--until {until} is before --since {since}");
    }
    let mut errors: Vec<String> = Vec::new();
    let mut stored_total = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    for year in since..=until {
        let key = format!("nvd_backfill_{year}");
        if !force && advisory::get_feed_meta(&conn, &key).is_some() {
            skipped += 1;
            continue;
        }
        let url = format!("https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz");
        // NVD throttles rapid back-to-back feed downloads (503 / peer
        // disconnect after ~7 consecutive requests) — pace the loop.
        std::thread::sleep(std::time::Duration::from_secs(2));
        eprintln!("nvd backfill {year}: downloading {url} ...");
        match http_get_vec(&url, 256) {
            Err(e) => {
                failed += 1;
                record_feed_error(
                    &mut conn,
                    &format!("nvd[{year}]"),
                    &format!("{e:#}"),
                    &mut errors,
                );
            }
            Ok(bytes) => {
                let mut gz = flate2::read::GzDecoder::new(std::io::BufReader::new(
                    std::io::Cursor::new(bytes),
                ));
                let mut s = String::new();
                if let Err(e) = std::io::Read::read_to_string(&mut gz, &mut s)
                    .context("decompressing NVD year feed")
                {
                    failed += 1;
                    record_feed_error(
                        &mut conn,
                        &format!("nvd[{year}]"),
                        &format!("{e:#}"),
                        &mut errors,
                    );
                    continue;
                }
                match nvd::parse_nvd_feed(std::io::Cursor::new(s)) {
                    Ok(parsed) => match nvd::store_nvd(&mut conn, &parsed.rows) {
                        Ok(n) => {
                            stored_total += n;
                            advisory::set_feed_meta(&conn, &key, &n.to_string())?;
                            eprintln!("nvd backfill {year}: {n} CVEs stored");
                        }
                        Err(e) => {
                            failed += 1;
                            record_feed_error(
                                &mut conn,
                                &format!("nvd[{year}]"),
                                &format!("{e:#}"),
                                &mut errors,
                            );
                        }
                    },
                    Err(e) => {
                        failed += 1;
                        record_feed_error(
                            &mut conn,
                            &format!("nvd[{year}]"),
                            &format!("{e:#}"),
                            &mut errors,
                        );
                    }
                }
            }
        }
    }
    println!(
        "OK: nvd backfill {since}..{until} - {stored_total} CVEs stored, \
         {skipped} year(s) already backfilled, {failed} failed"
    );
    if errors.is_empty() {
        let _ = advisory::delete_feed_meta(&mut conn, "feed_error");
        let _ = advisory::delete_feed_meta(&mut conn, "feed_error_ms");
        return Ok(());
    }
    eprintln!("---");
    for e in &errors {
        eprintln!("feed error: {e}");
    }
    if stored_total == 0 {
        bail!("{failed} year(s) failed, nothing stored");
    }
    Ok(())
}

fn cves_cmd(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    agent_id: Option<String>,
    dpkg_status: Option<PathBuf>,
    suites: Vec<String>,
) -> Result<()> {
    let cfg = load_config(config, data_dir, None, None)?;
    let conn = db::open(&cfg.data_dir.join("sentinel.db"))?;
    let suites = default_suites(suites);
    let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();

    let packages: Vec<debsecan::InstalledPkg> = if let Some(p) = dpkg_status {
        debsecan::parse_dpkg_status_source(
            &std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?,
        )
    } else if let Some(id) = agent_id {
        let inv = db::latest_inventory(&conn, &id)?
            .with_context(|| format!("agent {id}: no inventory event yet"))?;
        let arr = inv
            .get("packages")
            .and_then(|p| p.get("packages"))
            .and_then(|a| a.as_array())
            .with_context(|| "inventory payload has no packages.packages array")?;
        arr.iter()
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?.to_string();
                let version = p.get("version")?.as_str()?.to_string();
                // Prefer the inventory's dpkg Source fields when the agent
                // carries them (same mapping as the API's payload_packages);
                // fall back to the binary name/version (debsecan does the
                // same for stanzas without a Source: field).
                let source = p
                    .get("source")
                    .and_then(|s| s.as_str())
                    .map(str::to_string);
                let source_version = p
                    .get("source_version")
                    .and_then(|s| s.as_str())
                    .map(str::to_string);
                let has_source_field = source.is_some();
                Some(debsecan::InstalledPkg {
                    source: source.unwrap_or_else(|| name.clone()),
                    source_version: source_version.unwrap_or_else(|| version.clone()),
                    has_source_field,
                    name,
                    version,
                })
            })
            .collect()
    } else {
        bail!("give --agent-id <id> or --dpkg-status <file>");
    };

    let rep = debsecan::match_debsecan(&conn, &packages, &suite_refs)?;
    println!(
        "{:<16} {:<24} {:<24} {:<28} {:<30} {:<11} {:<12} {:<3} {}",
        "CVE", "SOURCE", "BINARY", "INSTALLED", "FIXED", "URGENCY", "CVSS", "KEV", "STATUS"
    );
    for h in &rep.hits {
        let fixed = if h.fixed_version.is_empty() {
            "-".to_string()
        } else {
            h.fixed_version.clone()
        };
        let cvss = match (h.nvd_score, h.nvd_severity.as_deref()) {
            (Some(s), Some(sev)) => format!("{s:.1} {sev}"),
            (Some(s), None) => format!("{s:.1}"),
            _ => "-".to_string(),
        };
        println!(
            "{:<16} {:<24} {:<24} {:<28} {:<30} {:<11} {:<12} {:<3} {}",
            h.cve,
            h.source_pkg,
            h.binary_pkg,
            h.installed,
            fixed,
            h.urgency,
            cvss,
            if h.kev { "KEV" } else { "" },
            h.status
        );
    }
    println!("---");
    println!(
        "packages checked: {} | CVE hits: {} | malformed versions skipped: {} | unmapped packages: {}",
        rep.packages_checked,
        rep.hits.len(),
        rep.malformed_versions,
        rep.packages_without_source
    );
    Ok(())
}

/// Map an inventory payload's packages.packages entries to debsecan input:
/// prefer the dpkg Source fields when present, else fall back to the binary
/// name/version (same semantics as api::payload_packages and debsecan's own
/// rate_system).
fn inventory_packages(arr: &[serde_json::Value]) -> Vec<debsecan::InstalledPkg> {
    arr.iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.to_string();
            let version = p.get("version")?.as_str()?.to_string();
            let source = p
                .get("source")
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let source_version = p
                .get("source_version")
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let has_source_field = source.is_some();
            Some(debsecan::InstalledPkg {
                source: source.unwrap_or_else(|| name.clone()),
                source_version: source_version.unwrap_or_else(|| version.clone()),
                has_source_field,
                name,
                version,
            })
        })
        .collect()
}

/// One-off backfill of the active-only vuln_stats series (see
/// Cmd::BackfillVulnStats). For every (day_ms, agent) bucket: take the last
/// inventory event at or before the day's UTC end and re-match it against
/// the CURRENT debsecan feed (approximation: the feed as of today), then
/// fill the active_* columns. Buckets that already carry active values are
/// skipped unless force. Returns (filled, skipped).
fn backfill_vuln_stats(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    force: bool,
) -> Result<(usize, usize)> {
    let cfg = load_config(config, data_dir, None, None)?;
    let conn = db::open(&cfg.data_dir.join("sentinel.db"))?;
    let suites = debsecan::stored_suites(&conn).unwrap_or_default();
    if suites.is_empty() {
        bail!("no feeds loaded; run `sentinel-server refresh-feeds`");
    }
    let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();

    let rows: Vec<(i64, String)> = {
        let mut s = conn.prepare(
            "SELECT day_ms, agent_id FROM vuln_stats
             WHERE (?1 = 1 OR active_hits IS NULL)
             ORDER BY day_ms ASC",
        )?;
        let mapped: Vec<(i64, String)> = s
            .query_map(rusqlite::params![force as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .filter_map(Result::ok)
            .collect();
        mapped
    };

    let mut filled = 0usize;
    let mut skipped = 0usize;
    for (day_ms, agent_id) in &rows {
        // The inventory the snapshot timer saw that day: the last event at
        // or before the day's UTC end (day_ms is midnight UTC of the day).
        let day_end = day_ms + 86_399_999;
        let payload = match db::latest_inventory_before(&conn, agent_id, day_end)? {
            Some(p) => p,
            None => {
                eprintln!("backfill {agent_id} @{day_ms}: no inventory by then — skipped");
                skipped += 1;
                continue;
            }
        };
        let Some(arr) = payload
            .get("packages")
            .and_then(|p| p.get("packages"))
            .and_then(|a| a.as_array())
        else {
            eprintln!("backfill {agent_id} @{day_ms}: no packages array — skipped");
            skipped += 1;
            continue;
        };
        let packages = inventory_packages(arr);
        let rep = match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("backfill {agent_id} @{day_ms}: match failed: {e} — skipped");
                skipped += 1;
                continue;
            }
        };
        let active: Vec<advisory::CveHit> = rep
            .hits
            .iter()
            .filter(|h| advisory::is_active_hit(h))
            .cloned()
            .collect();
        let act = advisory::sev_kev_counts(&conn, &active);
        conn.execute(
            "UPDATE vuln_stats SET active_hits = ?3, active_critical = ?4, active_high = ?5,
                    active_medium = ?6, active_low = ?7
             WHERE day_ms = ?1 AND agent_id = ?2",
            rusqlite::params![
                day_ms,
                agent_id,
                active.len() as i64,
                act.0 as i64,
                act.1 as i64,
                act.2 as i64,
                act.3 as i64
            ],
        )?;
        filled += 1;
        eprintln!(
            "backfill {agent_id} @{day_ms}: active={} a crit={} high={} med={} low={}",
            active.len(),
            act.0,
            act.1,
            act.2,
            act.3
        );
    }
    Ok((filled, skipped))
}

/// Drain dirty anomaly state into DB rows (rate baselines + per-agent docs).
fn drain_anomaly_rows(
    eng: &Arc<Mutex<anomaly::AnomalyEngine>>,
    now_ms: u64,
) -> Vec<db::AnomalyRow> {
    let (rates, docs) = {
        let mut g = eng.lock().unwrap_or_else(|e| e.into_inner());
        g.drain_dirty(now_ms)
    };
    let mut rows = Vec::with_capacity(rates.len() + docs.len());
    for r in rates {
        let data = serde_json::to_string(&r).unwrap_or_else(|_| "{}".to_string());
        rows.push(db::AnomalyRow {
            agent_id: r.agent_id,
            stream: "rate".to_string(),
            key: r.stream_key,
            data,
            updated_ms: r.updated_ms as i64,
        });
    }
    for d in docs {
        let data = serde_json::to_string(&d.doc).unwrap_or_else(|_| "{}".to_string());
        rows.push(db::AnomalyRow {
            agent_id: d.agent_id,
            stream: "doc".to_string(),
            key: String::new(),
            data,
            updated_ms: now_ms as i64,
        });
    }
    rows
}

// ---------------------------------------------------------------------------
// Feed-refresh last-good tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod refresh_tests {
    use super::*;

    /// 3-vulnerability feed (the shrink check needs prev > 2x new).
    const FEED_3: &str = concat!(
        "VERSION 1\n",
        "\n",
        "CVE-2024-0001,,first\n",
        "CVE-2024-0002,,second\n",
        "CVE-2024-0003,,third\n",
        "\n",
        "pkgA,0,BMH,R,1.2.3,\n",
        "pkgB,1,,R,,\n",
        "pkgC,2,BMH,R,2.0,\n",
        "\n",
        "srcmap-placeholder\n",
    );
    const FEED_1: &str = concat!(
        "VERSION 1\n",
        "\n",
        "CVE-2024-0001,,first\n",
        "\n",
        "pkgA,0,BMH,R,1.2.3,\n",
        "\n",
        "srcmap-placeholder\n",
    );
    /// Parses fine (3 sections) but every package entry fails vnum -> 0 vulns.
    const FEED_EMPTY: &str = concat!(
        "VERSION 1\n",
        "\n",
        "CVE-2024-0001,,x\n",
        "\n",
        "pkgA,x,BMH,R,1.0,\n",
        "\n",
        "srcmap-placeholder\n",
    );

    fn workdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sentinel-refresh-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn refresh(
        dir: &std::path::Path,
        debsecan: &std::path::Path,
        nvd: Option<&std::path::Path>,
    ) -> bool {
        refresh_feeds(
            None,
            Some(dir.to_path_buf()),
            FeedOpts {
                suites: vec![],
                nvd_file: nvd.map(|p| p.to_path_buf()),
                nvd_url: None,
                no_nvd: nvd.is_none(),
                kev_file: None,
                no_kev: true,
                debsecan_file: Some(debsecan.to_path_buf()),
                debsecan_url: None,
            },
        )
        .unwrap()
    }

    /// Tiny CISA KEV catalog fixture: 2 good entries + 1 empty-cveID row.
    const KEV_FIXTURE: &str = r#"{"title":"t","catalogVersion":"2026.12.17","count":3,"dateReleased":"2026-12-17T00:00:00.000Z","vulnerabilities":[
    {"cveID":"CVE-2026-151128","vendorProject":"Perl","product":"perl","vulnerabilityName":"fixture","dateAdded":"2026-12-11","shortDescription":"fixture","requiredAction":"Apply updates","dueDate":"2026-12-31","knownRansomwareCampaignUse":"Known","notes":""},
    {"cveID":"CVE-2024-0002","vendorProject":"Acme","product":"Widget","vulnerabilityName":"fixture 2","dateAdded":"2024-12-12","shortDescription":"fixture 2","requiredAction":"Apply updates","dueDate":"2025-01-01","knownRansomwareCampaignUse":"Unknown","notes":""},
    {"cveID":"","vendorProject":"Bad","product":"Row","vulnerabilityName":"no cveID","dateAdded":"","shortDescription":"","requiredAction":"","dueDate":"","knownRansomwareCampaignUse":"","notes":""}
    ]}"#;

    #[test]
    fn feeds_kev_stores_and_meta() {
        let dir = workdir("kev");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        let kev = dir.join("kev.json");
        std::fs::write(&kev, KEV_FIXTURE).unwrap();
        let ok = refresh_feeds(
            None,
            Some(dir.to_path_buf()),
            FeedOpts {
                suites: vec![],
                nvd_file: None,
                nvd_url: None,
                no_nvd: true,
                kev_file: Some(kev),
                no_kev: false,
                debsecan_file: Some(feed),
                debsecan_url: None,
            },
        )
        .unwrap();
        assert!(ok);
        let conn = db::open(&dir.join("sentinel.db")).unwrap();
        let ids = kev::kev_ids(&conn);
        assert!(ids.contains("CVE-2026-151128"));
        assert!(ids.contains("CVE-2024-0002"));
        assert_eq!(ids.len(), 2, "empty cveID rejected, not stored");
        assert_eq!(feed_meta(&dir, "kev_rows").as_deref(), Some("2"));
        assert!(feed_meta(&dir, "kev_refreshed_ms").is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn rows(dir: &std::path::Path) -> usize {
        let conn = db::open(&dir.join("sentinel.db")).unwrap();
        debsecan::stored_count(&conn, "trixie").unwrap()
    }

    fn feed_meta(dir: &std::path::Path, key: &str) -> Option<String> {
        let conn = db::open(&dir.join("sentinel.db")).unwrap();
        advisory::get_feed_meta(&conn, key).map(|s| s.to_string())
    }

    #[test]
    fn feeds_store_and_clear_error() {
        let dir = workdir("happy");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        assert!(refresh(&dir, &feed, None));
        assert_eq!(rows(&dir), 3);
        assert!(feed_meta(&dir, "debsecan_refreshed_ms").is_some());
        assert!(feed_meta(&dir, "feed_error").is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn feeds_empty_feed_keeps_last_good() {
        let dir = workdir("empty");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        assert!(refresh(&dir, &feed, None));
        std::fs::write(&feed, FEED_EMPTY).unwrap();
        assert!(!refresh(&dir, &feed, None));
        assert_eq!(rows(&dir), 3, "last-good must survive a 0-row feed");
        let err = feed_meta(&dir, "feed_error").unwrap();
        assert!(
            err.contains("trixie") && err.contains("0 vulnerabilities"),
            "{err}"
        );
        assert!(feed_meta(&dir, "feed_error_ms").is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn feeds_missing_file_keeps_last_good() {
        let dir = workdir("missing");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        assert!(refresh(&dir, &feed, None));
        assert!(!refresh(&dir, &dir.join("nope.txt"), None));
        assert_eq!(rows(&dir), 3);
        assert!(feed_meta(&dir, "feed_error").unwrap().contains("reading"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn feeds_shrink_stores_with_warning() {
        let dir = workdir("shrink");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        assert!(refresh(&dir, &feed, None));
        std::fs::write(&feed, FEED_1).unwrap();
        assert!(
            refresh(&dir, &feed, None),
            "a >50% drop is a warning, not a rejection"
        );
        assert_eq!(rows(&dir), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn feeds_nvd_failure_does_not_block_debsecan() {
        let dir = workdir("nvd");
        let feed = dir.join("feed.txt");
        std::fs::write(&feed, FEED_3).unwrap();
        let bad_nvd = dir.join("bad.nvd.json");
        std::fs::write(&bad_nvd, b"not a json feed").unwrap();
        assert!(!refresh(&dir, &feed, Some(&bad_nvd)));
        assert_eq!(rows(&dir), 3, "debsecan stored despite the nvd failure");
        assert!(feed_meta(&dir, "feed_error").unwrap().contains("nvd"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// backfill-vuln-stats: re-match each day's last inventory against the
    /// current feed and fill the active_* columns. NULL rows get filled,
    /// filled rows are skipped unless --force.
    #[test]
    fn backfill_vuln_stats_fills_active_columns() {
        let dir = workdir("vulnbackfill");
        std::fs::create_dir_all(&dir).unwrap();
        {
            let conn = db::open(&dir.join("sentinel.db")).unwrap();
            conn.execute_batch(
                "INSERT INTO agents(agent_id, hostname, enrolled_ms) VALUES ('a1','TestHost',0);
                 INSERT INTO debsecan_vulns(suite, pkg, cve, is_binary, urgency, fix_available, unstable_version, other_versions)
                 VALUES ('trixie','openssl','CVE-2024-0001',0,'high',0,'',''),
                        ('trixie','zlib','CVE-2024-0002',0,'low',1,'2.2','');
                 INSERT INTO nvd_cve(cve_id, severity) VALUES ('CVE-2024-0001','HIGH');
                 INSERT INTO events(agent_id, kind, ts_ms, payload) VALUES
                   ('a1','inventory',1000,'{\"packages\":{\"packages\":[{\"name\":\"openssl\",\"version\":\"1.1.1\"},{\"name\":\"zlib\",\"version\":\"1.3\"}]}}');
                 INSERT INTO vuln_stats(day_ms, agent_id, hits, critical, high, medium, low, kev)
                   VALUES (86_400_000,'a1',2,0,1,0,1,0);",
            )
            .unwrap();
        }
        // openssl 1.1.1 vs an open feed entry -> active (HIGH via nvd);
        // zlib 1.3 < 2.2 but the feed carries a fix -> not active.
        let (filled, skipped) = backfill_vuln_stats(None, Some(dir.clone()), false).unwrap();
        assert_eq!((filled, skipped), (1, 0));
        let conn = db::open(&dir.join("sentinel.db")).unwrap();
        let row: (i64, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT active_hits, active_critical, active_high, active_medium, active_low
                 FROM vuln_stats",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(row, (1, 0, 1, 0, 0));
        // Second run: the row already carries active values -> not selected.
        let (filled, skipped) = backfill_vuln_stats(None, Some(dir.clone()), false).unwrap();
        assert_eq!((filled, skipped), (0, 0));
        // --force recomputes it anyway.
        let (filled, _) = backfill_vuln_stats(None, Some(dir.clone()), true).unwrap();
        assert_eq!(filled, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
