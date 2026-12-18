//! sentinel-agent — the Wazuh replacement agent.
//!
//! `enroll` trades a one-time enrollment key for a client certificate;
//! `run` maintains the mTLS NDJSON session (heartbeat + events).
mod ar;
mod collect;
mod config;
mod enroll;
mod fim;
mod journald;
mod patch;
mod rootcheck;
mod runtime;
mod sca;
mod scanner;
mod tls;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "sentinel-agent",
    version,
    about = "Sentinel security agent (Wazuh replacement)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Enroll with the server: writes identity files + config
    Enroll {
        /// API address "host:port" (HTTPS enrollment endpoint)
        #[arg(long)]
        server: String,
        /// Path to the server CA certificate (sentinel CA)
        #[arg(long)]
        ca_cert: PathBuf,
        /// One-time enrollment key from `sentinel-server new-key`
        #[arg(long)]
        enroll_key: String,
        /// Where to write the agent config
        #[arg(short, long, default_value = "sentinel-agent.toml")]
        config: PathBuf,
    },
    /// Run the agent
    Run {
        #[arg(short, long, default_value = "sentinel-agent.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    // M10: quantum-safe TLS — pin the aws-lc-rs provider explicitly (hybrid
    // X25519MLKEM768 KEX); see the server's main for the rationale.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Enroll {
            server,
            ca_cert,
            enroll_key,
            config,
        } => {
            let cfg = enroll::enroll(&server, &ca_cert, &enroll_key, &config).await?;
            println!("enrolled as agent {}", cfg.agent_id);
            println!("config written to {}", config.display());
        }
        Cmd::Run { config } => {
            let cfg = config::AgentConfig::load(&config)?;
            runtime::run(cfg).await?;
        }
    }
    Ok(())
}
