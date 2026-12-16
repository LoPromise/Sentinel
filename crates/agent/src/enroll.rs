//! Enrollment: trade a one-time key for a client cert over the HTTPS API.
//!
//! The HTTP/1.1 request is written by hand over the TLS stream (single
//! POST + JSON response, `Connection: close`) to keep the agent dependency
//! footprint minimal — no hyper client stack needed for one call.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use sentinel_common::{EnrollResponse, SecretString};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::info;

use crate::config::{abs_existing, host_part, AgentConfig};
use crate::tls::client_tls_config;

pub async fn enroll(
    server: &str,
    ca_cert_path: &Path,
    enroll_key: &str,
    config_path: &Path,
) -> Result<AgentConfig> {
    let ca_path = abs_existing(ca_cert_path);
    let ca_pem = fs::read_to_string(&ca_path)
        .with_context(|| format!("reading CA cert {}", ca_path.display()))?;
    // M9: the enrollment key is 64 hex chars of enrollment authority —
    // secret until the server consumes it; wrap it (hardened: zeroize+mlock).
    let enroll_key = SecretString::from_str(enroll_key);

    // TLS: trust only the sentinel CA, no client cert yet.
    let tls = client_tls_config(&ca_pem, None)?;
    let name = server_name_for(server)?;
    let tcp = TcpStream::connect(server)
        .await
        .with_context(|| format!("connecting to API at {server}"))?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .context("TLS handshake with API failed")?;

    let body = serde_json::json!({
        "enrollment_key": enroll_key.as_str(),
        "hostname": hostname(),
        "agent_id": null,
    });
    let resp = http_post_json(stream, server, "/api/v1/enroll", &body).await?;
    let mut parsed: EnrollResponse =
        serde_json::from_slice(&resp).context("malformed enrollment response")?;
    if !parsed.ok {
        bail!(
            "enrollment rejected: {}",
            parsed.error.unwrap_or_else(|| "unknown reason".into())
        );
    }
    let agent_id = parsed
        .agent_id
        .clone()
        .context("server returned no agent_id")?;
    let cert_pem = parsed
        .cert_pem
        .clone()
        .context("server returned no cert_pem")?;
    // M9: the issued private key is secret material — wrap it so a hardened
    // build zeroizes the PEM copy after it hits disk.
    let key_pem = SecretString::from_string(
        parsed
            .key_pem
            .take()
            .context("server returned no key_pem")?,
    );

    // Persist identity next to the config file, named after the config stem
    // so multiple agents can share one directory without clobbering each
    // other's certs.
    let dir = config_dir(config_path);
    let stem = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("agent");
    let ident_dir = dir.join("identity");
    fs::create_dir_all(&ident_dir)?;
    let cert_path = ident_dir.join(format!("{stem}-client-cert.pem"));
    let key_path = ident_dir.join(format!("{stem}-client-key.pem"));
    write_file(&cert_path, &cert_pem, false)?;
    write_file(&key_path, key_pem.as_str(), true)?;

    let mut cfg = AgentConfig::default();
    // Telemetry port: prefer the server's explicit answer; fall back to the
    // API host with the default agent port.
    cfg.server = parsed
        .agent_addr
        .clone()
        .unwrap_or_else(|| format!("{}:8443", host_part(server)));
    cfg.agent_id = agent_id.clone();
    cfg.ca_cert_path = ca_path.display().to_string();
    cfg.client_cert_path = cert_path.display().to_string();
    cfg.client_key_path = key_path.display().to_string();
    cfg.save(config_path)?;
    info!("enrolled as {agent_id}");
    Ok(cfg)
}

fn config_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn server_name_for(server: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    let name = host_part(server);
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    let shown = name.clone();
    rustls::pki_types::ServerName::try_from(name)
        .map_err(|e| anyhow::anyhow!("invalid server name '{shown}': {e}"))
}

pub fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn write_file(path: &Path, content: &str, secret: bool) -> Result<()> {
    fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
    if secret {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 600 {}", path.display()))?;
    }
    Ok(())
}

/// Minimal HTTP/1.1 POST with a JSON body; returns the response body.
async fn http_post_json<S>(
    mut stream: S,
    host: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let body_str = serde_json::to_string(body)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sentinel-agent\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        bail!("server closed the connection without a response");
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("malformed HTTP status line")?;

    let mut content_length: Option<usize> = None;
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).await?;
        if n == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }
    let mut buf = vec![0u8; content_length.unwrap_or(0)];
    if !buf.is_empty() {
        reader.read_exact(&mut buf).await?;
    }
    if !(200..300).contains(&status) {
        bail!("HTTP {status}: {}", String::from_utf8_lossy(&buf));
    }
    Ok(buf)
}
