//! rustls helpers for the agent: client TLS config + PEM parsing.
use std::io::Cursor;

use anyhow::{Context, Result};

/// Client TLS config trusting only `ca_pem`. If `client` is Some((cert,key))
/// PEM strings, client auth material is attached (mTLS).
pub fn client_tls_config(
    ca_pem: &str,
    client: Option<(&str, &str)>,
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(c?)?;
    }
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    match client {
        Some((cert_pem, key_pem)) => {
            let mut cur = Cursor::new(cert_pem.as_bytes());
            let certs: Vec<_> =
                rustls_pemfile::certs(&mut cur).collect::<std::result::Result<Vec<_>, _>>()?;
            if certs.is_empty() {
                anyhow::bail!("no client certificate found in PEM");
            }
            let mut kcur = Cursor::new(key_pem.as_bytes());
            let key = rustls_pemfile::private_key(&mut kcur)?
                .context("no client private key found in PEM")?;
            Ok(builder.with_client_auth_cert(certs, key)?)
        }
        None => Ok(builder.with_no_client_auth()),
    }
}
