//! Tiny PKI for sentinel: one CA, one server cert, per-agent client certs.
//!
//! All material is generated with `rcgen` (pure Rust) and stored as PEM under
//! `<data_dir>/pki/`. The CA key never leaves the server host (mode 0600).
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use sentinel_common::SecretString;

pub const CA_CERT_FILE: &str = "ca-cert.pem";
pub const CA_KEY_FILE: &str = "ca-key.pem";
pub const SERVER_CERT_FILE: &str = "server-cert.pem";
pub const SERVER_KEY_FILE: &str = "server-key.pem";

pub struct Pki {
    pub dir: PathBuf,
    pub ca_cert_pem: String,
    /// CA private key — secret material; `SecretString` so a hardened build
    /// zeroizes it on drop and mlocks it against swapping (M9).
    pub ca_key_pem: SecretString,
    pub server_cert_pem: String,
    /// Server private key — same treatment as the CA key.
    pub server_key_pem: SecretString,
}

impl Pki {
    /// Load existing PKI from `dir`, or generate a fresh CA + server cert.
    /// If any of the four files is missing the whole set is regenerated
    /// (previously issued agent certs then become invalid — re-enroll them).
    pub fn load_or_create(dir: &Path, server_names: &[String]) -> Result<Self> {
        let ca_cert = dir.join(CA_CERT_FILE);
        let ca_key = dir.join(CA_KEY_FILE);
        let srv_cert = dir.join(SERVER_CERT_FILE);
        let srv_key = dir.join(SERVER_KEY_FILE);
        if ca_cert.exists() && ca_key.exists() && srv_cert.exists() && srv_key.exists() {
            return Ok(Pki {
                dir: dir.to_path_buf(),
                ca_cert_pem: fs::read_to_string(&ca_cert)?,
                ca_key_pem: SecretString::from_string(fs::read_to_string(&ca_key)?),
                server_cert_pem: fs::read_to_string(&srv_cert)?,
                server_key_pem: SecretString::from_string(fs::read_to_string(&srv_key)?),
            });
        }
        Self::generate(dir, server_names)
    }

    fn generate(dir: &Path, server_names: &[String]) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating pki dir {}", dir.display()))?;

        // --- CA (self-signed, allowed to sign certs) ---
        let ca_key = KeyPair::generate().context("generating CA key")?;
        let ca_key_pem = ca_key.serialize_pem();
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        // OpenSSL 3.5+ rejects chains whose leaf lacks an AKI when the issuer
        // carries an SKI (rustls never cared, strict verifiers do).
        ca_params.use_authority_key_identifier_extension = true;
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "sentinel-ca");
        let ca_cert_pem = ca_params.self_signed(&ca_key)?.pem();

        // --- Server cert, signed by the CA (SANs: configured names + loopback) ---
        let mut names: Vec<String> = server_names.to_vec();
        if !names.iter().any(|n| n == "localhost") {
            names.push("localhost".to_string());
        }
        let srv_key = KeyPair::generate().context("generating server key")?;
        let mut srv_params = CertificateParams::new(names)?;
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(std::net::IpAddr::from([127u8, 0, 0, 1])));
        srv_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        srv_params.use_authority_key_identifier_extension = true;
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "sentinel-server");
        let issuer = Issuer::from_params(&ca_params, KeyPair::from_pem(&ca_key_pem)?);
        let srv_cert_pem = srv_params.signed_by(&srv_key, &issuer)?.pem();

        // --- Persist (keys get 0600) ---
        write_file(dir.join(CA_CERT_FILE), &ca_cert_pem, false)?;
        write_file(dir.join(CA_KEY_FILE), &ca_key_pem, true)?;
        write_file(dir.join(SERVER_CERT_FILE), &srv_cert_pem, false)?;
        write_file(dir.join(SERVER_KEY_FILE), &srv_key.serialize_pem(), true)?;

        Ok(Pki {
            dir: dir.to_path_buf(),
            ca_cert_pem,
            ca_key_pem: SecretString::from_string(ca_key_pem),
            server_cert_pem: srv_cert_pem,
            server_key_pem: SecretString::from_string(srv_key.serialize_pem()),
        })
    }

    /// Issue a fresh client cert for an agent. CN = agent_id (used for
    /// identity binding on the mTLS agent port). Returns (cert_pem, key_pem).
    pub fn issue_agent_cert(&self, agent_id: &str) -> Result<(String, SecretString)> {
        let key = KeyPair::generate().context("generating agent key")?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, agent_id);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        let issuer =
            Issuer::from_ca_cert_pem(&self.ca_cert_pem, KeyPair::from_pem(&self.ca_key_pem)?)?;
        let cert_pem = params.signed_by(&key, &issuer)?.pem();
        // M9: the freshly issued private key is secret material — wrap it so a
        // hardened build zeroizes the PEM copy we control (the rcgen KeyPair
        // itself is transient inside rcgen; rustls' parsed copy is rustls').
        let key_pem = SecretString::from_string(key.serialize_pem());
        Ok((cert_pem, key_pem))
    }

    /// M9 tamper watch: blake3 fingerprints captured at load/generate.
    pub fn ca_fingerprint(&self) -> &str {
        self.ca_key_pem.fingerprint()
    }

    /// M9 tamper watch: re-hash the live key buffers; `Err(name)` when
    /// memory was overwritten in place since load.
    pub fn check_integrity(&self) -> Result<(), &'static str> {
        if !self.ca_key_pem.intact() {
            return Err("CA key");
        }
        if !self.server_key_pem.intact() {
            return Err("server key");
        }
        Ok(())
    }
}

fn write_file(path: PathBuf, content: &str, secret: bool) -> Result<()> {
    let mut f = fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    f.write_all(content.as_bytes())?;
    drop(f);
    if secret {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 600 {}", path.display()))?;
    }
    Ok(())
}
