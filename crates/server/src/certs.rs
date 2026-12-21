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
    KeyUsagePurpose, SanType, PKCS_ML_DSA_87,
};
use sentinel_common::SecretString;
use time::{Duration as TimeDuration, OffsetDateTime};

pub const CA_CERT_FILE: &str = "ca-cert.pem";
pub const CA_KEY_FILE: &str = "ca-key.pem";
pub const SERVER_CERT_FILE: &str = "server-cert.pem";
pub const SERVER_KEY_FILE: &str = "server-key.pem";

/// M11: agent client-cert lease in days (pinned explicitly; rcgen's default
/// validity window is 1975–4096, i.e. effectively infinite).
pub const AGENT_CERT_VALIDITY_DAYS: i64 = 365;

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
    ///
    /// M10: the agent leaf key is ML-DSA-87 (FIPS 204) — the per-connection
    /// CertificateVerify on the mTLS agent port becomes post-quantum. CA and
    /// server cert stay ECDSA P-384 so browser-facing chains remain verifiable
    /// by classical X.509 stacks (rustls 0.23 has no hybrid certs; the agent
    /// port is only ever talked to by our own rustls agent).
    ///
    /// M11: explicit 365-day lease (rcgen's own default would be 1975–4096,
    /// i.e. never expiring). One day of backdating absorbs clock skew. The
    /// agent rotates the cert once it ages past `AGENT_CERT_RENEW_AGE_SECS`
    /// (default 30 d) over its live session; an agent offline beyond the
    /// lease is refused at the TLS handshake and must re-enroll.
    pub fn issue_agent_cert(&self, agent_id: &str) -> Result<(String, SecretString)> {
        let key =
            KeyPair::generate_for(&PKCS_ML_DSA_87).context("generating agent ML-DSA-87 key")?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(AGENT_CERT_VALIDITY_DAYS);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// M10: agent leaf certs carry an ML-DSA-87 key (FIPS 204). The cert's
    /// SPKI algorithm OID must be 2.16.840.1.101.3.4.3.19 and the serialized
    /// private key must parse as PKCS#8 (ML-DSA-87 private keys are ~4.9 KB,
    /// so the PEM is comfortably above 4 KB — ECDSA P-384 PKCS#8 is ~500 B).
    #[test]
    fn agent_cert_uses_mldsa87_key() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-certs-mldsa-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let pki = Pki::load_or_create(&dir, &["localhost".to_string()]).expect("load_or_create");
        let (cert_pem, key_pem) = pki
            .issue_agent_cert("mldsa-test-agent")
            .expect("issue_agent_cert");

        // Leaf public key algorithm = ML-DSA-87 (DER: 06 09 60 86 48 01 65 03 04 03 13).
        let oid_der: [u8; 11] = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ];
        let mut cur = cert_pem.as_bytes();
        let der = rustls_pemfile::certs(&mut cur)
            .next()
            .expect("cert present")
            .expect("cert parses");
        assert!(
            der.windows(oid_der.len()).any(|w| w == oid_der),
            "ML-DSA-87 OID missing from agent cert SPKI"
        );

        // Round-trip: aws-lc-rs (the provider rustls uses on the agent's
        // mTLS port) must parse the marshalled private key — this is exactly
        // the agent's key-loading path. aws-lc marshals ML-DSA private keys
        // in seed form (32-byte keygen seed, all variants;
        // draft-ietf-lamps-dilithium-certificates §6), so the PEM is small
        // by design — the old >4 KB ECDSA-size assumption was wrong.
        let mut kcur = key_pem.as_bytes();
        let kder = rustls_pemfile::private_key(&mut kcur)
            .expect("pem read")
            .expect("private key present");
        let der = match kder {
            rustls::pki_types::PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
            other => panic!("expected PKCS#8 private key, got {other:?}"),
        };
        let kp = aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ML_DSA_87_SIGNING,
            &der,
        )
        .expect("aws-lc-rs parses the marshalled seed-form key");
        assert_eq!(
            kp.to_pkcs8v1().expect("re-marshal").as_ref(),
            der.as_slice(),
            "seed-form marshal is not idempotent"
        );

        fs::remove_dir_all(&dir).ok();
    }

    /// M11: agent certs carry an explicit 365-day lease (1 day of backdating
    /// for clock skew) instead of rcgen's 1975–4096 default.
    #[test]
    fn agent_cert_validity_is_one_year_lease() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-certs-validity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let pki = Pki::load_or_create(&dir, &["localhost".to_string()]).expect("load_or_create");
        let (cert_pem, _key_pem) = pki
            .issue_agent_cert("validity-test-agent")
            .expect("issue_agent_cert");

        let mut cur = cert_pem.as_bytes();
        let der = rustls_pemfile::certs(&mut cur)
            .next()
            .expect("cert present")
            .expect("cert parses");
        use x509_parser::prelude::{FromDer, X509Certificate};
        let (_rest, cert) = X509Certificate::from_der(&der).expect("cert parses as X.509");
        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        assert!(nb <= now && now <= na, "now outside validity window");
        // ~1 day backdated, ~365 days forward.
        assert!((now - nb).abs() <= 2 * 86400, "not_before not backdated ~1d: {nb}");
        let span = na - nb;
        assert!(
            (364 * 86400..367 * 86400).contains(&span),
            "validity span {span}s is not ~366 days"
        );

        fs::remove_dir_all(&dir).ok();
    }
}
