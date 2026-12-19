//! M5 auth (PLAN.md §4.9): argon2id password hashes + session cookies.
//!
//! Passwords live in the config as PHC strings (`[auth]` section), produced
//! by `sentinel-server hash-password`. Sessions are opaque random tokens
//! stored server-side as sha256 hex (a DB leak does not hand out sessions).
//! Roles: `admin` (full access), `viewer` (read-only). No SSO in v1.
//!
//! With no hashes configured the server runs auth-disabled and the UI shows
//! a warning banner — fine for first run, never for a real host.

use anyhow::Result;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, Salt};
use axum::http::HeaderMap;
use base64::Engine as _;
use rand::RngCore;
use sentinel_common::SecretString;

/// Argon2id PHC hash for a plaintext password (fresh random 16-byte salt).
/// OWASP-recommended defaults: Argon2id, m=19 MiB, t=2, p=1.
pub fn hash_password(pw: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(salt_bytes);
    let salt = Salt::from_b64(&salt_b64).map_err(|e| anyhow::anyhow!("salt error: {e}"))?;
    let hash = argon2::Argon2::default()
        .hash_password(pw.as_bytes(), salt)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Verify a plaintext password against a stored PHC hash. Malformed hashes
/// fail closed (false), they never crash the request.
pub fn verify_password(pw: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => argon2::Argon2::default()
            .verify_password(pw.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// New opaque session token: 32 random bytes, hex-encoded.
pub fn new_token() -> SecretString {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    // M9: session tokens are bearer secrets — wrap them (hardened builds
    // zeroize + mlock). Only the sha256 hash is ever stored.
    SecretString::from_string(to_hex(&b))
}

/// sha256 hex of a token — what the sessions table stores.
pub fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    to_hex(&h.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Role for a username, given what is configured. Fail-closed: a session for
/// a user whose hash was removed from the config demotes to viewer.
pub fn role_for(username: &str, cfg: &crate::config::AuthConfig) -> &'static str {
    match username {
        "admin" if cfg.admin_password_hash.is_some() => "admin",
        _ => "viewer",
    }
}

/// Normalize a stored role string to the &'static str the rest of the code
/// uses. Anything that isn't exactly "admin" degrades to "viewer" — a
/// corrupt or future role fails closed.
pub fn role_str(role: &str) -> &'static str {
    if role == "admin" {
        "admin"
    } else {
        "viewer"
    }
}

/// Extract a cookie value from a Cookie header. Naive by design: exact name
/// match, no quoted-value support — we only ever set hex tokens ourselves.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in header.split(';') {
        let mut it = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub const SESSION_COOKIE: &str = "sentinel_session";

/// Set-Cookie value for a fresh session (HttpOnly, Secure, SameSite=Strict).
pub fn session_cookie(token: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}"
    )
}

/// Set-Cookie value that clears the session cookie.
pub fn expired_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

/// True for requests that must work without a session: health, the auth
/// endpoints themselves, agent enrollment (the enrollment key IS the
/// credential there), and the static UI assets (the SPA shows its own login
/// form when /auth/me says unauthenticated).
pub fn is_public_path(path: &str) -> bool {
    matches!(
        path,
        "/" | "/app.js"
            | "/style.css"
            | "/favicon.svg"
            | "/api/v1/health"
            | "/api/v1/auth/login"
            | "/api/v1/auth/logout"
            | "/api/v1/auth/me"
            | "/api/v1/enroll"
            | "/api/v1/agent/bin"
            | "/api/v1/agent/ca"
            | "/api/v1/openapi.json"
            | "/api/v1/docs"
    )
}

/// Identity attached to the request by the auth middleware, for handlers
/// that need to know who is acting (audit fields, etc.). Not read yet —
/// M5-3 (notifications/audit) is where handlers will consume it.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Session {
    pub username: String,
    pub role: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verify_roundtrip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$"), "PHC string expected, got {h}");
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("wrong password", &h));
        assert!(!verify_password("", &h));
    }

    #[test]
    fn hash_is_salted() {
        let a = hash_password("same").unwrap();
        let b = hash_password("same").unwrap();
        assert_ne!(a, b, "random salt must make hashes differ");
        assert!(verify_password("same", &a) && verify_password("same", &b));
    }

    #[test]
    fn verify_fails_closed_on_garbage() {
        assert!(!verify_password("x", "not-a-phc-hash"));
        assert!(!verify_password("x", ""));
    }

    #[test]
    fn token_and_hash_shapes() {
        let t = new_token();
        assert_eq!(t.len(), 64, "32 bytes hex");
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t, new_token());
        let h1 = token_hash(&t);
        assert_eq!(h1, token_hash(&t), "deterministic");
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            "other=1; sentinel_session=abc123; x=2".parse().unwrap(),
        );
        assert_eq!(
            cookie_value(&h, "sentinel_session").as_deref(),
            Some("abc123")
        );
        assert_eq!(cookie_value(&h, "missing"), None);
        let empty = HeaderMap::new();
        assert_eq!(cookie_value(&empty, "sentinel_session"), None);
    }

    #[test]
    fn role_fail_closed() {
        let mut cfg = crate::config::AuthConfig::default();
        assert_eq!(role_for("admin", &cfg), "viewer", "no hash => not admin");
        cfg.admin_password_hash = Some("x".into());
        assert_eq!(role_for("admin", &cfg), "admin");
        assert_eq!(role_for("viewer", &cfg), "viewer", "viewer hash not set");
        cfg.viewer_password_hash = Some("x".into());
        assert_eq!(role_for("viewer", &cfg), "viewer");
        assert_eq!(role_for("someone-else", &cfg), "viewer");
    }

    #[test]
    fn session_lifecycle() {
        let dir = std::env::temp_dir().join(format!("sentinel-authtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = crate::db::open(&dir.join("test.db")).unwrap();
        // ms-scale `now`, exactly like db::now_ms() — a seconds-scale `now`
        // would hide a ttl_secs/now_ms unit mixup in create_session.
        let now = 1_700_000_000_000u64;
        let token = new_token();
        let th = token_hash(&token);

        // unknown token
        assert!(crate::db::session_lookup(&conn, &th, now)
            .unwrap()
            .is_none());

        // create -> lookup
        crate::db::create_session(&conn, &th, "admin", now, 3600).unwrap();
        let (user, created) = crate::db::session_lookup(&conn, &th, now + 1000)
            .unwrap()
            .unwrap();
        assert_eq!(user, "admin");
        assert_eq!(created, now as i64);

        // expired -> gone (and pruned); 3600 s ttl = 3_600_000 ms
        assert!(crate::db::session_lookup(&conn, &th, now + 3_600_001)
            .unwrap()
            .is_none());
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "expired rows pruned");

        // revoke
        crate::db::create_session(&conn, &th, "viewer", now, 3600).unwrap();
        crate::db::revoke_session(&conn, &th).unwrap();
        assert!(crate::db::session_lookup(&conn, &th, now)
            .unwrap()
            .is_none());

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_paths() {
        assert!(is_public_path("/"));
        assert!(is_public_path("/api/v1/health"));
        assert!(is_public_path("/api/v1/auth/login"));
        assert!(is_public_path("/api/v1/enroll"));
        assert!(is_public_path("/api/v1/openapi.json"));
        assert!(is_public_path("/api/v1/docs"));
        assert!(!is_public_path("/api/v1/agents"));
        assert!(!is_public_path("/api/v1/alerts"));
        assert!(!is_public_path("/api/v1/active_response"));
    }
}
