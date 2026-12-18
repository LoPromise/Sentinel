//! M9: secret-carrying strings with optional memory hardening.
//!
//! `SecretString` is a newtype over a heap buffer that carries secret
//! material (PEM private keys, session tokens, enrollment keys, plaintext
//! passwords during hashing). Two guarantees, both behind the
//! `hardened-memory` feature:
//!
//! - **Zeroize on drop** — the buffer is overwritten before the allocator
//!   sees it again, so freed memory / crash dumps carry no secrets.
//! - **mlock** — the buffer is locked in RAM, so the kernel never swaps
//!   it to disk.
//!
//! Without the feature the type is a plain buffer holder (same API) so
//! debugging stays possible: gdb/core dumps can inspect secrets and
//! nothing is pinned in RAM. Flip it on with
//! `--features sentinel-server/hardened-memory` (same for the agent).
//!
//! `Debug`/`Display` are redacted by design — an accidental `{:?}` in a
//! log prints length + fingerprint prefix, never the secret.
//!
//! Honest limits (same class as the `secrecy` crate):
//! - copies made inside serde/axum while a request is in flight are
//!   transient heap and not tracked;
//! - once a PEM is parsed into rustls' own key representation, rustls owns
//!   that copy (we zeroize the PEM we control, not rustls' internals);
//! - argv (`sentinel-agent enroll --enroll-key ...`) is visible via
//!   /proc/PID/cmdline — no in-memory feature fixes that.

use std::fmt;
use std::ops::Deref;

/// Secret text. Zero-copy when built from an owned `String`
/// ([`SecretString::from_string`]), copying when built from `&str`.
///
/// The blake3 fingerprint is captured at construction and serves as the
/// tamper-watch anchor: [`intact`](Self::intact) re-hashes the live buffer
/// and reports whether anything overwrote the secret in place.
pub struct SecretString {
    buf: Vec<u8>,
    fp: String,
}

impl SecretString {
    fn finish(buf: Vec<u8>) -> Self {
        #[cfg(feature = "hardened-memory")]
        lock_pages(&buf);
        let fp = blake3::hash(&buf).to_hex().to_string();
        SecretString { buf, fp }
    }

    /// Wrap an owned `String` without copying.
    pub fn from_string(s: String) -> Self {
        Self::finish(s.into_bytes())
    }

    /// Copy a `&str` into a fresh buffer.
    pub fn from_str(s: &str) -> Self {
        Self::finish(s.as_bytes().to_vec())
    }

    /// The secret as `&str`. All constructors take UTF-8, so this never
    /// fails; the fallback keeps it total anyway.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf).unwrap_or_default()
    }

    /// blake3 hex fingerprint captured at construction.
    pub fn fingerprint(&self) -> &str {
        &self.fp
    }

    /// True when the live buffer still hashes to the construction
    /// fingerprint — i.e. nothing overwrote the secret in place since.
    pub fn intact(&self) -> bool {
        blake3::hash(&self.buf).to_hex().to_string() == self.fp
    }
}

impl Deref for SecretString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        SecretString {
            buf: self.buf.clone(),
            fp: self.fp.clone(),
        }
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

/// Zeroize on drop — only compiled with the hardening feature, so a plain
/// build behaves like a plain `String`-holder (and stays debuggable).
#[cfg(feature = "hardened-memory")]
impl Drop for SecretString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }
}

/// Redacted Debug: length + first fingerprint chars, never the secret.
impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretString(<{} bytes, fp={}...>)",
            self.buf.len(),
            &self.fp[..self.fp.len().min(8)]
        )
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "<secret: {} bytes, fp={}...>",
            self.buf.len(),
            &self.fp[..self.fp.len().min(8)]
        )
    }
}

/// mlock the pages covering `buf` (feature-only). Best effort: a failure
/// (rlimit_memlock etc.) degrades to swap-able memory and warns once.
#[cfg(feature = "hardened-memory")]
fn lock_pages(buf: &[u8]) {
    use std::sync::atomic::{AtomicBool, Ordering};
    if buf.is_empty() {
        return;
    }
    static WARNED: AtomicBool = AtomicBool::new(false);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    if page == 0 {
        return;
    }
    let start = buf.as_ptr() as usize & !(page - 1);
    let end = (buf.as_ptr() as usize + buf.len() + page - 1) & !(page - 1);
    let rc = unsafe { libc::mlock(start as *const std::ffi::c_void, end - start) };
    if rc != 0 && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "memory hardening: mlock failed (RLIMIT_MEMLOCK?): secrets may be swapped to disk"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Leaky test allocator: `dealloc` is a no-op, so freed buffers are
    /// never reused and the allocator never writes free-list metadata
    /// (tcache fd/key pointers) into them — the canary reads below stay
    /// valid. Test-binary only; costs a little leaked memory.
    mod leaky {
        use std::alloc::{GlobalAlloc, Layout, System};

        pub struct Leaky;

        unsafe impl GlobalAlloc for Leaky {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                unsafe { System.alloc(layout) }
            }
            unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
                // leak on purpose — canary reads need the bytes untouched
            }
            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                unsafe { System.realloc(ptr, layout, new_size) }
            }
        }
    }

    #[global_allocator]
    static ALLOC: leaky::Leaky = leaky::Leaky;

    const CANARY: &str = "sentinel-canary-secret-value";

    #[test]
    fn roundtrip_and_deref() {
        let s = SecretString::from_str(CANARY);
        assert_eq!(s.as_str(), CANARY);
        assert_eq!(&*s, CANARY, "deref to str");
        assert_eq!(s.len(), CANARY.len());
        assert_eq!(s, *CANARY, "PartialEq<str>");
        let t = SecretString::from_string(CANARY.to_string());
        assert_eq!(s, t);
        assert_eq!(s.fingerprint(), t.fingerprint());
    }

    #[test]
    fn fingerprint_stable_and_intact() {
        let s = SecretString::from_str(CANARY);
        let fp = s.fingerprint().to_string();
        assert_eq!(fp.len(), 64, "blake3 hex");
        assert!(s.intact());
        assert_eq!(SecretString::from_str(CANARY).fingerprint(), fp);
        assert_ne!(SecretString::from_str("other").fingerprint(), fp);
    }

    #[test]
    fn debug_and_display_redacted() {
        let s = SecretString::from_str(CANARY);
        let d = format!("{s:?}");
        let p = format!("{s}");
        assert!(!d.contains(CANARY), "debug must not leak: {d}");
        assert!(!p.contains(CANARY), "display must not leak: {p}");
        assert!(d.contains("SecretString"), "{d}");
        assert!(d.contains(&s.fingerprint()[..8]), "{d}");
    }

    /// The canary technique: keep the buffer pointer, drop the wrapper,
    /// read the freed memory. With hardening the bytes are zeroed; plain
    /// builds leave them intact. Nothing allocates between drop and read,
    /// so the canary is still valid (same trick zeroize's own tests use).
    #[cfg(feature = "hardened-memory")]
    #[test]
    fn zeroized_on_drop() {
        let s = SecretString::from_str(CANARY);
        let ptr = s.as_str().as_ptr();
        let len = s.as_str().len();
        drop(s);
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            slice.iter().all(|&b| b == 0),
            "secret leaked past drop: {:?}",
            std::str::from_utf8(slice)
        );
    }

    #[cfg(not(feature = "hardened-memory"))]
    #[test]
    fn plain_build_keeps_bytes_for_debugging() {
        let s = SecretString::from_str(CANARY);
        let ptr = s.as_str().as_ptr();
        let len = s.as_str().len();
        drop(s);
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert_eq!(
            std::str::from_utf8(slice).unwrap(),
            CANARY,
            "plain build must NOT zeroize"
        );
    }
}
