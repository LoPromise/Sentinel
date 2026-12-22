//! M14: failure throttling for the two unauthenticated public endpoints.
//!
//! `POST /api/v1/auth/login` sleeps the failed request for an exponentially
//! growing delay — base × 2^(n−1) (3 s, 6 s, 12 s, 24 s, …, capped) —
//! tracked per username AND per client IP (the max of the two counters
//! drives the delay). A successful login clears both keys. Sleep-based
//! rather than lockout-based: nobody legitimate is ever locked out, a
//! brute-forcer just pays per attempt.
//!
//! `POST /api/v1/enroll` gets a cheaper fixed-window cap per IP (the
//! enrollment key is 256-bit; this only stops key-stuffing spam).
//!
//! State is in-memory: a restart clears the counters (an attacker who can
//! restart the server already has local access), and both maps stay bounded
//! by evicting stale entries.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

/// A gap this long between failures resets the consecutive counter.
const RESET_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Enroll fixed window: this many attempts per IP per window.
const ENROLL_WINDOW_MS: u64 = 10 * 60 * 1000;
const ENROLL_MAX: u32 = 10;
/// Map bound; past this, stale entries are evicted (and as a last resort
/// the map is cleared — a lost counter is a missed throttle, never a
/// lockout).
const MAP_CAP: usize = 4096;

#[derive(Default)]
struct Entry {
    fails: u32,
    last_ms: u64,
}

/// Failure counters for the public endpoints (login + enroll).
#[derive(Default)]
pub struct Throttle {
    base_secs: u64,
    max_secs: u64,
    login: Mutex<HashMap<String, Entry>>,
    enroll: Mutex<HashMap<IpAddr, (u64, u32)>>, // (window_start_ms, attempts)
}

impl Throttle {
    pub fn new(base_secs: u64, max_secs: u64) -> Self {
        Self {
            base_secs: base_secs.max(1),
            max_secs: max_secs.max(base_secs.max(1)),
            login: Mutex::new(HashMap::new()),
            enroll: Mutex::new(HashMap::new()),
        }
    }

    /// Record a failed login under `u:<username>` and `ip:<addr>`; returns
    /// the delay the failed request should sleep before answering. The max
    /// consecutive-failure count across the two keys drives the backoff, so
    /// a per-username brute force from many IPs and a per-IP spray across
    /// many usernames both ramp.
    pub fn login_failure(&self, username: &str, ip: IpAddr, now_ms: u64) -> Duration {
        let keys = [format!("u:{username}"), format!("ip:{ip}")];
        let mut map = self.lock_login();
        evict_if_full(&mut map, now_ms);
        let mut max_fails = 0u32;
        for k in &keys {
            let e = map.entry(k.clone()).or_default();
            if now_ms.saturating_sub(e.last_ms) > RESET_WINDOW_MS {
                e.fails = 0;
            }
            e.fails = e.fails.saturating_add(1);
            e.last_ms = now_ms;
            max_fails = max_fails.max(e.fails);
        }
        self.backoff(max_fails)
    }

    /// Record a successful login: clears the failure counters for both keys
    /// (the next failure starts the ramp at the base delay again).
    pub fn login_success(&self, username: &str, ip: IpAddr) {
        let mut map = self.lock_login();
        map.remove(&format!("u:{username}"));
        map.remove(&format!("ip:{ip}"));
    }

    /// Fixed-window enroll cap per IP. Records the attempt and returns
    /// whether it is within the window's allowance.
    pub fn enroll_attempt(&self, ip: IpAddr, now_ms: u64) -> bool {
        let mut map = self.lock_enroll();
        if map.len() >= MAP_CAP {
            map.retain(|_, (start, _)| now_ms.saturating_sub(*start) <= ENROLL_WINDOW_MS);
        }
        let (start, count) = map.entry(ip).or_insert((now_ms, 0));
        if now_ms.saturating_sub(*start) > ENROLL_WINDOW_MS {
            *start = now_ms;
            *count = 0;
        }
        *count += 1;
        *count <= ENROLL_MAX
    }

    /// base × 2^(fails−1), capped at max_secs. fails=0 → base.
    fn backoff(&self, fails: u32) -> Duration {
        let shift = fails.saturating_sub(1).min(7);
        let secs = (self.base_secs.saturating_mul(1u64 << shift)).min(self.max_secs);
        Duration::from_secs(secs)
    }

    fn lock_login(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.login.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_enroll(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, (u64, u32)>> {
        self.enroll.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Bound the login map: drop entries whose last failure is older than the
/// reset window; if that still doesn't get under the cap, clear (a lost
/// counter costs a missed throttle, never a lockout).
fn evict_if_full(map: &mut HashMap<String, Entry>, now_ms: u64) {
    if map.len() < MAP_CAP {
        return;
    }
    map.retain(|_, e| now_ms.saturating_sub(e.last_ms) <= RESET_WINDOW_MS);
    if map.len() >= MAP_CAP {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn t() -> Throttle {
        Throttle::new(3, 300)
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let th = t();
        assert_eq!(th.backoff(1).as_secs(), 3u64);
        assert_eq!(th.backoff(2).as_secs(), 6u64);
        assert_eq!(th.backoff(3).as_secs(), 12u64);
        assert_eq!(th.backoff(4).as_secs(), 24u64);
        assert_eq!(th.backoff(5).as_secs(), 48u64);
        assert_eq!(th.backoff(6).as_secs(), 96u64);
        assert_eq!(th.backoff(7).as_secs(), 192u64);
        assert_eq!(th.backoff(8).as_secs(), 300u64); // capped
        assert_eq!(th.backoff(50).as_secs(), 300u64);
    }

    #[test]
    fn login_failure_ramps_per_username_and_ip() {
        let th = t();
        let u = "admin";
        let a = ip("10.0.0.1");
        let b = ip("10.0.0.2");
        // Same username, same IP: ramp on both keys in lockstep.
        assert_eq!(th.login_failure(u, a, 1_000).as_secs(), 3u64);
        assert_eq!(th.login_failure(u, a, 2_000).as_secs(), 6u64);
        assert_eq!(th.login_failure(u, a, 3_000).as_secs(), 12u64);
        // Same username from a second IP: the username key still drives it.
        assert_eq!(th.login_failure(u, b, 4_000).as_secs(), 24u64);
        // Cross-key: a different username from the ramped IP still pays the
        // IP's ramp — a per-IP spray is throttled too.
        assert_eq!(th.login_failure("viewer", a, 5_000).as_secs(), 24u64);
        // Fully fresh username + IP starts at the base.
        assert_eq!(th.login_failure("operator", ip("10.0.0.3"), 6_000).as_secs(), 3u64);
    }

    #[test]
    fn login_success_resets() {
        let th = t();
        let u = "admin";
        let a = ip("10.0.0.1");
        assert_eq!(th.login_failure(u, a, 1_000).as_secs(), 3u64);
        assert_eq!(th.login_failure(u, a, 2_000).as_secs(), 6u64);
        th.login_success(u, a);
        assert_eq!(th.login_failure(u, a, 4_000).as_secs(), 3u64);
    }

    #[test]
    fn stale_failures_reset() {
        let th = t();
        let u = "admin";
        let a = ip("10.0.0.1");
        assert_eq!(th.login_failure(u, a, 1_000).as_secs(), 3u64);
        // 20 minutes later: past the 15-minute reset window.
        assert_eq!(th.login_failure(u, a, 1_000 + 20 * 60 * 1000).as_secs(), 3u64);
    }

    #[test]
    fn enroll_window_caps_then_rolls() {
        let th = t();
        let a = ip("10.0.0.1");
        for i in 0..ENROLL_MAX {
            assert!(th.enroll_attempt(a, 1_000 + i as u64), "attempt {i}");
        }
        assert!(!th.enroll_attempt(a, 2_000), "over the window cap");
        // A different IP has its own window.
        assert!(th.enroll_attempt(ip("10.0.0.2"), 2_000));
        // After the window rolls over, the capped IP is allowed again.
        assert!(th.enroll_attempt(a, 1_000 + ENROLL_WINDOW_MS + 1));
    }

    #[test]
    fn map_stays_bounded() {
        let th = t();
        // MAP_CAP usernames × 2 keys each would exceed the cap; evict
        // keeps it bounded (stale entries are dropped, nothing panics).
        for i in 0..(MAP_CAP as u32 + 10) {
            th.login_failure(&format!("user{i}"), ip("10.0.0.1"), 1_000);
        }
        assert!(th.lock_login().len() <= MAP_CAP * 2);
    }
}