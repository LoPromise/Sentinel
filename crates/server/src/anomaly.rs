//! M4 anomaly detection engine (PLAN.md §4.6) — classic statistics only,
//! no ML dependency: EWMA + rolling-variance z-scores over per-agent event
//! streams, plus burst/novelty detectors (auth failures, logins, FIM,
//! process/path novelty, inventory drift).
//!
//! Design rules:
//! - Pure and synchronous: `ingest()` / `tick()` take `now_ms` from the
//!   caller and return [`Finding`]s. No DB, no async, no I/O here.
//! - O(1) memory per stream: only (mu, m2, samples, open bucket) are kept;
//!   raw history is never stored.
//! - Findings become synthetic log lines (`anomaly <check>: <msg>`) that
//!   ride the normal rules pipeline, so severity, MITRE mapping, group and
//!   dedup live in `rules/rules.toml` like every other alert.
//! - State is serialized via [`drain_dirty`]; the server persists it in
//!   `anomaly_state` and restores on start (warm restart, PLAN.md §4.6).
//!
//! Rate streams use an EWMA of the mean and of x² (West's update), so the
//! variance is `m2 - mu²`. A closed bucket alerts when its count exceeds
//! `min_count`, is above the current mean, and either the variance is ~0
//! (constant baseline, any rise is a spike) or the z-score reaches
//! `z_threshold`. A cooldown of `5 * bucket_ms` per stream prevents alert
//! spam during sustained bursts.

use std::collections::{HashMap, HashSet, VecDeque};

use regex::Regex;
use sentinel_common::Event;
use serde::{Deserialize, Serialize};

/// Which server-time bucket an event belongs to.
#[inline]
fn bucket_of(now_ms: u64, bucket_ms: u64) -> u64 {
    now_ms / bucket_ms.max(1)
}

/// One anomaly observation, ready to be turned into a rules line.
#[derive(Debug)]
pub struct Finding {
    /// Maps to a `[[rule]]` with `check = "<name>"` in rules.toml.
    pub check: &'static str,
    pub msg: String,
    pub ts_ms: u64,
}

impl Finding {
    /// Construct a finding (public: the server builds package-drift
    /// findings outside the engine itself).
    pub fn new(check: &'static str, ts_ms: u64, msg: impl Into<String>) -> Self {
        Self {
            check,
            msg: msg.into(),
            ts_ms,
        }
    }
}

/// Tunables; all overridable via `[anomaly]` in server.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AnomalyConfig {
    /// Master switch (false = engine ingests nothing, persists nothing).
    pub enabled: bool,
    /// Bucket width for rate streams (ms).
    pub bucket_ms: u64,
    /// EWMA smoothing factor for mean and variance (0..1).
    pub alpha: f64,
    /// Z-score needed to alert on a closed bucket.
    pub z_threshold: f64,
    /// Minimum events in a bucket before it can alert (noise floor).
    pub min_count: u64,
    /// Bucklets a stream must have closed before its mean is trusted.
    pub warmup_buckets: u64,
    /// Sliding window for failed-login bursts (ms).
    pub auth_burst_window_ms: u64,
    /// Failures within the window that trigger an alert.
    pub auth_burst_threshold: u64,
    /// Sliding window for FIM bursts (ms).
    pub fim_window_ms: u64,
    /// FIM events within the window that trigger a burst alert.
    pub fim_burst_threshold: u64,
    /// Renames within the window that trigger a ransomware-shaped alert.
    pub fim_rename_threshold: u64,
    /// Logins a user needs before "unusual hour" detection applies.
    pub login_min_samples: u64,
    /// How often dirty state is flushed to the database (seconds).
    pub persist_secs: u64,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bucket_ms: 60_000,
            alpha: 0.3,
            z_threshold: 4.0,
            min_count: 10,
            warmup_buckets: 10,
            auth_burst_window_ms: 300_000,
            auth_burst_threshold: 20,
            fim_window_ms: 60_000,
            fim_burst_threshold: 50,
            fim_rename_threshold: 20,
            login_min_samples: 20,
            persist_secs: 30,
        }
    }
}

/// Persisted state of one rate stream (one table row).
#[derive(Debug, Clone, Serialize)]
pub struct PersistedStream {
    pub agent_id: String,
    pub stream_key: String,
    pub mu: f64,
    pub m2: f64,
    pub samples: u64,
    pub bucket: u64,
    pub updated_ms: u64,
}

/// Persisted per-agent document (packages/ports/kernel/users/processes).
#[derive(Debug, Clone, Serialize)]
pub struct PersistedDoc {
    pub agent_id: String,
    pub doc: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RateStream {
    agent: String,
    key: String,
    /// Currently open bucket index (bucket_of).
    bucket: u64,
    /// Events seen in the open bucket so far.
    count: u64,
    /// EWMA of bucket counts (mean).
    mu: f64,
    /// EWMA of squared bucket counts.
    m2: f64,
    /// Closed buckets observed so far (warmup counter).
    samples: u64,
    last_alert_ms: u64,
}

impl RateStream {
    fn new(agent: String, key: String, bucket: u64) -> Self {
        Self {
            agent,
            key,
            bucket,
            count: 0,
            mu: 0.0,
            m2: 0.0,
            samples: 0,
            last_alert_ms: 0,
        }
    }
}

#[derive(Default)]
struct AuthTracker {
    /// Failure timestamps inside the sliding window (ascending).
    fails: VecDeque<u64>,
    last_alert_ms: u64,
}

#[derive(Default)]
struct FimWindow {
    /// (ts, action) inside the sliding window (ascending).
    entries: VecDeque<(u64, String)>,
    last_burst_ms: u64,
    last_rename_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct UserStat {
    total: u64,
    /// Login counts per UTC hour.
    hours: [u32; 24],
}

/// Per-agent learned state (persisted as a JSON document).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AgentState {
    /// Known process binary paths (insertion-ordered, capped).
    procs: Vec<String>,
    /// Known LISTEN sockets, "proto|ip|port".
    ports: Vec<String>,
    /// Last seen kernel release.
    kernel: String,
    /// Login stats per username.
    users: HashMap<String, UserStat>,
    /// True once the first inventory for this agent has been absorbed
    /// (first inventory = baseline, no drift findings).
    inv_seen: bool,
}

/// Cap on the known-process list (keeps memory + doc size bounded).
const MAX_PROCS: usize = 10_000;
/// Cap on the known-ports list.
const MAX_PORTS: usize = 5_000;
/// Cap on FIM window entries (defensive; window pruning normally dominates).
const MAX_FIM_ENTRIES: usize = 10_000;

pub struct AnomalyEngine {
    cfg: AnomalyConfig,
    streams: HashMap<String, RateStream>,
    dirty_streams: HashSet<String>,
    auth: HashMap<String, AuthTracker>,
    fim: HashMap<String, FimWindow>,
    agents: HashMap<String, AgentState>,
    dirty_agents: HashSet<String>,
    /// Runtime-only O(1) membership for process novelty.
    proc_index: HashMap<String, HashSet<String>>,
}

impl AnomalyEngine {
    pub fn new(cfg: AnomalyConfig) -> Self {
        Self {
            cfg,
            streams: HashMap::new(),
            dirty_streams: HashSet::new(),
            auth: HashMap::new(),
            fim: HashMap::new(),
            agents: HashMap::new(),
            dirty_agents: HashSet::new(),
            proc_index: HashMap::new(),
        }
    }

    /// Rebuild state from persisted rows (server start / warm restart).
    /// `rows` are `anomaly_state` rows with stream = "rate" | "doc".
    pub fn restore(&mut self, rates: Vec<PersistedStream>, docs: Vec<PersistedDoc>) {
        for r in rates {
            let key = r.stream_key.clone();
            let mut s = RateStream::new(r.agent_id.clone(), key.clone(), r.bucket);
            s.mu = r.mu;
            s.m2 = r.m2;
            s.samples = r.samples;
            s.last_alert_ms = 0;
            self.streams.insert(key, s);
        }
        for d in docs {
            if let Ok(state) = serde_json::from_value::<AgentState>(d.doc.clone()) {
                let mut set = HashSet::new();
                for p in &state.procs {
                    set.insert(p.clone());
                }
                self.proc_index.insert(d.agent_id.clone(), set);
                self.agents.insert(d.agent_id, state);
            }
        }
    }

    /// Close every rate bucket that ended before `now_ms` (evaluating each
    /// closed count against the baseline). Returns any rate findings.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Finding> {
        let mut out = Vec::new();
        let cur = bucket_of(now_ms, self.cfg.bucket_ms);
        let keys: Vec<String> = self.streams.keys().cloned().collect();
        for key in keys {
            let Some(s) = self.streams.get_mut(&key) else {
                continue;
            };
            if s.bucket < cur {
                if let Some(f) = eval_bucket(s, &self.cfg, now_ms) {
                    out.push(f);
                }
                s.bucket = cur;
                s.count = 0;
                self.dirty_streams.insert(key);
            }
        }
        out
    }

    /// Feed one event. Returns findings (possibly empty).
    pub fn ingest(&mut self, agent_id: &str, ev: &Event, now_ms: u64) -> Vec<Finding> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        // Every event feeds its source's rate stream.
        let source = if ev.kind == "log" {
            ev.payload
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string()
        } else {
            ev.kind.clone()
        };
        self.rate_event(agent_id, &source, now_ms, &mut out);

        match ev.kind.as_str() {
            "log" => self.log_event(agent_id, ev, now_ms, &mut out),
            "fim" => self.fim_event(agent_id, ev, now_ms, &mut out),
            "inventory" => self.inventory_event(agent_id, ev, now_ms, &mut out),
            _ => {}
        }
        out
    }

    /// Collect and clear everything that changed since the last drain.
    pub fn drain_dirty(&mut self, now_ms: u64) -> (Vec<PersistedStream>, Vec<PersistedDoc>) {
        let mut rates = Vec::new();
        let keys: Vec<String> = self.dirty_streams.drain().collect();
        for key in keys {
            if let Some(s) = self.streams.get(&key) {
                rates.push(PersistedStream {
                    agent_id: s.agent.clone(),
                    stream_key: s.key.clone(),
                    mu: s.mu,
                    m2: s.m2,
                    samples: s.samples,
                    bucket: s.bucket,
                    updated_ms: now_ms,
                });
            }
        }
        let mut docs = Vec::new();
        let agents: Vec<String> = self.dirty_agents.drain().collect();
        for agent in agents {
            if let Some(state) = self.agents.get(&agent) {
                if let Ok(doc) = serde_json::to_value(state) {
                    docs.push(PersistedDoc {
                        agent_id: agent,
                        doc,
                    });
                }
            }
        }
        (rates, docs)
    }

    // ---- internals -------------------------------------------------------

    fn rate_event(&mut self, agent_id: &str, source: &str, now_ms: u64, out: &mut Vec<Finding>) {
        let key = format!("{agent_id}\u{1}{source}");
        let bucket = bucket_of(now_ms, self.cfg.bucket_ms);
        let s = self
            .streams
            .entry(key.clone())
            .or_insert_with(|| RateStream::new(agent_id.to_string(), key.clone(), bucket));
        if s.bucket < bucket {
            // The previous bucket ended: evaluate it, then open a new one.
            if let Some(f) = eval_bucket(s, &self.cfg, now_ms) {
                out.push(f);
            }
            s.bucket = bucket;
            s.count = 0;
        }
        s.count += 1;
        self.dirty_streams.insert(key);
    }

    fn log_event(&mut self, agent_id: &str, ev: &Event, now_ms: u64, out: &mut Vec<Finding>) {
        static FAIL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static IP_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static ACCEPT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let fail_re = FAIL_RE.get_or_init(|| {
            Regex::new(r"(?i)failed (password|publickey|keyboard)|authentication failure|FAILED SU|invalid user").unwrap()
        });
        let ip_re = IP_RE.get_or_init(|| Regex::new(r"from\s+((?:\d{1,3}\.){3}\d{1,3})").unwrap());
        let accept_re = ACCEPT_RE.get_or_init(|| {
            Regex::new(r"Accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+(\S+)\s+from\s+(\S+)").unwrap()
        });

        let Some(line) = ev.payload.get("line").and_then(|v| v.as_str()) else {
            return;
        };

        // Failed-login bursts (per agent + source IP).
        if fail_re.is_match(line) {
            let ip = ip_re
                .captures(line)
                .map(|c| c[1].to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let key = format!("{agent_id}\u{1}{ip}");
            let t = self.auth.entry(key).or_default();
            t.fails.push_back(now_ms);
            let cutoff = now_ms.saturating_sub(self.cfg.auth_burst_window_ms);
            while t.fails.front().is_some_and(|&ts| ts < cutoff) {
                t.fails.pop_front();
            }
            if t.fails.len() as u64 >= self.cfg.auth_burst_threshold
                && (t.last_alert_ms == 0
                    || now_ms.saturating_sub(t.last_alert_ms) >= self.cfg.auth_burst_window_ms)
            {
                out.push(Finding::new(
                    "auth_burst",
                    now_ms,
                    format!(
                        "{} failed logins from {} within {}s",
                        t.fails.len(),
                        ip,
                        self.cfg.auth_burst_window_ms / 1000
                    ),
                ));
                t.last_alert_ms = now_ms;
            }
        }

        // Successful logins: new-username + unusual-hour novelty.
        if let Some(caps) = accept_re.captures(line) {
            let user = caps[1].to_string();
            let hour = ((now_ms / 3_600_000) % 24) as usize;
            let state = self.agents.entry(agent_id.to_string()).or_default();
            let is_new = !state.users.contains_key(&user);
            let had_users = !state.users.is_empty();
            let stat = state.users.entry(user.clone()).or_default();
            if is_new {
                if had_users {
                    out.push(Finding::new(
                        "new_login_user",
                        now_ms,
                        format!("new username seen logging in: {user}"),
                    ));
                }
                // First-ever user is the baseline: no finding.
            } else if stat.total >= self.cfg.login_min_samples && stat.hours[hour] == 0 {
                out.push(Finding::new(
                    "unusual_login_hour",
                    now_ms,
                    format!("user {user} logged in at {hour:02}:00 UTC, an hour not seen before"),
                ));
            }
            stat.total += 1;
            stat.hours[hour] += 1;
            self.dirty_agents.insert(agent_id.to_string());
        }
    }

    fn fim_event(&mut self, agent_id: &str, ev: &Event, now_ms: u64, out: &mut Vec<Finding>) {
        let action = ev
            .payload
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let w = self.fim.entry(agent_id.to_string()).or_default();
        w.entries.push_back((now_ms, action));
        let cutoff = now_ms.saturating_sub(self.cfg.fim_window_ms);
        while w.entries.front().is_some_and(|&(ts, _)| ts < cutoff) {
            w.entries.pop_front();
        }
        while w.entries.len() > MAX_FIM_ENTRIES {
            w.entries.pop_front();
        }

        let total = w.entries.len() as u64;
        let renames = w.entries.iter().filter(|&(_, a)| a == "renamed").count() as u64;
        let burst_cooled = w.last_burst_ms == 0
            || now_ms.saturating_sub(w.last_burst_ms) >= self.cfg.fim_window_ms;
        let rename_cooled = w.last_rename_ms == 0
            || now_ms.saturating_sub(w.last_rename_ms) >= self.cfg.fim_window_ms;
        if total >= self.cfg.fim_burst_threshold && burst_cooled {
            out.push(Finding::new(
                "fim_burst",
                now_ms,
                format!(
                    "{total} file changes within {}s (burst)",
                    self.cfg.fim_window_ms / 1000
                ),
            ));
            w.last_burst_ms = now_ms;
        }
        if renames >= self.cfg.fim_rename_threshold && rename_cooled {
            out.push(Finding::new(
                "mass_rename",
                now_ms,
                format!(
                    "{renames} file renames within {}s (ransomware-shaped activity)",
                    self.cfg.fim_window_ms / 1000
                ),
            ));
            w.last_rename_ms = now_ms;
        }
    }

    fn inventory_event(&mut self, agent_id: &str, ev: &Event, now_ms: u64, out: &mut Vec<Finding>) {
        let state = self.agents.entry(agent_id.to_string()).or_default();

        // Kernel release drift.
        if let Some(k) = ev.payload.get("kernel").and_then(|v| v.as_str()) {
            if !k.is_empty() && !state.kernel.is_empty() && k != state.kernel {
                out.push(Finding::new(
                    "kernel_changed",
                    now_ms,
                    format!("kernel changed: {} -> {}", state.kernel, k),
                ));
            }
            state.kernel = k.to_string();
        }

        // New LISTEN sockets.
        if let Some(sockets) = ev
            .payload
            .get("ports")
            .and_then(|p| p.get("sockets"))
            .and_then(|s| s.as_array())
        {
            for sock in sockets {
                if sock.get("state").and_then(|v| v.as_str()) != Some("LISTEN") {
                    continue;
                }
                let key = format!(
                    "{}|{}|{}",
                    sock.get("proto").and_then(|v| v.as_str()).unwrap_or("?"),
                    sock.get("local_ip").and_then(|v| v.as_str()).unwrap_or("?"),
                    sock.get("local_port").and_then(|v| v.as_u64()).unwrap_or(0),
                );
                if !state.ports.contains(&key) {
                    if state.inv_seen {
                        out.push(Finding::new(
                            "new_listening_port",
                            now_ms,
                            format!("new LISTEN socket: {key}"),
                        ));
                    }
                    if state.ports.len() < MAX_PORTS {
                        state.ports.push(key);
                    }
                }
            }
        }

        // Process novelty + suspicious paths.
        if let Some(procs) = ev
            .payload
            .get("processes")
            .and_then(|p| p.get("processes"))
            .and_then(|s| s.as_array())
        {
            let set = self.proc_index.entry(agent_id.to_string()).or_default();
            for p in procs {
                let cmdline = p.get("cmdline").and_then(|v| v.as_str()).unwrap_or("");
                let comm = p.get("comm").and_then(|v| v.as_str()).unwrap_or("");
                let path = cmdline
                    .split_whitespace()
                    .next()
                    .filter(|t| t.starts_with('/'))
                    .unwrap_or(comm);
                if path.is_empty() {
                    continue;
                }
                let suspicious = path.starts_with("/tmp/")
                    || path.starts_with("/dev/shm/")
                    || path.starts_with("/var/tmp/")
                    || path.starts_with("/home/");
                if suspicious {
                    out.push(Finding::new(
                        "proc_suspicious_path",
                        now_ms,
                        format!("process binary in suspicious location: {path}"),
                    ));
                } else if state.inv_seen && !set.contains(path) {
                    out.push(Finding::new(
                        "process_novelty",
                        now_ms,
                        format!("unseen process binary: {path}"),
                    ));
                }
                if set.insert(path.to_string()) && state.procs.len() < MAX_PROCS {
                    state.procs.push(path.to_string());
                }
            }
        }

        state.inv_seen = true;
        self.dirty_agents.insert(agent_id.to_string());
    }
}

/// Evaluate a closed bucket's count against the EWMA baseline and update
/// the baseline with the observed value (West's update on mean + x²).
/// `last_alert_ms == 0` means "never alerted", which must not be treated
/// as a recent alert (that would suppress the very first spike).
fn eval_bucket(s: &mut RateStream, cfg: &AnomalyConfig, now_ms: u64) -> Option<Finding> {
    let x = s.count as f64;
    let mut finding = None;
    let cooled =
        s.last_alert_ms == 0 || now_ms.saturating_sub(s.last_alert_ms) >= 5 * cfg.bucket_ms;
    if s.samples >= cfg.warmup_buckets && x >= cfg.min_count as f64 && x > s.mu && cooled {
        let var = (s.m2 - s.mu * s.mu).max(0.0);
        let z;
        let alert = if var <= 1e-9 {
            z = f64::INFINITY;
            true
        } else {
            z = (x - s.mu) / var.sqrt();
            z >= cfg.z_threshold
        };
        if alert {
            let z_str = if z.is_infinite() {
                "inf".to_string()
            } else {
                format!("{z:.1}")
            };
            finding = Some(Finding::new(
                "rate_anomaly",
                now_ms,
                format!(
                    "source '{}' emitted {} events in one bucket (baseline mu={:.2}, z={z_str})",
                    s.key.rsplit('\u{1}').next().unwrap_or(&s.key),
                    x as u64,
                    s.mu
                ),
            ));
            s.last_alert_ms = now_ms;
        }
    }
    let delta = x - s.mu;
    s.mu += cfg.alpha * delta;
    s.m2 += cfg.alpha * (x * x - s.m2);
    s.samples += 1;
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(kind: &str, payload: serde_json::Value) -> Event {
        Event {
            agent_id: "agent1".to_string(),
            kind: kind.to_string(),
            ts_ms: 0,
            payload,
        }
    }

    fn cfg() -> AnomalyConfig {
        AnomalyConfig {
            bucket_ms: 1000,
            warmup_buckets: 2,
            min_count: 3,
            z_threshold: 3.0,
            alpha: 0.3,
            ..Default::default()
        }
    }

    #[test]
    fn rate_anomaly_fires_after_warmup() {
        let mut e = AnomalyEngine::new(cfg());
        // Two quiet buckets to build the baseline.
        for t in [0, 1000] {
            e.ingest(
                "agent1",
                &ev("log", json!({"path": "/var/log/sshd.log", "line": "x"})),
                t,
            );
            e.tick(t);
        }
        // Burst: 5 events in one bucket.
        let mut findings = Vec::new();
        for t in [2000, 2010, 2020, 2030, 2040] {
            findings = e.ingest(
                "agent1",
                &ev("log", json!({"path": "/var/log/sshd.log", "line": "x"})),
                t,
            );
        }
        findings.extend(e.tick(3000));
        let rates: Vec<_> = findings
            .iter()
            .filter(|f| f.check == "rate_anomaly")
            .collect();
        assert_eq!(
            rates.len(),
            1,
            "expected one rate_anomaly, got {findings:?}"
        );
        assert!(rates[0].msg.contains("5 events"));
    }

    #[test]
    fn steady_stream_never_alerts() {
        let mut e = AnomalyEngine::new(cfg());
        let mut n = 0;
        for t in 0..5000 {
            let ts = t * 200;
            e.ingest("agent1", &ev("log", json!({"path": "/p", "line": "x"})), ts);
            let f = e.tick(ts);
            n += f.len();
        }
        assert_eq!(n, 0, "steady stream must not alert");
    }

    #[test]
    fn below_min_count_never_alerts() {
        let mut e = AnomalyEngine::new(cfg());
        for t in [0, 1000, 2000] {
            e.ingest("agent1", &ev("log", json!({"path": "/p", "line": "x"})), t);
            e.tick(t);
        }
        // 2 events: below min_count=3 even though it's a huge spike.
        let f = e.ingest(
            "agent1",
            &ev("log", json!({"path": "/p", "line": "x"})),
            3000,
        );
        e.tick(3500);
        assert!(f.is_empty());
        let f2 = e.ingest(
            "agent1",
            &ev("log", json!({"path": "/p", "line": "x"})),
            4000,
        );
        assert!(f2.is_empty());
    }

    #[test]
    fn auth_burst_threshold_and_cooldown() {
        let mut e = AnomalyEngine::new(AnomalyConfig {
            auth_burst_window_ms: 10_000,
            auth_burst_threshold: 3,
            ..Default::default()
        });
        let line = "sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2";
        let e1 = &ev("log", json!({"path": "/var/log/auth.log", "line": line}));
        assert!(e.ingest("agent1", e1, 0).is_empty());
        assert!(e.ingest("agent1", e1, 1).is_empty());
        let f = e.ingest("agent1", e1, 2);
        let bursts: Vec<_> = f.iter().filter(|x| x.check == "auth_burst").collect();
        assert_eq!(bursts.len(), 1, "third failure must alert");
        assert!(bursts[0].msg.contains("10.0.0.1"));
        // More failures inside the cooldown window: no new alert.
        assert!(e.ingest("agent1", e1, 3).is_empty());
        assert!(e.ingest("agent1", e1, 4).is_empty());
    }

    #[test]
    fn new_username_and_unusual_hour() {
        let mut e = AnomalyEngine::new(AnomalyConfig {
            login_min_samples: 2,
            ..Default::default()
        });
        let login = |u: &str| {
            ev(
                "log",
                json!({"path": "/auth.log", "line": format!("Accepted password for {u} from 10.0.0.9 port 5 ssh2")}),
            )
        };
        // First user: baseline, silent.
        assert!(e.ingest("agent1", &login("alice"), 1_000_000).is_empty());
        // Second distinct user: novelty.
        let f = e.ingest("agent1", &login("mallory"), 1_001_000);
        assert!(f
            .iter()
            .any(|x| x.check == "new_login_user" && x.msg.contains("mallory")));
        // Repeat of a known user: silent.
        let f = e.ingest("agent1", &login("alice"), 1_002_000);
        assert!(!f.iter().any(|x| x.check == "new_login_user"));
        // Build alice's baseline (2 samples at the same hour), then a login
        // at a different UTC hour -> unusual hour.
        let hour0 = 3 * 3_600_000; // 03:00 UTC
        for ts in [hour0 + 1000, hour0 + 2000] {
            e.ingest("agent1", &login("bob"), ts);
        }
        let f = e.ingest("agent1", &login("bob"), 10 * 3_600_000 + 5000); // 10:00 UTC
        assert!(f
            .iter()
            .any(|x| x.check == "unusual_login_hour" && x.msg.contains("bob")));
    }

    #[test]
    fn inventory_novelty_and_drift() {
        let mut e = AnomalyEngine::new(AnomalyConfig::default());
        let inv = |extra: serde_json::Value| {
            let mut p = json!({
                "kernel": "6.6.0",
                "ports": {"count": 0, "sockets": []},
                "processes": {"count": 0, "processes": []},
            });
            for (k, v) in extra.as_object().unwrap() {
                p[k.as_str()] = v.clone();
            }
            ev("inventory", p)
        };
        // First inventory: baseline, silent.
        assert!(e.ingest("agent1", &inv(json!({})), 1000).is_empty());
        // Same state: silent.
        assert!(e.ingest("agent1", &inv(json!({})), 2000).is_empty());
        // New process + suspicious path + new LISTEN port + kernel change.
        let f = e.ingest(
            "agent1",
            &inv(json!({
                "kernel": "6.7.0",
                "ports": {"count": 1, "sockets": [
                    {"proto": "tcp", "local_ip": "0.0.0.0", "local_port": 4444, "state": "LISTEN", "pid": 1, "process": "x"}
                ]},
                "processes": {"count": 2, "processes": [
                    {"pid": 1, "comm": "bash", "ppid": 0, "state": "S", "uid": 0, "cmdline": "/usr/bin/bash"},
                    {"pid": 2, "comm": "evil", "ppid": 1, "state": "R", "uid": 1000, "cmdline": "/tmp/evil --run"}
                ]}
            })),
            3000,
        );
        let checks: Vec<&str> = f.iter().map(|x| x.check).collect();
        assert!(checks.contains(&"kernel_changed"));
        assert!(checks.contains(&"new_listening_port"));
        assert!(checks.contains(&"proc_suspicious_path"));
        assert!(checks.contains(&"process_novelty")); // /usr/bin/bash is new too
                                                      // Same inventory again: only the suspicious /tmp path re-fires
                                                      // (novelty/ports/kernel are remembered; suspicious paths alert on
                                                      // every sighting — the rules layer dedups them by message).
        let f2 = e.ingest(
            "agent1",
            &inv(json!({
                "kernel": "6.7.0",
                "ports": {"count": 1, "sockets": [
                    {"proto": "tcp", "local_ip": "0.0.0.0", "local_port": 4444, "state": "LISTEN", "pid": 1, "process": "x"}
                ]},
                "processes": {"count": 2, "processes": [
                    {"pid": 1, "comm": "bash", "ppid": 0, "state": "S", "uid": 0, "cmdline": "/usr/bin/bash"},
                    {"pid": 2, "comm": "evil", "ppid": 1, "state": "R", "uid": 1000, "cmdline": "/tmp/evil --run"}
                ]}
            })),
            4000,
        );
        let checks2: Vec<&str> = f2.iter().map(|x| x.check).collect();
        assert_eq!(checks2, vec!["proc_suspicious_path"]);
    }

    #[test]
    fn fim_burst_and_mass_rename() {
        let mut e = AnomalyEngine::new(AnomalyConfig {
            fim_window_ms: 10_000,
            fim_burst_threshold: 3,
            fim_rename_threshold: 2,
            ..Default::default()
        });
        let mk = |action: &str| ev("fim", json!({"path": "/f", "action": action}));
        assert!(e.ingest("agent1", &mk("created"), 0).is_empty());
        assert!(e.ingest("agent1", &mk("modified"), 1).is_empty());
        let f = e.ingest("agent1", &mk("created"), 2);
        assert!(f.iter().any(|x| x.check == "fim_burst"));
        // Rename detector: 2 renames inside the window.
        let f = e.ingest("agent1", &mk("renamed"), 3);
        let f2 = e.ingest("agent1", &mk("renamed"), 4);
        assert!(f2.iter().any(|x| x.check == "mass_rename"));
        let _ = f;
    }

    #[test]
    fn persistence_roundtrip() {
        let mut a = AnomalyEngine::new(cfg());
        for t in [0, 1000] {
            a.ingest("agent1", &ev("log", json!({"path": "/p", "line": "x"})), t);
            a.tick(t);
        }
        a.ingest(
            "agent1",
            &ev("inventory", json!({"kernel": "6.6.0", "inv_seen": true})),
            1500,
        );
        let (rates, docs) = a.drain_dirty(2000);
        // Two dirty rate streams: the log source and the "inventory" stream.
        assert_eq!(rates.len(), 2, "two dirty rate streams");
        assert!(!docs.is_empty(), "agent doc dirty");
        assert!(a.drain_dirty(2000).0.is_empty(), "second drain is empty");

        // Restore into a fresh engine: it must continue from the baseline.
        let mut b = AnomalyEngine::new(cfg());
        b.restore(rates, docs);
        // A burst after restore must still alert (baseline survived).
        let mut findings = Vec::new();
        for t in [2000, 2010, 2020, 2030, 2040] {
            findings = b.ingest("agent1", &ev("log", json!({"path": "/p", "line": "x"})), t);
        }
        findings.extend(b.tick(3000));
        assert!(
            findings.iter().any(|f| f.check == "rate_anomaly"),
            "restored engine must alert on burst: {findings:?}"
        );
    }

    #[test]
    fn disabled_engine_is_silent() {
        let mut e = AnomalyEngine::new(AnomalyConfig {
            enabled: false,
            ..Default::default()
        });
        let f = e.ingest("agent1", &ev("log", json!({"path": "/p", "line": "x"})), 0);
        assert!(f.is_empty());
        assert!(e.tick(1000).is_empty());
    }
}
