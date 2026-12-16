//! M4 active response (PLAN.md §4.8) — hardened, allowlist-gated execution.
//!
//! Security model (binding constraints from §4.8):
//!   * The LOCAL allowlist is authoritative; the server cannot bypass it.
//!     Requests reference allowlist entries by NAME only.
//!   * No shell interpretation, ever: args pass as a fixed argv array to
//!     exec (tokio::process::Command without a shell), so argument
//!     injection is impossible.
//!   * Per-script cooldown + a global per-agent hourly cap. Excess
//!     requests are REJECTED AND AUDITED, never queued.
//!   * Every request and every execution is audited twice: locally (this
//!     module appends NDJSON to the audit file) and on the server (the
//!     caller reports the audit back as an "active_response" event).
//!   * Script timeout (30 s, child killed) and output cap (16 KiB).
//!   * Off by default: the agent config must set
//!     allow_active_response = true (deliberate admin act).
//!
//! v1 ships one template family: block/unblock-IP via iptables.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use sentinel_common::ActiveResponseAudit;
use serde::Deserialize;
use tracing::{info, warn};

/// Hard timeout for a response program; the child is killed on expiry.
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);
/// Output cap (stdout+stderr combined), UTF-8-safe truncation.
const OUTPUT_CAP: usize = 16 * 1024;
/// Per-script cooldown when an entry does not set one.
const DEFAULT_COOLDOWN_SECS: u64 = 300;

/// One allowlist entry: exact program path + fixed argv shape.
#[derive(Debug, Clone, Deserialize)]
pub struct AllowEntry {
    /// Reference name used by server requests.
    pub name: String,
    /// Absolute path of the program; exec'd directly (no shell).
    pub program: String,
    /// Fixed argv inserted before the validated args.
    #[serde(default)]
    pub prefix_args: Vec<String>,
    /// Fixed argv inserted after the validated args.
    #[serde(default)]
    pub suffix_args: Vec<String>,
    /// Shape of the dynamic args: "ipv4" | "ipv6" | "word".
    #[serde(default = "default_validator")]
    pub arg_validator: String,
    /// Max number of dynamic args (default 1).
    #[serde(default = "default_max_args")]
    pub max_args: usize,
    /// Per-script cooldown in seconds (default 300).
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
}

fn default_validator() -> String {
    "ipv4".to_string()
}
fn default_max_args() -> usize {
    1
}
fn default_cooldown() -> u64 {
    DEFAULT_COOLDOWN_SECS
}

/// Built-in allowlist (v1 ships exactly one template family: block/unblock
/// IP via iptables). Provisioning a file via `ar_allowlist_path` replaces
/// it entirely — the file is authoritative. nftables shops should
/// provision their own entries.
pub fn builtin_allowlist() -> Vec<AllowEntry> {
    let ipt = |name: &str, verb: &str| AllowEntry {
        name: name.to_string(),
        program: "/usr/sbin/iptables".to_string(),
        prefix_args: vec![verb.to_string(), "INPUT".to_string(), "-s".to_string()],
        suffix_args: vec!["-j".to_string(), "DROP".to_string()],
        arg_validator: "ipv4".to_string(),
        max_args: 1,
        cooldown_secs: DEFAULT_COOLDOWN_SECS,
    };
    vec![ipt("block-ip", "-A"), ipt("unblock-ip", "-D")]
}

/// Load the allowlist: provisioned file (replaces built-ins) or built-ins.
/// A missing/invalid file falls back to the built-ins with a warning —
/// fail-safe, never fail-open.
pub fn load_allowlist(path: Option<&str>) -> Vec<AllowEntry> {
    let Some(path) = path else {
        info!("ar allowlist: built-in defaults (block-ip, unblock-ip)");
        return builtin_allowlist();
    };
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) => {
            warn!("ar allowlist {path} unreadable ({e}); falling back to built-ins");
            return builtin_allowlist();
        }
    };
    #[derive(Deserialize)]
    struct File {
        #[serde(default)]
        entry: Vec<AllowEntry>,
    }
    match toml::from_str::<File>(&raw) {
        Ok(f) if !f.entry.is_empty() => {
            info!(entries = f.entry.len(), "ar allowlist loaded from {path}");
            f.entry
        }
        Ok(_) => {
            warn!("ar allowlist {path} has no [[entry]] tables; falling back to built-ins");
            builtin_allowlist()
        }
        Err(e) => {
            warn!("ar allowlist {path} invalid ({e}); falling back to built-ins");
            builtin_allowlist()
        }
    }
}

/// Rate-limit state (§4.8): per-script cooldown + global hourly cap.
/// In-process (resets on agent restart) — a documented v1 tradeoff.
#[derive(Debug, Default)]
pub struct ArGate {
    last_run: HashMap<String, i64>,
    recent: VecDeque<i64>,
    pub max_per_hour: u32,
}

impl ArGate {
    pub fn new(max_per_hour: u32) -> Self {
        Self {
            last_run: HashMap::new(),
            recent: VecDeque::new(),
            max_per_hour,
        }
    }

    /// Some(reason) when the request must be rejected. Fail-closed:
    /// max_per_hour == 0 rejects everything. `&mut` because stale entries
    /// are pruned lazily (O(1) memory per agent).
    pub fn check(&mut self, entry: &AllowEntry, now_ms: i64) -> Option<String> {
        if let Some(&last) = self.last_run.get(&entry.name) {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed
                < entry
                    .cooldown_secs
                    .saturating_mul(1000)
                    .min(i64::MAX as u64) as i64
            {
                return Some(format!(
                    "cooldown (last run {}s ago, min {}s)",
                    elapsed / 1000,
                    entry.cooldown_secs
                ));
            }
        }
        self.prune(now_ms);
        if self.recent.len() as u32 >= self.max_per_hour {
            return Some(format!(
                "hourly cap ({}/{})",
                self.recent.len(),
                self.max_per_hour
            ));
        }
        None
    }

    /// Record an execution. Call only after ALL checks passed — a rejected
    /// request must not consume cooldown or cap budget.
    pub fn record(&mut self, entry: &AllowEntry, now_ms: i64) {
        self.last_run.insert(entry.name.clone(), now_ms);
        self.prune(now_ms);
        self.recent.push_back(now_ms);
    }

    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(3_600_000);
        while self.recent.front().map_or(false, |t| *t < cutoff) {
            self.recent.pop_front();
        }
    }
}

/// Validate dynamic args against the entry's shape. This is a SECOND line
/// of defence: even a valid-looking arg can never reach a shell because
/// exec takes a fixed argv array.
pub fn validate_args(entry: &AllowEntry, args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.len() > entry.max_args {
        return Err(format!(
            "expected 1..={} args, got {}",
            entry.max_args,
            args.len()
        ));
    }
    for a in args {
        match entry.arg_validator.as_str() {
            "ipv4" => {
                a.parse::<Ipv4Addr>()
                    .map_err(|_| format!("arg '{a}' is not a valid IPv4 address"))?;
            }
            "ipv6" => {
                a.parse::<Ipv6Addr>()
                    .map_err(|_| format!("arg '{a}' is not a valid IPv6 address"))?;
            }
            "word" => {
                let ok = !a.is_empty()
                    && a.len() <= 128
                    && a.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '_' | ':' | '/' | '-' | '@' | '%')
                    });
                if !ok {
                    return Err(format!("arg '{a}' is outside the allowed word shape"));
                }
            }
            other => return Err(format!("unknown arg_validator '{other}'")),
        }
    }
    Ok(())
}

/// Exec the entry with validated args: fixed argv, no shell, timeout,
/// output cap. Returns (status, exit_code, output).
pub async fn exec_entry(entry: &AllowEntry, args: &[String]) -> (String, Option<i32>, String) {
    let mut cmd = tokio::process::Command::new(&entry.program);
    cmd.args(&entry.prefix_args);
    cmd.args(args);
    cmd.args(&entry.suffix_args);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.kill_on_drop(true);
    match tokio::time::timeout(EXEC_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            let code = out.status.code();
            ("executed".to_string(), code, cap_output(&text))
        }
        Ok(Err(e)) => ("error".to_string(), None, cap_output(&e.to_string())),
        Err(_) => (
            "timeout".to_string(),
            None,
            format!("killed after {}s", EXEC_TIMEOUT.as_secs()),
        ),
    }
}

fn cap_output(s: &str) -> String {
    if s.len() <= OUTPUT_CAP {
        return s.to_string();
    }
    let mut end = OUTPUT_CAP;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut t = s[..end].to_string();
    t.push_str("\n... [truncated]");
    t
}

/// Append one NDJSON line to the local audit log (§4.8: both sides audit).
/// Best-effort: a broken audit path must never break the response path.
pub fn append_audit(path: &Path, audit: &ActiveResponseAudit) {
    use std::io::Write;
    let Ok(line) = serde_json::to_string(audit) else {
        return;
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Full §4.8 gate chain: enabled? -> allowlisted? -> args valid? ->
/// cooldown/cap? -> exec. Every outcome is audited locally; the caller
/// reports the audit to the server (server-side log completes the trail).
pub async fn handle(
    cmd: &sentinel_common::ArCommand,
    allow_active: bool,
    gate: &mut ArGate,
    allowlist: &[AllowEntry],
    audit_path: &Path,
) -> ActiveResponseAudit {
    let now = sentinel_common::now_ms().max(0) as u64;
    let mut audit = ActiveResponseAudit {
        request_id: cmd.request_id.clone(),
        script: cmd.script.clone(),
        argv: vec![],
        status: "rejected".to_string(),
        exit_code: None,
        output: String::new(),
        reason: None,
        ts_ms: now,
    };

    // Gate 1: the feature is off by default — enabling is deliberate.
    if !allow_active {
        audit.reason = Some("active response disabled on this agent".to_string());
        append_audit(audit_path, &audit);
        warn!(request_id = %audit.request_id, script = %audit.script, "ar rejected (disabled)");
        return audit;
    }

    // Gate 2: the local allowlist is authoritative — name lookup only.
    let entry = match allowlist.iter().find(|e| e.name == cmd.script) {
        Some(e) => e,
        None => {
            audit.reason = Some(format!("script '{}' not in allowlist", cmd.script));
            append_audit(audit_path, &audit);
            warn!(request_id = %audit.request_id, script = %audit.script, "ar rejected (not allowlisted)");
            return audit;
        }
    };

    // Full argv for the audit trail (what was — or would have been — exec'd).
    let mut argv = vec![entry.program.clone()];
    argv.extend(entry.prefix_args.iter().cloned());
    argv.extend(cmd.args.iter().cloned());
    argv.extend(entry.suffix_args.iter().cloned());
    audit.argv = argv;

    // Gate 3: arg shape validation (second line of defence; exec is argv-fixed anyway).
    if let Err(e) = validate_args(entry, &cmd.args) {
        audit.reason = Some(format!("bad args: {e}"));
        append_audit(audit_path, &audit);
        warn!(request_id = %audit.request_id, script = %audit.script, reason = %e, "ar rejected (args)");
        return audit;
    }

    // Gate 4: rate limits — reject and audit, never queue.
    let now_i = now as i64;
    if let Some(reason) = gate.check(entry, now_i) {
        audit.reason = Some(reason.clone());
        append_audit(audit_path, &audit);
        warn!(request_id = %audit.request_id, script = %audit.script, reason = %reason, "ar rejected (rate limit)");
        return audit;
    }

    // All gates passed — record the run (cooldown applies even if exec
    // fails, so a broken program cannot be hammered), then exec.
    gate.record(entry, now_i);
    let (status, exit_code, output) = exec_entry(entry, &cmd.args).await;
    audit.status = status.clone();
    audit.exit_code = exit_code;
    audit.output = output;
    append_audit(audit_path, &audit);
    info!(request_id = %audit.request_id, script = %audit.script, status = %status, "ar executed");
    audit
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::ArCommand;

    fn word_entry(name: &str, cooldown: u64, max_args: usize) -> AllowEntry {
        AllowEntry {
            name: name.into(),
            program: "/bin/echo".to_string(),
            prefix_args: vec![],
            suffix_args: vec![],
            arg_validator: "word".to_string(),
            max_args,
            cooldown_secs: cooldown,
        }
    }

    #[test]
    fn builtin_allowlist_is_block_unblock_ip() {
        let a = builtin_allowlist();
        assert_eq!(a.len(), 2);
        assert!(a
            .iter()
            .any(|e| e.name == "block-ip" && e.program == "/usr/sbin/iptables"));
        assert!(a.iter().any(|e| e.name == "unblock-ip"));
        for e in &a {
            assert_eq!(e.arg_validator, "ipv4");
            assert_eq!(e.max_args, 1);
            assert_eq!(e.cooldown_secs, 300);
        }
    }

    #[test]
    fn ipv4_validation_rejects_injection() {
        let e = AllowEntry {
            arg_validator: "ipv4".into(),
            ..word_entry("t", 0, 1)
        };
        assert!(validate_args(&e, &["1.2.3.4".into()]).is_ok());
        // classic injection attempts must never validate
        assert!(validate_args(&e, &["1.2.3.4; rm -rf /".into()]).is_err());
        assert!(validate_args(&e, &["$(whoami)".into()]).is_err());
        assert!(validate_args(&e, &["1.2.3.4 && reboot".into()]).is_err());
        assert!(validate_args(&e, &["1.2.3.4".into(), "x".into()]).is_err()); // too many
        assert!(validate_args(&e, &[]).is_err()); // none
    }

    #[test]
    fn word_validation_rejects_metachars() {
        let e = word_entry("t", 0, 4);
        assert!(validate_args(&e, &["hello".into(), "world-1".into()]).is_ok());
        assert!(validate_args(&e, &["hello; touch /tmp/pwned".into()]).is_err());
        assert!(validate_args(&e, &["a|b".into()]).is_err());
        assert!(validate_args(&e, &["a&&b".into()]).is_err());
        assert!(validate_args(&e, &["`id`".into()]).is_err());
    }

    #[test]
    fn cooldown_blocks_second_run() {
        let mut g = ArGate::new(100);
        let e = word_entry("slow", 300, 1);
        assert!(g.check(&e, 1_000).is_none());
        g.record(&e, 1_000);
        let r = g.check(&e, 2_000); // 1s later
        assert!(r.unwrap().contains("cooldown"));
        assert!(g.check(&e, 1_000 + 300_000).is_none()); // after 300s
    }

    #[test]
    fn hourly_cap_blocks_excess_and_expires() {
        let mut g = ArGate::new(2);
        let a = word_entry("a", 0, 1);
        let b = word_entry("b", 0, 1);
        assert!(g.check(&a, 0).is_none());
        g.record(&a, 0);
        assert!(g.check(&b, 1).is_none());
        g.record(&b, 1);
        let r = g.check(&a, 2);
        assert!(r.unwrap().contains("hourly cap"));
        assert!(g.check(&a, 3_600_001).is_none()); // window cleared
    }

    #[test]
    fn zero_cap_is_fail_closed() {
        let mut g = ArGate::new(0);
        let e = word_entry("a", 0, 1);
        assert!(g.check(&e, 0).unwrap().contains("hourly cap"));
    }

    #[tokio::test]
    async fn handle_rejects_unknown_script() {
        let mut g = ArGate::new(10);
        let al = builtin_allowlist();
        let cmd = ArCommand {
            request_id: "r1".into(),
            script: "rm-rf".into(),
            args: vec![],
            alert_id: None,
        };
        let audit = handle(&cmd, true, &mut g, &al, Path::new("/nonexistent-dir/x.log")).await;
        assert_eq!(audit.status, "rejected");
        assert!(audit.reason.unwrap().contains("not in allowlist"));
        assert!(audit.argv.is_empty()); // nothing was even staged
    }

    #[tokio::test]
    async fn handle_rejects_when_disabled() {
        let mut g = ArGate::new(10);
        let al = builtin_allowlist();
        let cmd = ArCommand {
            request_id: "r2".into(),
            script: "block-ip".into(),
            args: vec!["9.9.9.9".into()],
            alert_id: None,
        };
        let audit = handle(
            &cmd,
            false,
            &mut g,
            &al,
            Path::new("/nonexistent-dir/x.log"),
        )
        .await;
        assert_eq!(audit.status, "rejected");
        assert!(audit.reason.unwrap().contains("disabled"));
    }

    #[tokio::test]
    async fn handle_executes_echo_and_audits() {
        let dir = std::env::temp_dir().join(format!("sentinel-ar-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.log");
        let _ = std::fs::remove_file(&audit_path);

        let mut g = ArGate::new(10);
        let al = vec![word_entry("echo-test", 0, 4)];
        let cmd = ArCommand {
            request_id: "r3".into(),
            script: "echo-test".into(),
            args: vec!["hello-ar".into()],
            alert_id: None,
        };
        let audit = handle(&cmd, true, &mut g, &al, &audit_path).await;
        assert_eq!(audit.status, "executed");
        assert_eq!(audit.exit_code, Some(0));
        assert!(audit.output.contains("hello-ar"));
        assert_eq!(audit.argv, vec!["/bin/echo", "hello-ar"]);

        // local audit trail got exactly one NDJSON line
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        assert_eq!(logged.lines().count(), 1);
        assert!(logged.contains("hello-ar"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn handle_injection_arg_rejected_and_no_side_effects() {
        // Success criterion #7 shape: a server that tries to smuggle a
        // shell payload gets a rejected, audited request — and nothing
        // on disk happens.
        let marker = format!("/tmp/sentinel-ar-pwned-{}", std::process::id());
        let _ = std::fs::remove_file(&marker);
        let dir = std::env::temp_dir().join(format!("sentinel-ar-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut g = ArGate::new(10);
        let al = vec![word_entry("echo-test", 0, 4)];
        let cmd = ArCommand {
            request_id: "r4".into(),
            script: "echo-test".into(),
            args: vec![format!("x; touch {marker}")],
            alert_id: None,
        };
        let audit = handle(&cmd, true, &mut g, &al, &dir.join("audit.log")).await;
        assert_eq!(audit.status, "rejected");
        assert!(!Path::new(&marker).exists()); // nothing ever ran
        let _ = std::fs::remove_dir_all(&dir);
    }
}
