//! SCA (M4): execute hardening checks pushed by the server, report results.
//!
//! Policies arrive as `ServerMsg::Command { name: "sca", args: <ScaPolicy> }`.
//! Each check runs its `command` via `sh -c` with a hard timeout and an output
//! cap; `expected` is a regex matched against combined stdout+stderr (empty
//! `expected` means: pass on exit code 0). Policies are trusted server
//! content distributed over mTLS — same trust model as Wazuh SCA policies.
use std::time::Duration;

use sentinel_common::{now_ms, ScaCheck, ScaPolicy, ScaReport, ScaResult};
use tracing::warn;

/// Per-check wall-clock timeout.
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Output excerpt cap per check (bytes, UTF-8-safe truncation).
const OUTPUT_CAP: usize = 16 * 1024;

/// Run one check to completion.
pub async fn run_check(check: &ScaCheck) -> ScaResult {
    let failed = |exit_code: i32, output: String, error: Option<String>| ScaResult {
        check_id: check.id.clone(),
        passed: false,
        exit_code,
        output,
        error,
    };
    let out = tokio::time::timeout(
        CHECK_TIMEOUT,
        tokio::process::Command::new("sh")
            .arg("-c")
            .arg(&check.command)
            .output(),
    )
    .await;
    let o = match out {
        Err(_) => return failed(-1, String::new(), Some("timeout".into())),
        Ok(Err(e)) => return failed(-1, String::new(), Some(e.to_string())),
        Ok(Ok(o)) => o,
    };
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    if text.len() > OUTPUT_CAP {
        // Truncate on a char boundary.
        let mut end = OUTPUT_CAP;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let exit_code = o.status.code().unwrap_or(-1);
    let passed = if check.expected.is_empty() {
        exit_code == 0
    } else {
        match regex::Regex::new(&check.expected) {
            Ok(re) => re.is_match(&text),
            Err(e) => {
                // Malformed policy regex: fail the check, surface why.
                warn!(check = %check.id, "bad SCA regex: {e}");
                return failed(exit_code, text, Some(format!("bad regex: {e}")));
            }
        }
    };
    ScaResult {
        check_id: check.id.clone(),
        passed,
        exit_code,
        output: text,
        error: None,
    }
}

/// Run every check of a policy sequentially; build the report.
pub async fn run_policy(agent_id: &str, policy: &ScaPolicy) -> ScaReport {
    tracing::info!(
        agent = agent_id,
        policy = %policy.id,
        checks = policy.checks.len(),
        "sca: running policy"
    );
    let mut results = Vec::with_capacity(policy.checks.len());
    for check in &policy.checks {
        results.push(run_check(check).await);
    }
    ScaReport {
        policy_id: policy.id.clone(),
        ts_ms: now_ms().max(0) as u64,
        results,
    }
}
