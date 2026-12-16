//! SCA (M4): YAML policy loading + validation.
//!
//! Policies are authored as YAML in `<data_dir>/policies/*.yaml`, validated
//! here, and pushed to agents as JSON (`ServerMsg::Command { name: "sca" }`).
//! Results come back as `sca` events and are stored in `sca_results`
//! (latest result per agent/policy/check). A broken policy file is logged and
//! skipped — it never takes the server down, and never reaches agents.
use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};
use sentinel_common::ScaPolicy;
use tracing::warn;

/// Load every `*.yaml` / `*.yml` policy in `dir`, in filename order,
/// validating each one. Invalid files are warned about and skipped.
pub fn load_policies(dir: &Path) -> Vec<ScaPolicy> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return out, // no policies dir yet — nothing pushed
    };
    let mut paths: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension()
                .map(|e| e == "yaml" || e == "yml")
                .unwrap_or(false)
        })
        .collect();
    paths.sort();
    for p in paths {
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) => {
                warn!(path = %p.display(), "sca: cannot read policy: {e}");
                continue;
            }
        };
        let policy: ScaPolicy = match serde_yaml::from_str(&text) {
            Ok(pol) => pol,
            Err(e) => {
                warn!(path = %p.display(), "sca: bad policy YAML, skipped: {e}");
                continue;
            }
        };
        if let Err(e) = validate(&policy) {
            warn!(path = %p.display(), "sca: invalid policy, skipped: {e:#}");
            continue;
        }
        out.push(policy);
    }
    out
}

/// Validate one policy (mirrors the rules.rs discipline: bad policies must
/// never reach agents). Returns the first problem found.
pub fn validate(policy: &ScaPolicy) -> Result<()> {
    if policy.id.trim().is_empty() {
        anyhow::bail!("policy id is empty");
    }
    if policy.name.trim().is_empty() {
        anyhow::bail!("policy '{}' has empty name", policy.id);
    }
    if policy.checks.is_empty() {
        anyhow::bail!("policy '{}' has no checks", policy.id);
    }
    let mut seen = HashSet::new();
    for c in &policy.checks {
        if c.id.trim().is_empty() {
            anyhow::bail!("policy '{}': check with empty id", policy.id);
        }
        if !seen.insert(c.id.clone()) {
            anyhow::bail!("policy '{}': duplicate check id '{}'", policy.id, c.id);
        }
        if c.title.trim().is_empty() {
            anyhow::bail!("policy '{}': check '{}' has empty title", policy.id, c.id);
        }
        if c.command.trim().is_empty() {
            anyhow::bail!("policy '{}': check '{}' has empty command", policy.id, c.id);
        }
        if !c.expected.is_empty() {
            regex::Regex::new(&c.expected)
                .with_context(|| format!("policy '{}': check '{}'", policy.id, c.id))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> ScaPolicy {
        serde_yaml::from_str(
            r#"
id: test
name: Test policy
checks:
  - id: c1
    title: one
    command: "true"
    compliance: [T1]
"#,
        )
        .unwrap()
    }

    #[test]
    fn good_policy_validates() {
        assert!(validate(&good()).is_ok());
    }

    #[test]
    fn empty_id_rejected() {
        let mut p = good();
        p.id = String::new();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn duplicate_check_ids_rejected() {
        let mut p = good();
        p.checks.push(p.checks[0].clone());
        assert!(validate(&p).is_err());
    }

    #[test]
    fn bad_regex_rejected() {
        let mut p = good();
        p.checks[0].expected = "([".to_string();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn empty_command_rejected() {
        let mut p = good();
        p.checks[0].command = "   ".to_string();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn yaml_round_trips_through_json() {
        let p = good();
        // The wire format is JSON (Command.args is serde_json::Value).
        let j = serde_json::to_string(&p).unwrap();
        let back: ScaPolicy = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, p.id);
        assert_eq!(back.checks.len(), 1);
    }

    /// The policy shipped with the binary (policies/cis-lite.yaml, embedded
    /// via include_str! in main.rs) must always parse and validate — a broken
    /// default would mean every fresh install gets no SCA at all.
    #[test]
    fn shipped_default_policy_parses() {
        let text = include_str!("../../../policies/cis-lite.yaml");
        let p: ScaPolicy = serde_yaml::from_str(text).expect("cis-lite.yaml must parse");
        validate(&p).expect("cis-lite.yaml must validate");
        assert_eq!(p.id, "cis-lite");
        assert!(!p.checks.is_empty());
    }
}
