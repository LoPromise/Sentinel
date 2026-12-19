//! Rule + decoder engine (M1).
//!
//! Decoders turn raw log lines into named fields (regex capture groups);
//! rules match on those fields and produce alert candidates. Everything is
//! loaded from TOML files in the rules dir and validated up front — a bad
//! rule never reaches the live pipeline (server refuses to start).
//!
//! MITRE ATT&CK mapping: rules carry T-code strings directly. The full
//! technique-name lookup (attack-rs / embedded map) is deferred — we keep
//! the ids so the UI can render them and M2+ can resolve names offline.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

/// Compiled decoder: name + regex.
pub struct DecoderDef {
    pub name: String,
    pub regex: Regex,
}

/// One compiled rule condition.
pub struct Condition {
    pub field: String,
    pub kind: MatchKind,
    /// Raw value: regex source, or exact-compare string, or empty for exists.
    pub value: String,
    /// Precompiled regex for kind == Regex.
    pub regex: Option<Regex>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    Regex,
    Exact,
    Exists,
}

/// A fully validated, compiled rule.
pub struct RuleDef {
    pub id: u32,
    pub level: u8,
    pub group: String,
    pub description: String,
    /// Decoder name this rule applies to, or "*" for any decoded line.
    pub decoder: String,
    pub conditions: Vec<Condition>,
    pub mitre: Vec<String>,
    pub dedup_secs: u64,
}

pub struct RuleSet {
    pub decoders: Vec<DecoderDef>,
    pub rules: Vec<RuleDef>,
}

/// A line that matched a decoder, with its extracted fields.
pub struct DecodedLine {
    pub decoder: String,
    pub fields: HashMap<String, String>,
}

/// An alert candidate produced by the pipeline (before db dedup).
#[derive(Debug)]
pub struct AlertCandidate {
    pub rule_id: u32,
    pub level: u8,
    pub group: String,
    pub description: String,
    pub mitre: Vec<String>,
    pub dedup_secs: u64,
    /// Extracted fields, JSON-serializable (for the alert payload).
    pub fields: serde_json::Map<String, Value>,
    /// Stable key for alert collapsing: rule + agent + non-volatile fields.
    pub dedup_key: String,
}

impl RuleSet {
    /// Decode a raw line: first matching decoder wins.
    pub fn decode(&self, line: &str) -> Option<DecodedLine> {
        for d in &self.decoders {
            if let Some(caps) = d.regex.captures(line) {
                let mut fields = HashMap::new();
                for name in d.regex.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        fields.insert(name.to_string(), m.as_str().to_string());
                    }
                }
                return Some(DecodedLine {
                    decoder: d.name.clone(),
                    fields,
                });
            }
        }
        None
    }

    /// Run all rules against a decoded line. Returns 0..N alert candidates.
    pub fn evaluate(&self, agent_id: &str, line: &str) -> Vec<AlertCandidate> {
        let decoded = match self.decode(line) {
            Some(d) => d,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        for rule in &self.rules {
            if rule.decoder != "*" && rule.decoder != decoded.decoder {
                continue;
            }
            if !conditions_match(rule, &decoded.fields) {
                continue;
            }
            let fields: serde_json::Map<String, Value> = decoded
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            out.push(AlertCandidate {
                rule_id: rule.id,
                level: rule.level,
                group: rule.group.clone(),
                description: rule.description.clone(),
                mitre: rule.mitre.clone(),
                dedup_secs: rule.dedup_secs,
                fields,
                dedup_key: dedup_key(rule.id, agent_id, &decoded.fields),
            });
        }
        out
    }
}

fn conditions_match(rule: &RuleDef, fields: &HashMap<String, String>) -> bool {
    rule.conditions.iter().all(|c| match c.kind {
        MatchKind::Regex => {
            let re = match &c.regex {
                Some(r) => r,
                None => return false,
            };
            fields
                .get(&c.field)
                .map(|v| re.is_match(v))
                .unwrap_or(false)
        }
        MatchKind::Exact => fields.get(&c.field).map(|v| v == &c.value).unwrap_or(false),
        MatchKind::Exists => fields.contains_key(&c.field),
    })
}

/// Dedup key: rule + agent + field values, excluding volatile ones
/// (pids, timestamps) so a burst of the same event collapses into one alert.
fn dedup_key(rule_id: u32, agent_id: &str, fields: &HashMap<String, String>) -> String {
    const VOLATILE: [&str; 4] = ["pid", "ts", "timestamp", "host"];
    let mut parts: Vec<&str> = Vec::with_capacity(fields.len() + 2);
    parts.push(agent_id);
    let mut vals: Vec<(&String, &String)> = fields.iter().collect();
    vals.sort();
    for (k, v) in vals {
        if !VOLATILE.contains(&k.as_str()) {
            parts.push(v.as_str());
        }
    }
    let joined = parts.join("\u{1}");
    let digest = blake3::hash(joined.as_bytes());
    format!("{rule_id}:{digest}")
}

// ---------- TOML loading ----------

#[derive(Deserialize)]
struct DecoderFile {
    #[serde(default)]
    decoder: Vec<RawDecoder>,
}

#[derive(Deserialize)]
struct RawDecoder {
    name: String,
    regex: String,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RawRule>,
}

#[derive(Deserialize)]
struct RawRule {
    id: u32,
    level: u8,
    group: String,
    description: String,
    #[serde(default = "default_decoder")]
    decoder: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default = "default_dedup")]
    dedup_secs: u64,
    #[serde(default)]
    conditions: Vec<RawCond>,
}

#[derive(Deserialize)]
struct RawCond {
    field: String,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    value: String,
}

fn default_decoder() -> String {
    "*".to_string()
}
fn default_dedup() -> u64 {
    300
}
fn default_kind() -> String {
    "regex".to_string()
}

/// Validation problems found while loading a rule set.
pub struct ValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

const MITRE_RE: &str = r"^T\d{4}(\.\d{3})?$";

/// Load + validate a rule set from a directory of TOML files.
/// Files with `[[decoder]]` entries become decoders, `[[rule]]` entries rules.
pub fn load(rules_dir: &Path) -> Result<(RuleSet, ValidationReport)> {
    let mut decoders: Vec<DecoderDef> = Vec::new();
    let mut rules: Vec<RuleDef> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let entries = match std::fs::read_dir(rules_dir) {
        Ok(e) => e,
        Err(e) => bail!(
            "cannot read rules dir {}: {e} (start the server once to create defaults)",
            rules_dir.display()
        ),
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false))
        .collect();
    files.sort();

    let mitre_re = Regex::new(MITRE_RE).expect("static mitre regex");
    for path in files {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();

        // A file may contain decoders, rules, or both — parse both views;
        // whichever keys are absent simply deserialize to empty vecs.
        if let Ok(df) = toml::from_str::<DecoderFile>(&text) {
            for rd in df.decoder {
                match Regex::new(&rd.regex) {
                    Ok(re) => {
                        if decoders.iter().any(|d| d.name == rd.name) {
                            warnings.push(format!("{fname}: duplicate decoder name '{}'", rd.name));
                        }
                        decoders.push(DecoderDef {
                            name: rd.name,
                            regex: re,
                        });
                    }
                    Err(e) => {
                        errors.push(format!("{fname}: decoder '{}': bad regex: {e}", rd.name))
                    }
                }
            }
        }
        let rule_file: RuleFile = match toml::from_str(&text) {
            Ok(rf) => rf,
            Err(e) => {
                errors.push(format!("{fname}: parse error: {e}"));
                continue;
            }
        };
        for rr in rule_file.rule {
            if rr.conditions.is_empty() {
                errors.push(format!("rule {}: no conditions", rr.id));
            }
            if rr.level > 16 {
                errors.push(format!(
                    "rule {}: level {} out of range 0-16",
                    rr.id, rr.level
                ));
            }
            if rr.group.trim().is_empty() {
                errors.push(format!("rule {}: empty group", rr.id));
            }
            if rr.description.trim().is_empty() {
                errors.push(format!("rule {}: empty description", rr.id));
            }
            if rr.dedup_secs == 0 {
                errors.push(format!("rule {}: dedup_secs must be > 0", rr.id));
            }
            for m in &rr.mitre {
                if !mitre_re.is_match(m) {
                    errors.push(format!("rule {}: invalid MITRE id '{m}'", rr.id));
                }
            }
            let mut conds = Vec::new();
            for rc in rr.conditions {
                let kind = match rc.kind.as_str() {
                    "regex" => MatchKind::Regex,
                    "exact" => MatchKind::Exact,
                    "exists" => MatchKind::Exists,
                    other => {
                        errors.push(format!(
                            "rule {}: unknown condition kind '{other}' (regex|exact|exists)",
                            rr.id
                        ));
                        continue;
                    }
                };
                if kind == MatchKind::Regex {
                    match Regex::new(&rc.value) {
                        Ok(re) => conds.push(Condition {
                            field: rc.field.clone(),
                            kind,
                            value: rc.value.clone(),
                            regex: Some(re),
                        }),
                        Err(e) => errors.push(format!("rule {}: bad condition regex: {e}", rr.id)),
                    }
                } else if kind == MatchKind::Exists {
                    conds.push(Condition {
                        field: rc.field.clone(),
                        kind,
                        value: String::new(),
                        regex: None,
                    });
                } else {
                    conds.push(Condition {
                        field: rc.field.clone(),
                        kind,
                        value: rc.value.clone(),
                        regex: None,
                    });
                }
            }
            rules.push(RuleDef {
                id: rr.id,
                level: rr.level,
                group: rr.group,
                description: rr.description,
                decoder: rr.decoder,
                conditions: conds,
                mitre: rr.mitre,
                dedup_secs: rr.dedup_secs,
            });
        }
    }

    // Cross-rule validation.
    let mut seen_ids: HashMap<u32, ()> = HashMap::new();
    for r in &rules {
        if seen_ids.insert(r.id, ()).is_some() {
            errors.push(format!("duplicate rule id {}", r.id));
        }
    }
    let decoder_names: HashMap<&str, ()> = decoders.iter().map(|d| (d.name.as_str(), ())).collect();
    for r in &rules {
        if r.decoder != "*" && !decoder_names.contains_key(r.decoder.as_str()) {
            errors.push(format!("rule {}: unknown decoder '{}'", r.id, r.decoder));
        }
    }
    if decoders.is_empty() {
        warnings.push("no decoders defined — rules will never match".to_string());
    }
    if rules.is_empty() {
        warnings.push("no rules defined".to_string());
    }

    Ok((
        RuleSet { decoders, rules },
        ValidationReport { errors, warnings },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_set() -> RuleSet {
        let toml = r#"
[[decoder]]
name = "sshd"
regex = 'sshd(-session)?\[(?P<pid>\d+)\]:\s*(?P<msg>.*)$'

[[rule]]
id = 5701
level = 10
group = "authentication_failed"
description = "SSH auth failure"
decoder = "sshd"
mitre = ["T1110"]
dedup_secs = 300
[[rule.conditions]]
field = "msg"
kind = "regex"
value = "(?i)failed password"
"#;
        // write to a temp dir and load through the real path (unique per call:
        // tests run in parallel inside one process and would otherwise race)
        let dir = unique_tmp("sentinel-rulestest");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rules.toml"), toml).unwrap();
        let (rs, report) = load(&dir).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        let _ = std::fs::remove_dir_all(&dir);
        rs
    }

    fn unique_tmp(prefix: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn decode_extracts_fields() {
        let rs = sample_set();
        let d = rs.decode("sshd[123]: Failed password for root").unwrap();
        assert_eq!(d.decoder, "sshd");
        assert_eq!(d.fields.get("pid").map(String::as_str), Some("123"));
    }

    #[test]
    fn rule_fires_on_match_and_not_on_miss() {
        let rs = sample_set();
        let hits = rs.evaluate("agent-1", "sshd[1]: Failed password for invalid user x");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, 5701);
        let miss = rs.evaluate("agent-1", "sshd[1]: Accepted publickey for x");
        assert!(miss.is_empty());
    }

    #[test]
    fn dedup_key_stable_ignoring_pid() {
        let rs = sample_set();
        let a = rs.evaluate("agent-1", "sshd[1]: Failed password for root from 1.2.3.4");
        let b = rs.evaluate(
            "agent-1",
            "sshd[999]: Failed password for root from 1.2.3.4",
        );
        assert_eq!(a[0].dedup_key, b[0].dedup_key);
    }

    #[test]
    fn rootcheck_decoder_and_exact_rule_fire() {
        let dir = unique_tmp("sentinel-rulestest-rc");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("rules.toml"),
            r#"
[[decoder]]
name = "rootcheck"
regex = '^rootcheck\s+(?P<check>\w+):\s*(?P<msg>.*)$'

[[rule]]
id = 7003
level = 10
group = "rootcheck"
description = "New SUID/SGID binary"
decoder = "rootcheck"
dedup_secs = 600
[[rule.conditions]]
field = "check"
kind = "exact"
value = "suid_added"
"#,
        )
        .unwrap();
        let (rs, report) = load(&dir).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        let hits = rs.evaluate(
            "agent-1",
            "rootcheck suid_added: /usr/bin/sneaky (mode 4755, 1234 bytes)",
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, 7003);
        // a different check must not fire this rule
        let other = rs.evaluate("agent-1", "rootcheck suid_removed: /usr/bin/old");
        assert!(other.is_empty());
        // unrelated lines decode to the fallback decoder, no alerts
        assert!(rs
            .evaluate("agent-1", "sshd[1]: Accepted publickey")
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shipped_rules_files_load_and_contain_rootcheck_rules() {
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let (rs, report) = load(&rules_dir).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        let ids: Vec<u32> = rs.rules.iter().map(|r| r.id).collect();
        for id in [7001u32, 7002, 7003, 7004, 7005, 7006] {
            assert!(
                ids.contains(&id),
                "rule {id} missing from shipped rules.toml"
            );
        }
        // the shipped rootcheck rules must actually fire on agent-shaped lines
        let hits = rs.evaluate(
            "agent-1",
            "rootcheck hidden_proc: LISTEN socket on port 31337 (inode 123) has no owning process",
        );
        assert!(hits.iter().any(|h| h.rule_id == 7001), "{hits:?}");
        // Debian 13 journald names: "sshd-session[...]" and "sudo[pid]:" must
        // decode and fire the auth rules (regression: old regexes missed them)
        let ssh = rs.evaluate(
            "agent-1",
            "sshd-session[146788]: Invalid user baduser1 from 127.0.0.1 port 59514",
        );
        assert!(
            ssh.iter().any(|h| h.rule_id == 5701),
            "sshd-session line must fire 5701: {ssh:?}"
        );
        let sudo = rs.evaluate(
            "agent-1",
            "sudo[4242]: pam_unix(sudo:auth): authentication failure; logname= uid=0 user=root",
        );
        assert!(
            sudo.iter().any(|h| h.rule_id == 5703),
            "sudo[pid] journald line must fire 5703: {sudo:?}"
        );
    }
    #[test]
    fn invalid_rule_rejected() {
        let dir = unique_tmp("sentinel-rulestest-bad");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("bad.toml"),
            r#"
[[rule]]
id = 1
level = 99
group = ""
description = "bad"
decoder = "nope"
mitre = ["NOT-ATTACK"]
[[rule.conditions]]
field = "x"
kind = "wat"
"#,
        )
        .unwrap();
        let (_rs, report) = load(&dir).unwrap();
        assert!(!report.ok());
        assert!(report.errors.len() >= 5, "{:?}", report.errors);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
