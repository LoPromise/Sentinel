//! Fuzz the decode+evaluate pipeline against the shipped rule set.
//!
//! The 25 default rules load once; the fuzzer supplies arbitrary log lines.
//! Requirement: never panic, whatever the input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;

fn rule_set() -> &'static sentinel_server::rules::RuleSet {
    static RS: OnceLock<sentinel_server::rules::RuleSet> = OnceLock::new();
    RS.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rules");
        let (rs, report) = sentinel_server::rules::load(&dir).expect("shipped rules must load");
        assert!(report.ok(), "shipped rules invalid: {:?}", report.errors);
        rs
    })
}

fuzz_target!(|data: Vec<u8>| {
    let line = String::from_utf8_lossy(&data);
    let _ = rule_set().evaluate("fuzz-agent", &line);
});