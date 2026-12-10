//! Fuzz the rule/decoder TOML load path with hostile input.
//!
//! The fuzzer supplies arbitrary bytes; we treat them as a rules-dir TOML
//! file and run the real `rules::load` (same path the server uses at boot).
//! Requirement: never panic — bad input must surface as Err or ValidationReport
//! errors, and anything that does load must survive evaluation.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;

/// One temp rules dir per fuzz process (workers get distinct pids).
fn rules_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-fuzz-rules-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    })
}

fuzz_target!(|data: Vec<u8>| {
    let text = String::from_utf8_lossy(&data);
    let dir = rules_dir();
    // Overwrite the single rules file each iteration; load() reads *.toml only.
    std::fs::write(dir.join("fuzz.toml"), text.as_bytes()).unwrap();

    let (rs, report) = match sentinel_server::rules::load(dir) {
        Ok(v) => v,
        Err(_) => return, // unreadable/hostile TOML is a clean reject
    };
    let _ = report.ok();

    // Whatever loaded must evaluate without panicking.
    for line in [
        "",
        "sshd[1]: Failed password for root",
        "rootcheck hidden_proc: LISTEN on port 31337",
        "\u{0}\u{1}binary\u{7f}noise",
        &"A".repeat(4096),
    ] {
        let _ = rs.evaluate("fuzz-agent", line);
    }
});