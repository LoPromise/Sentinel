//! Auto-patch (post-M10): the server can push the first-party
//! `apt_upgrade` command over the mTLS channel. The agent runs
//! `apt-get update` + `apt-get -y upgrade` — fixed argv, no shell —
//! and reports a [`PatchReport`] back as a "patch" Event.
//!
//! Trust model: same channel as active response, but the program is one
//! Sentinel ships with, not an admin-authored script. The schedule and
//! the UI gate live server-side; `[auto_patch]` in agent.toml is the
//! local kill switch (default on).

use sentinel_common::PatchReport;
use std::time::{Duration, Instant};

/// Cap for a single apt phase — a hung lock or a huge upgrade set must
/// not pin the agent's command handler forever.
pub const APT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Output tail kept for the report (bytes).
const TAIL_BYTES: usize = 4096;

/// Reboot-required flag (Debian/Ubuntu: /var/run/reboot-required, created
/// by needrestart when a running service links an upgraded library).
pub fn reboot_required(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

/// Parse apt's summary line — e.g. "5 upgraded, 0 newly installed,
/// 0 to remove and 12 not upgraded." — returning
/// `(upgraded, newly_installed, removed, not_upgraded)`. Scans the last
/// lines for the summary (it sits after the package list) and takes the
/// leading integer of each clause, including the "X to remove and Y not
/// upgraded" tail.
pub fn parse_apt_summary(output: &str) -> Option<(u32, u32, u32, u32)> {
    for line in output.lines().rev().take(30) {
        if !line.contains("upgraded") {
            continue;
        }
        // Every clause starts with its count; "and" clauses carry a
        // second number, so collect all leading integers in order.
        let nums: Vec<u32> = line
            .split(|c: char| !c.is_ascii_digit() && c != ' ')
            .map(str::trim)
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        if nums.len() >= 4 {
            return Some((nums[0], nums[1], nums[2], nums[3]));
        }
    }
    None
}

/// Run one apt phase, returning (exit code or None on spawn/timeout,
/// stdout, stderr). The streams stay separate: apt writes its summary
/// line to stdout while dpkg/trigger noise lands on stderr, and a
/// sequential merge buries the summary under the stderr tail (the live
/// BlackNas run lost its package counts exactly that way).
async fn run_apt(args: &[&str]) -> (Option<i32>, String, String) {
    let fut = tokio::process::Command::new("apt-get")
        .args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(std::process::Stdio::null())
        .output();
    match tokio::time::timeout(APT_TIMEOUT, fut).await {
        Ok(Ok(out)) => (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Ok(Err(e)) => (None, String::new(), format!("apt-get spawn error: {e}")),
        Err(_) => (
            None,
            String::new(),
            format!("apt-get timed out ({} min cap)", APT_TIMEOUT.as_secs() / 60),
        ),
    }
}

/// Last `TAIL_BYTES` of a string, aligned to a UTF-8 char boundary.
fn tail_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(TAIL_BYTES);
    let mut i = start;
    while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
        i += 1;
    }
    String::from_utf8_lossy(&bytes[i..]).into_owned()
}

/// The full auto-patch run: update, then upgrade, then report everything.
pub async fn run_auto_patch(request_id: String) -> PatchReport {
    let start = Instant::now();
    let (upd_code, upd_out, upd_err) = run_apt(&["update", "-qq"]).await;
    if upd_code != Some(0) {
        return build_report(
            request_id,
            "update_failed",
            upd_code,
            &format!("{upd_out}{upd_err}"),
            start,
            None,
            false,
        );
    }
    let (up_code, up_out, up_err) = run_apt(&[
        "-y",
        "upgrade",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ])
    .await;
    let combined = format!("{upd_out}{upd_err}\n{up_out}{up_err}");
    // The summary lives on stdout; parse each stream separately — the
    // merged text buries it under stderr (see run_apt doc).
    let summary = parse_apt_summary(&up_out).or_else(|| parse_apt_summary(&up_err));
    let reboot = reboot_required("/var/run/reboot-required");
    let status = if up_code == Some(0) {
        "ok"
    } else {
        "upgrade_failed"
    };
    build_report(
        request_id, status, up_code, &combined, start, summary, reboot,
    )
}

fn build_report(
    request_id: String,
    status: &str,
    code: Option<i32>,
    output: &str,
    start: Instant,
    summary: Option<(u32, u32, u32, u32)>,
    reboot: bool,
) -> PatchReport {
    PatchReport {
        request_id,
        status: status.to_string(),
        exit_code: code,
        upgraded: summary.map(|s| s.0),
        newly_installed: summary.map(|s| s.1),
        removed: summary.map(|s| s.2),
        not_upgraded: summary.map(|s| s.3),
        reboot_required: reboot,
        output_tail: tail_str(output),
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_line_parses() {
        let out = "Reading package lists...\nDone\n\
                   The following packages will be upgraded:\n\
                   ... \n\
                   5 upgraded, 0 newly installed, 0 to remove and 12 not upgraded.\n";
        assert_eq!(parse_apt_summary(out), Some((5, 0, 0, 12)));
    }

    #[test]
    fn summary_with_removals_and_installs() {
        let out = "6 upgraded, 2 newly installed, 1 to remove and 0 not upgraded.\n";
        assert_eq!(parse_apt_summary(out), Some((6, 2, 1, 0)));
    }

    #[test]
    fn no_summary_is_none() {
        assert_eq!(
            parse_apt_summary("Get:1 http://deb... Packages [200 kB]\nFetched 1 MB"),
            None
        );
        assert_eq!(parse_apt_summary(""), None);
    }

    #[test]
    fn summary_found_late_in_output() {
        // The summary sits after ~40 lines of package chatter; the scan
        // only looks at the last 30 lines, so a far-away hit is ignored.
        let mut out =
            "5 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n".to_string();
        for i in 0..40 {
            out.push_str(&format!("Setting up package{i} ...\n"));
        }
        assert_eq!(parse_apt_summary(&out), None);
        // ... but right after the last lines it is found.
        let out = format!(
            "Setting up x ...\n5 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        );
        assert_eq!(parse_apt_summary(&out), Some((5, 0, 0, 1)));
    }

    #[test]
    fn tail_str_respects_char_boundaries() {
        let s = "aaébbécc";
        assert_eq!(tail_str(&s), s);
        // 50 x + é (2 bytes) + 4095 y = 5497 bytes; the last 4096 start one
        // byte into é (a continuation byte), so the cut must slide forward to
        // the next char boundary and begin exactly at the y-run.
        let long = "x".repeat(50) + "é" + &"y".repeat(4095);
        let t = tail_str(&long);
        assert!(t.len() <= TAIL_BYTES);
        assert!(
            t.starts_with('y'),
            "boundary alignment: {:?}",
            &t[..20.min(t.len())]
        );
        assert_eq!(t.chars().count(), 4095);
    }

    #[test]
    fn reboot_flag_reads_the_path() {
        let dir = std::env::temp_dir().join(format!("sentinel-patch-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("reboot-required");
        assert!(!reboot_required(f.to_str().unwrap()));
        std::fs::write(&f, b"").unwrap();
        assert!(reboot_required(f.to_str().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
