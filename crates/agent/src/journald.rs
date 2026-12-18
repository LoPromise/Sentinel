//! M7 journald log source: follow the systemd journal with
//! `journalctl -f -o json` and ship entries through the same "log" event
//! path as the file tailers.
//!
//! Why: modern Debian ships journald-only hosts — without rsyslog there is
//! no /var/log/auth.log, so file tailing alone sees nothing. The decoder
//! rules match syslog-style lines ("sshd[123]: ...") while journald's
//! MESSAGE field carries the body only, so each entry is rebuilt as
//! "identifier[pid]: message" from SYSLOG_IDENTIFIER/_PID/MESSAGE and the
//! existing decoders match unchanged.
//!
//! Resume across agent restarts is gap-free via journalctl's own
//! --cursor-file. The follow loop restarts journalctl with backoff when it
//! exits (journal rotation/vacuum, cursor problems).

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use sentinel_common::Event;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::collect::now_ms;

const RESTART_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// journalctl arguments for the follow stream. `-n 0` suppresses the
/// initial dump so the source starts at "now", like the file tailers'
/// start-at-EOF; `--cursor-file` gives gap-free resume across restarts.
pub fn follow_args(units: &[String], cursor: &Path) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-f".into(),
        "-q".into(),
        "-n".into(),
        "0".into(),
        "-o".into(),
        "json".into(),
        "--cursor-file".into(),
        cursor.display().to_string(),
    ];
    for u in units {
        args.push("-u".into());
        args.push(u.clone());
    }
    args
}

/// Rebuild one journal entry as a syslog-style line the decoders already
/// understand. Returns None when the entry carries no MESSAGE (nothing to
/// match on).
pub fn syslog_line(entry: &Value) -> Option<String> {
    let msg = entry.get("MESSAGE").and_then(Value::as_str)?;
    let id = entry
        .get("SYSLOG_IDENTIFIER")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pid = entry.get("_PID").and_then(Value::as_str).unwrap_or("");
    Some(match (id.is_empty(), pid.is_empty()) {
        (false, false) => format!("{id}[{pid}]: {msg}"),
        (false, true) => format!("{id}: {msg}"),
        (true, _) => msg.to_string(),
    })
}

/// Entry timestamp in ms (the journal stores microseconds).
fn entry_ts_ms(entry: &Value) -> u64 {
    entry
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .map(|us| us / 1000)
        .unwrap_or_else(now_ms)
}

/// Spawn the supervised follow loop (the task dies with the process; the
/// journalctl child is kill_on_drop).
pub fn spawn(agent_id: String, units: Vec<String>, cursor: String, tx: mpsc::Sender<Event>) {
    tokio::spawn(async move {
        let cursor_path = Path::new(&cursor);
        let mut backoff = RESTART_BACKOFF;
        loop {
            match follow_once(&agent_id, &units, cursor_path, &tx).await {
                Ok(()) => {
                    info!("journalctl follow ended; resuming in {backoff:?}");
                    backoff = RESTART_BACKOFF;
                }
                Err(e) => warn!("journalctl follow: {e:#}"),
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    });
}

/// One journalctl follow run: streams entries until the stream ends or the
/// event channel closes (then the child is killed).
async fn follow_once(
    agent_id: &str,
    units: &[String],
    cursor: &Path,
    tx: &mpsc::Sender<Event>,
) -> Result<()> {
    let mut cmd = tokio::process::Command::new("journalctl");
    cmd.args(follow_args(units, cursor))
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().context("spawning journalctl")?;
    let stdout = child.stdout.take().context("journalctl has no stdout")?;
    let stderr = child.stderr.take();
    let mut lines = BufReader::new(stdout).lines();
    let mut skipped = 0u64;
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                let entry: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                let Some(msg) = syslog_line(&entry) else {
                    skipped += 1;
                    continue;
                };
                let ev = Event {
                    agent_id: agent_id.to_string(),
                    kind: "log".to_string(),
                    ts_ms: entry_ts_ms(&entry),
                    payload: serde_json::json!({ "path": "journald", "line": msg }),
                };
                if tx.send(ev).await.is_err() {
                    // Session gone: stop the child (kill_on_drop covers the
                    // drop too, but be explicit).
                    child.start_kill().ok();
                    return Ok(());
                }
            }
            Ok(None) => break, // journalctl exited / stream closed
            Err(e) => {
                debug!("journalctl stdout: {e}");
                break;
            }
        }
    }
    if skipped > 0 {
        debug!("journalctl follow skipped {skipped} entries without MESSAGE");
    }
    // Drain stderr for the failure message, then reap.
    let mut err = String::new();
    if let Some(mut s) = stderr {
        use tokio::io::AsyncReadExt;
        let _ = s.read_to_string(&mut err).await;
    }
    let status = child.wait().await.context("waiting for journalctl")?;
    if !status.success() {
        anyhow::bail!("journalctl exited with {status}: {}", err.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::process::Command;

    #[test]
    fn syslog_line_rebuild() {
        // Full form: identifier + pid -> the shape the sshd decoder matches.
        let e = serde_json::json!({
            "MESSAGE": "Failed password for root from 10.0.0.1 port 512 ssh2",
            "SYSLOG_IDENTIFIER": "sshd",
            "_PID": "1234",
        });
        assert_eq!(
            syslog_line(&e).as_deref(),
            Some("sshd[1234]: Failed password for root from 10.0.0.1 port 512 ssh2")
        );
        // Identifier without pid.
        let e = serde_json::json!({"MESSAGE": "m", "SYSLOG_IDENTIFIER": "sudo"});
        assert_eq!(syslog_line(&e).as_deref(), Some("sudo: m"));
        // No identifier: bare message (kernel-style entries).
        let e = serde_json::json!({"MESSAGE": "m"});
        assert_eq!(syslog_line(&e).as_deref(), Some("m"));
        // No MESSAGE at all: nothing for the decoders.
        assert_eq!(
            syslog_line(&serde_json::json!({"SYSLOG_IDENTIFIER": "x"})),
            None
        );
    }

    #[test]
    fn follow_args_shape() {
        let args = follow_args(
            &["ssh".to_string(), "sudo".to_string()],
            Path::new("/tmp/j.cursor"),
        );
        assert_eq!(args[0], "-f");
        assert!(args.windows(2).any(|w| w == ["-n", "0"]), "start at EOF");
        assert!(args.windows(2).any(|w| w == ["-o", "json"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--cursor-file", "/tmp/j.cursor"]));
        assert_eq!(
            args.windows(2).filter(|w| *w == ["-u", "ssh"]).count(),
            1,
            "one -u per unit"
        );
        assert!(args.windows(2).any(|w| w == ["-u", "sudo"]));
    }

    #[test]
    fn entry_timestamp_us_to_ms() {
        let e = serde_json::json!({"__REALTIME_TIMESTAMP": "1734217200123456"});
        assert_eq!(entry_ts_ms(&e), 1734217200123);
        // Missing/unparseable timestamp falls back to now.
        assert!(entry_ts_ms(&serde_json::json!({})) > 0);
    }

    /// Live gate: real journalctl follow + real journal entry via
    /// systemd-cat. Skips (not fails) when journalctl is unreadable or
    /// systemd-cat can't write the journal (permissions).
    #[tokio::test]
    async fn live_follow_ships_new_journal_entries() {
        let readable = std::process::Command::new("journalctl")
            .args(["-q", "-n", "1", "-o", "json"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !readable {
            eprintln!("SKIP: journalctl not usable");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("sentinel-journald-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursor = dir.join("cursor");
        let marker = format!(
            "sentinel-journald-selftest-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        let mut child = Command::new("journalctl")
            .args(follow_args(&[], &cursor))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn journalctl");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

        // Emit one journal entry tagged with the marker.
        let mut emit = match Command::new("systemd-cat")
            .args(["-t", "sentinel-selftest"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                eprintln!("SKIP: systemd-cat not available");
                child.start_kill().ok();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        // Emit journal entries tagged with the marker, re-emitting every
        // 500 ms: journalctl's follow window opens tens of ms after spawn
        // and `-n 0` starts at "now", so a marker written before the window
        // opens is missed — the re-emit loop makes the race irrelevant.
        use tokio::io::AsyncWriteExt;
        let mut si = emit.stdin.take();
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let Some(s) = si.as_mut() else {
                    break false;
                };
                // Newline matters: systemd-cat is line-oriented and
                // buffers partial lines until EOF — without it nothing
                // reaches the journal until stdin closes.
                if s.write_all(marker.as_bytes()).await.is_err()
                    || s.write_all(b"\n").await.is_err()
                {
                    break false; // journal refused the write
                }
                match tokio::time::timeout(Duration::from_millis(500), lines.next_line()).await {
                    Ok(Ok(Some(line))) => {
                        if let Ok(entry) = serde_json::from_str::<Value>(&line) {
                            if syslog_line(&entry).is_some_and(|l| l.contains(&marker)) {
                                break true;
                            }
                        }
                    }
                    Ok(Ok(None)) => break false, // stream ended
                    Ok(Err(_)) => break false,
                    Err(_) => {} // 500 ms elapsed: re-emit
                }
            }
        })
        .await
        .unwrap_or(false);

        // Close the emit pipe so systemd-cat exits (the failure path waits
        // on it to tell "journal not writable" from a real bug).
        if let Some(s) = si.as_mut() {
            let _ = s.shutdown().await;
        }

        child.start_kill().ok();
        let _ = child.wait().await;
        let _ = std::fs::remove_dir_all(&dir);

        if found {
            return;
        }
        // Distinguish "journal not writable for this user" from a real bug:
        // systemd-cat exits non-zero when the socket refuses us.
        let emit_failed = tokio::time::timeout(Duration::from_secs(2), emit.wait())
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|s| !s.success())
            .unwrap_or(false);
        if emit_failed {
            eprintln!("SKIP: systemd-cat could not write the journal (permissions)");
            return;
        }
        panic!("no journald entry containing {marker} within 15s");
    }

    /// Live gate for follow_once itself (the spawn/pipe path the agent
    /// runtime uses — the manual spawn above doesn't exercise it).
    #[tokio::test]
    async fn live_follow_once_ships_via_spawned_child() {
        let readable = std::process::Command::new("journalctl")
            .args(["-q", "-n", "1", "-o", "json"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !readable {
            eprintln!("SKIP: journalctl not usable");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sentinel-journald-fo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursor = dir.join("cursor");
        let marker = format!(
            "sentinel-journald-followonce-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        let (tx, mut rx) = mpsc::channel(64);
        let units: Vec<String> = Vec::new();
        let handle =
            tokio::spawn(async move { follow_once("test-agent", &units, &cursor, &tx).await });

        let mut emit = match Command::new("systemd-cat")
            .args(["-t", "sentinel-selftest"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                eprintln!("SKIP: systemd-cat not available");
                handle.abort();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        // Emit journal entries tagged with the marker, re-emitting every
        // 500 ms: journalctl's follow window opens tens of ms after spawn
        // and `-n 0` starts at "now", so a marker written before the window
        // opens is missed — the re-emit loop makes the race irrelevant.
        use tokio::io::AsyncWriteExt;
        let mut si = emit.stdin.take();
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let Some(s) = si.as_mut() else {
                    break false;
                };
                // Newline matters: systemd-cat is line-oriented and
                // buffers partial lines until EOF — without it nothing
                // reaches the journal until stdin closes.
                if s.write_all(marker.as_bytes()).await.is_err()
                    || s.write_all(b"\n").await.is_err()
                {
                    break false; // journal refused the write
                }
                match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(ev)) => {
                        if ev.payload["line"]
                            .as_str()
                            .is_some_and(|l| l.contains(&marker))
                        {
                            assert_eq!(ev.kind, "log");
                            assert_eq!(ev.agent_id, "test-agent");
                            assert_eq!(ev.payload["path"].as_str(), Some("journald"));
                            assert!(ev.ts_ms > 0);
                            break true;
                        }
                    }
                    Ok(None) => break false, // channel closed
                    Err(_) => {}             // 500 ms elapsed: re-emit
                }
            }
        })
        .await
        .unwrap_or(false);

        // Close the emit pipe so systemd-cat exits (the failure path waits
        // on it to tell "journal not writable" from a real bug).
        if let Some(s) = si.as_mut() {
            let _ = s.shutdown().await;
        }

        handle.abort(); // kills the journalctl child (kill_on_drop)
        let _ = std::fs::remove_dir_all(&dir);

        if found {
            return;
        }
        let emit_failed = tokio::time::timeout(Duration::from_secs(2), emit.wait())
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|s| !s.success())
            .unwrap_or(false);
        if emit_failed {
            eprintln!("SKIP: systemd-cat could not write the journal (permissions)");
            return;
        }
        panic!("follow_once shipped no entry with {marker} within 15s");
    }
}
