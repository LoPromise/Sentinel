//! sentinel-agent rootcheck-lite (M3, PLAN §4.5.3).
//!
//! Classic local heuristics — no signature DB, no external processes:
//!
//! * hidden-process probe: LISTEN sockets whose inode has no owning
//!   /proc entry (root-only; skipped when not root rather than risking
//!   false positives on unreadable fds);
//! * suspicious listeners: LISTEN sockets whose binary is deleted or
//!   lives in /tmp, /dev/shm, /var/tmp;
//! * SUID/SGID baseline drift: additions, modifications (re-hashed only
//!   when size/mtime change, to defeat touch) and removals, persisted in
//!   a state file next to the client cert;
//! * world-writable cron/systemd files and directories.
//!
//! Findings are emitted as `rootcheck` events with
//! `payload.line = "rootcheck <check>: <msg>"`; the server-side rootcheck
//! decoder and the 7xxx rules turn them into alerts. Checks run every
//! `rootcheck_interval_secs` (first run after one interval, so short test
//! sessions with the default 3600 s never trigger a scan).
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::config::AgentConfig;
use sentinel_common::Event;

/// SUID/SGID scan targets when `rootcheck_suid_dirs` is empty.
const DEFAULT_SUID_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/etc", "/opt"];
/// cron/systemd locations checked when `rootcheck_writable_paths` is empty.
const DEFAULT_WRITABLE_PATHS: &[&str] = &[
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];
/// Binary locations that should never own a listening socket.
const BAD_EXE_PREFIXES: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];

/// Per-session rootcheck loop. Cancelled when the session JoinSet shuts
/// down; also exits when the event channel is closed.
pub async fn run_loop(cfg: AgentConfig, tx: mpsc::Sender<Event>) {
    let interval = Duration::from_secs(cfg.rootcheck_interval_secs.max(1));
    let agent_id = cfg.agent_id.clone();
    let state_path = Path::new(&cfg.client_cert_path)
        .parent()
        .map(|p| p.join("rootcheck-suid.json"))
        .unwrap_or_else(|| PathBuf::from("rootcheck-suid.json"));
    let suid_dirs: Vec<PathBuf> = if cfg.rootcheck_suid_dirs.is_empty() {
        DEFAULT_SUID_DIRS.iter().map(PathBuf::from).collect()
    } else {
        cfg.rootcheck_suid_dirs.iter().map(PathBuf::from).collect()
    };
    let writable: Vec<PathBuf> = if cfg.rootcheck_writable_paths.is_empty() {
        DEFAULT_WRITABLE_PATHS.iter().map(PathBuf::from).collect()
    } else {
        cfg.rootcheck_writable_paths
            .iter()
            .map(PathBuf::from)
            .collect()
    };

    let mut baseline = load_baseline(&state_path);
    let mut first_run = !state_path.exists();
    loop {
        tokio::time::sleep(interval).await;
        let work = {
            let aid = agent_id.clone();
            let dirs = suid_dirs.clone();
            let wpaths = writable.clone();
            let sp = state_path.clone();
            let base = baseline.clone();
            let first = first_run;
            tokio::task::spawn_blocking(move || run_checks(&aid, &dirs, &wpaths, &sp, base, first))
                .await
        };
        let (findings, new_baseline) = match work {
            Ok(r) => r,
            Err(e) => {
                warn!("rootcheck task failed: {e}");
                continue;
            }
        };
        baseline = new_baseline;
        first_run = false;
        for ev in findings {
            if tx.send(ev).await.is_err() {
                return;
            }
        }
    }
}

fn finding(agent_id: &str, check: &str, msg: &str) -> Event {
    Event {
        agent_id: agent_id.to_string(),
        kind: "rootcheck".to_string(),
        ts_ms: crate::collect::now_ms(),
        payload: json!({
            "line": format!("rootcheck {check}: {msg}"),
            "check": check,
            "msg": msg,
        }),
    }
}

/// Runs every check, persists the SUID baseline, returns findings.
fn run_checks(
    agent_id: &str,
    suid_dirs: &[PathBuf],
    writable: &[PathBuf],
    state_path: &Path,
    baseline: Baseline,
    first_run: bool,
) -> (Vec<Event>, Baseline) {
    let mut findings = Vec::new();
    findings.extend(hidden_proc_findings(agent_id));
    findings.extend(suspicious_listener_findings(agent_id));
    let (suid_findings, new_baseline) = suid_findings(agent_id, suid_dirs, baseline, first_run);
    findings.extend(suid_findings);
    findings.extend(world_writable_findings(agent_id, writable));
    save_baseline(state_path, &new_baseline);
    info!(
        agent = agent_id,
        findings = findings.len(),
        "rootcheck pass complete"
    );
    (findings, new_baseline)
}

// ---------------------------------------------------------------- hidden procs

/// LISTEN sockets whose inode belongs to no process. Only meaningful with
/// full /proc visibility (root); non-root runs skip it instead of emitting
/// false positives for unreadable fds.
fn hidden_proc_findings(agent_id: &str) -> Vec<Event> {
    let mut out = Vec::new();
    if !is_root() {
        return out;
    }
    let Ok(listeners) = listen_sockets() else {
        return out;
    };
    let owners = socket_fd_owners();
    for (port, inode) in listeners {
        if !owners.contains_key(&inode) {
            out.push(finding(
                agent_id,
                "hidden_proc",
                &format!("LISTEN socket on port {port} (inode {inode}) has no owning process"),
            ));
        }
    }
    out
}

/// LISTEN sockets held by a deleted binary or by binaries in locations
/// that should never own a port (/tmp, /dev/shm, /var/tmp, /home).
fn suspicious_listener_findings(agent_id: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let Ok(listeners) = listen_sockets() else {
        return out;
    };
    let owners = socket_fd_owners();
    for (port, inode) in listeners {
        let Some((pid, comm)) = owners.get(&inode) else {
            continue; // covered by hidden_proc (root) or invisible (non-root)
        };
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let exe = exe.to_string_lossy().to_string();
        let bad = exe.contains("(deleted)") || BAD_EXE_PREFIXES.iter().any(|p| exe.starts_with(p));
        if bad {
            out.push(finding(
                agent_id,
                "suspicious_port",
                &format!("port {port} held by pid {pid} ({comm}) with exe {exe}"),
            ));
        }
    }
    out
}

/// (port, socket inode) for every LISTEN entry in /proc/net/tcp{,6}.
fn listen_sockets() -> std::io::Result<Vec<(u16, u64)>> {
    let mut out = Vec::new();
    for proto in ["tcp", "tcp6"] {
        let Ok(content) = std::fs::read_to_string(format!("/proc/net/{proto}")) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                continue; // 0A = TCP_LISTEN
            }
            let port = u16::from_str_radix(f[1].rsplit(':').next().unwrap_or("0"), 16).unwrap_or(0);
            let inode = f[9].parse::<u64>().unwrap_or(0);
            out.push((port, inode));
        }
    }
    Ok(out)
}

/// socket inode -> (pid, comm) over every readable /proc/<pid>/fd.
fn socket_fd_owners() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(pids) = std::fs::read_dir("/proc") else {
        return map;
    };
    for e in pids.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let comm = std::fs::read_to_string(e.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let t = target.to_string_lossy().to_string();
            if let Some(rest) = t.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(inode) = num.parse::<u64>() {
                        map.entry(inode).or_insert((pid, comm.clone()));
                    }
                }
            }
        }
    }
    map
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u32>().ok())
        })
        .is_some_and(|uid| uid == 0)
}

// ---------------------------------------------------------------- SUID drift

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
struct Baseline {
    entries: HashMap<String, Entry>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Entry {
    size: u64,
    mtime: u64,
    mode: u32,
    hash: String,
}

fn load_baseline(path: &Path) -> Baseline {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_baseline(path: &Path, b: &Baseline) {
    match serde_json::to_string(b) {
        Ok(s) => {
            if let Err(e) = std::fs::write(path, s) {
                warn!("rootcheck: cannot save SUID baseline: {e}");
            }
        }
        Err(e) => warn!("rootcheck: baseline serialize failed: {e}"),
    }
}

fn suid_findings(
    agent_id: &str,
    dirs: &[PathBuf],
    baseline: Baseline,
    first_run: bool,
) -> (Vec<Event>, Baseline) {
    let mut out = Vec::new();
    let hits = scan_suid(dirs);
    let mut entries: HashMap<String, Entry> = HashMap::new();

    if first_run {
        for h in &hits {
            entries.insert(
                h.path.clone(),
                Entry {
                    size: h.size,
                    mtime: h.mtime,
                    mode: h.mode,
                    hash: hash_file(Path::new(&h.path)).unwrap_or_default(),
                },
            );
        }
        out.push(finding(
            agent_id,
            "suid_baseline",
            &format!("{} SUID/SGID binaries baselined (first run)", entries.len()),
        ));
        return (out, Baseline { entries });
    }

    for h in hits {
        let entry = match baseline.entries.get(&h.path) {
            None => {
                out.push(finding(
                    agent_id,
                    "suid_added",
                    &format!(
                        "{} (mode {:04o}, {} bytes)",
                        h.path,
                        h.mode & 0o7777,
                        h.size
                    ),
                ));
                Entry {
                    size: h.size,
                    mtime: h.mtime,
                    mode: h.mode,
                    hash: hash_file(Path::new(&h.path)).unwrap_or_default(),
                }
            }
            Some(old) if old.size != h.size || old.mtime != h.mtime => {
                // size/mtime changed: re-hash to defeat a simple touch
                let new_hash = hash_file(Path::new(&h.path)).unwrap_or_default();
                if !new_hash.is_empty() && new_hash != old.hash {
                    out.push(finding(
                        agent_id,
                        "suid_modified",
                        &format!("{} (mode {:04o})", h.path, h.mode & 0o7777),
                    ));
                }
                Entry {
                    size: h.size,
                    mtime: h.mtime,
                    mode: h.mode,
                    hash: if new_hash.is_empty() {
                        old.hash.clone()
                    } else {
                        new_hash
                    },
                }
            }
            Some(old) => old.clone(), // unchanged: keep the stored hash, no re-read
        };
        entries.insert(h.path, entry);
    }
    for path in baseline.entries.keys() {
        if !entries.contains_key(path) {
            out.push(finding(agent_id, "suid_removed", path));
        }
    }
    (out, Baseline { entries })
}

struct SuidHit {
    path: String,
    size: u64,
    mtime: u64,
    mode: u32,
}

/// Walk the given trees (no symlink following) and collect SUID/SGID files.
fn scan_suid(dirs: &[PathBuf]) -> Vec<SuidHit> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = dirs.to_vec();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else {
                continue; // d_type based; symlinked dirs are not followed
            };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                let Ok(md) = e.metadata() else {
                    continue; // lstat: symlinks themselves are never SUID targets
                };
                let mode = md.permissions().mode();
                if mode & 0o6000 != 0 {
                    let mtime = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    out.push(SuidHit {
                        path: e.path().to_string_lossy().to_string(),
                        size: md.len(),
                        mtime,
                        mode,
                    });
                }
            }
        }
    }
    out
}

fn hash_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(blake3::hash(&bytes).to_hex().to_string())
}

// ------------------------------------------------------------ world-writable

fn world_writable_findings(agent_id: &str, paths: &[PathBuf]) -> Vec<Event> {
    let mut out = Vec::new();
    // merged-usr distros alias /lib/... to /usr/lib/... — canonicalize so the
    // same real directory is not scanned (and alerted on) twice.
    let mut seen_real: HashSet<PathBuf> = HashSet::new();
    for p in paths {
        // stat (follow): a symlinked scan root is judged by its target's mode,
        // not the link's (a link's own lstat mode is always 0777).
        let Ok(md) = std::fs::metadata(p) else {
            continue;
        };
        let Ok(real) = p.canonicalize() else {
            continue;
        };
        if !seen_real.insert(real) {
            continue;
        }
        check_writable(agent_id, p, &md, &mut out);
        if md.is_dir() {
            let Ok(rd) = std::fs::read_dir(p) else {
                continue;
            };
            for e in rd.flatten() {
                // DirEntry::metadata() is lstat: a symlink's own mode is
                // always 0777, so links are not findings — their targets are
                // checked when the target's own directory is scanned.
                let Ok(ft) = e.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let Ok(md) = e.metadata() else {
                    continue;
                };
                check_writable(agent_id, &e.path(), &md, &mut out);
            }
        }
    }
    out
}

fn check_writable(agent_id: &str, path: &Path, md: &std::fs::Metadata, out: &mut Vec<Event>) {
    let mode = md.permissions().mode();
    if mode & 0o002 != 0 {
        out.push(finding(
            agent_id,
            "world_writable",
            &format!("{} (mode {:04o})", path.display(), mode & 0o7777),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sentinel-rc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let mut b = Baseline::default();
        b.entries.insert(
            "/usr/bin/x".into(),
            Entry {
                size: 10,
                mtime: 20,
                mode: 0o4755,
                hash: "abc".into(),
            },
        );
        save_baseline(&path, &b);
        let loaded = load_baseline(&path);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries["/usr/bin/x"].mode, 0o4755);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn first_run_baselines_without_alerts() {
        let dir = std::env::temp_dir().join(format!("sentinel-rc-first-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suid_bin");
        std::fs::write(&f, b"binary").unwrap();
        let mut perms = std::fs::metadata(&f).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o4755);
        std::fs::set_permissions(&f, perms).unwrap();

        let (findings, baseline) = suid_findings("a1", &[dir.clone()], Baseline::default(), true);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].payload["check"] == "suid_baseline");
        assert_eq!(baseline.entries.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn added_and_removed_suid_detected() {
        let dir = std::env::temp_dir().join(format!("sentinel-rc-diff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let a = dir.join("a_bin");
        std::fs::write(&a, b"aaa").unwrap();
        let mut p = std::fs::metadata(&a).unwrap().permissions();
        p.set_mode(0o4755);
        std::fs::set_permissions(&a, p).unwrap();

        let (_, baseline) = suid_findings("a1", &[dir.clone()], Baseline::default(), true);
        assert_eq!(baseline.entries.len(), 1);

        // second pass with a new suid file and the old one gone
        std::fs::remove_file(&a).unwrap();
        let b = dir.join("b_bin");
        std::fs::write(&b, b"bbb").unwrap();
        let mut p2 = std::fs::metadata(&b).unwrap().permissions();
        p2.set_mode(0o2755);
        std::fs::set_permissions(&b, p2).unwrap();

        let (findings, baseline2) = suid_findings("a1", &[dir.clone()], baseline, false);
        let checks: Vec<&str> = findings
            .iter()
            .map(|f| f.payload["check"].as_str().unwrap())
            .collect();
        assert!(checks.contains(&"suid_added"), "{checks:?}");
        assert!(checks.contains(&"suid_removed"), "{checks:?}");
        assert_eq!(baseline2.entries.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn touch_without_content_change_is_not_modified() {
        let dir = std::env::temp_dir().join(format!("sentinel-rc-touch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join("bin");
        std::fs::write(&f, b"content").unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_mode(0o4755);
        std::fs::set_permissions(&f, p).unwrap();

        let (_, baseline) = suid_findings("a1", &[dir.clone()], Baseline::default(), true);
        std::thread::sleep(Duration::from_secs(1));
        std::fs::write(&f, b"content").unwrap(); // same bytes, new mtime

        let (findings, _) = suid_findings("a1", &[dir.clone()], baseline, false);
        let checks: Vec<&str> = findings
            .iter()
            .map(|x| x.payload["check"].as_str().unwrap())
            .collect();
        assert!(
            !checks.contains(&"suid_modified"),
            "touch must not alert: {checks:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn world_writable_detects_bit() {
        let dir = std::env::temp_dir().join(format!("sentinel-rc-ww-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join("cronfile");
        std::fs::write(&f, b"* * * * * x").unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_mode(0o666);
        std::fs::set_permissions(&f, p).unwrap();
        let g = dir.join("okfile");
        std::fs::write(&g, b"ok").unwrap();

        let findings = world_writable_findings("a1", &[dir.clone()]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].payload["msg"]
            .as_str()
            .unwrap()
            .contains("cronfile"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn world_writable_skips_symlinks() {
        // lstat of a symlink is always 0777 — links must not count as
        // world-writable findings (their targets are checked in place).
        let dir = std::env::temp_dir().join(format!("sentinel-rc-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("target"), b"t").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), dir.join("link")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join("cronfile");
        std::fs::write(&f, b"* * * * * x").unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_mode(0o666);
        std::fs::set_permissions(&f, p).unwrap();

        let findings = world_writable_findings("a1", &[dir.clone()]);
        assert_eq!(findings.len(), 1, "only the real file, not the link");
        assert!(findings[0].payload["msg"]
            .as_str()
            .unwrap()
            .contains("cronfile"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn world_writable_dedups_alias_dirs() {
        // /lib/systemd/system and /usr/lib/systemd/system are the same
        // directory on merged-usr distros — each real dir is scanned once.
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("sentinel-rc-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("alias")).unwrap();
        let mut p = std::fs::metadata(base.join("real")).unwrap().permissions();
        p.set_mode(0o777);
        std::fs::set_permissions(base.join("real"), p).unwrap();

        let findings = world_writable_findings("a1", &[base.join("real"), base.join("alias")]);
        assert_eq!(findings.len(), 1, "alias path must be skipped");
        std::fs::remove_dir_all(&base).ok();
    }
}
