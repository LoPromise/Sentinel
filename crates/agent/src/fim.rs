//! File-integrity monitoring (M1).
//!
//! Two layers:
//! 1. Real-time: inotify via the `notify` crate on configured directories
//!    (recursive), debounced per path, forwarded as `fim` events.
//! 2. Optional periodic scan (`fim_scan_secs`): blake3 hashes of every file
//!    are diffed against a local JSON snapshot, reporting added/changed/
//!    removed. The first scan only writes the baseline (no event flood).

use std::collections::HashMap;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use notify::{EventKind, Watcher};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use sentinel_common::Event;

const DEBOUNCE: Duration = Duration::from_millis(300);
const MAX_HASH_SIZE: u64 = 64 * 1024 * 1024; // skip bigger files
const STATE_FILE: &str = "fim-state.json";

pub fn spawn_fim(
    agent_id: String,
    dirs: Vec<String>,
    excludes: Vec<String>,
    scan_secs: u64,
    tx: mpsc::Sender<Event>,
    scan_tx: mpsc::Sender<String>,
) -> Result<()> {
    // --- real-time watcher -------------------------------------------------
    let (std_tx, std_rx) = std_mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = std_tx.send(res);
    })
    .context("failed to create inotify watcher")?;
    for dir in &dirs {
        watcher
            .watch(std::path::Path::new(dir), notify::RecursiveMode::Recursive)
            .with_context(|| format!("watch {dir}"))?;
    }
    tracing::info!("FIM: watching {} directories", dirs.len());

    // clones for the optional scan task (the originals move into the bridge)
    let tx2 = tx.clone();
    let id2 = agent_id.clone();
    // M3: clone for the watcher thread's scan-upload handoff
    let scan_tx2 = scan_tx.clone();
    // M17: clone for the watcher thread's exclude filter
    let excl_w = excludes.clone();

    // bridge std watcher thread -> tokio channel; the watcher object is moved
    // in here and kept alive for the lifetime of the thread.
    std::thread::spawn(move || {
        let _watcher = watcher;
        let mut seen: HashMap<String, Instant> = HashMap::new();
        for res in std_rx {
            let Ok(ev) = res else { continue };
            let action = match ev.kind {
                EventKind::Create(_) => "created",
                EventKind::Modify(notify::event::ModifyKind::Data(_)) => "modified",
                EventKind::Modify(_) => "renamed",
                EventKind::Remove(_) => "deleted",
                EventKind::Other | EventKind::Access(_) | EventKind::Any => continue,
            };
            for path in &ev.paths {
                let key = path.to_string_lossy().to_string();
                // M17: skip excluded prefixes (e.g. /etc/pve on PVE nodes)
                if path_excluded(&key, &excl_w) {
                    continue;
                }
                // debounce bursts (editors, log rotation, tar extracts)
                let now = Instant::now();
                if let Some(t) = seen.get(&key) {
                    if now.duration_since(*t) < DEBOUNCE {
                        continue;
                    }
                }
                seen.insert(key.clone(), now);
                if seen.len() > 4096 {
                    seen.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
                }
                // M3: created/modified files are flagged for server-side scanning
                if action == "created" || action == "modified" {
                    if scan_tx2.try_send(key.clone()).is_err() {
                        tracing::warn!("FIM: scan channel full, dropping");
                    }
                }
                let event = Event {
                    agent_id: agent_id.clone(),
                    kind: "fim".to_string(),
                    ts_ms: now_ms(),
                    payload: json!({ "path": key, "action": action }),
                };
                if tx.try_send(event).is_err() {
                    tracing::warn!("FIM: event channel full, dropping");
                }
            }
        }
    });

    // --- optional periodic hash scan --------------------------------------
    if scan_secs > 0 {
        let dirs2 = dirs.clone();
        let excl2 = excludes.clone();
        tokio::spawn(async move {
            let mut baseline: Option<HashMap<String, String>> = None;
            let mut interval = tokio::time::interval(Duration::from_secs(scan_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let dirs3 = dirs2.clone();
                let excl3 = excl2.clone();
                let scan = tokio::task::spawn_blocking(move || scan_dirs(&dirs3, &excl3)).await;
                let current = match scan {
                    Ok(Ok(map)) => map,
                    Ok(Err(e)) => {
                        tracing::warn!("FIM scan failed: {e:#}");
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!("FIM scan task failed: {e}");
                        continue;
                    }
                };
                match baseline.take() {
                    None => {
                        tracing::info!("FIM: baseline written ({} files)", current.len());
                        save_state(&current);
                        baseline = Some(current);
                    }
                    Some(prev) => {
                        let mut added = 0usize;
                        let mut changed = 0usize;
                        let mut removed = 0usize;
                        for (path, hash) in &current {
                            match prev.get(path) {
                                None => {
                                    emit(&tx2, &id2, path, "added", Some(hash));
                                    added += 1;
                                }
                                Some(h) if h != hash => {
                                    emit(&tx2, &id2, path, "modified", Some(hash));
                                    changed += 1;
                                }
                                _ => {}
                            }
                        }
                        for path in prev.keys() {
                            if !current.contains_key(path) {
                                emit(&tx2, &id2, path, "removed", None);
                                removed += 1;
                            }
                        }
                        if added + changed + removed > 0 {
                            tracing::info!("FIM scan: +{added} ~{changed} -{removed}");
                        }
                        save_state(&current);
                        baseline = Some(current);
                    }
                }
            }
        });
    }
    Ok(())
}

fn emit(tx: &mpsc::Sender<Event>, agent_id: &str, path: &str, action: &str, hash: Option<&str>) {
    let event = Event {
        agent_id: agent_id.to_string(),
        kind: "fim".to_string(),
        ts_ms: now_ms(),
        payload: json!({
            "path": path,
            "action": action,
            "hash": hash.unwrap_or(""),
            "scan": true,
        }),
    };
    if tx.try_send(event).is_err() {
        tracing::warn!("FIM: scan event channel full, dropping");
    }
}

/// Walk directories and blake3-hash every file, skipping excluded prefixes.
fn scan_dirs(dirs: &[String], excludes: &[String]) -> Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for dir in dirs {
        let mut stack = vec![std::path::PathBuf::from(dir)];
        while let Some(p) = stack.pop() {
            let rd = match std::fs::read_dir(&p) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let ft = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                let ps = path.to_string_lossy().to_string();
                if path_excluded(&ps, excludes) {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() <= MAX_HASH_SIZE {
                            if let Ok(hash) = hash_file(&path) {
                                out.insert(ps, hash);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// M17 exclude semantics: directory-prefix. "/etc/pve" excludes /etc/pve and
/// everything beneath it; an exact file path excludes just that file. A bare
/// string prefix like "/etc/pveX" does NOT match "/etc/pve" (path boundary).
fn path_excluded(path: &str, excludes: &[String]) -> bool {
    excludes.iter().any(|x| {
        path == x
            || (path.len() > x.len()
                && path.starts_with(x.as_str())
                && path.as_bytes()[x.len()] == b'/')
    })
}

fn hash_file(path: &std::path::Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

fn save_state(map: &HashMap<String, String>) {
    let sorted: std::collections::BTreeMap<&String, &String> = map.iter().collect();
    let v = Value::Object(
        sorted
            .into_iter()
            .map(|(k, v)| (k.clone(), Value::String(v.to_string())))
            .collect(),
    );
    if let Err(e) = std::fs::write(
        STATE_FILE,
        serde_json::to_vec_pretty(&v).unwrap_or_default(),
    ) {
        tracing::warn!("FIM: cannot write {STATE_FILE}: {e}");
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_excluded_prefix_and_exact() {
        let ex = vec!["/etc/pve".to_string()];
        assert!(path_excluded("/etc/pve", &ex));
        assert!(path_excluded("/etc/pve/nodes/x/lrm_status", &ex));
        assert!(!path_excluded("/etc/pvefs", &ex), "path boundary matters");
        assert!(!path_excluded("/etc/hosts", &ex));
        let exact = vec!["/etc/hosts".to_string()];
        assert!(path_excluded("/etc/hosts", &exact));
        assert!(!path_excluded("/etc/hosts.d", &exact));
    }

    #[test]
    fn scan_dirs_honors_excludes() {
        let base = std::env::temp_dir().join(format!("sentinel-fim-ex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("keep")).unwrap();
        std::fs::create_dir_all(base.join("pve/nodes/n1")).unwrap();
        std::fs::write(base.join("keep/a.txt"), b"a").unwrap();
        std::fs::write(base.join("pve/nodes/n1/lrm_status"), b"x").unwrap();

        let dirs = vec![base.to_string_lossy().to_string()];
        let ex = vec![base.join("pve").to_string_lossy().to_string()];
        let map = scan_dirs(&dirs, &ex).unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.keys().next().unwrap().contains("keep/a.txt"));
        std::fs::remove_dir_all(&base).ok();
    }
}
