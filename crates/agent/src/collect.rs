//! M0 collectors: system inventory snapshot + log file tailing.
use std::path::Path;

use anyhow::Result;
use sentinel_common::Event;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tokio::sync::mpsc;
use tracing::debug;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Cheap system inventory: /etc/os-release, kernel, memory, cpu count,
/// plus optional packages / ports / processes sections (M1).
pub fn inventory_snapshot(cfg: &crate::config::AgentConfig) -> Value {
    let mut m = serde_json::Map::new();
    if let Ok(s) = std::fs::read_to_string("/etc/os-release") {
        for line in s.lines() {
            if let Some((k, v)) = line.split_once('=') {
                m.insert(
                    k.to_lowercase(),
                    Value::String(v.trim_matches('"').to_string()),
                );
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        m.insert("kernel".into(), Value::String(s.trim().to_string()));
    }
    if let Ok(s) = std::fs::read_to_string("/proc/meminfo") {
        if let Some(kb) = s
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|r| r.trim().split_whitespace().next())
        {
            if let Ok(v) = kb.parse::<u64>() {
                m.insert("mem_total_kb".into(), Value::from(v));
            }
        }
    }
    if let Ok(n) = std::thread::available_parallelism() {
        m.insert("cpu_count".into(), Value::from(n.get() as u64));
    }
    if cfg.collect_packages {
        m.insert("packages".into(), packages_snapshot());
    }
    if cfg.collect_ports {
        m.insert("ports".into(), ports_snapshot());
    }
    if cfg.collect_processes {
        m.insert("processes".into(), processes_snapshot());
    }
    Value::Object(m)
}

const MAX_PACKAGES: usize = 20_000;
const MAX_PORTS: usize = 5_000;
const MAX_PROCESSES: usize = 4_096;

/// Installed packages: pacman (/var/lib/pacman/local/*/desc) and dpkg
/// (/var/lib/dpkg/status). rpmdb parsing lands with the M2 vuln feed.
pub fn packages_snapshot() -> Value {
    let mut out: Vec<Value> = Vec::new();
    let mut manager = "unknown";
    // pacman
    if let Ok(entries) = std::fs::read_dir("/var/lib/pacman/local") {
        manager = "pacman";
        for e in entries.flatten() {
            if out.len() >= MAX_PACKAGES {
                break;
            }
            let desc = e.path().join("desc");
            let Ok(s) = std::fs::read_to_string(&desc) else {
                continue;
            };
            let mut name = None;
            let mut version = None;
            let mut lines = s.lines();
            while let Some(l) = lines.next() {
                match l {
                    "%NAME%" => name = lines.next().map(str::to_string),
                    "%VERSION%" => version = lines.next().map(str::to_string),
                    _ => {}
                }
            }
            if let (Some(n), Some(v)) = (name, version) {
                out.push(json!({ "name": n, "version": v }));
            }
        }
    }
    // dpkg
    if out.is_empty() {
        if let Ok(s) = std::fs::read_to_string("/var/lib/dpkg/status") {
            manager = "dpkg";
            let mut name = None;
            let mut version = None;
            let mut source = None;
            let mut installed = false;
            for line in s.lines() {
                if line.is_empty() {
                    let src = source.take();
                    if let (Some(n), Some(v)) = (name.take(), version.take()) {
                        if installed && out.len() < MAX_PACKAGES {
                            push_dpkg_pkg(&mut out, n, v, src);
                        }
                    }
                    installed = false;
                    continue;
                }
                if let Some(v) = line.strip_prefix("Package: ") {
                    name = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Version: ") {
                    version = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Source: ") {
                    // debsecan matches on the source package; the field is
                    // either "name" or "name (version)"
                    source = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Status: ") {
                    installed = v.contains("install ok installed");
                }
            }
            if let (Some(n), Some(v)) = (name, version) {
                if installed && out.len() < MAX_PACKAGES {
                    push_dpkg_pkg(&mut out, n, v, source);
                }
            }
        }
    }
    json!({ "manager": manager, "count": out.len(), "packages": out })
}

/// Emit one installed-package entry. `source` is the raw dpkg `Source:`
/// field value; absent means the binary maps to itself (debsecan's
/// rate_system fallback). "name (version)" splits into source + source
/// version, which is what the server's debsecan matcher consumes.
fn push_dpkg_pkg(out: &mut Vec<Value>, name: String, version: String, source: Option<String>) {
    match source {
        Some(s) => {
            if let Some((sname, sver)) = s.split_once(" (") {
                out.push(json!({
                    "name": name,
                    "version": version,
                    "source": sname,
                    "source_version": sver.strip_suffix(')').unwrap_or(sver),
                }));
            } else {
                out.push(json!({ "name": name, "version": version, "source": s }));
            }
        }
        None => out.push(json!({ "name": name, "version": version })),
    }
}

/// TCP sockets from /proc/net/tcp{,6}: LISTEN + ESTABLISHED, with best-effort
/// pid/process attribution via /proc/<pid>/fd socket inodes.
pub fn ports_snapshot() -> Value {
    let mut inode_to_pid: std::collections::HashMap<u64, (u32, String)> =
        std::collections::HashMap::new();
    if let Ok(pids) = std::fs::read_dir("/proc") {
        for e in pids.flatten() {
            let pid: u32 = match e.file_name().to_string_lossy().parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
                continue;
            };
            let comm = std::fs::read_to_string(e.path().join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            for fd in fds.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let t = target.to_string_lossy().to_string();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Some(inode) = rest.strip_suffix(']').and_then(|s| s.parse::<u64>().ok())
                    {
                        inode_to_pid.insert(inode, (pid, comm.clone()));
                    }
                }
            }
        }
    }

    let mut out: Vec<Value> = Vec::new();
    for (proto, path) in [("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6")] {
        let Ok(s) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in s.lines().skip(1) {
            if out.len() >= MAX_PORTS {
                break;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let state = match f[3] {
                "0A" => "LISTEN",
                "01" => "ESTABLISHED",
                _ => continue,
            };
            let local = f[1];
            let Some((ip_hex, port_hex)) = local.split_once(':') else {
                continue;
            };
            let port = u32::from_str_radix(port_hex, 16).unwrap_or(0);
            let ip = if proto == "tcp" {
                decode_ipv4_le(ip_hex)
            } else {
                format!("::{ip_hex}")
            };
            let inode: u64 = f[9].parse().unwrap_or(0);
            let (pid, process) = inode_to_pid
                .get(&inode)
                .map(|(p, c)| (Value::from(*p), Value::String(c.clone())))
                .unwrap_or((Value::Null, Value::Null));
            out.push(json!({
                "proto": proto, "local_ip": ip, "local_port": port,
                "state": state, "pid": pid, "process": process,
            }));
        }
    }
    json!({ "count": out.len(), "sockets": out })
}

/// /proc/net/tcp stores IPv4 as little-endian hex words.
fn decode_ipv4_le(hex: &str) -> String {
    let Ok(v) = u32::from_str_radix(hex, 16) else {
        return "?".into();
    };
    format!(
        "{}.{}.{}.{}",
        v & 0xff,
        (v >> 8) & 0xff,
        (v >> 16) & 0xff,
        (v >> 24) & 0xff
    )
}

/// Process list from /proc: pid, comm, ppid, state, uid, cmdline.
pub fn processes_snapshot() -> Value {
    let mut out: Vec<Value> = Vec::new();
    let Ok(pids) = std::fs::read_dir("/proc") else {
        return json!({ "count": 0, "processes": out });
    };
    for e in pids.flatten() {
        if out.len() >= MAX_PROCESSES {
            break;
        }
        let pid: u32 = match e.file_name().to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let stat = match std::fs::read_to_string(e.path().join("stat")) {
            Ok(s) => s,
            Err(_) => continue, // process vanished
        };
        // stat format: pid (comm) state ppid ...
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let Some(open) = stat.find('(') else {
            continue;
        };
        let comm = stat[open + 1..close].to_string();
        let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        if rest.len() < 5 {
            continue;
        }
        let state = rest[0];
        let ppid: u32 = rest[1].parse().unwrap_or(0);
        // uid lives in /proc/<pid>/status, not stat: "Uid:\treal effective ..."
        let uid: u32 = std::fs::read_to_string(e.path().join("status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|r| r.split_whitespace().next())
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(0);
        let cmdline = std::fs::read(e.path().join("cmdline"))
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .replace('\0', " ")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        out.push(json!({
            "pid": pid, "comm": comm, "ppid": ppid, "state": state,
            "uid": uid, "cmdline": cmdline,
        }));
    }
    json!({ "count": out.len(), "processes": out })
}

/// Resident set size of this process in KB (Linux /proc/self/statm).
pub fn current_rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4) // 4 KiB pages on x86_64/arm64 Linux
}

/// Spawn one polling tailer per path. Tails start at EOF; truncation/rotation
/// (size shrink or reappear) resets to the beginning of the new file.
pub fn spawn_log_tailers(
    agent_id: String,
    paths: Vec<String>,
    poll_ms: u64,
    tx: mpsc::Sender<Event>,
) {
    let poll = std::time::Duration::from_millis(poll_ms.max(100));
    for p in paths {
        let tx = tx.clone();
        let agent_id = agent_id.clone();
        tokio::spawn(async move {
            let path = std::path::PathBuf::from(&p);
            let mut pos: u64 = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let mut last_size = pos;
            let mut partial = String::new();
            loop {
                tokio::time::sleep(poll).await;
                let size = match tokio::fs::metadata(&path).await {
                    Ok(m) => m.len(),
                    Err(_) => {
                        // File gone: reset and wait for it to reappear.
                        pos = 0;
                        partial.clear();
                        last_size = 0;
                        continue;
                    }
                };
                if size < last_size {
                    // Truncated or rotated.
                    pos = 0;
                    partial.clear();
                }
                if size > pos {
                    match read_from(&path, pos, &mut partial, &tx, &agent_id).await {
                        Ok(new_pos) => pos = new_pos,
                        Err(e) => debug!("tail {p}: {e}"),
                    }
                }
                last_size = size;
            }
        });
    }
    // Drop our sender copy so the batcher sees channel close when all
    // tailers are gone (not strictly needed; shutdown aborts tasks anyway).
}

async fn read_from(
    path: &Path,
    start: u64,
    partial: &mut String,
    tx: &mpsc::Sender<Event>,
    agent_id: &str,
) -> Result<u64> {
    let mut f = tokio::fs::File::open(path).await?;
    f.seek(SeekFrom::Start(start)).await?;
    let mut pos = start;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        partial.push_str(&String::from_utf8_lossy(&chunk[..n]));
        while let Some(nl) = partial.find('\n') {
            let line: String = partial.drain(..=nl).collect();
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                continue;
            }
            let ev = Event {
                agent_id: agent_id.to_string(),
                kind: "log".to_string(),
                ts_ms: now_ms(),
                payload: json!({ "path": path.display().to_string(), "line": line }),
            };
            if tx.send(ev).await.is_err() {
                return Ok(pos); // receiver gone
            }
        }
    }
    Ok(pos)
}
