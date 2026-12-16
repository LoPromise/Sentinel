//! Malware scan upload (M3).
//!
//! FIM flags changed files; this module streams them to the server over the
//! agent channel (`ScanRequest` -> `ScanChunk`* -> `ScanComplete`) so the
//! server can run YARA/IOC checks and answer with a `ScanVerdict`.
//!
//! Files are read in fixed-size chunks, so agent memory stays flat no
//! matter how large the flagged file is. Chunk size is chosen so the
//! base64-encoded JSON line stays well under the server's 1 MiB cap.

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use sentinel_common::{now_ms, AgentMsg};

/// Raw bytes per chunk (~350 KiB base64; server line cap is 1 MiB).
const CHUNK: usize = 256 * 1024;
/// Server-side upload cap; bigger files are skipped, not truncated.
const MAX_SCAN: u64 = 64 * 1024 * 1024;

/// Consume FIM-flagged paths and stream each file to the server.
///
/// Runs inside the session's JoinSet, so it is aborted on session shutdown.
pub async fn upload_loop(write_tx: mpsc::Sender<AgentMsg>, mut rx: mpsc::Receiver<String>) {
    let mut counter: u64 = 0;
    while let Some(path) = rx.recv().await {
        counter += 1;
        let scan_id = format!("scan-{}-{}", now_ms(), counter);
        if let Err(e) = upload_one(&write_tx, &scan_id, &path).await {
            tracing::warn!(scan_id = %scan_id, path = %path, "scan upload failed: {e:#}");
        }
    }
}

async fn upload_one(tx: &mpsc::Sender<AgentMsg>, scan_id: &str, path: &str) -> Result<()> {
    let meta = tokio::fs::metadata(path).await?;
    // Regular files only: the FIM watcher can queue directories (pmxcfs lock
    // entries under /etc/pve), which open fine but read as EISDIR.
    if !meta.is_file() {
        return Ok(());
    }
    let size = meta.len();
    if size > MAX_SCAN {
        tracing::debug!(path = %path, size, "file too large to scan, skipping");
        return Ok(());
    }

    let mut file = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; CHUNK];
    let mut head = 0;
    while head < CHUNK {
        match file.read(&mut buf[head..]).await? {
            0 => break,
            n => head += n,
        }
    }

    // Declare what was actually read: stat lies on FUSE mounts (pmxcfs reports
    // size 0 for files with content) and the server verifies declared ==
    // received. A short first read is the exact total; larger files fall back
    // to the stat hint.
    let declared = if head < CHUNK { head as u64 } else { size };

    tx.send(AgentMsg::ScanRequest {
        scan_id: scan_id.to_string(),
        path: path.to_string(),
        size: declared,
    })
    .await?;

    let mut seq: u32 = 0;
    let mut filled = head;
    loop {
        if filled > 0 {
            tx.send(AgentMsg::ScanChunk {
                scan_id: scan_id.to_string(),
                seq,
                data: B64.encode(&buf[..filled]),
            })
            .await?;
            seq += 1;
        }
        if filled < CHUNK {
            break; // short read = EOF
        }
        filled = 0;
        while filled < CHUNK {
            match file.read(&mut buf[filled..]).await? {
                0 => break,
                n => filled += n,
            }
        }
    }

    tx.send(AgentMsg::ScanComplete {
        scan_id: scan_id.to_string(),
    })
    .await?;
    tracing::debug!(scan_id = %scan_id, path = %path, size, "scan upload sent");
    Ok(())
}
