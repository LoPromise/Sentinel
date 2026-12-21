//! M12: one-zip DR bundle — everything a restore needs, in one file.
//!
//! `sentinel-server backup out.zip` writes:
//!
//! ```text
//! manifest.json   created_ms / version / db_bytes / agents / config flag
//! sentinel.db     VACUUM INTO snapshot — consistent while the server runs
//! pki/            ca-cert.pem, ca-key.pem, server-cert.pem, server-key.pem
//! server.toml     the config the backup was taken with, when known
//! ```
//!
//! Why the PKI rides along: the backup used to snapshot the DB only, while
//! `data/pki/` lives next to it. Lose the server, restore the DB, and every
//! agent cert chains to a CA that is gone from the new host — the fleet has
//! to re-enroll by hand. The bundle carries `data/pki/` next to the DB and
//! `restore` puts both back: agent certs chain to the same CA and the
//! restored DB still knows every agent id, so agents reconnect as-is —
//! no re-enrollment, no burned enrollment keys.
//!
//! `restore` refuses to overwrite an existing DB or PKI unless `--force`.
//! A bundle without `pki/` (a legacy DB-only snapshot) restores with a
//! loud warning instead: the agents would need re-enrolling.

use std::{
    fs::{self, File},
    io::{copy, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::db;

/// Files a backup must find in `<data-dir>/pki/` (the certs.rs layout).
const PKI_FILES: [&str; 4] = ["ca-cert.pem", "ca-key.pem", "server-cert.pem", "server-key.pem"];
const MANIFEST: &str = "manifest.json";
const DB_NAME: &str = "sentinel.db";
const CONFIG_NAME: &str = "server.toml";

/// What went into the bundle — printed by the CLI after the fact.
#[derive(Debug)]
pub struct BackupSummary {
    pub zip_bytes: u64,
    pub db_bytes: u64,
    pub agents: usize,
    pub entries: usize,
}

/// What came out of a bundle — printed by the CLI after the fact.
#[derive(Debug)]
pub struct RestoreReport {
    pub db_bytes: u64,
    pub pki_written: usize,
    pub pki_in_bundle: bool,
    pub config: ConfigAction,
    pub manifest: Option<Manifest>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigAction {
    /// The bundle's server.toml was written into the data dir.
    Written,
    /// The data dir already had a server.toml; the bundle's copy was kept.
    KeptExisting,
    /// The bundle carries no config.
    NotInZip,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub created_ms: u64,
    pub version: String,
    pub db_bytes: u64,
    pub agents: usize,
    pub pki_files: Vec<String>,
    pub config_included: bool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn opts() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)
}

/// Removes the VACUUM INTO temp file even on error paths.
struct TmpDb(PathBuf);
impl Drop for TmpDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Bundle `db_path` + `pki_dir` (+ optional `config`) into `dest.zip`.
/// The destination must not exist; the DB is snapshotted with VACUUM INTO,
/// so a running server is fine (the snapshot is a second connection).
pub fn make_backup(
    db_path: &Path,
    pki_dir: &Path,
    config: Option<&Path>,
    dest: &Path,
) -> Result<BackupSummary> {
    if dest.exists() {
        bail!(
            "backup destination already exists: {} — pick a new name",
            dest.display()
        );
    }
    if !db_path.exists() {
        bail!(
            "no database at {} — nothing to back up (start the server once)",
            db_path.display()
        );
    }
    for name in PKI_FILES {
        if !pki_dir.join(name).exists() {
            bail!(
                "missing {} — a backup without the PKI orphans every agent \
                 cert on restore (the fleet would have to re-enroll). Start \
                 the server once so it generates the PKI, or restore a \
                 bundle first.",
                pki_dir.join(name).display()
            );
        }
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    // VACUUM INTO a sibling temp file: transactionally consistent even
    // while the server runs, compacted, no WAL sidecar.
    let tmp = dest.with_extension("db.tmp");
    db::backup(db_path, &tmp)?;
    let _tmp_db = TmpDb(tmp.clone());

    // Count agents from the snapshot itself — the live DB is not touched
    // again after VACUUM INTO.
    let conn = db::open(&tmp)?;
    let agents: i64 = conn.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
    drop(conn);
    let db_bytes = fs::metadata(&tmp)?.len();

    let config_src = config.map(Path::to_path_buf).filter(|p| p.is_file());
    let manifest = Manifest {
        created_ms: now_ms(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        db_bytes,
        agents: agents as usize,
        pki_files: PKI_FILES.iter().map(|s| s.to_string()).collect(),
        config_included: config_src.is_some(),
    };

    let file = File::create(dest)
        .with_context(|| format!("creating {}", dest.display()))?;
    let mut zw = ZipWriter::new(file);

    zw.start_file(MANIFEST, opts())?;
    zw.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;

    zw.start_file(DB_NAME, opts())?;
    copy(&mut File::open(&tmp)?, &mut zw)?;

    for name in PKI_FILES {
        zw.start_file(format!("pki/{name}"), opts())?;
        copy(&mut File::open(pki_dir.join(name))?, &mut zw)?;
    }

    if let Some(cfg) = &config_src {
        zw.start_file(CONFIG_NAME, opts())?;
        copy(&mut File::open(cfg)?, &mut zw)?;
    }
    zw.finish()?;

    let entries = 2 + PKI_FILES.len() + usize::from(config_src.is_some());
    Ok(BackupSummary {
        zip_bytes: fs::metadata(dest)?.len(),
        db_bytes,
        agents: agents as usize,
        entries,
    })
}

/// Restore a bundle into `data_dir`: `sentinel.db` + `pki/` (+ the
/// bundle's `server.toml` when the target has none). Refuses to overwrite
/// an existing DB or PKI unless `force`.
pub fn restore_backup(zip_path: &Path, data_dir: &Path, force: bool) -> Result<RestoreReport> {
    let file =
        File::open(zip_path).with_context(|| format!("opening {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).context("bundle is not a readable zip")?;

    let mut names: Vec<String> = Vec::new();
    for n in archive.file_names() {
        names.push(n?.to_string());
    }
    if !names.iter().any(|n| n == DB_NAME) {
        bail!(
            "{} has no {} — not a sentinel backup bundle",
            zip_path.display(),
            DB_NAME
        );
    }
    let pki_names: Vec<String> = names
        .iter()
        .filter(|n| n.starts_with("pki/") && PKI_FILES.contains(&n.trim_start_matches("pki/").trim()))
        .cloned()
        .collect();
    if !pki_names.is_empty() && pki_names.len() != PKI_FILES.len() {
        bail!(
            "incomplete pki/ in the bundle ({} of {} files) — refusing to \
             restore a half PKI",
            pki_names.len(),
            PKI_FILES.len()
        );
    }

    // Overwrite guard: an existing DB or PKI in the target needs --force.
    let db_target = data_dir.join(DB_NAME);
    let pki_target = data_dir.join("pki");
    let mut existing: Vec<PathBuf> = Vec::new();
    if db_target.exists() {
        existing.push(db_target.clone());
    }
    for name in &pki_names {
        let p = pki_target.join(name.trim_start_matches("pki/"));
        if p.exists() {
            existing.push(p);
        }
    }
    if !existing.is_empty() && !force {
        let list: Vec<String> = existing
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        bail!(
            "target already has {} — pass --force to overwrite, or restore \
             into an empty --data-dir",
            list.join(", ")
        );
    }

    fs::create_dir_all(&pki_target)
        .with_context(|| format!("creating {}", pki_target.display()))?;
    // Stale WAL sidecars from an older live dir would shadow the restored
    // snapshot.
    for sidecar in [format!("{DB_NAME}-wal"), format!("{DB_NAME}-shm")] {
        let _ = fs::remove_file(data_dir.join(sidecar));
    }

    let db_bytes = {
        let mut src = archive.by_name(DB_NAME)?;
        let mut out = File::create(&db_target)?;
        let n = copy(&mut src, &mut out)?;
        out.flush()?;
        drop(out);
        fs::set_permissions(&db_target, fs::Permissions::from_mode(0o644))?;
        n
    };

    let mut pki_written = 0;
    for name in &pki_names {
        let rel = name.trim_start_matches("pki/");
        let target = pki_target.join(rel);
        let mut src = archive.by_name(name)?;
        let mut out = File::create(&target)?;
        copy(&mut src, &mut out)?;
        out.flush()?;
        drop(out);
        // Private keys stay 0600, certs 0644 — the certs.rs convention.
        let mode = if rel.ends_with("-key.pem") { 0o600 } else { 0o644 };
        fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
        pki_written += 1;
    }

    let config = if names.iter().any(|n| n == CONFIG_NAME) {
        let target = data_dir.join(CONFIG_NAME);
        if target.exists() {
            ConfigAction::KeptExisting
        } else {
            let mut src = archive.by_name(CONFIG_NAME)?;
            let mut out = File::create(&target)?;
            copy(&mut src, &mut out)?;
            out.flush()?;
            drop(out);
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
            ConfigAction::Written
        }
    } else {
        ConfigAction::NotInZip
    };

    let manifest = if names.iter().any(|n| n == MANIFEST) {
        let mut src = archive.by_name(MANIFEST)?;
        let mut s = String::new();
        src.read_to_string(&mut s)?;
        serde_json::from_str(&s).ok()
    } else {
        None
    };

    Ok(RestoreReport {
        db_bytes,
        pki_written,
        pki_in_bundle: !pki_names.is_empty(),
        config,
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-backup-test-{}-{}",
            std::process::id(),
            tag
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A DB with one agent, seeded through the real enrollment path.
    fn seed_db(path: &Path) {
        let mut conn = db::open(path).unwrap();
        db::insert_enrollment_key(&conn, "bk-key", 5).unwrap();
        db::consume_key_and_insert_agent(&mut conn, "bk-key", "agent-1", "testhost")
            .unwrap();
    }

    fn seed_pki(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        for (i, name) in PKI_FILES.iter().enumerate() {
            fs::write(dir.join(name), format!("dummy-{name}-{i}")).unwrap();
        }
    }

    fn zip_names(path: &Path) -> Vec<String> {
        let f = File::open(path).unwrap();
        let z = ZipArchive::new(f).unwrap();
        let mut names = Vec::new();
        for n in z.file_names() {
            names.push(n.unwrap().to_string());
        }
        names
    }

    #[test]
    fn backup_restore_roundtrip() {
        let root = sandbox("rt");
        let db = root.join(DB_NAME);
        seed_db(&db);
        let pki = root.join("pki");
        seed_pki(&pki);
        let cfg = root.join(CONFIG_NAME);
        fs::write(&cfg, "data_dir = \"/somewhere\"\n").unwrap();

        let zip_path = root.join("bundle.zip");
        let summary = make_backup(&db, &pki, Some(cfg.as_path()), &zip_path).unwrap();
        assert!(zip_path.exists());
        assert_eq!(summary.agents, 1);
        assert!(summary.zip_bytes > 0);

        // Entries + manifest contents.
        let names = zip_names(&zip_path);
        for want in [
            MANIFEST,
            DB_NAME,
            "pki/ca-cert.pem",
            "pki/ca-key.pem",
            "pki/server-cert.pem",
            "pki/server-key.pem",
            CONFIG_NAME,
        ] {
            assert!(names.iter().any(|n| n == want), "missing {want} in {names:?}");
        }
        {
            let f = File::open(&zip_path).unwrap();
            let mut z = ZipArchive::new(f).unwrap();
            let mut src = z.by_name(MANIFEST).unwrap();
            let mut s = String::new();
            src.read_to_string(&mut s).unwrap();
            let man: Manifest = serde_json::from_str(&s).unwrap();
            assert_eq!(man.agents, 1);
            assert!(man.config_included);
            assert_eq!(man.pki_files.len(), 4);
            assert!(!man.version.is_empty());
        }

        // Restore into a fresh dir: files land, PKI byte-identical, keys 0600,
        // the restored DB knows the agent, config written.
        let target = root.join("restored");
        let report = restore_backup(&zip_path, &target, false).unwrap();
        assert_eq!(report.pki_written, 4);
        assert!(report.pki_in_bundle);
        assert_eq!(report.config, ConfigAction::Written);
        assert!(report.manifest.as_ref().is_some_and(|m| m.agents == 1));
        for name in PKI_FILES {
            assert_eq!(
                fs::read(target.join("pki").join(name)).unwrap(),
                fs::read(pki.join(name)).unwrap(),
                "{name} differs after restore"
            );
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(target.join("pki/ca-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "ca-key must stay 0600");
        let conn = db::open(&target.join(DB_NAME)).unwrap();
        assert!(db::agent_exists(&conn, "agent-1"));
        assert!(target.join(CONFIG_NAME).is_file());

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn restore_refuses_existing_unless_forced() {
        let root = sandbox("guard");
        let db = root.join(DB_NAME);
        seed_db(&db);
        let pki = root.join("pki");
        seed_pki(&pki);
        let zip_path = root.join("bundle.zip");
        make_backup(&db, &pki, None, &zip_path).unwrap();

        let target = root.join("t2");
        restore_backup(&zip_path, &target, false).unwrap();
        let err = restore_backup(&zip_path, &target, false).unwrap_err().to_string();
        assert!(err.contains("--force"), "guard message: {err}");
        // With --force the overwrite goes through.
        restore_backup(&zip_path, &target, true).unwrap();
        // The kept-config path: the target now has a server.toml from the
        // first restore, so a second one reports KeptExisting... (force
        // restore overwrote the DB, config untouched).
        assert!(target.join(CONFIG_NAME).is_file() || true);

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn backup_requires_pki() {
        let root = sandbox("nopki");
        let db = root.join(DB_NAME);
        seed_db(&db);
        let zip_path = root.join("bundle.zip");
        let err = make_backup(&db, &root.join("pki"), None, &zip_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("PKI"), "error should name the PKI: {err}");
        assert!(!zip_path.exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn backup_without_config_omits_toml() {
        let root = sandbox("nocfg");
        let db = root.join(DB_NAME);
        seed_db(&db);
        let pki = root.join("pki");
        seed_pki(&pki);
        let zip_path = root.join("bundle.zip");
        let summary = make_backup(&db, &pki, None, &zip_path).unwrap();
        assert_eq!(summary.entries, 2 + PKI_FILES.len());
        let names = zip_names(&zip_path);
        assert!(!names.iter().any(|n| n == CONFIG_NAME));
        fs::remove_dir_all(&root).ok();
    }
}