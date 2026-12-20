//! Shared CVE-matching types + feed metadata (M2).
//!
//! The vulnerability data itself lives in `debsecan` (the curated per-suite
//! security feed that drives matching) and `nvd` (the NVD catalog used for
//! CVSS enrichment). This module keeps the result types shared by both
//! (`CveHit`, `MatchReport`) and the `feed_meta` key/value store that records
//! when each feed was last refreshed.

use anyhow::Result;
use rusqlite::{params, Connection};

/// A vulnerability affecting one installed package.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CveHit {
    pub cve: String,
    pub source_pkg: String,
    pub binary_pkg: String,
    pub installed: String,
    pub fixed_version: String,
    pub status: String,
    pub urgency: String,
    /// NVD CVSS base score (secondary enrichment; None when the CVE is
    /// unknown to the loaded NVD feed or carries no score).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvd_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvd_severity: Option<String>,
    /// CISA KEV: the CVE is catalogued as exploited in the wild (set by
    /// nvd::enrich_hits from the kev_cve table; false when the KEV feed
    /// was never loaded).
    #[serde(default)]
    pub kev: bool,
}

/// Aggregate result of one matching run.
#[derive(Debug, Default, serde::Serialize)]
pub struct MatchReport {
    pub hits: Vec<CveHit>,
    /// (installed, fixed) version pairs dpkg's version syntax would reject —
    /// skipped and counted, never guessed (PLAN.md success criterion #2).
    pub malformed_versions: usize,
    /// Packages whose dpkg stanza carries no `Source:` field (matched under
    /// their own binary name, like debsecan's rate_system fallback).
    pub packages_without_source: usize,
    pub packages_checked: usize,
}

pub fn set_feed_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO feed_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// A hit counts as **active** while the feed carries no fix version for it
/// yet — debsecan status `open` (no fix known) or `undetermined` (fix
/// undetermined). `fixed` means a fix version exists in the feed (the hit is
/// still a real match, but patchable), so active-only views drop those.
pub fn is_active_hit(h: &CveHit) -> bool {
    h.status != "fixed"
}

/// Severity + KEV classification of a hit list, for the daily snapshot and
/// the backfill-vuln-stats CLI. Severity comes from the NVD store (debsecan
/// urgency is sparse — most entries carry none). Returns
/// (critical, high, medium, low, kev).
pub fn sev_kev_counts(conn: &Connection, hits: &[CveHit]) -> (u32, u32, u32, u32, u32) {
    let kev_ids: std::collections::HashSet<String> = conn
        .prepare("SELECT cve_id FROM kev_cve")
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))
                .map(|rows| rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    let mut sev_stmt = conn.prepare("SELECT severity FROM nvd_cve WHERE cve_id = ?1").ok();
    let (mut crit, mut high, mut med, mut low, mut kev) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for h in hits {
        if kev_ids.contains(&h.cve) {
            kev += 1;
        }
        if let Some(stmt) = sev_stmt.as_mut() {
            if let Ok(sev) = stmt.query_row([h.cve.as_str()], |r| r.get::<_, String>(0)) {
                match sev.as_str() {
                    "CRITICAL" => crit += 1,
                    "HIGH" => high += 1,
                    "MEDIUM" => med += 1,
                    "LOW" => low += 1,
                    _ => {}
                }
            }
        }
    }
    (crit, high, med, low, kev)
}

pub fn get_feed_meta(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM feed_meta WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .ok()
}

/// Drop a feed_meta key (e.g. clearing the last feed error after a clean
/// refresh).
pub fn delete_feed_meta(conn: &Connection, key: &str) -> Result<()> {
    conn.execute("DELETE FROM feed_meta WHERE key = ?1", params![key])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(cve: &str, status: &str) -> CveHit {
        CveHit {
            cve: cve.to_string(),
            source_pkg: "p".into(),
            binary_pkg: "p".into(),
            installed: "1.0".into(),
            fixed_version: if status == "fixed" { "2.0".into() } else { "".into() },
            status: status.to_string(),
            urgency: "".into(),
            nvd_score: None,
            nvd_severity: None,
            kev: false,
        }
    }

    #[test]
    fn active_hits_exclude_fixed_only() {
        assert!(!is_active_hit(&hit("CVE-1", "fixed")));
        assert!(is_active_hit(&hit("CVE-2", "open")));
        assert!(is_active_hit(&hit("CVE-3", "undetermined")));
    }

    #[test]
    fn sev_kev_counts_classifies_by_nvd_and_kev() {
        let dir = std::env::temp_dir().join(format!("sentinel-advtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conn = Connection::open(dir.join("t.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE nvd_cve (
                cve_id TEXT PRIMARY KEY, score REAL, severity TEXT NOT NULL DEFAULT '',
                vector TEXT NOT NULL DEFAULT '', published_ms INTEGER NOT NULL DEFAULT 0,
                modified_ms INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '');
             CREATE TABLE kev_cve (
                cve_id TEXT PRIMARY KEY, vendor TEXT NOT NULL DEFAULT '',
                product TEXT NOT NULL DEFAULT '');
             INSERT INTO nvd_cve(cve_id, severity)
               VALUES ('CVE-1','CRITICAL'),('CVE-2','HIGH'),('CVE-3','LOW');
             INSERT INTO kev_cve(cve_id) VALUES ('CVE-2');",
        )
        .unwrap();
        let hits = vec![
            hit("CVE-1", "fixed"),
            hit("CVE-2", "open"),
            hit("CVE-3", "open"),
        ];
        // all hits: 1 crit (CVE-1), 1 high (CVE-2), 1 low (CVE-3), 1 KEV (CVE-2)
        assert_eq!(sev_kev_counts(&conn, &hits), (1, 1, 0, 1, 1));
        // active-only: CVE-1 (fixed) drops out
        let active: Vec<CveHit> = hits
            .iter()
            .filter(|h| is_active_hit(h))
            .cloned()
            .collect();
        assert_eq!(sev_kev_counts(&conn, &active), (0, 1, 0, 1, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
