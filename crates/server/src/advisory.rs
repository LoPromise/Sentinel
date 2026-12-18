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
