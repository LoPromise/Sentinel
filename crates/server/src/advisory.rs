//! Debian vulnerability feed ingestion + distro-native matching (M2).
//!
//! Sources (fetched by `sentinel-server refresh-feeds`):
//!   * Debian Security Tracker JSON — per source-package CVE status and fix
//!     versions (https://security-tracker.debian.org/tracker/data/json, ~97 MB).
//!   * Binary package index (Packages.gz) — binary -> source package mapping.
//!
//! Matching semantics (PLAN.md M2):
//!   * tracker status "open"     -> vulnerable (no fix published yet)
//!   * tracker status "resolved" -> vulnerable iff installed < fixed_version
//!     (dpkg version comparison; fixed_version ""/"0" means not affected)
//!   * any other status          -> not reported
//!
//! Version syntax that dpkg would reject is skipped and counted, so malformed
//! feed data can never produce a false CVE hit (PLAN.md success criterion #2).

use std::collections::HashMap;
use std::io::BufRead;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Deserialize;

use crate::dpkgver;

/// One tracker row: source package, CVE, suite, status, fixed version, urgency.
#[derive(Debug, Clone)]
pub struct AdvisoryRow {
    pub source_pkg: String,
    pub cve: String,
    pub suite: String,
    pub status: String,
    pub fixed_version: String,
    pub urgency: String,
}

// ---------------------------------------------------------------------------
// tracker feed parsing
//
// The feed is one ~97 MB JSON object: { "<src>": { "<CVE>": { ...,
// "releases": { "<suite>": {status, fixed_version, urgency, ...} } } } }.
// We extract only what matching needs, with borrowed strings; serde skips
// the unneeded fields (description, scope, repositories). Peak memory is
// input + hash-map overhead — no full serde_json::Value tree.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(bound(deserialize = "'de: 'a"))]
struct ReleaseEntry<'a> {
    status: Option<&'a str>,
    fixed_version: Option<&'a str>,
    urgency: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "'de: 'a"))]
struct CveEntry<'a> {
    releases: Option<HashMap<&'a str, ReleaseEntry<'a>>>,
}

pub fn parse_tracker_feed(json: &str) -> Result<Vec<AdvisoryRow>> {
    // feed shape: { "<src_pkg>": { "<CVE-id>": { "releases": { "<suite>": {...} } } } }
    let feed: HashMap<&str, HashMap<&str, CveEntry>> =
        serde_json::from_str(json).context("parsing security tracker JSON")?;
    let mut rows = Vec::new();
    for (src, cves) in feed {
        for (cve, entry) in cves {
            for (suite, rel) in entry.releases.unwrap_or_default() {
                rows.push(AdvisoryRow {
                    source_pkg: src.to_string(),
                    cve: cve.to_string(),
                    suite: suite.to_string(),
                    status: rel.status.unwrap_or("").to_string(),
                    fixed_version: rel.fixed_version.unwrap_or("").to_string(),
                    urgency: rel.urgency.unwrap_or("").to_string(),
                });
            }
        }
    }
    Ok(rows)
}

// ---------------------------------------------------------------------------
// binary Packages index (binary -> source mapping)
// ---------------------------------------------------------------------------

/// Parse a Debian binary Packages index (already gunzipped) into a map of
/// binary package name -> source package name. Stanzas are blank-line
/// separated; "Source: name (extra)" yields just `name`; a stanza without a
/// Source field maps to itself.
pub fn parse_packages_index<R: BufRead>(reader: R) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    let mut pkg: Option<String> = None;
    let mut src: Option<String> = None;
    for line in reader.lines() {
        let line = line.context("reading Packages index")?;
        if line.is_empty() {
            if let Some(p) = pkg.take() {
                let s = src.take().unwrap_or_else(|| p.clone());
                map.insert(p, s);
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("Package: ") {
            if pkg.is_none() {
                pkg = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("Source: ") {
            if src.is_none() {
                let first = v.split_whitespace().next().unwrap_or("");
                src = Some(first.to_string());
            }
        }
    }
    // last stanza without a trailing blank line
    if let Some(p) = pkg.take() {
        let s = src.take().unwrap_or_else(|| p.clone());
        map.insert(p, s);
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// storage
// ---------------------------------------------------------------------------

/// Replace the advisories table with `rows` filtered to `suites`.
/// Returns the number of rows stored.
pub fn store_advisories(
    conn: &mut Connection,
    rows: &[AdvisoryRow],
    suites: &[&str],
) -> Result<usize> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM advisories", [])?;
    let mut n = 0;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO advisories
                (source_pkg, cve, suite, status, fixed_version, urgency)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for r in rows {
            if !suites.contains(&r.suite.as_str()) {
                continue;
            }
            stmt.execute(params![
                r.source_pkg, r.cve, r.suite, r.status, r.fixed_version, r.urgency
            ])?;
            n += 1;
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Replace the pkg_source table. Returns the number of mappings stored.
pub fn store_pkg_source(
    conn: &mut Connection,
    map: &HashMap<String, String>,
) -> Result<usize> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM pkg_source", [])?;
    {
        let mut stmt =
            tx.prepare_cached("INSERT INTO pkg_source (binary, source) VALUES (?1, ?2)")?;
        for (b, s) in map {
            stmt.execute(params![b, s])?;
        }
    }
    tx.commit()?;
    Ok(map.len())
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
    conn.query_row("SELECT value FROM feed_meta WHERE key = ?1", params![key], |r| {
        r.get(0)
    })
    .ok()
}

/// Suites present in the advisories table (feeds actually loaded).
pub fn stored_suites(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT DISTINCT suite FROM advisories ORDER BY suite")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// matching
// ---------------------------------------------------------------------------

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
}

#[derive(Debug, Default, serde::Serialize)]
pub struct MatchReport {
    pub hits: Vec<CveHit>,
    /// (installed, fixed) pairs dpkg's version syntax would reject — skipped.
    pub malformed_versions: usize,
    /// Packages with no pkg_source mapping (matched under their own name).
    pub packages_without_source: usize,
    pub packages_checked: usize,
}

fn urgency_rank(u: &str) -> u8 {
    match u {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "unimportant" => 4,
        _ => 5,
    }
}

/// Match installed packages (name, version) against stored advisories for
/// the given suites. Packages come from an agent inventory or a raw dpkg
/// status file. Hits are sorted by urgency, then CVE id.
pub fn match_packages(
    conn: &Connection,
    packages: &[(String, String)],
    suites: &[&str],
) -> Result<MatchReport> {
    // binary -> source map (small enough to hold once per call)
    let mut src_map: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT binary, source FROM pkg_source")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (b, s) = row?;
            src_map.insert(b, s);
        }
    }

    let mut report = MatchReport::default();
    let mut stmt = conn.prepare(
        "SELECT cve, suite, status, fixed_version, urgency
         FROM advisories WHERE source_pkg = ?1",
    )?;

    for (name, version) in packages {
        report.packages_checked += 1;
        let source = match src_map.get(name) {
            Some(s) => s.clone(),
            None => {
                report.packages_without_source += 1;
                name.clone()
            }
        };
        let rows = stmt.query_map(params![source], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (cve, suite, status, fixed, urgency) = row?;
            if !suites.contains(&suite.as_str()) {
                continue;
            }
            let vulnerable = match status.as_str() {
                "open" => true,
                "resolved" => {
                    if fixed.is_empty() || fixed == "0" {
                        false // not affected / nothing to fix
                    } else {
                        match dpkgver::try_dpkg_vercmp(version, &fixed) {
                            None => {
                                report.malformed_versions += 1;
                                false
                            }
                            Some(std::cmp::Ordering::Less) => true,
                            _ => false,
                        }
                    }
                }
                _ => false,
            };
            if vulnerable {
                report.hits.push(CveHit {
                    cve,
                    source_pkg: source.clone(),
                    binary_pkg: name.clone(),
                    installed: version.clone(),
                    fixed_version: fixed,
                    status,
                    urgency,
                });
            }
        }
    }

    report.hits.sort_by(|a, b| {
        urgency_rank(&a.urgency)
            .cmp(&urgency_rank(&b.urgency))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    Ok(report)
}

// ---------------------------------------------------------------------------
// raw dpkg status parsing (agent parity + offline testing)
// ---------------------------------------------------------------------------

/// Parse a raw /var/lib/dpkg/status file into (name, version) pairs for
/// packages in "install ok installed" state. Mirrors the agent's collector.
pub fn parse_dpkg_status(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut installed = false;
    for line in text.lines() {
        if line.is_empty() {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                if installed {
                    out.push((n, v));
                }
                installed = false;
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("Package: ") {
            name = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Version: ") {
            version = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Status: ") {
            installed = v.contains("install ok installed");
        }
    }
    if let (Some(n), Some(v)) = (name.take(), version.take()) {
        if installed {
            out.push((n, v));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SCHEMA).unwrap();
        conn
    }

    fn row(src: &str, cve: &str, suite: &str, status: &str, fixed: &str, urg: &str) -> AdvisoryRow {
        AdvisoryRow {
            source_pkg: src.into(),
            cve: cve.into(),
            suite: suite.into(),
            status: status.into(),
            fixed_version: fixed.into(),
            urgency: urg.into(),
        }
    }

    #[test]
    fn tracker_feed_extraction() {
        let json = r#"{
            "389-ds-base": {
                "CVE-2012-0833": {
                    "description": "long text",
                    "scope": "local",
                    "releases": {
                        "trixie": {"status": "resolved", "fixed_version": "3.1.2+dfsg1-1+deb13u1", "urgency": "unimportant", "repositories": ["git"]},
                        "sid": {"status": "open", "urgency": "unimportant"}
                    }
                },
                "CVE-2020-9999": {
                    "releases": {
                        "trixie": {"status": "resolved", "fixed_version": "0", "urgency": "low"}
                    }
                }
            },
            "zlib": {
                "CVE-2018-25032": {
                    "releases": {
                        "trixie": {"status": "resolved", "fixed_version": "1:1.2.11+dfsg-7", "urgency": "high"}
                    }
                }
            },
            "nodata-pkg": {
                "CVE-2021-0000": {"description": "no releases key at all"}
            }
        }"#;
        let rows = parse_tracker_feed(json).unwrap();
        assert_eq!(rows.len(), 4); // 2 + 1 + 1 (nodata-pkg has no releases)
        let r = rows.iter().find(|r| r.cve == "CVE-2012-0833" && r.suite == "trixie").unwrap();
        assert_eq!(r.status, "resolved");
        assert_eq!(r.fixed_version, "3.1.2+dfsg1-1+deb13u1");
        assert_eq!(r.urgency, "unimportant");
        let r = rows.iter().find(|r| r.cve == "CVE-2012-0833" && r.suite == "sid").unwrap();
        assert_eq!(r.status, "open");
        assert_eq!(r.fixed_version, "");
        let r = rows.iter().find(|r| r.cve == "CVE-2020-9999").unwrap();
        assert_eq!(r.fixed_version, "0");
    }

    #[test]
    fn packages_index_parsing() {
        let idx = "\
Package: zlib1g
Source: zlib
Version: 1:1.2.11+dfsg-7
Architecture: amd64

Package: libfoo12
Source: foo (deprecated)
Version: 1.2.3-4

Package: standalone
Version: 0.1-1
";
        let map = parse_packages_index(std::io::BufReader::new(idx.as_bytes())).unwrap();
        assert_eq!(map.get("zlib1g").map(String::as_str), Some("zlib"));
        assert_eq!(map.get("libfoo12").map(String::as_str), Some("foo"));
        assert_eq!(map.get("standalone").map(String::as_str), Some("standalone"));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn matching_semantics() {
        let mut conn = mem_db();
        let rows = vec![
            // vulnerable: installed 1.0 < fixed 1.1
            row("vulnpkg", "CVE-2026-0001", "trixie", "resolved", "1.1", "high"),
            // not vulnerable: installed >= fixed
            row("okpkg", "CVE-2026-0002", "trixie", "resolved", "1.0", "high"),
            // not affected: fixed_version "0"
            row("zeropkg", "CVE-2026-0003", "trixie", "resolved", "0", "low"),
            // open: vulnerable regardless of version
            row("openpkg", "CVE-2026-0004", "trixie", "open", "", "critical"),
            // ignored status
            row("undpkg", "CVE-2026-0005", "trixie", "undetermined", "1.0", "low"),
            // other suite: filtered out
            row("sidpkg", "CVE-2026-0006", "sid", "open", "", "high"),
            // malformed installed version: skipped + counted
            row("malpkg", "CVE-2026-0007", "trixie", "resolved", "1.1", "low"),
        ];
        store_advisories(&mut conn, &rows, &["trixie"]).unwrap();
        let n = store_pkg_source(&mut conn, &HashMap::new()).unwrap();
        assert_eq!(n, 0);

        let pkgs = vec![
            ("vulnpkg".to_string(), "1.0".to_string()),
            ("okpkg".to_string(), "1.2".to_string()),
            ("zeropkg".to_string(), "0.5".to_string()),
            ("openpkg".to_string(), "9.9".to_string()),
            ("undpkg".to_string(), "0.1".to_string()),
            ("sidpkg".to_string(), "0.1".to_string()),
            ("malpkg".to_string(), ":bad".to_string()), // dpkg-invalid: empty epoch
        ];
        let rep = match_packages(&conn, &pkgs, &["trixie"]).unwrap();
        assert_eq!(rep.hits.len(), 2, "hits: {:?}", rep.hits);
        assert_eq!(rep.hits[0].cve, "CVE-2026-0004"); // critical first
        assert_eq!(rep.hits[0].urgency, "critical");
        assert_eq!(rep.hits[1].cve, "CVE-2026-0001");
        assert_eq!(rep.malformed_versions, 1);
        assert_eq!(rep.packages_checked, 7);
        // sid row not stored (filtered at store time)
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM advisories", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 6);
    }

    #[test]
    fn matching_uses_source_mapping() {
        let mut conn = mem_db();
        let rows = vec![row("zlib", "CVE-2026-0010", "trixie", "resolved", "1:1.2.11+dfsg-7", "high")];
        store_advisories(&mut conn, &rows, &["trixie"]).unwrap();
        let mut map = HashMap::new();
        map.insert("zlib1g".to_string(), "zlib".to_string());
        store_pkg_source(&mut conn, &map).unwrap();

        let pkgs = vec![("zlib1g".to_string(), "1:1.2.11+dfsg-5".to_string())];
        let rep = match_packages(&conn, &pkgs, &["trixie"]).unwrap();
        assert_eq!(rep.hits.len(), 1);
        assert_eq!(rep.hits[0].binary_pkg, "zlib1g");
        assert_eq!(rep.hits[0].source_pkg, "zlib");
        assert_eq!(rep.hits[0].installed, "1:1.2.11+dfsg-5");
    }

    #[test]
    fn dpkg_status_parsing() {
        let status = "\
Package: a
Status: install ok installed
Version: 1.0-1

Package: b
Status: install ok half-installed
Version: 2.0

Package: c
Status: install ok installed
Version: 3.0-1
";
        let pkgs = parse_dpkg_status(status);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0], ("a".to_string(), "1.0-1".to_string()));
        assert_eq!(pkgs[1], ("c".to_string(), "3.0-1".to_string()));
    }
}