//! Debian Security Tracker "debsecan" curated feed — M2 matching source.
//!
//! This module replaces the raw security-tracker JSON as the matching engine
//! for `sentinel cves`. The raw tracker lists every CVE ever filed against a
//! source package with its per-suite status; matching it naively over-reports
//! (ancient `open`/`unimportant` entries, packages already fixed by a backport)
//! and under-reports (Source:-field indirection, empty fix conditions,
//! `undetermined` entries). The debsecan feed is the security team's own
//! curated, per-suite view: it is pre-filtered, it encodes real fix semantics
//! (`unstable_version` condition + backport `other_versions` exclusion list),
//! and it lets a binary package be matched through its source package.
//!
//! Feed layout (https://security-tracker.debian.org/tracker/debsecan/release/1/<suite>,
//! zlib-compressed on the wire):
//!   line 1            "VERSION 1"
//!   section 1         vulnerability names:  "name,flags,description"   (split on ',', max 3)
//!   <blank line>
//!   section 2         package entries:      "package,vnum,flags,unstable_version,other_versions"
//!   <blank line>
//!   section 3         source -> binary map: "source,binary1 binary2 ..."  (not needed for matching)
//!
//! Matching is a faithful port of debsecan 0.4.20.1's `rate_system` +
//! `Vulnerability.is_vulnerable` (see the reference comments inline). Version
//! comparison uses our own [`crate::dpkgver`] engine (differential-fuzzed
//! against real dpkg), which debsecan itself approximates via
//! `apt_pkg.version_compare`.
//!
//! Determinism rule (PLAN.md criterion #2): a malformed or empty installed
//! version is skipped and counted, never guessed.

use std::cmp::Ordering;
use std::io::Read;

use anyhow::{bail, Result};
use flate2::read::ZlibDecoder;
use rusqlite::{params, Connection, Statement};

use crate::advisory::{CveHit, MatchReport};
use crate::dpkgver;

// ---------------------------------------------------------------------------
// Feed parsing
// ---------------------------------------------------------------------------

/// One parsed entry from feed section 2 (a vulnerability keyed by a package).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebsecanVuln {
    /// Feed key: the source package name for a source entry ('S'), the binary
    /// package name for a binary entry ('B').
    pub pkg: String,
    /// CVE / TEMP id, resolved from `vuln_names[vnum]`.
    pub cve: String,
    /// `flags[0] == 'B'`.
    pub is_binary: bool,
    /// "low" / "medium" / "high" / "" (from `flags[1]`).
    pub urgency: String,
    /// "remote" / "local" / "unknown" (from `flags[2]`).
    pub remote: String,
    /// `flags[3] == 'F'`.
    pub fix_available: bool,
    /// Fix version in unstable, "" when unknown, or the literal "undetermined".
    pub unstable_version: String,
    /// Backport versions in which the package is *not* affected (equality list).
    pub other_versions: Vec<String>,
    /// Description from `vuln_names[vnum]`.
    pub description: String,
}

/// A fully parsed curated feed.
#[derive(Debug, Default)]
pub struct DebsecanFeed {
    pub vulns: Vec<DebsecanVuln>,
}

/// Parse a curated debsecan feed from raw bytes. Accepts either the
/// zlib-compressed wire format or an already-decompressed file.
pub fn parse_debsecan_feed(bytes: &[u8]) -> Result<DebsecanFeed> {
    let text = read_feed_text(bytes)?;
    parse_debsecan_text(&text)
}

/// If the bytes look zlib-compressed, decompress them; otherwise treat the
/// input as plain text. Verified by requiring the result to start with
/// "VERSION" so a mis-detected blob never silently parses as an empty feed.
fn read_feed_text(bytes: &[u8]) -> Result<String> {
    if bytes.len() >= 2 && bytes[0] == 0x78 {
        let mut dec = ZlibDecoder::new(bytes);
        let mut s = String::new();
        if dec.read_to_string(&mut s).is_ok() && s.starts_with("VERSION") {
            return Ok(s);
        }
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Parse the decompressed feed text into a [`DebsecanFeed`].
pub fn parse_debsecan_text(text: &str) -> Result<DebsecanFeed> {
    let mut lines = text.lines();
    let header = lines.next().unwrap_or("");
    if header.trim() != "VERSION 1" {
        bail!(
            "debsecan feed: expected 'VERSION 1' header, got {:?}",
            header
        );
    }

    // Split the remainder into sections on blank lines. Consecutive or leading
    // blank lines are ignored so the parser tolerates both "VERSION 1\n\n..."
    // and "VERSION 1\n..." layouts.
    let mut sections: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                sections.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        sections.push(cur);
    }
    if sections.len() < 3 {
        bail!(
            "debsecan feed: expected 3 sections (names, packages, sources), found {}",
            sections.len()
        );
    }

    // Section 1: vulnerability names, "name,flags,description".
    let vuln_names: Vec<(String, String)> = sections[0]
        .iter()
        .map(|line| {
            let mut it = line.splitn(3, ',');
            let name = it.next().unwrap_or("").to_string();
            let _flags = it.next(); // discarded, always empty in practice
            let desc = it.next().unwrap_or("").to_string();
            (name, desc)
        })
        .collect();

    // Section 2: package entries.
    let mut vulns = Vec::new();
    for line in &sections[1] {
        let mut it = line.splitn(5, ',');
        let pkg = it.next().unwrap_or("").to_string();
        let vnum_str = it.next().unwrap_or("").trim();
        let flags = it.next().unwrap_or("");
        let unstable_version = it.next().unwrap_or("").to_string();
        let other_raw = it.next().unwrap_or("");

        let vnum: usize = match vnum_str.parse() {
            Ok(v) => v,
            Err(_) => continue, // malformed vnum, skip
        };
        let (cve, description) = match vuln_names.get(vnum) {
            Some((n, d)) => (n.clone(), d.clone()),
            None => continue, // index out of range, skip
        };

        let f = flags.as_bytes();
        let is_binary = f.first() == Some(&b'B');
        let urgency = match f.get(1) {
            Some(b'L') => "low",
            Some(b'M') => "medium",
            Some(b'H') => "high",
            _ => "",
        };
        let remote = match f.get(2) {
            Some(b'R') => "remote",
            Some(b'?') => "unknown",
            _ => "local",
        };
        let fix_available = f.get(3) == Some(&b'F');

        let other_versions = other_raw
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        vulns.push(DebsecanVuln {
            pkg,
            cve,
            is_binary,
            urgency: urgency.to_string(),
            remote: remote.to_string(),
            fix_available,
            unstable_version,
            other_versions,
            description,
        });
    }

    // Section 3 (source -> binary map) is only needed for debsecan's optional
    // --no-obsolete filtering; we do not implement that, so it is skipped.
    Ok(DebsecanFeed { vulns })
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// Full-replace store for one suite: delete the suite's existing rows, then
/// insert every parsed vulnerability. Returns the number of rows stored.
pub fn store_debsecan(conn: &mut Connection, suite: &str, feed: &DebsecanFeed) -> Result<usize> {
    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM debsecan_vulns WHERE suite = ?1",
        params![suite],
    )?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO debsecan_vulns
             (suite, pkg, cve, is_binary, urgency, remote, fix_available,
              unstable_version, other_versions, description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for v in &feed.vulns {
            stmt.execute(params![
                suite,
                v.pkg,
                v.cve,
                v.is_binary as i64,
                v.urgency,
                v.remote,
                v.fix_available as i64,
                v.unstable_version,
                v.other_versions.join(" "),
                v.description,
            ])?;
        }
    }
    tx.commit()?;
    Ok(feed.vulns.len())
}

/// Suites present in the debsecan_vulns table (feeds actually loaded).
pub fn stored_suites(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT DISTINCT suite FROM debsecan_vulns ORDER BY suite")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Rows currently stored for one suite — the last-good size, used by the
/// refresh shrink check.
pub fn stored_count(conn: &Connection, suite: &str) -> Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM debsecan_vulns WHERE suite = ?1",
        params![suite],
        |r| r.get(0),
    )?;
    Ok(n as usize)
}

// ---------------------------------------------------------------------------
// Installed-package parsing (dpkg status, with Source field)
// ---------------------------------------------------------------------------

/// One installed package with debsecan's resolved source view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPkg {
    pub name: String,
    pub version: String,
    /// Resolved source name: the `Source:` field's package, else the package
    /// name itself.
    pub source: String,
    /// Resolved source version: the `Source: name (version)` version, else the
    /// package's own version.
    pub source_version: String,
    /// True when the stanza carried a `Source:` field (diagnostic only).
    pub has_source_field: bool,
}

/// Parse a raw `/var/lib/dpkg/status` into installed packages, resolving the
/// source package the same way debsecan's `rate_system` does. Only stanzas
/// whose `Status` contains the token `installed` are returned.
pub fn parse_dpkg_status_source(text: &str) -> Vec<InstalledPkg> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;
    let mut installed = false;

    for line in text.lines() {
        if line.is_empty() {
            push_stanza(&name, &version, &source, installed, &mut out);
            name = None;
            version = None;
            source = None;
            installed = false;
            continue;
        }
        if let Some(v) = line.strip_prefix("Package: ") {
            name = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Version: ") {
            version = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Source: ") {
            source = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Status: ") {
            installed = v.split(' ').any(|t| t == "installed");
        }
    }
    // Final stanza (file may not end with a blank line).
    push_stanza(&name, &version, &source, installed, &mut out);
    out
}

/// Push one completed stanza if it is installed and has a name + version.
fn push_stanza(
    name: &Option<String>,
    version: &Option<String>,
    source: &Option<String>,
    installed: bool,
    out: &mut Vec<InstalledPkg>,
) {
    if !installed {
        return;
    }
    if let (Some(n), Some(v)) = (name, version) {
        let (src, src_ver, has_src) = resolve_source(source.as_deref(), &n, &v);
        out.push(InstalledPkg {
            name: n.clone(),
            version: v.clone(),
            source: src,
            source_version: src_ver,
            has_source_field: has_src,
        });
    }
}

/// Resolve `Source: name` / `Source: name (version)` into (source, version).
/// Falls back to the package name + version when no Source field is present.
fn resolve_source(source_field: Option<&str>, name: &str, version: &str) -> (String, String, bool) {
    let sf = match source_field {
        Some(s) if !s.is_empty() => s,
        _ => return (name.to_string(), version.to_string(), false),
    };
    // debsecan's grammar: ^([a-zA-Z0-9.+-]+)(?:\s+\((\S+)\))?$
    if let Some(idx) = sf.find(" (") {
        let sname = &sf[..idx];
        let rest = &sf[idx + 2..];
        let sver = rest.strip_suffix(')').unwrap_or(rest);
        if !sname.is_empty() && !sver.is_empty() {
            return (sname.to_string(), sver.to_string(), true);
        }
    }
    (sf.to_string(), version.to_string(), true)
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

/// A vulnerability row as loaded for matching.
struct VulnRow {
    pkg: String,
    cve: String,
    is_binary: bool,
    urgency: String,
    unstable_version: String,
    other_versions: Vec<String>,
}

fn query_pkg_vulns(stmt: &mut Statement<'_>, suite: &str, pkg: &str) -> Result<Vec<VulnRow>> {
    let rows = stmt.query_map(params![suite, pkg], |r| {
        let other_raw: String = r.get(6)?;
        Ok(VulnRow {
            pkg: r.get(0)?,
            cve: r.get(1)?,
            is_binary: r.get::<_, i64>(2)? != 0,
            urgency: r.get(3)?,
            unstable_version: r.get(5)?,
            other_versions: other_raw
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// debsecan's `Vulnerability.is_vulnerable`, ported faithfully.
///
/// * Binary entry (`B`) matching the binary name: vulnerable when the fix
///   version condition holds (`installed < unstable_version`), or always when
///   no condition is given.
/// * Source entry (`S`) matching the resolved source name: vulnerable when
///   `source_version < unstable_version` AND `source_version` is not in the
///   backport exclusion list; with no condition, vulnerable unless the source
///   version is in the exclusion list.
/// * The two branches are mutually exclusive (debsecan uses `elif`).
fn is_vulnerable(v: &VulnRow, pkg: &InstalledPkg) -> bool {
    let cond = if v.unstable_version.is_empty() {
        None
    } else {
        Some(v.unstable_version.as_str())
    };
    let excluded = |ver: &str| v.other_versions.iter().any(|ov| dpkg_vercmp_eq(ver, ov));

    if v.is_binary && pkg.name == v.pkg {
        match cond {
            Some(fix) => dpkg_vercmp_lt(&pkg.version, fix),
            None => true,
        }
    } else if pkg.source == v.pkg {
        match cond {
            Some(fix) => dpkg_vercmp_lt(&pkg.source_version, fix) && !excluded(&pkg.source_version),
            None => !excluded(&pkg.source_version),
        }
    } else {
        false
    }
}

fn dpkg_vercmp_lt(a: &str, b: &str) -> bool {
    dpkgver::dpkg_vercmp(a, b) == Ordering::Less
}

fn dpkg_vercmp_eq(a: &str, b: &str) -> bool {
    dpkgver::dpkg_vercmp(a, b) == Ordering::Equal
}

/// Map a feed entry to a human-readable status for the API/UI.
fn derive_status(v: &VulnRow) -> &'static str {
    if v.unstable_version.is_empty() {
        "open"
    } else if v.unstable_version == "undetermined" {
        "undetermined"
    } else {
        "fixed"
    }
}

fn urgency_rank(u: &str) -> u8 {
    match u {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        "" => 4,
        _ => 3,
    }
}

/// Match installed packages against the loaded debsecan feed for the given
/// suites. Mirrors debsecan's `rate_system`: for each installed package the
/// source package is looked up first, falling back to the binary package name;
/// each matching vulnerability is tested with [`is_vulnerable`].
pub fn match_debsecan(
    conn: &Connection,
    packages: &[InstalledPkg],
    suites: &[&str],
) -> Result<MatchReport> {
    let mut report = MatchReport::default();
    let mut stmt = conn.prepare(
        "SELECT pkg, cve, is_binary, urgency, fix_available, unstable_version, other_versions
         FROM debsecan_vulns WHERE suite = ?1 AND pkg = ?2",
    )?;

    for pkg in packages {
        report.packages_checked += 1;

        // Criterion #2: never guess a malformed/empty version.
        if pkg.version.is_empty() || !dpkgver::is_valid_version(&pkg.version) {
            report.malformed_versions += 1;
            continue;
        }
        if pkg.source_version.is_empty() || !dpkgver::is_valid_version(&pkg.source_version) {
            report.malformed_versions += 1;
            continue;
        }
        if !pkg.has_source_field {
            report.packages_without_source += 1;
        }

        for suite in suites {
            let mut rows = query_pkg_vulns(&mut stmt, suite, &pkg.source)?;
            if rows.is_empty() && pkg.source != pkg.name {
                rows = query_pkg_vulns(&mut stmt, suite, &pkg.name)?;
            }
            for v in &rows {
                if is_vulnerable(v, pkg) {
                    report.hits.push(CveHit {
                        cve: v.cve.clone(),
                        source_pkg: pkg.source.clone(),
                        binary_pkg: pkg.name.clone(),
                        installed: pkg.version.clone(),
                        fixed_version: v.unstable_version.clone(),
                        status: derive_status(v).to_string(),
                        urgency: v.urgency.clone(),
                        nvd_score: None,
                        nvd_severity: None,
                        kev: false,
                    });
                }
            }
        }
    }

    crate::nvd::enrich_hits(conn, &mut report.hits);
    report.hits.sort_by(|a, b| {
        urgency_rank(&a.urgency)
            .cmp(&urgency_rank(&b.urgency))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    Ok(report)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const FEED: &str = concat!(
        "VERSION 1\n",
        "\n",
        "CVE-2026-0001,,Vuln with a fix version\n",
        "CVE-2026-0002,,Vuln with backport exclusions\n",
        "CVE-2026-0003,,Vuln with no fix\n",
        "\n",
        "testpkg,0,S   ,2.0,\n",
        "testpkg,1,S  F,1.5,1.0 1.4\n",
        "testpkg,2,SM  ,,\n",
        "\n",
        "testpkg,testpkg\n",
    );

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE debsecan_vulns (
                suite TEXT NOT NULL, pkg TEXT NOT NULL, cve TEXT NOT NULL,
                is_binary INTEGER NOT NULL DEFAULT 0, urgency TEXT NOT NULL DEFAULT '',
                remote TEXT NOT NULL DEFAULT '', fix_available INTEGER NOT NULL DEFAULT 0,
                unstable_version TEXT NOT NULL DEFAULT '', other_versions TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '', PRIMARY KEY (suite, pkg, cve));",
        )
        .unwrap();
        conn
    }

    /// Store the test feed into a fresh in-memory DB and return it.
    fn db_with_feed() -> Connection {
        let mut conn = mem_db();
        let feed = parse_debsecan_text(FEED).unwrap();
        store_debsecan(&mut conn, "trixie", &feed).unwrap();
        conn
    }

    fn pkg(name: &str, version: &str) -> InstalledPkg {
        InstalledPkg {
            name: name.to_string(),
            version: version.to_string(),
            source: name.to_string(),
            source_version: version.to_string(),
            has_source_field: false,
        }
    }

    #[test]
    fn parses_feed_sections() {
        let feed = parse_debsecan_text(FEED).unwrap();
        assert_eq!(feed.vulns.len(), 3);

        let v0 = &feed.vulns[0];
        assert_eq!(v0.pkg, "testpkg");
        assert_eq!(v0.cve, "CVE-2026-0001");
        assert!(!v0.is_binary);
        assert_eq!(v0.unstable_version, "2.0");
        assert!(v0.other_versions.is_empty());
        assert_eq!(v0.description, "Vuln with a fix version");

        let v1 = &feed.vulns[1];
        assert_eq!(v1.cve, "CVE-2026-0002");
        assert_eq!(
            v1.other_versions,
            vec!["1.0".to_string(), "1.4".to_string()]
        );
        assert!(v1.fix_available);

        let v2 = &feed.vulns[2];
        assert_eq!(v2.cve, "CVE-2026-0003");
        assert_eq!(v2.urgency, "medium");
        assert_eq!(v2.remote, "local");
        assert!(!v2.fix_available);
        assert!(v2.unstable_version.is_empty());
    }

    #[test]
    fn rejects_bad_header() {
        assert!(parse_debsecan_text("NOT VERSION 1\n\na\nb\nc\n").is_err());
    }

    #[test]
    fn matching_source_branch() {
        let conn = db_with_feed();
        // Collect matched CVE ids, sorted, so the assertion is about WHICH
        // vulnerabilities match, not the urgency-based display order.
        let cves_of = |version: &str| -> Vec<String> {
            let mut c: Vec<String> = match_debsecan(&conn, &[pkg("testpkg", version)], &["trixie"])
                .unwrap()
                .hits
                .iter()
                .map(|h| h.cve.clone())
                .collect();
            c.sort();
            c
        };

        // 1.2 < 2.0 -> CVE-0001; 1.2 < 1.5 and 1.2 not excluded -> CVE-0002;
        // no fix version -> always vulnerable -> CVE-0003.
        assert_eq!(
            cves_of("1.2"),
            vec!["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
        );

        // 1.0 is in CVE-0002's exclusion list -> CVE-0002 suppressed.
        assert_eq!(cves_of("1.0"), vec!["CVE-2026-0001", "CVE-2026-0003"]);

        // 2.0 is neither < 2.0 nor < 1.5 -> only the no-fix CVE-0003 remains.
        assert_eq!(cves_of("2.0"), vec!["CVE-2026-0003"]);
    }

    #[test]
    fn matching_falls_back_to_pkg_name() {
        // debsecan looks up vulns[pkg_source] first, then falls back to
        // vulns[pkg_name]. Because is_vulnerable compares sp.name (the SOURCE)
        // against the entry's package, a fallback hit can only come from a
        // BINARY entry (whose branch matches bp.name == package). Source
        // entries never match through the name fallback.
        let text = concat!(
            "VERSION 1\n\nCVE-2026-0010,,Binary via fallback\n\n",
            "mybin,0,B   ,3.0,\n\n",
            "mybin,mybin\n",
        );
        let mut conn = mem_db();
        let feed = parse_debsecan_text(text).unwrap();
        store_debsecan(&mut conn, "trixie", &feed).unwrap();

        // Binary package "mybin" whose Source resolves to "other" (not in feed).
        let p = InstalledPkg {
            name: "mybin".to_string(),
            version: "1.0".to_string(),
            source: "other".to_string(),
            source_version: "1.0".to_string(),
            has_source_field: true,
        };
        let r = match_debsecan(&conn, &[p], &["trixie"]).unwrap();
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].cve, "CVE-2026-0010");
    }

    #[test]
    fn malformed_versions_are_skipped_not_guessed() {
        let conn = db_with_feed();

        // Empty version is skipped and counted (criterion #2).
        let r = match_debsecan(&conn, &[pkg("testpkg", "")], &["trixie"]).unwrap();
        assert_eq!(r.hits.len(), 0);
        assert_eq!(r.malformed_versions, 1);
        assert_eq!(r.packages_checked, 1);
    }

    #[test]
    fn undetermined_fix_version_matches() {
        let text = concat!(
            "VERSION 1\n\nCVE-2026-0009,,Undetermined fix\n\n",
            "pam,0,S   ,undetermined,\n\npam,pam\n",
        );
        let mut conn = mem_db();
        let feed = parse_debsecan_text(text).unwrap();
        store_debsecan(&mut conn, "trixie", &feed).unwrap();
        // "1.7.0-5" < "undetermined" (digit < letter) -> vulnerable.
        let r = match_debsecan(&conn, &[pkg("pam", "1.7.0-5")], &["trixie"]).unwrap();
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].status, "undetermined");
    }

    #[test]
    fn dpkg_status_parses_source_field() {
        let status = "Package: grub-common\nStatus: install ok installed\nVersion: 2.12-9+pmx4\nSource: grub2\n\n\
                      Package: vncterm\nStatus: install ok installed\nVersion: 1.9.2\n\n\
                      Package: rtmp\nStatus: install ok installed\nVersion: 1\nSource: rtmpdump (2.4+20151223.gitfa8646d.1-2)\n\n\
                      Package: deconfig\nStatus: install deinstall ok config-files\nVersion: 9\n";
        let pkgs = parse_dpkg_status_source(status);
        assert_eq!(pkgs.len(), 3); // deconfig is not "installed"

        let grub = pkgs.iter().find(|p| p.name == "grub-common").unwrap();
        assert_eq!(grub.source, "grub2");
        assert_eq!(grub.source_version, "2.12-9+pmx4"); // falls back to package version
        assert!(grub.has_source_field);

        let vnc = pkgs.iter().find(|p| p.name == "vncterm").unwrap();
        assert_eq!(vnc.source, "vncterm"); // no Source field -> name
        assert_eq!(vnc.source_version, "1.9.2");
        assert!(!vnc.has_source_field);

        let rtmp = pkgs.iter().find(|p| p.name == "rtmp").unwrap();
        assert_eq!(rtmp.source, "rtmpdump");
        assert_eq!(rtmp.source_version, "2.4+20151223.gitfa8646d.1-2");
    }

    #[test]
    fn zlib_roundtrip() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(FEED.as_bytes()).unwrap();
        let compressed = enc.finish().unwrap();
        assert_eq!(compressed[0], 0x78);
        let feed = parse_debsecan_feed(&compressed).unwrap();
        assert_eq!(feed.vulns.len(), 3);
    }

    #[test]
    fn store_is_idempotent_full_replace() {
        let mut conn = mem_db();
        let feed = parse_debsecan_text(FEED).unwrap();
        store_debsecan(&mut conn, "trixie", &feed).unwrap();
        store_debsecan(&mut conn, "trixie", &feed).unwrap(); // re-run must not duplicate
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM debsecan_vulns WHERE suite='trixie'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 3);
    }
}
