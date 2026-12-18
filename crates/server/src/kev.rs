//! CISA KEV — the Known Exploited Vulnerabilities catalog.
//!
//! Third feed alongside debsecan (what IS vulnerable) and NVD (CVSS score):
//! KEV says which CVEs are actually *exploited in the wild*. Match hits get
//! a `kev` flag (see advisory::CveHit) and the dashboard badges them.
//!
//! The catalog is one small JSON document (~1.5k entries, a few MB), so it
//! rides the regular refresh timer with no special casing.
//!
//! Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

use std::collections::HashSet;
use std::io::Read;

use anyhow::{Context, Result};
use rusqlite::Connection;
use serde::Deserialize;

/// One catalog entry (the fields we keep; the rest of the KEV schema is
/// ignored — serde just skips unknown keys).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    // KEV spells it "cveID" (serde's camelCase would want "cveId").
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(default)]
    pub vendor_project: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub vulnerability_name: String,
    /// "2024-12-11" (date only)
    #[serde(default)]
    pub date_added: String,
    #[serde(default)]
    pub short_description: String,
    /// "Known" | "Unknown"
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevFeed {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Default)]
pub struct KevParseResult {
    pub entries: Vec<KevEntry>,
    /// Entries with no/empty cveID — skipped, never stored.
    pub rejected: usize,
}

/// Parse the KEV catalog JSON (whole document in memory — it's a few MB).
pub fn parse_kev_feed(r: impl Read) -> Result<KevParseResult> {
    let feed: KevFeed = serde_json::from_reader(r).context("parsing CISA KEV catalog")?;
    let mut out = KevParseResult::default();
    for e in feed.vulnerabilities {
        if e.cve_id.trim().is_empty() {
            out.rejected += 1;
            continue;
        }
        out.entries.push(e);
    }
    Ok(out)
}

/// Full replace: the catalog is authoritative and small (~1.5k rows). A
/// 0-entry parse is a truncated download or an error page — the caller
/// decides (keep the stored last-good), same contract as debsecan/NVD.
pub fn store_kev(conn: &mut Connection, entries: &[KevEntry]) -> Result<usize> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM kev_cve", [])?;
    for e in entries {
        tx.execute(
            "INSERT OR REPLACE INTO kev_cve
             (cve_id, vendor, product, name, added_ms, ransomware, description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                e.cve_id.trim(),
                e.vendor_project,
                e.product,
                e.vulnerability_name,
                date_only_ms(&e.date_added),
                u8::from(
                    e.known_ransomware_campaign_use
                        .eq_ignore_ascii_case("known")
                ),
                e.short_description.chars().take(500).collect::<String>(),
            ],
        )?;
    }
    tx.commit()?;
    Ok(entries.len())
}

/// All KEV-catalogued CVE ids (for the API/UI join). Empty set when the
/// table is missing or empty — hits then simply never carry the flag.
pub fn kev_ids(conn: &Connection) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Ok(mut stmt) = conn.prepare("SELECT cve_id FROM kev_cve") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for id in rows.flatten() {
                out.insert(id);
            }
        }
    }
    out
}

/// "2024-12-11" -> epoch ms (UTC midnight). Malformed input yields 0.
fn date_only_ms(s: &str) -> i64 {
    let mut p = s.split('-');
    let (Some(y), Some(m), Some(d)) = (p.next(), p.next(), p.next()) else {
        return 0;
    };
    let (Ok(y), Ok(m), Ok(d)) = (y.parse::<i64>(), m.parse::<i64>(), d.parse::<i64>()) else {
        return 0;
    };
    if y < 1970 || m < 1 || m > 12 || d < 1 || d > 31 {
        return 0;
    }
    crate::nvd::days_from_civil(y, m, d) * 86_400_000
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "title": "Cataloging Known Exploited Vulnerabilities",
      "catalogVersion": "2026.12.17",
      "count": 3,
      "dateReleased": "2026-12-17T00:00:00.000Z",
      "vulnerabilities": [
        {"cveID": "CVE-2024-0001", "vendorProject": "Acme", "product": "Widget",
         "vulnerabilityName": "Acme Widget RCE", "dateAdded": "2024-12-11",
         "shortDescription": "fixture: remote code execution in widget",
         "requiredAction": "Apply updates per vendor instructions.",
         "dueDate": "2024-12-31", "knownRansomwareCampaignUse": "Known", "notes": ""},
        {"cveID": "CVE-2021-31879", "vendorProject": "GNU", "product": "Wget",
         "vulnerabilityName": "Wget info leak", "dateAdded": "2021-08-03",
         "shortDescription": "fixture: wget authorization header leak",
         "requiredAction": "Apply updates", "dueDate": "2021-08-24",
         "knownRansomwareCampaignUse": "Unknown", "notes": ""},
        {"cveID": "", "vendorProject": "Bad", "product": "Row",
         "vulnerabilityName": "no cveID", "dateAdded": "", "shortDescription": "",
         "requiredAction": "", "dueDate": "", "knownRansomwareCampaignUse": "", "notes": ""}
      ]
    }"#;

    #[test]
    fn parses_and_rejects() {
        let res = parse_kev_feed(FIXTURE.as_bytes()).unwrap();
        assert_eq!(res.entries.len(), 2);
        assert_eq!(res.rejected, 1, "empty cveID is rejected, not stored");
        assert_eq!(res.entries[0].cve_id, "CVE-2024-0001");
        assert_eq!(res.entries[1].product, "Wget");
    }

    #[test]
    fn stores_and_lists() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SCHEMA).unwrap();
        let res = parse_kev_feed(FIXTURE.as_bytes()).unwrap();
        let n = store_kev(&mut conn, &res.entries).unwrap();
        assert_eq!(n, 2);
        let ids = kev_ids(&conn);
        assert!(ids.contains("CVE-2024-0001"));
        assert!(ids.contains("CVE-2021-31879"));
        assert_eq!(ids.len(), 2);
        // ransomware flag + date parse landed
        let (rw, added): (i64, i64) = conn
            .query_row(
                "SELECT ransomware, added_ms FROM kev_cve WHERE cve_id = 'CVE-2024-0001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rw, 1);
        assert!(added > 1_733_000_000_000, "2024-12-11 in epoch ms: {added}");
        // re-store replaces (no duplicates)
        store_kev(&mut conn, &res.entries).unwrap();
        assert_eq!(kev_ids(&conn).len(), 2);
    }

    #[test]
    fn date_only_edge_cases() {
        assert_eq!(date_only_ms("2024-12-11"), 1_733_875_200_000);
        assert_eq!(date_only_ms(""), 0);
        assert_eq!(date_only_ms("garbage"), 0);
        assert_eq!(date_only_ms("2024-13-99"), 0, "range check via civil days");
    }

    #[test]
    fn empty_table_yields_empty_set() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SCHEMA).unwrap();
        assert!(kev_ids(&conn).is_empty());
    }
}
