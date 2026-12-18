//! NVD CVE feed ingestion (M2, secondary source).
//!
//! The Debian Security Tracker is the primary matcher (exact, distro-native,
//! zero-false-positive by design — PLAN.md §4.4). NVD adds two things:
//!
//!   1. **CVSS enrichment** — score/severity/vector per CVE id, attached to
//!      distro hits so the UI/CLI can show a numeric severity next to the
//!      distro urgency (what Wazuh users expect to see).
//!   2. (deferred) CPE product matching for packages the distro feed does not
//!      cover. Name-only CPE matching is deliberately NOT implemented in v1:
//!      dpkg epoch/tilde/revision syntax does not map to CPE version strings,
//!      and guessing produces exactly the false-positive class §4.4 rules
//!      out. Revisit if a real coverage gap appears.
//!
//! Feed: NVD JSON 2.0 "modified" datafeed — CVEs modified in the trailing
//! window (https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz).
//! Shape: {"vulnerabilities": [{"cve": {id, published, lastModified,
//!   vulnStatus, descriptions[{lang,value}], metrics{cvssMetricV40|V31|V30|V2
//!   [{cvssData{baseScore,baseSeverity,vectorString}, baseSeverity?}]},
//!   configurations[...]}}]}. Rejected entries are skipped. Parsed via
//!   `serde_json::from_reader` (streaming input, no giant in-memory blob).

use std::io::Read;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Deserialize;

/// One normalized NVD CVE row (what gets stored).
#[derive(Debug, Clone)]
pub struct NvdRow {
    pub cve_id: String,
    /// Best available CVSS base score (v4.0 > v3.1 > v3.0 > v2); None when
    /// NVD has no scored metric for the CVE.
    pub score: Option<f64>,
    /// Explicit NVD severity ("CRITICAL"/"HIGH"/...), or derived from the
    /// score band when NVD omits it; empty when there is no score at all.
    pub severity: String,
    pub vector: String,
    pub published_ms: i64,
    pub modified_ms: i64,
    /// English description, truncated to 500 chars.
    pub description: String,
}

/// Result of parsing a feed: stored rows + count of skipped Rejected entries.
#[derive(Debug, Default)]
pub struct NvdParseResult {
    pub rows: Vec<NvdRow>,
    pub rejected: usize,
}

// ---------------------------------------------------------------------------
// feed deserialization (only the fields we need; unknown fields are skipped)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Feed {
    vulnerabilities: Vec<Vuln>,
}

#[derive(Deserialize)]
struct Vuln {
    cve: Cve,
}

#[derive(Deserialize)]
struct Cve {
    id: String,
    #[serde(default, rename = "vulnStatus")]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<Description>,
    #[serde(default)]
    published: String,
    #[serde(default, rename = "lastModified")]
    last_modified: String,
    #[serde(default)]
    metrics: Metrics,
}

#[derive(Deserialize)]
struct Description {
    #[serde(default)]
    lang: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize, Default)]
struct Metrics {
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Deserialize)]
struct Metric {
    #[serde(default, rename = "cvssData")]
    cvss_data: CvssData,
    // cvssMetricV2 entries carry the severity label at the metric level
    // instead of inside cvssData.
    #[serde(default, rename = "baseSeverity")]
    base_severity: Option<String>,
}

#[derive(Deserialize, Default)]
struct CvssData {
    #[serde(default, rename = "baseScore")]
    base_score: Option<f64>,
    #[serde(default, rename = "baseSeverity")]
    base_severity: Option<String>,
    #[serde(default, rename = "vectorString")]
    vector_string: Option<String>,
}

/// Parse an NVD JSON 2.0 feed (gzipped or plain; the caller decompresses).
/// Rejected CVEs are skipped and counted.
pub fn parse_nvd_feed<R: Read>(reader: R) -> Result<NvdParseResult> {
    let feed: Feed = serde_json::from_reader(reader).context("parsing NVD feed JSON")?;
    let mut out = NvdParseResult::default();
    out.rows = Vec::with_capacity(feed.vulnerabilities.len());
    for v in feed.vulnerabilities {
        let cve = v.cve;
        if cve.vuln_status == "Rejected" {
            out.rejected += 1;
            continue;
        }
        // Best metric wins: v4.0 > v3.1 > v3.0 > v2, first group carrying a
        // base score.
        let mut score = None;
        let mut severity = None;
        let mut vector = String::new();
        for group in [
            &cve.metrics.v40,
            &cve.metrics.v31,
            &cve.metrics.v30,
            &cve.metrics.v2,
        ] {
            if let Some(m) = group.first() {
                if let Some(s) = m.cvss_data.base_score {
                    score = Some(s);
                    severity = m
                        .cvss_data
                        .base_severity
                        .clone()
                        .or_else(|| m.base_severity.clone());
                    vector = m.cvss_data.vector_string.clone().unwrap_or_default();
                    break;
                }
            }
        }
        let severity = match severity {
            Some(s) if !s.is_empty() => s,
            _ => match score {
                Some(s) => severity_from_score(s).to_string(),
                None => String::new(),
            },
        };
        let description = cve
            .descriptions
            .iter()
            .find(|d| d.lang == "en")
            .or_else(|| cve.descriptions.first())
            .map(|d| d.value.chars().take(500).collect())
            .unwrap_or_default();
        out.rows.push(NvdRow {
            cve_id: cve.id,
            score,
            severity,
            vector,
            published_ms: parse_iso_ms(&cve.published),
            modified_ms: parse_iso_ms(&cve.last_modified),
            description,
        });
    }
    Ok(out)
}

fn severity_from_score(s: f64) -> &'static str {
    if s >= 9.0 {
        "CRITICAL"
    } else if s >= 7.0 {
        "HIGH"
    } else if s >= 4.0 {
        "MEDIUM"
    } else if s > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
}

/// Parse an NVD 2.0 timestamp ("2015-12-05T03:59:02.750"; UTC, zone suffix
/// optional) to epoch milliseconds. Malformed input yields 0.
pub fn parse_iso_ms(s: &str) -> i64 {
    let s = s.strip_suffix('Z').unwrap_or(s);
    let Some((date, time)) = s.split_once('T') else {
        return 0;
    };
    let mut dp = date.split('-');
    let (Some(y), Some(m), Some(d)) = (dp.next(), dp.next(), dp.next()) else {
        return 0;
    };
    let (Ok(y), Ok(m), Ok(d)) = (y.parse::<i64>(), m.parse::<i64>(), d.parse::<i64>()) else {
        return 0;
    };
    let (hms, frac) = match time.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time, None),
    };
    let mut tp = hms.split(':');
    let (Some(h), Some(mi), Some(se)) = (tp.next(), tp.next(), tp.next()) else {
        return 0;
    };
    let (Ok(h), Ok(mi), Ok(se)) = (h.parse::<i64>(), mi.parse::<i64>(), se.parse::<i64>()) else {
        return 0;
    };
    let mut millis: i64 = 0;
    if let Some(f) = frac {
        let fs: String = f.chars().take(3).collect();
        millis = format!("{fs:0<3}").parse().unwrap_or(0);
    }
    if y < 1970 || m > 12 || d > 31 || h > 23 || mi > 59 || se > 60 {
        return 0;
    }
    let days = days_from_civil(y, m, d);
    ((days * 86_400 + h * 3_600 + mi * 60 + se) * 1_000) + millis
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// storage
// ---------------------------------------------------------------------------

/// Upsert `rows` into `nvd_cve`. The modified feed is incremental, so rows
/// accumulate across runs (CVEs stop appearing once they age out of the
/// window; the table stays small). Returns the number of rows upserted.
pub fn store_nvd(conn: &mut Connection, rows: &[NvdRow]) -> Result<usize> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO nvd_cve
                (cve_id, score, severity, vector, published_ms, modified_ms, description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for r in rows {
            stmt.execute(params![
                r.cve_id,
                r.score,
                r.severity,
                r.vector,
                r.published_ms,
                r.modified_ms,
                r.description,
            ])?;
        }
    }
    tx.commit()?;
    Ok(rows.len())
}

/// Look up one CVE's NVD metadata: (score, severity). None when unknown.
pub fn lookup(conn: &Connection, cve: &str) -> Option<(Option<f64>, String)> {
    conn.query_row(
        "SELECT score, severity FROM nvd_cve WHERE cve_id = ?1",
        params![cve],
        |r| Ok((r.get::<_, Option<f64>>(0)?, r.get::<_, String>(1)?)),
    )
    .ok()
}

/// Attach NVD CVSS metadata + the CISA KEV exploited-in-the-wild flag to
/// distro match hits (in place). Both joins are cheap: one point lookup per
/// hit against nvd_cve, one set membership against the KEV catalog.
pub fn enrich_hits(conn: &Connection, hits: &mut [crate::advisory::CveHit]) {
    let kev = crate::kev::kev_ids(conn);
    for h in hits.iter_mut() {
        if let Some((score, sev)) = lookup(conn, &h.cve) {
            h.nvd_score = score;
            h.nvd_severity = if sev.is_empty() { None } else { Some(sev) };
        }
        h.kev = kev.contains(&h.cve);
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "resultsPerPage": 3, "startIndex": 0, "totalResults": 3,
      "format": "https://nvd.nist.gov/v2.0/schema/json/CveArray",
      "version": "2.0", "timestamp": "2026-12-05T00:00:00.000",
      "vulnerabilities": [
        {"cve": {"id": "CVE-2026-9001", "vulnStatus": "Analyzed",
          "published": "2026-11-01T10:00:00.000", "lastModified": "2026-11-02T11:22:33.456",
          "descriptions": [
            {"lang": "en", "value": "fixture: testpkg privilege escalation"},
            {"lang": "de", "value": "nix"}],
          "metrics": {
            "cvssMetricV40": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:4.0/AV:N/AC:L"}}],
            "cvssMetricV31": [{"cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM", "vectorString": "CVSS:3.1/AV:N"}}],
            "cvssMetricV2":  [{"cvssData": {"baseScore": 4.3}, "baseSeverity": "MEDIUM"}]},
          "configurations": []}},
        {"cve": {"id": "CVE-2026-9002", "vulnStatus": "Analyzed",
          "published": "2026-10-01T00:00:00.000", "lastModified": "2026-10-02T00:00:00.000",
          "descriptions": [{"lang": "en", "value": "fixture: testbin rce"}],
          "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N"}}]},
          "configurations": [{"nodes": [{"operator": "OR",
            "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:fixture:testbin:*:*:*:*:*:*:*:*"}]}]}]}},
        {"cve": {"id": "CVE-2026-9003", "vulnStatus": "Rejected",
          "descriptions": [], "metrics": {}, "configurations": []}},
        {"cve": {"id": "CVE-2026-9004", "vulnStatus": "Analyzed",
          "published": "2026-09-01T00:00:00", "lastModified": "2026-09-02T00:00:00",
          "descriptions": [],
          "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 4.3, "vectorString": "AV:N/AC:M/Au:N/C:N/I:P/A:N"}}]}}},
        {"cve": {"id": "CVE-2026-9005", "vulnStatus": "Analyzed",
          "descriptions": [], "metrics": {}, "configurations": []}}
      ]
    }"#;

    #[test]
    fn parse_golden_feed() {
        let res = parse_nvd_feed(FIXTURE.as_bytes()).unwrap();
        assert_eq!(res.rejected, 1, "rejected must be skipped + counted");
        assert_eq!(res.rows.len(), 4);

        let r = res
            .rows
            .iter()
            .find(|r| r.cve_id == "CVE-2026-9001")
            .unwrap();
        // v4.0 wins over v3.1 and v2 even though all three are present
        assert_eq!(r.score, Some(7.5));
        assert_eq!(r.severity, "HIGH");
        assert_eq!(r.vector, "CVSS:4.0/AV:N/AC:L");
        assert_eq!(r.published_ms, 1793527200000);
        assert_eq!(r.modified_ms, 1793618553456);
        assert_eq!(r.description, "fixture: testpkg privilege escalation");

        let r = res
            .rows
            .iter()
            .find(|r| r.cve_id == "CVE-2026-9002")
            .unwrap();
        assert_eq!(r.score, Some(9.8));
        assert_eq!(r.severity, "CRITICAL");

        // v2-only: no explicit severity label anywhere -> derived from score
        let r = res
            .rows
            .iter()
            .find(|r| r.cve_id == "CVE-2026-9004")
            .unwrap();
        assert_eq!(r.score, Some(4.3));
        assert_eq!(r.severity, "MEDIUM");

        // no metrics at all: row stored, score None, severity empty
        let r = res
            .rows
            .iter()
            .find(|r| r.cve_id == "CVE-2026-9005")
            .unwrap();
        assert_eq!(r.score, None);
        assert_eq!(r.severity, "");
    }

    #[test]
    fn iso_timestamps() {
        assert_eq!(parse_iso_ms("2026-11-01T10:00:00.000"), 1793527200000);
        assert_eq!(parse_iso_ms("2026-11-02T11:22:33.456"), 1793618553456);
        assert_eq!(parse_iso_ms("2026-11-01T10:00:00Z"), 1793527200000);
        assert_eq!(parse_iso_ms("2026-11-01T10:00:00.5"), 1793527200500);
        assert_eq!(parse_iso_ms("1970-01-01T00:00:00.000"), 0);
        assert_eq!(parse_iso_ms(""), 0);
        assert_eq!(parse_iso_ms("garbage"), 0);
        assert_eq!(parse_iso_ms("2026-13-01T00:00:00"), 0);
    }

    #[test]
    fn store_lookup_roundtrip() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SCHEMA).unwrap();
        let res = parse_nvd_feed(FIXTURE.as_bytes()).unwrap();
        let n = store_nvd(&mut conn, &res.rows).unwrap();
        assert_eq!(n, 4);
        // upsert is idempotent
        let n2 = store_nvd(&mut conn, &res.rows).unwrap();
        assert_eq!(n2, 4);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM nvd_cve", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 4);

        assert_eq!(
            lookup(&conn, "CVE-2026-9001"),
            Some((Some(7.5), "HIGH".to_string()))
        );
        assert_eq!(lookup(&conn, "CVE-2026-9005"), Some((None, String::new())));
        assert_eq!(lookup(&conn, "CVE-0000-0000"), None);
    }

    #[test]
    fn enriches_distro_hits() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SCHEMA).unwrap();
        let res = parse_nvd_feed(FIXTURE.as_bytes()).unwrap();
        store_nvd(&mut conn, &res.rows).unwrap();

        // one hit whose CVE exists in the NVD fixture, one that doesn't
        let mut hits = vec![
            crate::advisory::CveHit {
                cve: "CVE-2026-9001".into(),
                source_pkg: "testpkg".into(),
                binary_pkg: "testpkg".into(),
                installed: "1.5".into(),
                fixed_version: "2.0".into(),
                status: "fixed".into(),
                urgency: "high".into(),
                nvd_score: None,
                nvd_severity: None,
                kev: false,
            },
            crate::advisory::CveHit {
                cve: "CVE-2020-1111".into(),
                source_pkg: "other".into(),
                binary_pkg: "other".into(),
                installed: "0.1".into(),
                fixed_version: "".into(),
                status: "open".into(),
                urgency: "low".into(),
                nvd_score: None,
                nvd_severity: None,
                kev: false,
            },
        ];
        crate::nvd::enrich_hits(&conn, &mut hits);
        assert_eq!(hits[0].nvd_score, Some(7.5));
        assert_eq!(hits[0].nvd_severity.as_deref(), Some("HIGH"));
        // a hit with no NVD row stays un-enriched
        assert_eq!(hits[1].nvd_score, None);
        assert_eq!(hits[1].nvd_severity, None);
    }
}
