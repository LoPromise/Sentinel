//! Pure-Rust dpkg version comparison — a faithful port of dpkg's
//! `verrevcmp()` from lib/dpkg/version.c (GPL-2.0-or-later, Ian Jackson /
//! Guillem Jover), plus the `[epoch:]upstream[-revision]` split per
//! deb-version(5).
//!
//! Character ordering during comparison (from dpkg's `order()`):
//!   '~' (-1)  <  digits and end-of-string (0)  <  letters (ASCII)
//!             <  every other char (byte + 256)
//!
//! The comparison loop alternates: compare the non-digit prefix char by char
//! using that ordering, then skip leading zeros, then walk digit runs in
//! parallel — a longer remaining digit run wins, otherwise the first differing
//! digit decides.
//!
//! Verified by differential fuzzing against real `dpkg --compare-versions`
//! (scripts/dpkg-fuzz.sh).

use std::cmp::Ordering;

/// dpkg's `order()` for one byte; `None` means end of string.
#[inline]
fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(b'~') => -1,
        Some(c) => c as i32 + 256,
    }
}

/// dpkg's `verrevcmp()` — compare one version component (upstream or revision).
fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let mut i = 0usize;
    let mut j = 0usize;
    loop {
        if i >= a.len() && j >= b.len() {
            return Ordering::Equal;
        }
        let mut first_diff: i32 = 0;

        // Phase 1: non-digit characters, compared by order().
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = order(a.get(i).copied());
            let bc = order(b.get(j).copied());
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        // Phase 2: skip leading zeros.
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        // Phase 3: walk digit runs in parallel; remember first difference.
        while i < a.len()
            && a[i].is_ascii_digit()
            && j < b.len()
            && b[j].is_ascii_digit()
        {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        // Phase 4: a longer remaining digit run wins outright...
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        // ...otherwise the first differing digit decides.
        if first_diff != 0 {
            return Ordering::from(first_diff.cmp(&0));
        }
    }
}

/// Split `[epoch:]rest` into (epoch, rest). The epoch is the part before the
/// first `:` iff that part is non-empty and all ASCII digits.
fn split_epoch(v: &str) -> (&str, &str) {
    match v.find(':') {
        Some(idx) => {
            let ep = &v[..idx];
            if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) {
                (ep, &v[idx + 1..])
            } else {
                ("0", v)
            }
        }
        None => ("0", v),
    }
}

/// Split `upstream[-revision]` at the LAST hyphen.
fn split_revision(v: &str) -> (&str, &str) {
    match v.rfind('-') {
        Some(idx) => (&v[..idx], &v[idx + 1..]),
        None => (v, ""),
    }
}

/// Validate a version string against dpkg's hard parse rules.
///
/// Faithful port of `parseversion()` (lib/dpkg/parsehelp.c). Only *hard
/// errors* reject; dpkg's "does not start with digit" / "invalid character"
/// cases are warnings and still compare, so they must NOT reject here.
///
/// `""` is a blank version: cmpversions special-cases it (and "<unknown>")
/// before parsing, so it stays valid.
pub fn is_valid_version(v: &str) -> bool {
    // Blank versions never reach the parser; keep them valid.
    if v.is_empty() {
        return true;
    }
    let b = v.as_bytes();

    // 1. Skip leading blanks; nothing left -> "version string is empty".
    let mut i = 0usize;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if i >= b.len() {
        return false;
    }

    // 2. `end` = first blank after the start (or NUL). Any non-blank after
    //    skipping blanks -> "version string has embedded spaces".
    let mut end = i;
    while end < b.len() && b[end] != b' ' && b[end] != b'\t' {
        end += 1;
    }
    let mut ptr = end;
    while ptr < b.len() && (b[ptr] == b' ' || b[ptr] == b'\t') {
        ptr += 1;
    }
    if ptr < b.len() {
        return false;
    }
    let token = &b[i..end];

    // 3. Epoch: strtol semantics on the part before the FIRST ':'.
    let version_part: &[u8];
    if let Some(ci) = token.iter().position(|&c| c == b':') {
        let mut j = 0usize;
        let mut neg = false;
        if j < token.len() && (token[j] == b'+' || token[j] == b'-') {
            neg = token[j] == b'-';
            j += 1;
        }
        let digits_start = j;
        let mut val: i64 = 0i64;
        let mut too_big = false;
        while j < token.len() && token[j].is_ascii_digit() {
            val = val
                .saturating_mul(10)
                .saturating_add((token[j] - b'0') as i64);
            if val > i32::MAX as i64 {
                too_big = true;
            }
            j += 1;
        }
        // No digits at all -> "epoch in version is empty".
        if j == digits_start {
            return false;
        }
        // Digit run must end exactly at the colon -> "epoch not a number".
        if ci != j {
            return false;
        }
        // strtol accepts a leading '-' but dpkg rejects a negative epoch.
        if neg && val != 0 {
            return false;
        }
        if too_big {
            return false;
        }
        // Something must follow the colon -> "nothing after colon in version".
        if ci + 1 >= token.len() {
            return false;
        }
        version_part = &token[ci + 1..];
    } else {
        version_part = token;
    }

    // 4. Revision: split the version part at the LAST '-'.
    if let Some(hi) = version_part.iter().rposition(|&c| c == b'-') {
        // Empty revision -> "revision number is empty".
        if hi + 1 >= version_part.len() {
            return false;
        }
        // Hyphen at position 0 -> empty version -> "version number is empty".
        if hi == 0 {
            return false;
        }
        true
    } else {
        // No hyphen: the whole (non-empty) version part is the version.
        true
    }
}

/// Strict comparison: returns None for version strings dpkg would reject.
/// Use this for advisory data from external feeds.
// The server bin validates via is_valid_version + dpkg_vercmp separately;
// this convenience wrapper is exercised by examples and tests.
#[allow(dead_code)]
pub fn try_dpkg_vercmp(a: &str, b: &str) -> Option<Ordering> {
    if !is_valid_version(a) || !is_valid_version(b) {
        return None;
    }
    Some(dpkg_vercmp(a, b))
}

/// Compare two epoch strings numerically with arbitrary precision
/// (strip leading zeros; longer wins; equal length compares lexicographically).
#[inline]
fn cmp_epoch(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Full dpkg version comparison: `dpkg_vercmp("1:1.0-2", "1.0-3")`.
pub fn dpkg_vercmp(a: &str, b: &str) -> Ordering {
    // cmpversions special-cases blank versions ("" / "<unknown>") before
    // parsing: a blank sorts before every informative version.
    let a_blank = a.is_empty() || a == "<unknown>";
    let b_blank = b.is_empty() || b == "<unknown>";
    if a_blank || b_blank {
        return match (a_blank, b_blank) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            _ => Ordering::Greater,
        };
    }
    if a == b {
        return Ordering::Equal;
    }
    let (ea, ra) = split_epoch(a);
    let (eb, rb) = split_epoch(b);
    let c = cmp_epoch(ea, eb);
    if c != Ordering::Equal {
        return c;
    }
    let (ua, va) = split_revision(ra);
    let (ub, vb) = split_revision(rb);
    let c = verrevcmp(ua.as_bytes(), ub.as_bytes());
    if c != Ordering::Equal {
        return c;
    }
    verrevcmp(va.as_bytes(), vb.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lt(a: &str, b: &str) {
        assert_eq!(
            dpkg_vercmp(a, b),
            Ordering::Less,
            "expected {a} < {b}"
        );
    }
    fn gt(a: &str, b: &str) {
        assert_eq!(
            dpkg_vercmp(a, b),
            Ordering::Greater,
            "expected {a} > {b}"
        );
    }
    fn eq(a: &str, b: &str) {
        assert_eq!(
            dpkg_vercmp(a, b),
            Ordering::Equal,
            "expected {a} == {b}"
        );
    }

    #[test]
    fn identical() {
        eq("1.0", "1.0");
        eq("1:2.3.4-5", "1:2.3.4-5");
        eq("", "");
    }

    #[test]
    fn epoch_rules() {
        gt("1:1.0", "2.0"); // any epoch beats epoch 0
        lt("0:1.0", "1:0.1");
        eq("0:1.0", "1.0"); // explicit epoch 0 == no epoch
        gt("2:1.0", "1:9.9");
        // huge epochs: arbitrary precision
        gt("99999999999999999999:1", "1:9.9");
        eq("00:1.0", "0:1.0");
        // colon in a non-epoch position => part of the version
        eq("1.0:x", "1.0:x");
        lt("1.0:x", "1.0:y");
    }

    #[test]
    fn numeric_vs_lexicographic() {
        lt("2.0", "10.0"); // digit runs compare numerically
        gt("1.10", "1.9");
        lt("1.09", "1.10");
        eq("01.0", "1.0"); // leading zeros skipped
        gt("1.02", "1.1");
        lt("9", "10");
        gt("100", "99");
    }

    #[test]
    fn revision_rules() {
        lt("1.0", "1.0-1"); // no revision sorts before any revision
        lt("1.0-1", "1.0-2");
        lt("1.0-2", "1.0-10"); // numeric again
        lt("1.0-1", "1.1"); // upstream dominates revision
        // revision splits at the LAST hyphen
        lt("1.0-1-1", "1.0-1-2");
        eq("1.0-1-2", "1.0-1-2");
    }

    #[test]
    fn tilde_rules() {
        lt("1.0~rc1", "1.0"); // tilde sorts before the end of string
        lt("1.0~~", "1.0~");
        lt("1.0~alpha", "1.0~beta");
        lt("1.0~", "1.0a");
        gt("1.0-1~bpo1", "1.0-0");
        lt("1.0-0", "1.0-1~bpo1");
        lt("2.0~pre", "2.0");
        gt("2.0", "2.0~pre");
    }

    #[test]
    fn char_ordering() {
        // dpkg order: '~' < digits/end < letters < punctuation(+256)
        // NB: a fully empty version never reaches verrevcmp — dpkg's
        // cmpversions special-cases blank ("")/unknown versions and sorts
        // them before every informative version, including "~". Verified
        // against real dpkg 1.22.22: `'' lt '~'` true, `'~' lt ''` false.
        gt("~", ""); // empty version sorts before everything (special case)
        lt("", "a"); // end of string before letters (order 0 < 97)
        gt("a", "0"); // hmm — digits order 0, letters 97: letters > digits
        lt("A", "a"); // ASCII ordering among letters
        gt(".", "9"); // punctuation (+256) above digits
        gt(":", "z"); // ':' = 58+256=314 > 'z'=122
    }

    #[test]
    fn mixed_pieces() {
        lt("1.0", "1.0.1");
        gt("1.0.1", "1.0");
        eq("a-b", "a-b");
        lt("a", "ab"); // prefix < longer
        gt("b", "a");
        lt("1abc", "1abc1");
    }

    #[test]
    fn real_debian_versions() {
        lt("3.1.2+dfsg1-1", "3.1.2+dfsg1-1+deb13u1");
        lt("2.3.1+dfsg1-1", "2.3.1+dfsg1-1+deb12u1");
        lt("1.30-1.1", "1.30-1.1+deb12u1");
        eq("1.30-1.1+deb12u1", "1.30-1.1+deb12u1");
        lt("5.2.1-1", "5.2.1-1+deb13u1");
    }

    #[test]
    fn validation_rules() {
        // valid
        assert!(is_valid_version(""));
        assert!(is_valid_version("1.0"));
        assert!(is_valid_version("1:2.3"));
        assert!(is_valid_version("1.0-1"));
        assert!(is_valid_version("1.0--1")); // revision "-1" is non-empty
        assert!(is_valid_version("1:2:3")); // extra colons live in upstream
        // invalid: bad epoch
        assert!(!is_valid_version(":1.0")); // empty epoch
        assert!(!is_valid_version("::"));
        assert!(!is_valid_version("1.0:x")); // non-numeric epoch
        assert!(!is_valid_version("1.0:"));
        // invalid: empty revision
        assert!(!is_valid_version("1.0-"));
        assert!(!is_valid_version("-"));
        assert!(!is_valid_version("a-"));
        // try_dpkg_vercmp gates on validation
        assert!(try_dpkg_vercmp("1.0", "1.1").is_some());
        assert!(try_dpkg_vercmp(":1.0", "1.1").is_none());
        assert!(try_dpkg_vercmp("1.0", "1.1-").is_none());
    }
}