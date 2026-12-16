//! Differential-fuzz helper for dpkgver: reads "A\tB" lines from stdin,
//! prints "A\tB\tlt|eq|gt|inv" per input line (inv = our validator rejects
//! the syntax the same way dpkg does). Used by scripts/dpkg-fuzz.sh.
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        // Split on TAB only: empty version fields must survive.
        let (a, b) = match line.split_once('\t') {
            Some(p) => p,
            None => continue,
        };
        let rel = match sentinel_server::dpkgver::try_dpkg_vercmp(a, b) {
            None => "inv".to_string(),
            Some(std::cmp::Ordering::Less) => "lt".to_string(),
            Some(std::cmp::Ordering::Equal) => "eq".to_string(),
            Some(std::cmp::Ordering::Greater) => "gt".to_string(),
        };
        let _ = writeln!(out, "{a}\t{b}\t{rel}");
    }
}
