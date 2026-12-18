//! Library surface for tooling/tests: the dpkg version comparator is shared
//! with the `vercmp_cli` example (differential fuzz harness) and integration
//! tests, and the rules engine is exposed for the cargo-fuzz targets. The
//! server binary keeps its own private module tree in main.rs.

pub mod advisory;
pub mod db;
pub mod debsecan;
pub mod dpkgver;
pub mod kev;
pub mod nvd;
pub mod rules;
