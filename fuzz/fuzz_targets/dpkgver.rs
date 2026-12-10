//! Fuzz the dpkg version comparator for totality + ordering invariants.
//!
//! Differential correctness against real `dpkg --compare-versions` lives in
//! scripts/dpkg-fuzz.sh; this target checks the properties our code must hold
//! for ANY input (no panics, reflexive, antisymmetric).
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::cmp::Ordering;

fuzz_target!(|data: Vec<u8>| {
    let split = data.len() / 2;
    let a = String::from_utf8_lossy(&data[..split]);
    let b = String::from_utf8_lossy(&data[split..]);

    let ab = sentinel_server::dpkgver::dpkg_vercmp(&a, &b);
    let ba = sentinel_server::dpkgver::dpkg_vercmp(&b, &a);
    assert_eq!(ab, ba.reverse(), "antisymmetry violated: {a:?} vs {b:?}");

    let aa = sentinel_server::dpkgver::dpkg_vercmp(&a, &a);
    assert_eq!(aa, Ordering::Equal, "reflexivity violated: {a:?}");

    // The validating entry point must also be total.
    let _ = sentinel_server::dpkgver::is_valid_version(&a);
    let _ = sentinel_server::dpkgver::try_dpkg_vercmp(&a, &b);
});