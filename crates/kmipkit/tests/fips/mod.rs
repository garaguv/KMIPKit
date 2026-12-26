//! The tests that use, on purpose, what OpenSSL's FIPS provider refuses: they
//! ask here first (docs/fips.md, the job `fips` of `ci.yml`).

use std::io::Write;

use openssl::hash::{MessageDigest, hash};

/// Whether the FIPS provider is on, which refuses `what`. It is written past
/// the test harness, which hides what a test that passes prints. With
/// `KMIPKIT_TESTS_FIPS` set, a provider that is not on is a failure.
pub fn refuses(what: &str) -> bool {
    let on = hash(MessageDigest::md5(), b"").is_err();
    assert!(
        on || std::env::var_os("KMIPKIT_TESTS_FIPS").is_none(),
        "KMIPKIT_TESTS_FIPS is set, and OpenSSL still has MD5: the FIPS provider is not on"
    );
    if on {
        let line = format!("not tried with the FIPS provider: {what}\n");
        std::io::stderr().write_all(line.as_bytes()).unwrap();
    }
    on
}
