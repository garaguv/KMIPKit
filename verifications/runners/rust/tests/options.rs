//! The switches and the ports of the command line, as `verifications/tests/check-options.sh`
//! checks them in the battery of every language.

#![cfg(unix)]

use std::process::Command;

#[test]
fn the_options_are_read_as_they_must_be() {
    let output = Command::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/check-options.sh"
    ))
    .arg(env!("CARGO_BIN_EXE_kmipkit-verify"))
    .output()
    .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
}
