//! What `fips_state` says, with the configuration of OpenSSL of whoever runs
//! the tests and with one of its own, each in its own process: OpenSSL reads
//! it once.
#![allow(missing_docs)]

mod fips;

use std::process::Command;

/// Printed by the process started again, for the test that started it.
fn line() -> String {
    let state = kmipkit::fips_state();
    assert_eq!(state.openssl_version, kmipkit::openssl_version());
    assert_eq!(state, kmipkit::fips_state(), "asked twice");
    format!(
        "in use {}, by default {}, loaded {}, name {:?}, version {:?}",
        state.in_use,
        state.fips_by_default,
        state.provider_loaded,
        state.provider_name,
        state.provider_version
    )
}

/// `line` in a process with `configuration` as the file of OpenSSL.
fn with(name: &str, configuration: &str) -> String {
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&file, configuration).unwrap();
    let ran = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_state_of_this_process", "--nocapture"])
        .env("OPENSSL_CONF", &file)
        .env_remove("KMIPKIT_TESTS_FIPS")
        .env("KMIPKIT_TESTS_FIPS_STATE", "1")
        .output()
        .unwrap();
    let out = String::from_utf8(ran.stdout).unwrap();
    assert!(ran.status.success(), "{out}");
    let start = out.find("in use ").unwrap_or_else(|| panic!("{out}"));
    out[start..].lines().next().unwrap().to_owned()
}

#[test]
fn the_state_of_this_process() {
    if std::env::var_os("KMIPKIT_TESTS_FIPS_STATE").is_some() {
        println!("{}", line());
        return;
    }
    let state = kmipkit::fips_state();
    assert_eq!(state.in_use, fips::refuses("a state without the module"));
    assert_eq!(state.provider_loaded, state.provider_version.is_some());
    if state.in_use {
        assert!(state.provider_name.unwrap().contains("FIPS"));
    }
}

#[test]
fn without_the_module() {
    assert_eq!(
        with("openssl-empty.cnf", ""),
        "in use false, by default false, loaded false, name None, version None"
    );
}

/// The properties alone are not the module: nothing answers them.
#[test]
fn the_properties_without_the_module() {
    let configuration = "openssl_conf = init\n[init]\nalg_section = algorithms\n\
                         [algorithms]\ndefault_properties = fips=yes\n";
    assert_eq!(
        with("openssl-properties.cnf", configuration),
        "in use false, by default true, loaded false, name None, version None"
    );
}
