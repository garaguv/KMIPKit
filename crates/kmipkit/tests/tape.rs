//! The key of a tape (`kmipkit::tape`) through the fake server: the example
//! makes one, and finds it by what the tape says. What the functions give is in
//! `common_cases.rs`, and that it is what the profile asks for, in
//! `client_profiles.rs` of `kmipkit-oasis-player`.

mod certificates;
mod fake;
mod servers;

#[test]
fn the_example_runs() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve(&certificates, 0);
    let printed = servers::run_example("tape", &certificates, server.port);
    assert!(
        printed.contains("found the key of the tape: 256 bits"),
        "{printed}"
    );
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}
