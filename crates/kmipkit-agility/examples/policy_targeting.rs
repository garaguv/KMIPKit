//! Which policies each program is given: the central server's
//! `clients.yaml`, by the Common Name of each program's certificate. A
//! policy given to the program reaches it (*Put*), and one no longer given
//! is taken away (*Notify*, then the program reads its set again).
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_targeting
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use kmipkit_agility::{CentralServer, Change, ChangeKind};

/// The sample policy, and a second one.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");
const ORDERS: &str = "format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
";

fn main() -> ExitCode {
    central::in_folder("targeting", run)
}

/// The assignments: the programs whose Common Name starts with `pay-`
/// are given `pay`; every other program, `others`. The first line that
/// matches decides.
fn assign(folder: &Path, pay: &str, others: &str) -> std::io::Result<()> {
    common::replace(
        folder,
        "clients.yaml",
        &format!(
            "format: 1\nclients:\n  - cn: pay-*\n    policies: [{pay}]\n  - cn: \"*\"\n    policies: [{others}]\n"
        ),
    )
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    common::replace(folder, "payments.yaml", PAYMENTS)?;
    common::replace(folder, "orders.yaml", ORDERS)?;
    assign(folder, "payments, orders", "payments")?;

    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .every(Duration::from_millis(200))
        .start()?;
    let port = server.local_addr().port();

    // The program: its certificate is that of KMIP_CERT, whose Common
    // Name does not start with pay-: it is given payments only.
    let (_store, guard, changes) = central::listen(port)?;
    println!("given: {:?}", names(&guard));
    central::wait_listening(&server)?;

    // Every program is given orders too: the server sends it.
    assign(folder, "payments, orders", "payments, orders")?;
    expect(&changes, ChangeKind::Applied)?;
    println!("given: {:?}", names(&guard));

    // And then no longer: the server tells the program, which reads its
    // set again, and stops applying it.
    assign(folder, "payments, orders", "payments")?;
    expect(&changes, ChangeKind::Withdrawn)?;
    println!("given: {:?}", names(&guard));
    Ok(())
}

fn names(guard: &kmipkit_agility::Guard) -> Vec<String> {
    guard
        .policies()
        .iter()
        .map(|policy| policy.name().to_string())
        .collect()
}

/// Waits for the store to tell a change of `kind`.
fn expect(changes: &Receiver<Change>, kind: ChangeKind) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    println!(
        "the store: {:?} {:?}: {}",
        change.policy, change.kind, change.message
    );
    if change.kind != kind {
        return Err(format!("expected {kind:?}").into());
    }
    Ok(())
}
