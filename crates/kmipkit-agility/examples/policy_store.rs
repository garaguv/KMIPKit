//! Keep a policy in a folder and change it while the program runs: a store
//! reads it, checks it every 100 milliseconds, and puts each valid new
//! version in force; an invalid one is reported and the previous one stays.
//! The program never reads the policy itself.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_store
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, Error};
use kmipkit_agility::{Change, ChangeKind, Guard, Mode, Source, Store};

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    // The folder the policies are kept in; a real program is given one.
    let folder = std::env::temp_dir().join(common::unique_name("policies"));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    common::replace(folder, "payments.yaml", PAYMENTS)?;

    // 1. A store that checks the folder every 100 milliseconds, on a
    //    thread of its own, and a guard that applies every policy in it.
    let store = Store::builder(Source::folder(folder))
        .every(Duration::from_millis(100))
        .build();
    let guard = store.guard(Mode::Enforce)?;
    // What the store does from now on: a real program logs it (the store
    // logs it too, under the target "kmipkit::agility").
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = told.send(change.clone());
    });
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    make(&guard, &mut client)?;

    // 2. A new version, which also refuses ChaCha20: in force within 100
    //    milliseconds, and the program has not changed.
    common::replace(
        folder,
        "payments.yaml",
        &PAYMENTS.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"),
    )?;
    wait(&changes)?;
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256, KeyPurpose::Encrypt)?
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => println!("refused, as the new version says: {reason}"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("the new version did not refuse ChaCha20".into());
        }
    }

    // 3. A version with a mistake: reported, and the previous one stays.
    common::replace(
        folder,
        "payments.yaml",
        &PAYMENTS.replace("[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"),
    )?;
    wait(&changes)?;
    make(&guard, &mut client)?;
    Ok(())
}

/// Makes a key as the recipe "payments-dek" of the version in force says,
/// and removes it.
fn make(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(client, "payments-dek", &name)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(client, &key.unique_identifier);
    Ok(())
}

/// Waits for the store to tell what it did with the new version.
fn wait(changes: &Receiver<Change>) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    match change.kind {
        ChangeKind::Applied => println!(
            "the store put a new version of {:?} in force",
            change.policy
        ),
        _ => println!("the store says of {:?}: {}", change.policy, change.message),
    }
    Ok(())
}
