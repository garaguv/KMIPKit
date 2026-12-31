//! Roll out a stricter policy without breaking a running program: first in
//! warn mode, where every request still goes out and what the policy would
//! refuse is reported; then enforced; then replaced while the program runs,
//! as a refresh from outside would.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_rollout
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::{Client, Error};
use kmipkit_agility::{FindingKind, Guard, Mode, Policy, PolicyError};

/// The stricter policy: symmetric keys of 256 bits only.
const STRICT: &str = "
format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
";

/// What it is replaced with: 128 bits allowed again, and reported.
const RELAXED: &str = "
format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
";

fn main() -> ExitCode {
    let strict = match Policy::from_yaml(STRICT) {
        Ok(policy) => policy,
        Err(error) => return failed(&error),
    };
    // 1. Warn mode: nothing is refused yet, everything is reported.
    let guard = Guard::new(strict, Mode::Warn);
    guard.on_finding(|finding| {
        let applied = if finding.enforced {
            ""
        } else {
            " (would be, once enforced)"
        };
        let what = match finding.kind {
            FindingKind::Refused => "refused",
            FindingKind::Warned => "warned",
            FindingKind::Filled => "filled in",
            _ => "found",
        };
        println!(
            "policy {}, rule {}: {what}{applied}: {}",
            finding.policy, finding.rule, finding.message
        );
    });
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn failed(error: &PolicyError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::FAILURE
}

/// An AES key of 128 bits: what the stricter policy retires.
fn short_key(client: &mut Client) -> Result<Identifier, Error> {
    Ok(client
        .create_aes_key(128, KeyPurpose::Encrypt)?
        .name(common::unique_name("aes-128"))
        .send()?
        .unique_identifier)
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // In warn mode the key is made, and the finding is printed.
    let first = short_key(client)?;
    println!("warn mode: made {first}");
    common::retire(client, &first);

    // 2. Enforced: the same request is refused, and nothing is sent.
    guard.set_mode(Mode::Enforce);
    match short_key(client) {
        Err(Error::Refused(reason)) => println!("enforced: refused: {reason}"),
        Err(other) => return Err(other),
        Ok(made) => {
            eprintln!("the enforced policy did not refuse a 128-bit key");
            common::retire(client, &made);
        }
    }

    // 3. A new policy, put in force while the program runs: the requests
    //    sent from now on follow it.
    match Policy::from_yaml(RELAXED) {
        Ok(relaxed) => guard.set_policy(relaxed),
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(());
        }
    }
    let last = short_key(client)?;
    println!("policy {}: made {last}", guard.policies()[0].name());
    common::retire(client, &last);
    Ok(())
}
