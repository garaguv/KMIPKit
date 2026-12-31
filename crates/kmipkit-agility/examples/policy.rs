//! Make keys as a policy kept outside the program says, and see the policy
//! refuse what it forbids. The policy is `docs/agility/samples/payments.yaml`:
//! the program asks for a "payments-dek" and names no algorithm; a DES key
//! is refused before the request leaves.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, Error};
use kmipkit_agility::{Guard, Mode, Policy};

/// The policy, from the folder of the samples.
const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every request of this client goes through the policy.
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. Its name starts with "payments-", so the rule
    //    "group" puts it in the group "payments" too.
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(client, "payments-dek", &name)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
    let legacy = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)?
        .name(common::unique_name("legacy"))
        .send();
    let outcome = match legacy {
        Err(Error::Refused(reason)) => {
            println!("refused, as the policy says: {reason}");
            Ok(())
        }
        Err(other) => Err(other),
        Ok(created) => {
            eprintln!("the policy did not refuse a DES key");
            common::retire(client, &created.unique_identifier);
            Ok(())
        }
    };
    common::retire(client, &key.unique_identifier);
    outcome
}
